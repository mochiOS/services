//! GPT selection and update boundaries shared by native disk transports.
use super::{Backend, Failure, Link, SECTOR_BYTES, wire};
use mochi_user_platform::boot;
use mochios_boot_selection::{
    Slot,
    gpt_identity::{
        MatchError, PartitionRange, SectorReader, UpdateLayout, UpdateTarget, boot_partitions,
        find_boot_esp, find_update_layout,
    },
};

/// A boot disk is a descriptor on the single inherited link. Probing must
/// allow reads only until the selected disk is committed.
pub(super) trait BootDisk: Copy + Send + Sync {
    const LIMIT: u64;
    fn probe(link: &dyn Link, index: u64) -> Result<Option<Self>, Failure>;
    fn sectors(self) -> u64;
    fn select(self, link: &dyn Link) -> Result<(), Failure>;
    fn io(self, link: &dyn Link, write: bool, first: u64, data: &mut [u8]) -> Result<u64, Failure>;
    fn flush(self, link: &dyn Link) -> Result<u64, Failure>;
    fn inventory(self, link: &dyn Link, bytes: &mut [u8]) -> Result<u64, Failure>;
}

struct Reader<'a, D>(&'a dyn Link, D);
impl<D: BootDisk> SectorReader for Reader<'_, D> {
    type Error = Failure;
    fn read_sector(&mut self, lba: u64, out: &mut [u8; 512]) -> Result<(), Failure> {
        self.1.io(self.0, false, lba, out).map(|_| ())
    }
}

// The transport exposes only sector reads until we commit to one disk.
// Older firmware can boot a single legacy disk without recording its ESP.
fn select_disk<D: BootDisk>(connection: &dyn Link, guid: Option<[u8; 16]>) -> Result<D, Failure> {
    let mut selected: Option<D> = None;
    for index in 0..=D::LIMIT {
        let Some(disk) = D::probe(connection, index)? else {
            let disk = selected.ok_or(Failure::Invalid)?;
            disk.select(connection)?;
            return Ok(disk);
        };
        if let Some(guid) = guid {
            match find_boot_esp(&mut Reader(connection, disk), disk.sectors(), guid) {
                Ok(Some(_)) => (),
                Ok(None) | Err(MatchError::InvalidGpt) => continue,
                Err(_) => return Err(Failure::Invalid),
            }
        }
        if selected.replace(disk).is_some() {
            return Err(Failure::Invalid);
        }
    }
    Err(Failure::Invalid)
}

pub(super) struct Native<D> {
    disk: D,
    system: PartitionRange,
    data: PartitionRange,
    update: Option<(Slot, UpdateLayout, [u8; 16], u64)>,
}

impl<D: BootDisk> Native<D> {
    pub(super) fn system_sectors(&self) -> u64 {
        self.system.sectors()
    }

    pub(super) fn discover(connection: &dyn Link) -> Result<Self, Failure> {
        let slot = boot::system_slot().map_err(|_| Failure::Invalid)?;
        let guid = match boot::esp_guid() {
            Ok(guid) => Some(guid),
            Err(error)
                if slot == 0
                    && error.native_error()
                        == Some(mochi_user_platform::syscall::NativeError::Unsupported) =>
            {
                None
            }
            Err(_) => return Err(Failure::Invalid),
        };
        let disk = select_disk::<D>(connection, guid)?;
        let sectors = disk.sectors();
        let mut reader = Reader(connection, disk);
        if slot == 0 {
            let (system, data) =
                boot_partitions(&mut reader, sectors).map_err(|_| Failure::Invalid)?;
            Ok(Self {
                disk,
                system,
                data,
                update: None,
            })
        } else {
            let (running, i) = match slot {
                1 => (Slot::A, 0),
                2 => (Slot::B, 1),
                _ => return Err(Failure::Invalid),
            };
            let guid = guid.ok_or(Failure::Invalid)?;
            let table = find_update_layout(&mut reader, sectors, guid)
                .map_err(|_| Failure::Invalid)?
                .ok_or(Failure::Invalid)?;
            Ok(Self {
                disk,
                system: table.system[i],
                data: table.data,
                update: Some((running, table, guid, sectors)),
            })
        }
    }
}

impl<D: BootDisk> Backend for Native<D> {
    fn disk_sectors(&self) -> Option<u64> {
        Some(self.disk.sectors())
    }

    fn exchange(
        &self,
        link: &dyn Link,
        op: u64,
        lba: u64,
        bytes: &mut [u8],
    ) -> Result<u64, Failure> {
        let count = (bytes.len() / SECTOR_BYTES) as u64;
        match op {
            wire::DATA_SECTORS => Ok(self.data.sectors()),
            wire::SYSTEM_ORIGIN => Ok(self.system.first_lba),
            wire::DATA_ORIGIN => Ok(self.data.first_lba),
            wire::SYSTEM_READ | wire::DATA_READ | wire::DATA_WRITE => {
                let region = if op == wire::SYSTEM_READ {
                    self.system
                } else {
                    self.data
                };
                if bytes.is_empty()
                    || bytes.len() % SECTOR_BYTES != 0
                    || lba
                        .checked_add(count)
                        .is_none_or(|end| end > region.sectors())
                {
                    return Err(Failure::Invalid);
                }
                self.disk
                    .io(link, op == wire::DATA_WRITE, region.first_lba + lba, bytes)
            }
            wire::DATA_FLUSH => self.disk.flush(link),
            wire::CONTROL => self.disk.inventory(link, bytes),
            wire::REGION_READ
            | wire::REGION_WRITE
            | wire::REGION_FLUSH
            | wire::DESCRIBE
            | wire::STATE_READ
            | wire::STATE_WRITE => {
                let (running, table, guid, sectors) = self.update.ok_or(Failure::Invalid)?;
                let verify = || {
                    if find_update_layout(&mut Reader(link, self.disk), sectors, guid)
                        .map_err(|_| Failure::Invalid)?
                        != Some(table)
                    {
                        return Err(Failure::Invalid);
                    }
                    Ok(())
                };
                if op == wire::DESCRIBE {
                    if lba != 0 || bytes.len() != UpdateLayout::DESCRIPTION_BYTES {
                        return Err(Failure::Invalid);
                    }
                    verify()?;
                    bytes.copy_from_slice(&table.describe(guid, sectors));
                    return Ok(0);
                }
                if op == wire::REGION_FLUSH {
                    return self.disk.flush(link);
                }
                let write = matches!(op, wire::REGION_WRITE | wire::STATE_WRITE);
                let target = if matches!(op, wire::STATE_READ | wire::STATE_WRITE) {
                    UpdateTarget::StateCopy(lba)
                } else {
                    UpdateTarget::Image(lba)
                };
                if bytes.len() % SECTOR_BYTES != 0 {
                    return Err(Failure::Invalid);
                }
                let plan = table
                    .resolve_update(running, target, count, write)
                    .ok_or(Failure::Invalid)?;
                if plan.revalidate {
                    verify()?;
                }
                self.disk.io(link, write, plan.sector, bytes)
            }
            _ => Err(Failure::Invalid),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// An unrelated sector device with an intentionally different protocol.
    #[derive(Clone, Copy)]
    struct TestDisk;

    const COUNT: u64 = 101;
    const SELECT: u64 = 102;
    const READ: u64 = 103;
    const WRITE: u64 = 104;

    struct Peer {
        count: u64,
        last: Cell<Option<(u64, u64)>>,
    }

    impl Peer {
        fn new(count: u64) -> Self {
            Self {
                count,
                last: Cell::new(None),
            }
        }
    }

    impl Link for Peer {
        fn exchange(&self, op: u64, argument: u64, _: &mut [u8]) -> Result<u64, Failure> {
            self.last.set(Some((op, argument)));
            Ok(if op == COUNT { self.count } else { 0 })
        }
    }

    impl BootDisk for TestDisk {
        const LIMIT: u64 = 2;
        fn probe(link: &dyn Link, index: u64) -> Result<Option<Self>, Failure> {
            Ok((index < link.exchange(COUNT, 0, &mut [])?).then_some(Self))
        }

        fn sectors(self) -> u64 {
            64
        }

        fn select(self, link: &dyn Link) -> Result<(), Failure> {
            link.exchange(SELECT, 0, &mut []).map(|_| ())
        }

        fn io(
            self,
            link: &dyn Link,
            write: bool,
            first: u64,
            bytes: &mut [u8],
        ) -> Result<u64, Failure> {
            link.exchange(if write { WRITE } else { READ }, first, bytes)
        }

        fn flush(self, _: &dyn Link) -> Result<u64, Failure> {
            Ok(0)
        }

        fn inventory(self, _: &dyn Link, _: &mut [u8]) -> Result<u64, Failure> {
            Err(Failure::Invalid)
        }
    }

    #[test]
    fn only_one_unambiguous_disk_can_be_selected() {
        for count in 0..=2 {
            let peer = Peer::new(count);
            assert_eq!(select_disk::<TestDisk>(&peer, None).is_ok(), count == 1);
            assert_eq!(peer.last.get() == Some((SELECT, 0)), count == 1);
        }
    }

    #[test]
    fn partition_limits_apply_before_any_device_io() {
        let disk = Native {
            disk: TestDisk,
            system: PartitionRange {
                partition_index: 1,
                first_lba: 12,
                last_lba: 19,
            },
            data: PartitionRange {
                partition_index: 2,
                first_lba: 22,
                last_lba: 30,
            },
            update: None,
        };
        let peer = Peer::new(1);
        let mut sector = [0; SECTOR_BYTES];
        assert_eq!(
            disk.exchange(&peer, wire::SYSTEM_READ, 7, &mut sector),
            Ok(0)
        );
        assert_eq!(peer.last.take(), Some((READ, 19)));
        assert_eq!(
            disk.exchange(&peer, wire::DATA_WRITE, 0, &mut sector),
            Ok(0)
        );
        assert_eq!(peer.last.take(), Some((WRITE, 22)));
        for (op, index) in [
            (wire::SYSTEM_READ, 8),
            (wire::DATA_WRITE, 9),
            (wire::DATA_READ, u64::MAX),
            (wire::STATE_WRITE, 0),
        ] {
            assert_eq!(
                disk.exchange(&peer, op, index, &mut sector),
                Err(Failure::Invalid)
            );
            assert_eq!(peer.last.get(), None);
        }
    }
}
