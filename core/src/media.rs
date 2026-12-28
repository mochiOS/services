//! Boot-selected media policy lives in the initial userspace provider.
use mochi_user_platform::{
    boot,
    domain::{Connection, Failure},
};
use mochios_boot_selection::{
    Slot,
    gpt_identity::{
        MatchError, PartitionRange, SectorReader, UpdateLayout, boot_partitions, find_boot_esp,
        find_update_layout,
    },
};

#[path = "../../../drivers/virtio-common/native.rs"]
mod native;
use native::Disk;

struct Reader<'a>(&'a Connection, Disk);
impl SectorReader for Reader<'_> {
    type Error = Failure;
    fn read_sector(&mut self, lba: u64, out: &mut [u8; 512]) -> Result<(), Failure> {
        self.1.io(self.0, false, lba, out).map(|_| ())
    }
}

// The transport exposes only sector reads until we commit to one disk.
// Older firmware can boot a single legacy disk without recording its ESP.
fn select_disk(connection: &Connection, guid: Option<[u8; 16]>) -> Result<Disk, Failure> {
    let mut selected: Option<Disk> = None;
    for index in 0..=17 {
        let Some(disk) = Disk::probe(connection, index)? else {
            let disk = selected.ok_or(Failure::Invalid)?;
            disk.select(connection)?;
            return Ok(disk);
        };
        if let Some(guid) = guid {
            match find_boot_esp(&mut Reader(connection, disk), disk.sectors, guid) {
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

pub(super) struct Media {
    connection: Connection,
    native: Option<Layout>,
}

struct Layout {
    disk: Disk,
    system: PartitionRange,
    data: PartitionRange,
    update: Option<(Slot, UpdateLayout, [u8; 16], u64)>,
}

impl Media {
    pub(super) fn open(connection: Connection) -> Result<Self, Failure> {
        let native = if connection.exchange(1, 0, &mut [])? == 1 << 48 {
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
            let disk = select_disk(&connection, guid)?;
            let sectors = disk.sectors;
            let mut reader = Reader(&connection, disk);
            if slot == 0 {
                let (system, data) =
                    boot_partitions(&mut reader, sectors).map_err(|_| Failure::Invalid)?;
                Some(Layout {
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
                Some(Layout {
                    disk,
                    system: table.system[i],
                    data: table.data,
                    update: Some((running, table, guid, sectors)),
                })
            }
        } else {
            None
        };
        Ok(Self { connection, native })
    }

    pub(super) fn maximum(&self) -> usize {
        self.connection.maximum()
    }
    pub(super) fn generation(&self) -> u64 {
        self.connection.generation()
    }

    pub(super) fn exchange(&self, op: u64, lba: u64, bytes: &mut [u8]) -> Result<u64, Failure> {
        // A peer advertising no auxiliary catalogue is an empty enumeration,
        // not a transport error. Never synthesize a device or a writable region.
        if self.native.is_none()
            && op == 16
            && bytes.len() == 40
            && u16::from_le_bytes([bytes[0], bytes[1]]) == mnu_abi::STORAGE_CONTROL_LIST_AUXILIARY
        {
            if bytes[2..8] != [0; 6] || bytes[16..] != [0; 24] {
                return Err(Failure::Invalid);
            }
            bytes.fill(0);
            bytes[..4].copy_from_slice(&mnu_abi::STORAGE_STATUS_END.to_le_bytes());
            return Ok(0);
        }
        let Some(layout) = &self.native else {
            return self.connection.exchange(op, lba, bytes);
        };
        let link = &self.connection;
        let count = (bytes.len() / 512) as u64;
        match op {
            1 => Ok(u64::from(
                u32::try_from(layout.system.sectors()).map_err(|_| Failure::Invalid)?,
            ) | (1 << 32)),
            6 => Ok(layout.data.sectors()),
            7 => Ok(layout.system.first_lba),
            8 => Ok(layout.data.first_lba),
            2..=4 => {
                let region = if op == 2 { layout.system } else { layout.data };
                if bytes.is_empty()
                    || bytes.len() % 512 != 0
                    || lba
                        .checked_add(count)
                        .is_none_or(|end| end > region.sectors())
                {
                    return Err(Failure::Invalid);
                }
                layout.disk.io(link, op == 4, region.first_lba + lba, bytes)
            }
            5 => layout.disk.flush(link),
            16 => layout.disk.inventory(link, bytes),
            17..=22 => {
                let (running, table, guid, sectors) = layout.update.ok_or(Failure::Invalid)?;
                let verify = || {
                    if find_update_layout(&mut Reader(link, layout.disk), sectors, guid)
                        .map_err(|_| Failure::Invalid)?
                        != Some(table)
                    {
                        return Err(Failure::Invalid);
                    }
                    Ok(())
                };
                if op == 20 && bytes.len() == UpdateLayout::DESCRIPTION_BYTES {
                    verify()?;
                    bytes.copy_from_slice(&table.describe(guid, sectors));
                    return Ok(0);
                }
                if op == 19 {
                    return layout.disk.flush(link);
                }
                let state = matches!(op, 21 | 22);
                let write = matches!(op, 18 | 22);
                let first = if state {
                    if lba > 1 || bytes.len() != 512 {
                        return Err(Failure::Invalid);
                    }
                    table
                        .state
                        .first_lba
                        .checked_add(lba * 8)
                        .ok_or(Failure::Invalid)?
                } else {
                    if (table.state.first_lba..=table.state.last_lba).contains(&lba)
                        || !matches!(op, 17 | 18)
                    {
                        return Err(Failure::Invalid);
                    }
                    lba
                };
                if !table.allows_update(running, first, count, write) {
                    return Err(Failure::Invalid);
                }
                if write
                    && (state
                        || table
                            .boot
                            .iter()
                            .chain(table.system.iter())
                            .any(|p| p.first_lba == first))
                {
                    verify()?;
                }
                layout.disk.io(link, write, first, bytes)
            }
            _ => Err(Failure::Invalid),
        }
    }
}
