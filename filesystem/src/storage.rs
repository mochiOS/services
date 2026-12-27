use std::collections::VecDeque;
use std::fmt;
use std::sync::Mutex;

pub const SECTOR_BYTES: usize = 512;
const MAX_TRANSFER_BYTES: usize = 256 * 1024;

pub trait SectorDevice {
    type Error;

    fn read_sectors(&mut self, lba: u64, bytes: &mut [u8]) -> Result<(), Self::Error>;
    fn write_sectors(&mut self, lba: u64, bytes: &[u8]) -> Result<(), Self::Error>;
    fn flush(&mut self) -> Result<(), Self::Error>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum PartitionIoError<E> {
    Device(E),
    OutOfBounds,
    OffsetOverflow,
    Poisoned,
}

impl<E: fmt::Display> fmt::Display for PartitionIoError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Device(error) => write!(formatter, "storage device error: {error}"),
            Self::OutOfBounds => formatter.write_str("filesystem access is outside its partition"),
            Self::OffsetOverflow => formatter.write_str("filesystem byte offset overflow"),
            Self::Poisoned => formatter.write_str("filesystem storage lock is poisoned"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for PartitionIoError<E> {}

const HOT_SECTORS: usize = 32;
type Sector = (u64, [u8; SECTOR_BYTES]);

struct State<D> {
    device: D,
    sectors: Option<VecDeque<Sector>>,
}
impl<D> State<D> {
    fn invalidate(&mut self) {
        if let Some(sectors) = &mut self.sectors {
            sectors.clear();
        }
    }
}

pub struct PartitionIo<D> {
    state: Mutex<State<D>>,
    first_lba: u64,
    sector_count: u64,
}

impl<D> PartitionIo<D> {
    pub const fn new(device: D, first_lba: u64, sector_count: u64) -> Self {
        Self {
            state: Mutex::new(State {
                device,
                sectors: None,
            }),
            first_lba,
            sector_count,
        }
    }

    /// For a mounted volume whose writes all pass through this instance.
    /// Retain up to 16 KiB of small reads between writes. Raw disk views and
    /// partitions with independent writers must use the uncached constructor.
    pub fn for_exclusive_mount(device: D, first_lba: u64, sector_count: u64) -> Self {
        let mut sectors = VecDeque::new();
        let sectors = sectors.try_reserve_exact(HOT_SECTORS).ok().map(|_| sectors);
        Self {
            state: Mutex::new(State { device, sectors }),
            first_lba,
            sector_count,
        }
    }

    pub const fn byte_len(&self) -> u64 {
        self.sector_count.saturating_mul(SECTOR_BYTES as u64)
    }
}

impl<D: SectorDevice> PartitionIo<D> {
    pub fn read(
        &self,
        offset: u64,
        destination: &mut [u8],
    ) -> Result<(), PartitionIoError<D::Error>> {
        self.check_range(offset, destination.len())?;
        if destination.is_empty() {
            return Ok(());
        }
        let mut state = self.state.lock().map_err(|_| PartitionIoError::Poisoned)?;
        let start = (offset % SECTOR_BYTES as u64) as usize;
        if destination.len() <= SECTOR_BYTES - start
            && let State {
                device,
                sectors: Some(sectors),
            } = &mut *state
        {
            let lba = self
                .first_lba
                .checked_add(offset / SECTOR_BYTES as u64)
                .ok_or(PartitionIoError::OffsetOverflow)?;
            let span = start..start + destination.len();
            if let Some((_, data)) = sectors.iter().find(|(key, _)| *key == lba) {
                destination.copy_from_slice(&data[span]);
                return Ok(());
            }
            let mut data = [0u8; SECTOR_BYTES];
            if let Err(error) = device.read_sectors(lba, &mut data) {
                sectors.clear();
                return Err(PartitionIoError::Device(error));
            }
            destination.copy_from_slice(&data[span]);
            if sectors.len() == HOT_SECTORS {
                sectors.pop_front();
            }
            sectors.push_back((lba, data));
            return Ok(());
        }
        let result = transfer_read(&mut state.device, self.first_lba, offset, destination);
        if result.is_err() {
            state.invalidate();
        }
        result
    }

    pub fn write(&self, offset: u64, source: &[u8]) -> Result<(), PartitionIoError<D::Error>> {
        self.check_range(offset, source.len())?;
        if source.is_empty() {
            return Ok(());
        }
        let mut state = self.state.lock().map_err(|_| PartitionIoError::Poisoned)?;
        // Invalidate before any I/O. A failed write may have changed a prefix.
        // Partial-sector writes always take their original bytes from the device.
        state.invalidate();
        transfer_write(&mut state.device, self.first_lba, offset, source)
    }

    pub fn flush(&self) -> Result<(), PartitionIoError<D::Error>> {
        let mut state = self.state.lock().map_err(|_| PartitionIoError::Poisoned)?;
        state.invalidate();
        state.device.flush().map_err(PartitionIoError::Device)
    }

    fn check_range(&self, offset: u64, length: usize) -> Result<(), PartitionIoError<D::Error>> {
        let end = offset
            .checked_add(u64::try_from(length).map_err(|_| PartitionIoError::OffsetOverflow)?)
            .ok_or(PartitionIoError::OffsetOverflow)?;
        if end > self.byte_len() {
            return Err(PartitionIoError::OutOfBounds);
        }
        Ok(())
    }
}

fn transfer_read<D: SectorDevice>(
    device: &mut D,
    first_lba: u64,
    offset: u64,
    destination: &mut [u8],
) -> Result<(), PartitionIoError<D::Error>> {
    let first_sector = offset / SECTOR_BYTES as u64;
    let offset_in_sector = offset as usize % SECTOR_BYTES;
    if offset_in_sector == 0 && destination.len().is_multiple_of(SECTOR_BYTES) {
        for (index, chunk) in destination.chunks_mut(MAX_TRANSFER_BYTES).enumerate() {
            let lba = first_lba
                .checked_add(first_sector)
                .and_then(|value| {
                    value.checked_add((index * (MAX_TRANSFER_BYTES / SECTOR_BYTES)) as u64)
                })
                .ok_or(PartitionIoError::OffsetOverflow)?;
            device
                .read_sectors(lba, chunk)
                .map_err(PartitionIoError::Device)?;
        }
        return Ok(());
    }
    let covered = offset_in_sector
        .checked_add(destination.len())
        .ok_or(PartitionIoError::OffsetOverflow)?;
    let transfer_len = covered
        .checked_add(SECTOR_BYTES - 1)
        .ok_or(PartitionIoError::OffsetOverflow)?
        / SECTOR_BYTES
        * SECTOR_BYTES;
    let mut copied = 0;
    let mut sector_offset = 0;
    let mut buffer = vec![0u8; transfer_len.min(MAX_TRANSFER_BYTES)];
    while sector_offset < transfer_len {
        let length = (transfer_len - sector_offset).min(buffer.len());
        let lba = first_lba
            .checked_add(first_sector)
            .and_then(|value| value.checked_add((sector_offset / SECTOR_BYTES) as u64))
            .ok_or(PartitionIoError::OffsetOverflow)?;
        device
            .read_sectors(lba, &mut buffer[..length])
            .map_err(PartitionIoError::Device)?;
        let start = if sector_offset == 0 {
            offset_in_sector
        } else {
            0
        };
        let count = (length - start).min(destination.len() - copied);
        destination[copied..copied + count].copy_from_slice(&buffer[start..start + count]);
        copied += count;
        sector_offset += length;
    }
    Ok(())
}

fn transfer_write<D: SectorDevice>(
    device: &mut D,
    first_lba: u64,
    offset: u64,
    source: &[u8],
) -> Result<(), PartitionIoError<D::Error>> {
    let mut consumed = 0;
    let mut current = offset;
    let mut sector = [0u8; SECTOR_BYTES];
    while consumed < source.len() {
        let offset_in_sector = current as usize % SECTOR_BYTES;
        let count = (SECTOR_BYTES - offset_in_sector).min(source.len() - consumed);
        let lba = first_lba
            .checked_add(current / SECTOR_BYTES as u64)
            .ok_or(PartitionIoError::OffsetOverflow)?;
        // Keep aligned metadata (including both halves of the ext4 superblock)
        // in one device request. Partial edges still need read-modify-write.
        if offset_in_sector == 0 && count == SECTOR_BYTES {
            let bytes = (source.len() - consumed).min(MAX_TRANSFER_BYTES) / SECTOR_BYTES * SECTOR_BYTES;
            let next = current.checked_add(bytes as u64).ok_or(PartitionIoError::OffsetOverflow)?;
            device.write_sectors(lba, &source[consumed..consumed + bytes])
                .map_err(PartitionIoError::Device)?;
            consumed += bytes;
            current = next;
            continue;
        }
        {
            device
                .read_sectors(lba, &mut sector)
                .map_err(PartitionIoError::Device)?;
        }
        sector[offset_in_sector..offset_in_sector + count]
            .copy_from_slice(&source[consumed..consumed + count]);
        device
            .write_sectors(lba, &sector)
            .map_err(PartitionIoError::Device)?;
        consumed += count;
        current = current
            .checked_add(count as u64)
            .ok_or(PartitionIoError::OffsetOverflow)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MemoryDisk(Vec<u8>);

    impl SectorDevice for MemoryDisk {
        type Error = &'static str;

        fn read_sectors(&mut self, lba: u64, bytes: &mut [u8]) -> Result<(), Self::Error> {
            let start = lba as usize * SECTOR_BYTES;
            bytes.copy_from_slice(self.0.get(start..start + bytes.len()).ok_or("read range")?);
            Ok(())
        }

        fn write_sectors(&mut self, lba: u64, bytes: &[u8]) -> Result<(), Self::Error> {
            let start = lba as usize * SECTOR_BYTES;
            self.0
                .get_mut(start..start + bytes.len())
                .ok_or("write range")?
                .copy_from_slice(bytes);
            Ok(())
        }

        fn flush(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    #[test]
    fn superblock_is_not_split_across_requests() {
        let mut disk = CountingDisk::new();
        // Simulate a lost completion after the first device write.
        disk.fail_after_write = true;
        assert!(transfer_write(&mut disk, 0, 1024, &[42; 1024]).is_err());
        assert_eq!(&disk.disk.0[1024..2048], &[42; 1024]);
        assert_eq!(disk.reads, 0);
    }

    struct CountingDisk {
        disk: MemoryDisk,
        reads: usize,
        fail_read: bool,
        fail_after_write: bool,
    }
    impl CountingDisk {
        fn new() -> Self {
            Self {
                disk: MemoryDisk(vec![7; SECTOR_BYTES * (HOT_SECTORS + 4)]),
                reads: 0,
                fail_read: false,
                fail_after_write: false,
            }
        }
    }
    impl SectorDevice for CountingDisk {
        type Error = &'static str;
        fn read_sectors(&mut self, lba: u64, bytes: &mut [u8]) -> Result<(), Self::Error> {
            self.reads += 1;
            if self.fail_read {
                return Err("read");
            }
            self.disk.read_sectors(lba, bytes)
        }
        fn write_sectors(&mut self, lba: u64, bytes: &[u8]) -> Result<(), Self::Error> {
            self.disk.write_sectors(lba, bytes)?;
            if self.fail_after_write {
                return Err("write");
            }
            Ok(())
        }
        fn flush(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    #[test]
    fn mount_coalesces_subsector_reads_but_not_raw_device_queries() {
        let io = PartitionIo::for_exclusive_mount(CountingDisk::new(), 1, 2);
        let mut byte = [0];
        for offset in [0, 1, 123, 511] {
            io.read(offset, &mut byte).unwrap();
            assert_eq!(byte, [7]);
        }
        assert_eq!(io.state.lock().unwrap().device.reads, 1);
        io.read(510, &mut [0; 4]).unwrap();
        assert_eq!(io.state.lock().unwrap().device.reads, 2);
        assert!(io.read(1023, &mut [0; 2]).is_err());
        let raw = PartitionIo::new(CountingDisk::new(), 1, 2);
        raw.read(0, &mut byte).unwrap();
        raw.read(0, &mut byte).unwrap();
        assert_eq!(raw.state.lock().unwrap().device.reads, 2);
    }

    #[test]
    fn partial_writes_read_fresh_sectors_and_flush_invalidates() {
        let io = PartitionIo::for_exclusive_mount(CountingDisk::new(), 1, 2);
        io.read(510, &mut [0; 2]).unwrap();
        io.read(512, &mut [0; 2]).unwrap();
        io.write(511, &[1, 2]).unwrap();
        assert_eq!(io.state.lock().unwrap().device.reads, 4);
        let mut pair = [0; 2];
        io.read(510, &mut pair).unwrap();
        assert_eq!(pair, [7, 1]);
        io.read(512, &mut pair).unwrap();
        assert_eq!(pair, [2, 7]);
        io.flush().unwrap();
        io.read(512, &mut pair).unwrap();
        assert_eq!(io.state.lock().unwrap().device.reads, 7);
    }

    #[test]
    fn device_error_does_not_leave_stale_or_partial_sectors() {
        let io = PartitionIo::for_exclusive_mount(CountingDisk::new(), 0, 2);
        let mut byte = [0];
        io.read(0, &mut byte).unwrap();
        io.state.lock().unwrap().device.fail_after_write = true;
        assert_eq!(
            io.write(0, &[3; SECTOR_BYTES]),
            Err(PartitionIoError::Device("write"))
        );
        io.read(0, &mut byte).unwrap();
        assert_eq!(byte, [3]);
        io.state.lock().unwrap().device.fail_read = true;
        assert!(io.read(512, &mut byte).is_err());
        assert!(io.read(0, &mut byte).is_err());
        io.state.lock().unwrap().device.fail_read = false;
        io.read(512, &mut byte).unwrap();
        assert_eq!(byte, [7]);
    }

    #[test]
    fn mounted_read_storage_is_bounded_and_partition_local() {
        let io = PartitionIo::for_exclusive_mount(CountingDisk::new(), 0, HOT_SECTORS as u64 + 1);
        for i in 0..=HOT_SECTORS {
            io.read((i * SECTOR_BYTES) as u64, &mut [0]).unwrap();
        }
        assert_eq!(
            io.state.lock().unwrap().sectors.as_ref().unwrap().len(),
            HOT_SECTORS
        );
        io.read(0, &mut [0]).unwrap();
        assert_eq!(io.state.lock().unwrap().device.reads, HOT_SECTORS + 2);
        let second = PartitionIo::for_exclusive_mount(CountingDisk::new(), 0, 2);
        second.read(0, &mut [0]).unwrap();
        assert_eq!(second.state.lock().unwrap().device.reads, 1);
    }

    #[test]
    fn unaligned_io_is_scoped_to_the_partition() {
        let mut bytes = vec![0xa5; SECTOR_BYTES * 6];
        bytes[SECTOR_BYTES..SECTOR_BYTES * 5].fill(0);
        let io = PartitionIo::new(MemoryDisk(bytes), 1, 4);

        io.write(510, &[1, 2, 3, 4]).unwrap();
        let mut result = [0u8; 4];
        io.read(510, &mut result).unwrap();
        assert_eq!(result, [1, 2, 3, 4]);

        let disk = io.state.into_inner().unwrap().device;
        assert!(disk.0[..SECTOR_BYTES].iter().all(|byte| *byte == 0xa5));
        assert!(disk.0[SECTOR_BYTES * 5..].iter().all(|byte| *byte == 0xa5));
    }

    #[test]
    fn rejects_partition_overrun_and_offset_overflow() {
        let io = PartitionIo::new(MemoryDisk(vec![0; SECTOR_BYTES * 2]), 0, 2);
        assert_eq!(
            io.read(1023, &mut [0; 2]),
            Err(PartitionIoError::OutOfBounds)
        );
        assert_eq!(
            io.write(u64::MAX, &[1]),
            Err(PartitionIoError::OffsetOverflow)
        );
    }
}
