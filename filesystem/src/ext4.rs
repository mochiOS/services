use std::collections::VecDeque;
use std::error::Error;
use std::sync::Arc;
use std::sync::Mutex;

use ext4plus::{Ext4Read, Ext4Write};

use crate::storage::{PartitionIo, SectorDevice};

/// Boot normally with writable Data or offer protected access to a volume
/// that requires offline repair. Never grant a writer to a degraded mount.
/// Missing durability support and unsupported backends still fail startup.
pub fn mount_data<D>(device: D, sectors: u64) -> Result<ext4plus::Ext4, String>
where
    D: SectorDevice + Send + 'static,
    D::Error: Error + Send + Sync + 'static,
{
    let partition = Arc::new(PartitionIo::for_exclusive_mount(device, 0, sectors));
    let storage = Ext4Storage::new(partition);
    let fs = ext4plus::Ext4::mount_exclusive(Box::new(storage.clone()), Box::new(storage))
        .map_err(|error| error.to_string())?;
    if fs.is_read_only() {
        use ext4plus::ReadOnlyReason::{Errors, Recovery, Unclean};
        match fs.read_only_reason() {
            Some(Unclean | Errors | Recovery) => {}
            reason => return Err(format!("Data is read-only ({reason:?})")),
        }
    }
    Ok(fs)
}

pub struct Ext4Storage<D> {
    partition: Arc<PartitionIo<D>>,
}

impl<D> Clone for Ext4Storage<D> {
    fn clone(&self) -> Self {
        Self {
            partition: self.partition.clone(),
        }
    }
}

impl<D> Ext4Storage<D> {
    pub fn new(partition: Arc<PartitionIo<D>>) -> Self {
        Self { partition }
    }
}

impl<D> Ext4Read for Ext4Storage<D>
where
    D: SectorDevice + Send,
    D::Error: Error + Send + Sync + 'static,
{
    fn read(
        &self,
        start_byte: u64,
        destination: &mut [u8],
    ) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
        self.partition
            .read(start_byte, destination)
            .map_err(|error| Box::new(error) as Box<dyn Error + Send + Sync + 'static>)
    }
}

impl<D> Ext4Write for Ext4Storage<D>
where
    D: SectorDevice + Send,
    D::Error: Error + Send + Sync + 'static,
{
    fn flush(&self) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
        self.partition
            .flush()
            .map_err(|error| Box::new(error) as Box<dyn Error + Send + Sync + 'static>)
    }

    fn write(
        &self,
        start_byte: u64,
        source: &[u8],
    ) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
        self.partition
            .write(start_byte, source)
            .map_err(|error| Box::new(error) as Box<dyn Error + Send + Sync + 'static>)
    }
}

const READ_WINDOW_BYTES: u64 = 64 * 1024;
const READ_CACHE_WINDOWS: usize = 16;
const STREAM_WINDOWS: usize = 4;
const STREAM_BYTES: u64 = STREAM_WINDOWS as u64 * READ_WINDOW_BYTES;

#[derive(Default)]
struct ReadCache {
    windows: VecDeque<(u64, Vec<u8>)>,
    stream: Option<(u64, Vec<u8>)>,
    next: Option<u64>,
}

impl ReadCache {
    // File block lookups can read indirect blocks between contiguous
    // data blocks. Remember completed windows across these small reads.
    fn observe(&mut self, end: u64) {
        if end.is_multiple_of(READ_WINDOW_BYTES) {
            self.next = Some(end);
        }
    }

    fn window_limit(&self) -> usize {
        if self.stream.is_some() {
            READ_CACHE_WINDOWS - STREAM_WINDOWS
        } else {
            READ_CACHE_WINDOWS
        }
    }

    fn stream_at(&self, position: u64) -> Option<&[u8]> {
        let (start, bytes) = self.stream.as_ref()?;
        let offset = usize::try_from(position.checked_sub(*start)?).ok()?;
        bytes.get(offset..).filter(|slice| !slice.is_empty())
    }

    // Reuse one transfer-sized buffer across sequential misses. Charge it
    // against the existing cache budget before allocating. Speculative I/O
    // failures must not prevent a normal single-window read from succeeding.
    fn read_ahead<D: SectorDevice>(&mut self, partition: &PartitionIo<D>, start: u64) {
        let length = (partition.byte_len() - start).min(STREAM_BYTES) as usize;
        if length <= READ_WINDOW_BYTES as usize {
            return;
        }
        self.windows.truncate(READ_CACHE_WINDOWS - STREAM_WINDOWS);
        let mut bytes = self.stream.take().map(|(_, b)| b).unwrap_or_default();
        if bytes
            .try_reserve_exact(length.saturating_sub(bytes.len()))
            .is_err()
        {
            return;
        }
        bytes.resize(length, 0);
        if partition.read(start, &mut bytes).is_ok() {
            self.stream = Some((start, bytes));
        }
    }
}

/// Bounded read-ahead for a partition that remains immutable while mounted.
/// This adapter deliberately implements no writer. Never use it for Data or
/// an image that another owner can modify during the mount's lifetime.
pub struct ImmutableExt4Storage<D> {
    partition: Arc<PartitionIo<D>>,
    cache: Mutex<ReadCache>,
}

impl<D> ImmutableExt4Storage<D> {
    pub fn new(partition: Arc<PartitionIo<D>>) -> Self {
        Self {
            partition,
            cache: Mutex::default(),
        }
    }
}

impl<D> Ext4Read for ImmutableExt4Storage<D>
where
    D: SectorDevice + Send,
    D::Error: Error + Send + Sync + 'static,
{
    fn read(&self, start: u64, output: &mut [u8]) -> Result<(), Box<dyn Error + Send + Sync>> {
        let end = start
            .checked_add(u64::try_from(output.len())?)
            .ok_or_else(|| std::io::Error::other("filesystem offset overflow"))?;
        if end > self.partition.byte_len() {
            return Err(std::io::Error::other("filesystem access is outside its partition").into());
        }
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| std::io::Error::other("immutable read cache lock poisoned"))?;
        let mut copied = 0;
        while copied < output.len() {
            let position = start + copied as u64;
            let window_start = position / READ_WINDOW_BYTES * READ_WINDOW_BYTES;
            let index = cache
                .windows
                .iter()
                .position(|(offset, _)| *offset == window_start);
            if index.is_none()
                && position == window_start
                && cache.next == Some(position)
                && cache.stream_at(position).is_none()
            {
                cache.read_ahead(&self.partition, position);
            }
            if let Some(bytes) = cache.stream_at(position) {
                let count = bytes.len().min(output.len() - copied);
                output[copied..copied + count].copy_from_slice(&bytes[..count]);
                copied += count;
                cache.observe(position + count as u64);
                continue;
            }
            let limit = cache.window_limit();
            let windows = &mut cache.windows;
            let window = if let Some(index) = index {
                windows
                    .remove(index)
                    .ok_or_else(|| std::io::Error::other("immutable cache entry disappeared"))?
            } else {
                let length =
                    (self.partition.byte_len() - window_start).min(READ_WINDOW_BYTES) as usize;
                // Reuse the least-recently-used window's resident allocation.
                // A sequential read must not allocate and fault another 64 KiB
                // every time it advances beyond the bounded cache.
                let mut bytes = if windows.len() == limit {
                    windows
                        .pop_back()
                        .map(|(_, bytes)| bytes)
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                if length > bytes.len() {
                    bytes.try_reserve_exact(length - bytes.len()).map_err(|_| {
                        std::io::Error::other("immutable read cache allocation failed")
                    })?;
                }
                bytes.resize(length, 0);
                // Publish only a successful fill. A failed/partial device read
                // must never be cached under either the old or new offset.
                self.partition.read(window_start, &mut bytes)?;
                (window_start, bytes)
            };
            let offset = (position - window_start) as usize;
            let count = (output.len() - copied).min(window.1.len() - offset);
            output[copied..copied + count].copy_from_slice(&window.1[offset..offset + count]);
            copied += count;
            windows.push_front(window);
            cache.observe(position + count as u64);
        }
        Ok(())
    }
}
