//! The single filesystem dispatcher serializes mutations and checkpoints.
//! Keep the primary superblock dirty across both direct and staged writes.
use crate::{Ext4Write, Superblock, error::BoxedError, sync::Mutex};
use alloc::boxed::Box;

const START: u64 = 1024;
const SIZE: usize = Superblock::SIZE_IN_BYTES_ON_DISK;
const END: u64 = START + SIZE as u64;

pub(crate) struct MountedWriter {
    device: Box<dyn Ext4Write>,
    state: Mutex<State>,
}

struct State {
    clean: [u8; SIZE],
    dirty: bool,
    failed: bool,
}

impl MountedWriter {
    pub(crate) fn new(device: Box<dyn Ext4Write>, sb: &Superblock) -> Self {
        Self {
            device,
            state: Mutex::new(State {
                clean: sb.to_bytes(),
                dirty: false,
                failed: false,
            }),
        }
    }

    fn mark_dirty(&self, state: &State) -> Result<(), BoxedError> {
        let mut bytes = state.clean;
        bytes[0x3a..0x3c].copy_from_slice(&0u16.to_le_bytes());
        Superblock::update_checksum(&mut bytes);
        self.device.write(START, &bytes)
    }
}

impl Ext4Write for MountedWriter {
    fn writes_disabled(&self) -> bool {
        self.state.lock().failed || self.device.writes_disabled()
    }

    fn write(&self, offset: u64, bytes: &[u8]) -> Result<(), BoxedError> {
        let mut state = self.state.lock();
        if state.failed || self.device.writes_disabled() {
            state.failed = true;
            return Err("ext4 mount needs offline checking".into());
        }
        if bytes.is_empty() {
            return Ok(());
        }
        // A device error can leave a partial write. Never clear the marker
        // on a subsequent sync or keep mutating this mount in that case.
        state.failed = true;
        if !state.dirty {
            self.mark_dirty(&state)?;
            self.device.flush()?;
            state.dirty = true;
        }
        if offset < END && offset.saturating_add(bytes.len() as u64) > START {
            // Direct superblock updates and block transactions start at 1024.
            // Keep their latest counters for the next successful checkpoint.
            if offset != START || bytes.len() < SIZE {
                return Err("partial ext4 superblock update".into());
            }
            state.clean.copy_from_slice(&bytes[..SIZE]);
            self.mark_dirty(&state)?;
            if bytes.len() > SIZE {
                self.device.write(END, &bytes[SIZE..])?;
            }
        } else {
            self.device.write(offset, bytes)?;
        }
        state.failed = false;
        Ok(())
    }

    fn flush(&self) -> Result<(), BoxedError> {
        self.barrier(true)
    }
}

impl MountedWriter {
    /// An interrupted metadata read can leave a multi-write mutation
    /// unfinished. A later checkpoint must not certify that state as clean.
    pub(crate) fn read_failed(&self) {
        let mut state = self.state.lock();
        if state.dirty {
            state.failed = true;
        }
    }

    pub(crate) fn barrier(&self, checkpoint: bool) -> Result<(), BoxedError> {
        let mut state = self.state.lock();
        if state.failed || self.device.writes_disabled() {
            state.failed = true;
            return Err("ext4 mount needs offline checking".into());
        }
        // A failed barrier can mean lost writes, even if a retry succeeds.
        state.failed = true;
        self.device.flush()?;
        if checkpoint && state.dirty {
            // Only publish clean after the preceding writes are durable.
            self.device.write(START, &state.clean)?;
            self.device.flush()?;
            state.dirty = false;
        }
        state.failed = false;
        Ok(())
    }
}
