//! Verified immutable library bytes retained by a measured parent for its children.
//! Only an exact signed graph can be reused. Paths are reopened with the
//! normal no-follow and permission checks even on a hit.
use mochi_user_syscall::SysError;
use mochios_filesystem_protocol::volume_status;
use mochios_posix_protocol::FileStatus;
use sha2::{Digest, Sha256};
use std::sync::Arc;

type Declaration = (String, u64, [u8; 32]);
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Binding {
    volume: u64,
    file: FileStatus,
}

impl Binding {
    pub(crate) fn new(path: &str, file: FileStatus, volume: volume_status::Status) -> Option<Self> {
        // System has no writer for the lifetime of this boot. Other mounts,
        // even if currently read-only, need a fresh capture.
        (path.starts_with("/system/libraries/") && volume.flags == volume_status::READ_ONLY)
            .then_some(Self {
                volume: volume.filesystem_id,
                file,
            })
    }
}

struct Entry {
    declaration: Declaration,
    binding: Option<Binding>,
    range: core::ops::Range<usize>,
}

pub(crate) struct Libraries {
    entries: Vec<Entry>,
    bytes: Vec<u8>,
}

impl Libraries {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn entry(&self, path: &[u8]) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|e| e.declaration.0.as_bytes() == path)
    }

    /// Capture checked these bytes against the declaration before publishing
    /// the immutable pool. A pathname or an offset alone proves no such thing.
    pub(crate) fn verified_digest(&self, path: &[u8], bytes: &[u8]) -> Option<[u8; 32]> {
        let entry = self.entry(path)?;
        let captured = self.bytes.get(entry.range.clone())?;
        core::ptr::eq(captured, bytes).then_some(entry.declaration.2)
    }

    pub(crate) fn get(&self, path: &[u8]) -> Option<&[u8]> {
        let entry = self.entry(path)?;
        self.bytes.get(entry.range.clone())
    }

    pub(crate) fn shareable(&self) -> bool {
        !self.bytes.is_empty() && self.entries.iter().all(|e| e.binding.is_some())
    }

    fn matches(&self, declarations: &[Declaration]) -> bool {
        self.shareable()
            && self.entries.len() == declarations.len()
            && self
                .entries
                .iter()
                .zip(declarations)
                .all(|(e, d)| e.declaration == *d)
    }

    /// A missing, changed or writable mount falls back to a fresh signed
    /// capture. Do not turn an open/permission failure into a cache hit.
    pub(crate) fn capture(
        declarations: Vec<Declaration>,
        total: usize,
        candidate: Option<Arc<Self>>,
        mut open: impl FnMut(&str, usize, Option<&mut Vec<u8>>) -> Result<Option<Binding>, SysError>,
    ) -> Result<Arc<Self>, SysError> {
        if let Some(pool) = candidate.filter(|p| p.matches(&declarations)) {
            let mut same = true;
            for entry in &pool.entries {
                let (path, size, _) = &entry.declaration;
                if open(path, *size as usize, None)? != entry.binding {
                    same = false;
                    break;
                }
            }
            if same {
                return Ok(pool);
            }
        }

        let mut entries = Vec::new();
        let mut bytes = Vec::new();
        entries
            .try_reserve_exact(declarations.len())
            .map_err(|_| SysError::from_raw(-12))?;
        bytes
            .try_reserve_exact(total)
            .map_err(|_| SysError::from_raw(-12))?;
        for declaration in declarations {
            let (path, size, _) = &declaration;
            let start = bytes.len();
            let binding = open(path, *size as usize, Some(&mut bytes))?;
            let range = start..bytes.len();
            if bytes.len().checked_sub(start).map(|n| n as u64) != Some(*size) {
                return Err(SysError::from_raw(-13));
            }
            entries.push(Entry {
                declaration,
                binding,
                range,
            });
        }
        // A reader is given the growing buffer. Authenticate its final contents
        // after the last mutable borrow, before anyone may reuse a digest.
        for entry in &entries {
            let captured = bytes
                .get(entry.range.clone())
                .ok_or_else(|| SysError::from_raw(-13))?;
            if <[u8; 32]>::from(Sha256::digest(captured)) != entry.declaration.2 {
                return Err(SysError::from_raw(-13));
            }
        }
        Ok(Arc::new(Self { entries, bytes }))
    }
}

/// Retained snapshots are optional. Count full code graphs against every
/// live executable grant as before. Use only remaining capacity for parents,
/// evicting a snapshot rather than rejecting a previously admissible launch.
pub(crate) fn fit<'a>(
    snapshots: impl Iterator<Item = &'a mut Option<Arc<Libraries>>>,
    mut remaining: usize,
) {
    for slot in snapshots {
        if let Some(libraries) = slot {
            if let Some(next) = remaining.checked_sub(libraries.bytes.len()) {
                remaining = next;
            } else {
                *slot = None;
            }
        }
    }
}
