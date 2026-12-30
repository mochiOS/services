//! Only the package service writes this record. The checksum detects torn
//! writes; directory ownership, not the checksum, authenticates the record.
use alloc::{collections::BTreeSet, string::String, vec::Vec};
use sha2::{Digest, Sha256};

const INSTALL: &[u8] = b"MPKGIN01";
const UPDATE: &[u8] = b"MPKGUP01";
const STORE: &str = "/var/lib/package-transactions/store-";
const REMOVE: &[u8] = b"MPKGRM01";
pub const LIMIT: usize = 4 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Identity {
    pub node: u64,
    pub mode: u32,
    pub group: u32,
    pub size: u64,
    pub digest: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    pub target: String,
    pub old: Option<Identity>,
    pub new: Option<Identity>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Keep,
    Restore,
    Relink,
    Unpublish,
}

impl Entry {
    pub fn action(
        &self,
        committed: bool,
        live: Option<Identity>,
        backup: Option<Identity>,
        staged: Option<Identity>,
    ) -> Option<Action> {
        if backup.is_some_and(|b| Some(b) != self.old)
            || staged.is_some_and(|s| Some(s) != self.new)
        {
            return None;
        }
        if committed {
            return (live == self.new).then_some(Action::Keep);
        }
        if live == self.old {
            return Some(Action::Keep);
        }
        match live {
            Some(id) if self.old.is_none() && staged == Some(id) => Some(Action::Unpublish),
            Some(id) if Some(id) == self.new && backup.is_some() => Some(Action::Restore),
            None if backup.is_some() => Some(Action::Relink),
            _ => None,
        }
    }
}

fn format(entry: &Entry) -> Option<&'static [u8]> {
    match (entry.old, entry.new) {
        (None, Some(_)) => Some(INSTALL),
        (Some(_), None) => Some(REMOVE),
        (Some(_), Some(_)) => Some(UPDATE),
        (None, None) => None,
    }
}

pub fn encode(entries: &[Entry]) -> Option<Vec<u8>> {
    let magic = format(entries.first()?)?;
    let mut data = magic.to_vec();
    for entry in entries {
        if format(entry)? != magic {
            return None;
        }
        data.extend_from_slice(&u16::try_from(entry.target.len()).ok()?.to_le_bytes());
        data.extend_from_slice(entry.target.as_bytes());
        for id in entry.old.into_iter().chain(entry.new) {
            data.extend_from_slice(&id.node.to_le_bytes());
            data.extend_from_slice(&id.mode.to_le_bytes());
            data.extend_from_slice(&id.group.to_le_bytes());
            data.extend_from_slice(&id.size.to_le_bytes());
            data.extend_from_slice(&id.digest);
        }
        if data.len() > LIMIT - 32 {
            return None;
        }
    }
    data.extend_from_slice(&Sha256::digest(&data));
    Some(data)
}

fn take<const N: usize>(input: &mut &[u8]) -> Option<[u8; N]> {
    let (head, tail) = input.split_at_checked(N)?;
    *input = tail;
    head.try_into().ok()
}

fn identity(input: &mut &[u8]) -> Option<Identity> {
    Some(Identity {
        node: u64::from_le_bytes(take(input)?),
        mode: u32::from_le_bytes(take(input)?),
        group: u32::from_le_bytes(take(input)?),
        size: u64::from_le_bytes(take(input)?),
        digest: take(input)?,
    })
}

pub fn disjoint_targets<'a>(paths: impl Iterator<Item = &'a str>) -> bool {
    let mut names = BTreeSet::new();
    for path in paths {
        if !names.insert(path) {
            return false;
        }
    }
    !names.iter().any(|path| {
        path.match_indices('/')
            .skip(1)
            .any(|(index, _)| names.contains(&path[..index]))
    })
}

pub fn decode(data: &[u8]) -> Option<Vec<Entry>> {
    if data.len() > LIMIT {
        return None;
    }
    let (body, checksum) = data.split_at(data.len().checked_sub(32)?);
    if &Sha256::digest(body)[..] != checksum {
        return None;
    }
    let magic = [INSTALL, UPDATE, REMOVE]
        .into_iter()
        .find(|m| body.starts_with(m))?;
    let mut input = body.strip_prefix(magic)?;
    let removal = magic == REMOVE;
    let mut entries = Vec::new();

    while !input.is_empty() {
        let length = u16::from_le_bytes(take(&mut input)?) as usize;
        let (path, tail) = input.split_at_checked(length)?;
        input = tail;
        let target = core::str::from_utf8(path).ok()?;
        let receipt = target.strip_prefix(STORE);
        if let Some(id) = receipt {
            if !removal || id.is_empty() || id.contains('/') {
                return None;
            }
        }
        if (receipt.is_none()
            && ![
                "/bin/",
                "/applications/",
                "/libraries/",
                "/binary/resources/",
                "/binary/services/",
                "/var/lib/packages/",
            ]
            .iter()
            .any(|prefix| target.starts_with(prefix)))
            || target.contains(['\\', '\0'])
            || target[1..]
                .split('/')
                .any(|part| matches!(part, "" | "." | ".."))
        {
            return None;
        }
        let old = if magic == INSTALL {
            None
        } else {
            Some(identity(&mut input)?)
        };
        let new = if removal {
            None
        } else {
            Some(identity(&mut input)?)
        };
        if old
            .zip(new)
            .is_some_and(|(a, b)| a.node == b.node || a.node >> 32 != b.node >> 32)
        {
            return None;
        }
        entries.push(Entry {
            target: target.into(),
            old,
            new,
        });
    }
    if !disjoint_targets(entries.iter().map(|e| e.target.as_str())) {
        return None;
    }
    let mut receipts = entries.iter().filter_map(|e| e.target.strip_prefix(STORE));
    if let Some(id) = receipts.next() {
        let manifest = alloc::format!("/var/lib/packages/{id}/manifest.toml");
        if receipts.next().is_some() || !entries.iter().any(|e| e.target == manifest) {
            return None;
        }
    }
    (!entries.is_empty()).then_some(entries)
}

// A committed-only record is valid during the last phase of cleanup.
pub fn committed(draft: Option<u64>, pending: Option<u64>, committed: Option<u64>) -> Option<bool> {
    let id = draft?;
    if pending.or(committed)? != id || committed.is_some_and(|node| node != id) {
        return None;
    }
    Some(committed.is_some())
}

pub fn finish_replay<E>(
    committed: bool,
    at_boot: bool,
    refresh: impl FnOnce() -> Result<(), E>,
    cleanup: impl FnOnce() -> Result<(), E>,
) -> Result<(), E> {
    if !committed && !at_boot {
        refresh()?;
    }
    cleanup()
}

// Validate all entries before touching the first live name. On interruption
// the caller must retain the journal and run inspection again from scratch.
pub fn replay_files<E>(
    entries: &[Entry],
    mut inspect: impl FnMut(&Entry, usize) -> Result<Action, E>,
    mut apply: impl FnMut(&Entry, usize, Action) -> Result<(), E>,
) -> Result<(), E> {
    let actions = entries
        .iter()
        .enumerate()
        .map(|(i, e)| inspect(e, i))
        .collect::<Result<Vec<_>, _>>()?;
    for (i, (entry, action)) in entries.iter().zip(actions).enumerate().rev() {
        apply(entry, i, action)?;
    }
    Ok(())
}

pub fn finish_update<E>(
    published: Result<(), E>,
    sync_commit: impl FnOnce() -> Result<(), E>,
    recover: impl FnOnce() -> Result<(), E>,
    deferred: impl FnOnce(E),
) -> Result<(), E> {
    if let Err(error) = published {
        recover()?;
        return Err(error);
    }
    // The commit link exists. Replay verifies the published files and
    // synchronizes the record again before cleaning up either marker.
    if sync_commit().is_err() {
        return recover();
    }
    if let Err(error) = recover() {
        deferred(error);
    }
    Ok(())
}
