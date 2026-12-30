//! One synchronous writer. All side files live on the protected Data volume.
//! Publishing a hard link to the flushed draft starts the rollback window.
//! A second link commits it after the live names and resolver have switched.
use super::*;
mod journal;
use journal::{Action, Entry, Identity};

const DIR: &str = "/var/lib/package-transactions/update";
const DRAFT: &str = "/var/lib/package-transactions/update/draft";
const PENDING: &str = "/var/lib/package-transactions/update/pending";
const COMMITTED: &str = "/var/lib/package-transactions/update/committed";

fn new_path(i: usize) -> String {
    alloc::format!("{DIR}/new-{i}")
}
fn old_path(i: usize) -> String {
    alloc::format!("{DIR}/old-{i}")
}

fn regular(path: &str) -> Result<Option<posix::FileStatus>, Error> {
    match posix_io::with_client(|c| c.stat_at(StatAtBase::ProcessRoot, posix::STAT_NOFOLLOW, path))
    {
        Ok(s) if s.uid == 0 && s.mode & 0o170022 == 0o100000 => Ok(Some(s)),
        Err(e) if e.raw() == -2 => Ok(None),
        _ => Err(denied()),
    }
}

fn identify(path: &str) -> Result<Option<Identity>, Error> {
    let Some(stat) = regular(path)? else {
        return Ok(None);
    };
    let revision = mochios_posix_client::file_revision(stat).ok_or_else(denied)?;
    let file = Reference(posix_io::open_path(path, 0, 0)?);
    let digest = posix_io::hash_exact(revision.size, |_, buffer| {
        platform::handle::read(file.0, buffer)
    })?;
    if posix_io::regular_revision(path)? != revision {
        return Err(denied());
    }
    Ok(Some(Identity {
        node: revision.node_id,
        size: revision.size,
        group: stat.gid,
        mode: stat.mode,
        digest,
    }))
}

fn barrier(path: &str) -> Result<(), Error> {
    let file = Reference(posix_io::open_path(path, 0, 0)?);
    posix_io::sync(file.0)
}

fn inspect(entry: &Entry, i: usize, committed: bool) -> Result<Action, Error> {
    for (index, _) in entry.target.match_indices('/').skip(1) {
        trusted_directory(&entry.target[..index], false)?;
    }
    entry
        .action(
            committed,
            identify(&entry.target)?,
            identify(&old_path(i))?,
            identify(&new_path(i))?,
        )
        .ok_or_else(denied)
}

fn replay(record: &str, committed: bool, at_boot: bool) -> Result<(), Error> {
    let _ = platform::logger::write_status_fmt(format_args!(
        "package.service: verifying transaction journal\n"
    ));
    let revision = posix_io::regular_revision(record)?;
    if revision.size > journal::LIMIT as u64 {
        return Err(denied());
    }
    let entries = journal::decode(&posix_io::read_to_end_path(record)?).ok_or_else(denied)?;
    // Reject any unexpected file before starting recovery, including links.
    let _ = platform::logger::write_status_fmt(format_args!(
        "package.service: checking {} changed files\n",
        entries.len()
    ));
    journal::replay_files(
        &entries,
        |e, i| inspect(e, i, committed),
        |entry, i, action| {
            let backup = old_path(i);
            match action {
                Action::Restore => posix_io::replace_regular(
                    &backup,
                    entry.old.ok_or_else(denied)?.node,
                    &entry.target,
                    entry.new.ok_or_else(denied)?.node,
                )?,
                Action::Relink => posix_io::link_backup(&backup, &entry.target)?,
                Action::Unpublish => {
                    posix_io::remove_created(&entry.target, entry.new.ok_or_else(denied)?.node)?
                }
                Action::Keep => {}
            }
            Ok::<_, Error>(())
        },
    )?;
    barrier(record)?;
    // Keep the pending marker until the live resolver acknowledges rollback.
    // During boot the resolver receives its endpoint only after this replay.
    journal::finish_replay(committed, at_boot, notify_package_index_changed, || {
        cleanup(record, revision.node_id, committed, &entries)
    })
}

fn cleanup(record: &str, node: u64, committed: bool, entries: &[Entry]) -> Result<(), Error> {
    for (i, entry) in entries.iter().enumerate() {
        for (path, node) in entry
            .old
            .map(|old| (old_path(i), old.node))
            .into_iter()
            .chain(entry.new.map(|new| (new_path(i), new.node)))
        {
            if regular(&path)?.is_some() {
                posix_io::remove_created(&path, node)?;
            }
        }
    }
    barrier(record)?;
    if committed && regular(PENDING)?.is_some() {
        posix_io::remove_created(PENDING, node)?;
        barrier(record)?;
    }
    posix_io::remove_created(record, node)?;
    barrier(DRAFT)
}

pub(crate) fn recover_at_boot() -> Result<(), Error> {
    let status = posix_io::with_client(|c| c.volume_status_at(StatAtBase::ProcessRoot, "/"))?;
    if status.flags & mochios_filesystem_protocol::volume_status::READ_ONLY != 0 {
        // Never repair a protected mount. Capability keeps the built-in
        // generation while the pending transaction awaits offline repair.
        return Ok(());
    }
    recover_inner(true)
}

pub(crate) fn recover() -> Result<(), Error> {
    recover_inner(false)
}

fn recover_inner(at_boot: bool) -> Result<(), Error> {
    match trusted_directory(DIR, true) {
        Err(e) if e.raw() == -2 => return Ok(()),
        result => result?,
    }
    for path in ["/", "/var", "/var/lib"] {
        trusted_directory(path, false)?;
    }
    trusted_directory(ROOT, true)?;
    let marker = |path| -> Result<_, Error> {
        regular(path)?
            .map(|stat| {
                mochios_posix_client::file_revision(stat)
                    .map(|r| r.node_id)
                    .ok_or_else(denied)
            })
            .transpose()
    };
    let pending = marker(PENDING)?;
    let committed = marker(COMMITTED)?;
    if pending.is_some() || committed.is_some() {
        let keep = journal::committed(marker(DRAFT)?, pending, committed).ok_or_else(denied)?;
        replay(if keep { COMMITTED } else { PENDING }, keep, at_boot)?;
    }
    // Before pending is published no live path can have changed.
    for name in posix_io::read_dir_names(DIR)? {
        if name == "." || name == ".." {
            continue;
        }
        if name != "draft"
            && !name
                .strip_prefix("new-")
                .is_some_and(|n| n.parse::<usize>().is_ok())
        {
            return Err(denied());
        }
        let path = alloc::format!("{DIR}/{name}");
        trusted_record(&path)?;
        posix_io::remove_created(&path, posix_io::regular_revision(&path)?.node_id)?;
    }
    Ok(())
}

fn begin() -> Result<(), Error> {
    directory()?;
    match posix_io::create_dir(DIR, 0o700) {
        Err(e) if e.raw() == -17 => {}
        result => result?,
    }
    trusted_directory(DIR, true)
}

pub(crate) use journal::disjoint_targets;

pub(crate) struct Staging {
    mutation: PackageMutation,
    entries: Vec<Entry>,
}

impl Staging {
    pub(crate) fn file(&mut self, target: &str, data: &[u8], mode: u64) -> Result<(), Error> {
        self.file_with_digest(target, data, mode, Sha256::digest(data).into())
    }

    // Payloads already have a verified manifest digest. Compare the independent
    // disk readback with it directly, without hashing the same input twice.
    pub(crate) fn file_with_digest(
        &mut self,
        target: &str,
        data: &[u8],
        mode: u64,
        expected: [u8; 32],
    ) -> Result<(), Error> {
        // Preserve the standard creation mask for existing packages.
        let mode = if self.mutation == PackageMutation::Install {
            mode & !0o022
        } else {
            mode
        };
        if mode & 0o022 != 0 {
            diagnostic(&alloc::format!(
                "package.service: refusing group or world writable target mode={mode:o}"
            ));
            return Err(denied());
        }
        for (index, _) in target.match_indices('/').skip(1) {
            let parent = &target[..index];
            if self.mutation == PackageMutation::Install {
                match posix_io::create_dir(parent, FILE_MODE_755) {
                    Err(err) if err.raw() == posix::STATUS_EEXIST as i64 => {}
                    result => result?,
                }
            }
            trusted_directory(parent, false)?;
        }
        let old = match self.mutation {
            PackageMutation::Install => {
                require_path_absent(target)?;
                None
            }
            PackageMutation::Update => Some(identify(target)?.ok_or_else(denied)?),
        };
        let temporary = new_path(self.entries.len());
        let node = write_file(&temporary, data, mode)?;
        let new = identify(&temporary)?.ok_or_else(denied)?;
        if new.node != node || new.size != data.len() as u64 || new.digest != expected {
            return Err(denied());
        }
        self.entries.push(Entry {
            target: target.into(),
            old,
            new: Some(new),
        });
        Ok(())
    }
}

fn publish(
    entries: &[Entry],
    before_refresh: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    let data = journal::encode(entries).ok_or_else(denied)?;
    if journal::decode(&data).as_deref() != Some(entries) {
        return Err(denied());
    }
    for entry in entries {
        if entry.old.is_none() && regular(&entry.target)?.is_some() {
            return Err(Error::from_raw(posix::STATUS_EEXIST as i64));
        }
    }
    write_file(DRAFT, &data, 0o600)?;
    posix_io::link_backup(DRAFT, PENDING)?;
    barrier(DRAFT)?;
    for (i, entry) in entries.iter().enumerate() {
        let Some(old) = entry.old else { continue };
        let backup = old_path(i);
        posix_io::link_backup(&entry.target, &backup)?;
        if posix_io::regular_revision(&backup)?.node_id != old.node {
            return Err(denied());
        }
    }
    barrier(DRAFT)?;
    for (i, entry) in entries.iter().enumerate() {
        match (entry.old, entry.new) {
            (Some(old), Some(new)) => {
                posix_io::replace_regular(&new_path(i), new.node, &entry.target, old.node)?
            }
            (Some(old), None) => posix_io::remove_created(&entry.target, old.node)?,
            (None, Some(new)) => {
                posix_io::link_backup(&new_path(i), &entry.target)?;
                if posix_io::regular_revision(&entry.target)?.node_id != new.node {
                    return Err(denied());
                }
            }
            (None, None) => return Err(denied()),
        }
    }
    barrier(DRAFT)?;
    before_refresh()?;
    notify_package_index_changed()?;
    posix_io::link_backup(DRAFT, COMMITTED)
}

pub(crate) fn install(
    mutation: PackageMutation,
    prepare: impl FnOnce(&mut Staging) -> Result<(), Error>,
    before_refresh: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    begin()?;
    let mut staged = Staging {
        mutation,
        entries: Vec::new(),
    };
    finish(prepare(&mut staged).and_then(|_| publish(&staged.entries, before_refresh)))
}

pub(crate) fn remove(id: &str, mut targets: Vec<String>) -> Result<(), Error> {
    begin()?;
    let receipt = updates::path(id);
    if regular(&receipt)?.is_some() {
        targets.push(receipt);
    }
    let entries = targets
        .into_iter()
        .map(|target| {
            for (index, _) in target.match_indices('/').skip(1) {
                trusted_directory(&target[..index], false)?;
            }
            let old = identify(&target)?.ok_or_else(denied)?;
            Ok(Entry {
                target,
                old: Some(old),
                new: None,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    finish(publish(&entries, || Ok(())))
}

fn finish(result: Result<(), Error>) -> Result<(), Error> {
    journal::finish_update(
        result,
        || barrier(DRAFT),
        recover,
        |error| {
            let _ = platform::logger::write_status_fmt(format_args!(
                "package.service: transaction cleanup deferred errno={}\n",
                error.raw()
            ));
        },
    )
}
