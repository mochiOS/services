//! Provision a default private writable directory for the authenticated app.
//! Every namespace step uses a retained directory and nofollow; text supplied
//! by the app never chooses its owner, publisher, account or storage location.
use mochi_user_platform as p;
use mochios_posix_client::{ClientError, ObjectHandleAttachment, OpenAtBase};
use mochios_posix_protocol as posix;
type Error = p::syscall::SysError;
struct Owned(u32);
impl Drop for Owned {
    fn drop(&mut self) {
        let _ = p::handle::close(self.0);
    }
}
fn denied() -> Error {
    Error::from_raw(-13)
}
pub(crate) fn request(
    sender: u64,
    bytes: &[u8],
    attached: &p::ipc::IpcObjectHandles,
) -> Result<ObjectHandleAttachment<u32>, Error> {
    if bytes != p::capability::application_data::REQUEST
        || attached.count != 0
        || !attached.is_user_delivery()
    {
        return Err(denied());
    }
    let peer = p::execution_peer::capture(sender)?;
    let context = crate::persistent_grant::requester_context(sender)?;
    let native = &peer.context;
    if native.process_id != context.process_id || !matches!(native.provenance, 1..=3) {
        return Err(denied());
    }
    let parts = crate::application_data_identity::namespace(
        native,
        context.effective_uid,
        context.account_generation,
    )
    .ok_or_else(denied)?;
    let package = parts[2].as_str();
    // The measured handle is local. Open a reference that can cross IPC, and
    // give POSIX only WAIT so it can check the caller's credentials.
    let requester = Owned(p::process::open_handle_for_endpoint(
        sender,
        p::handle::HANDLE_RIGHT_WAIT | p::handle::HANDLE_RIGHT_TRANSFER,
    )?);
    if !p::handle::same_object(requester.0, peer.process.0)? {
        return Err(denied());
    }
    let requester_attachment = ObjectHandleAttachment {
        handle: requester.0,
        rights: p::handle::HANDLE_RIGHT_WAIT,
    };
    let result = crate::persistent_grant::with_client(|client| {
        let session = client.process_session_info(requester_attachment)?;
        if session.real_uid != session.effective_uid
            || session.effective_uid != context.effective_uid
        {
            return Err(ClientError::Remote(-13));
        }
        let mut directory = client.open_at(
            OpenAtBase::ProcessRoot,
            posix::OPEN_READ | posix::OPEN_DIRECTORY | posix::OPEN_NOFOLLOW,
            0,
            "/",
        )?;
        let mut owned = Owned(directory.handle);
        // A dirty Data volume may be mounted read-only after a crash.
        // Walk the existing private namespace without provisioning it.
        let read_only = client.volume_status(directory)?.flags
            & mochios_filesystem_protocol::volume_status::READ_ONLY != 0;
        for (i, part) in parts.iter().enumerate() {
            let last = i == parts.len() - 1;
            if !read_only {
                match client.mkdir_at(
                    OpenAtBase::Directory(directory),
                    if last { 0o700 } else { 0o755 },
                    part,
                ) {
                    Ok(()) | Err(ClientError::Remote(-17)) => {}
                    Err(error) => return Err(error),
                }
            }
            let flags = posix::OPEN_READ
                | posix::OPEN_DIRECTORY
                | posix::OPEN_NOFOLLOW
                | posix::OPEN_BENEATH
                | if last {
                    posix::OPEN_WRITE | posix::OPEN_DIRECTORY_AUTHORITY
                } else {
                    0
                };
            let child = client.open_at(OpenAtBase::Directory(directory), flags, 0, part)?;
            let child_owner = Owned(child.handle);
            let metadata = client.fstat(child)?;
            if !crate::application_data_identity::valid_directory(
                metadata.mode,
                metadata.uid,
                session.effective_uid,
                last,
                read_only,
            ) {
                return Err(ClientError::Remote(-13));
            }
            if !read_only {
                if last {
                    client.fchmod(child, 0o700)?;
                    client.fchown(child, session.effective_uid, session.effective_gid)?;
                }
                client.fsync(child)?;
                client.fsync(directory)?;
            }
            directory = child;
            owned = child_owner;
        }
        if !read_only
            && native.provenance == 1
            && native.subject_key_id == [0; 32]
            && native.developer_id.get(..native.developer_id_len as usize)
                == Some(b"org.mochios.system")
        {
            import_legacy(
                client,
                directory,
                package,
                session.effective_uid,
                session.effective_gid,
            )?;
        }
        let current = p::execution_peer::capture(sender).map_err(ClientError::Transport)?;
        if current.context != peer.context
            || current.image != peer.image
            || !p::handle::same_object(current.process.0, requester.0)
                .map_err(ClientError::Transport)?
        {
            return Err(ClientError::Remote(-13));
        }
        let current_session = client.process_session_info(requester_attachment)?;
        if current_session.real_uid != session.real_uid
            || current_session.effective_uid != session.effective_uid
            || current_session.effective_gid != session.effective_gid
            || client.account_generation(session.effective_uid)? != context.account_generation
        {
            return Err(ClientError::Remote(-13));
        }
        let rights = p::handle::HANDLE_RIGHT_READ
            | p::handle::HANDLE_RIGHT_WRITE
            | p::handle::HANDLE_RIGHT_DUPLICATE
            | p::handle::HANDLE_RIGHT_TRANSFER;
        let handle =
            p::handle::duplicate(directory.handle, rights).map_err(ClientError::Transport)?;
        drop(owned);
        Ok(ObjectHandleAttachment { handle, rights })
    })?;
    Ok(result)
}

struct LegacyEntry {
    name: &'static str,
    backup: &'static str,
    limit: u64,
}

/// Import only known built-in app data. Originals remain untouched.
fn import_legacy(
    client: &mochios_posix_client::Client<mochios_posix_client::EndpointTransport>,
    directory: ObjectHandleAttachment<u32>,
    package: &str,
    uid: u32,
    gid: u32,
) -> Result<(), ClientError<Error>> {
    let (root, entries): (&str, &[LegacyEntry]) = match package {
        "org.mochios.calculator" => (
            "/libraries/applications/org.mochios.calculator/users",
            &[
                LegacyEntry {
                    name: "start-mode",
                    backup: "start-mode.previous",
                    limit: 64,
                },
                LegacyEntry {
                    name: "history-v1",
                    backup: "history-v1.previous",
                    limit: 512 * 1024,
                },
            ],
        ),
        "org.mochios.edit" => (
            "/var/config/applications/org.mochios.edit/users",
            &[LegacyEntry {
                name: "preferences.conf",
                backup: ".preferences.conf.backup",
                limit: 16 * 1024,
            }],
        ),
        "org.mochios.terra" => (
            "/libraries/applications/org.mochios.terra/users",
            &[LegacyEntry {
                name: "browser-v1.json",
                backup: "",
                limit: 2 * 1024 * 1024,
            }],
        ),
        "org.mochios.calendar" => (
            "/libraries/applications/org.mochios.calendar/users",
            &[LegacyEntry {
                name: "events-v1",
                backup: "events-v1.previous",
                limit: 32 * 1024 * 1024,
            }],
        ),
        _ => return Ok(()),
    };
    let flags =
        posix::OPEN_READ | posix::OPEN_NOFOLLOW | posix::OPEN_NONBLOCK | posix::OPEN_BENEATH;
    match client.open_at(
        OpenAtBase::Directory(directory),
        flags,
        0,
        ".legacy-import-v1",
    ) {
        Ok(file) => {
            let _owned = Owned(file.handle);
            return Ok(());
        }
        Err(ClientError::Remote(-2)) => {}
        Err(error) => return Err(error),
    }
    let mut record = [0; posix::account::MAX_RECORD];
    let n = client.lookup_account(posix::account::Query::Uid(uid), &mut record)?;
    let account =
        posix::account::decode_record(&record[..n]).map_err(|_| ClientError::Remote(-5))?;
    let legacy_path = format!("{root}/{}", account.name);
    let legacy = match client.open_at(
        OpenAtBase::ProcessRoot,
        posix::OPEN_READ | posix::OPEN_DIRECTORY | posix::OPEN_NOFOLLOW,
        0,
        legacy_path,
    ) {
        Ok(legacy) => Some((legacy, Owned(legacy.handle))),
        Err(ClientError::Remote(-2)) => None,
        Err(error) => return Err(error),
    };
    if let Some((legacy, _)) = legacy.as_ref() {
        if client.fstat(*legacy)?.uid != uid {
            return Err(ClientError::Remote(-13));
        }
        for &LegacyEntry {
            name,
            backup,
            limit,
        } in entries
        {
            match client.open_at(OpenAtBase::Directory(directory), flags, 0, name) {
                Ok(file) => {
                    let _owned = Owned(file.handle);
                    continue;
                }
                Err(ClientError::Remote(-2)) => {}
                Err(error) => return Err(error),
            }
            let input = match client
                .open_at(OpenAtBase::Directory(*legacy), flags, 0, name)
                .or_else(|error| match error {
                    ClientError::Remote(-2) if !backup.is_empty() => {
                        client.open_at(OpenAtBase::Directory(*legacy), flags, 0, backup)
                    }
                    error => Err(error),
                }) {
                Ok(file) => file,
                Err(ClientError::Remote(-2)) => continue,
                Err(error) => return Err(error),
            };
            let _input = Owned(input.handle);
            let status = client.fstat(input)?;
            if status.uid != uid
                || status.mode & 0o170000 != 0o100000
                || status.size < 0
                || status.size as u64 > limit
            {
                return Err(ClientError::Remote(-13));
            }
            let temporary = format!(".legacy-import-{name}");
            // This reserved name is confined to the newly private directory.
            match client.unlink_at(
                mochios_posix_client::StatAtBase::Directory(directory),
                0,
                &temporary,
            ) {
                Ok(()) | Err(ClientError::Remote(-2)) => {}
                Err(error) => return Err(error),
            }
            let output = client.open_at(
                OpenAtBase::Directory(directory),
                posix::OPEN_WRITE
                    | posix::OPEN_CREATE
                    | posix::OPEN_EXCLUSIVE
                    | posix::OPEN_NOFOLLOW
                    | posix::OPEN_BENEATH,
                0o600,
                &temporary,
            )?;
            let _output = Owned(output.handle);
            let result = (|| {
                let mut total = 0u64;
                let mut bytes = [0; 8192];
                loop {
                    let n = p::handle::read(input.handle, &mut bytes)
                        .map_err(ClientError::Transport)?;
                    if n == 0 {
                        break;
                    }
                    total += n as u64;
                    if total > limit {
                        return Err(ClientError::Remote(-27));
                    }
                    let mut offset = 0;
                    while offset < n {
                        let count = p::handle::write(output.handle, &bytes[offset..n])
                            .map_err(ClientError::Transport)?;
                        if count == 0 {
                            return Err(ClientError::Remote(-5));
                        }
                        offset += count;
                    }
                }
                client.fchown(output, uid, gid)?;
                client.fsync(output)?;
                client.rename_at(
                    mochios_posix_client::StatAtBase::Directory(directory),
                    &temporary,
                    mochios_posix_client::StatAtBase::Directory(directory),
                    name,
                )?;
                client.fsync(directory)
            })();
            if result.is_err() {
                let _ = client.unlink_at(
                    mochios_posix_client::StatAtBase::Directory(directory),
                    0,
                    &temporary,
                );
            }
            result?;
        }
    }
    let marker = client.open_at(
        OpenAtBase::Directory(directory),
        posix::OPEN_WRITE
            | posix::OPEN_CREATE
            | posix::OPEN_EXCLUSIVE
            | posix::OPEN_NOFOLLOW
            | posix::OPEN_BENEATH,
        0o600,
        ".legacy-import-v1",
    )?;
    let _marker = Owned(marker.handle);
    client.fchown(marker, uid, gid)?;
    client.fsync(marker)?;
    client.fsync(directory)
}
