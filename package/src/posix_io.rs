use alloc::string::{String, ToString};
use alloc::vec::Vec;
use std::sync::Mutex;

use mochi_user_platform as platform;
use mochios_posix_client::directory::DirectoryEntries;
use mochios_posix_client::{
    Client, ClientError, EndpointTransport, ObjectHandleAttachment, OpenAtBase, StatAtBase,
};
use mochios_posix_protocol as posix;

type PosixClient = Client<EndpointTransport>;

static POSIX_CLIENT: Mutex<Option<PosixClient>> = Mutex::new(None);

fn sys_error(errno: u64) -> mochi_user_syscall::SysError {
    mochi_user_syscall::SysError::from_raw(errno as i64)
}

pub(super) fn client_error(error: ClientError<mochi_user_syscall::SysError>) -> mochi_user_syscall::SysError {
    match error {
        ClientError::Transport(error) => error,
        ClientError::Remote(status) => mochi_user_syscall::SysError::from_raw(status as i64),
        ClientError::Protocol(_)
        | ClientError::RequestTooLarge
        | ClientError::ResponseTooLarge
        | ClientError::MismatchedResponse => sys_error(mochi_user_syscall::EIO),
    }
}

pub(super) fn with_client<T>(
    operation: impl FnOnce(&PosixClient) -> Result<T, ClientError<mochi_user_syscall::SysError>>,
) -> Result<T, mochi_user_syscall::SysError> {
    let installed = POSIX_CLIENT
        .lock()
        .map_err(|_| sys_error(mochi_user_syscall::EIO))?;
    let client = installed
        .as_ref()
        .ok_or_else(|| sys_error(mochi_user_syscall::EAGAIN))?;
    operation(client).map_err(client_error)
}

pub fn install_endpoint(
    endpoint: platform::handle::Handle,
) -> Result<(), mochi_user_syscall::SysError> {
    let client = Client::new(EndpointTransport::new(endpoint));
    if let Err(error) = client.register_session() {
        let _ = platform::handle::close(endpoint);
        return Err(client_error(error));
    }
    let mut installed = POSIX_CLIENT
        .lock()
        .map_err(|_| sys_error(mochi_user_syscall::EIO))?;
    if let Some(previous) = installed.replace(client) {
        let _ = platform::handle::close(previous.into_transport().endpoint());
    }
    Ok(())
}

fn attachment(
    handle: platform::handle::Handle,
) -> ObjectHandleAttachment<platform::handle::Handle> {
    ObjectHandleAttachment {
        handle,
        rights: platform::handle::HANDLE_RIGHT_TRANSFER,
    }
}

fn translate_open_flags(flags: u64) -> Result<u32, mochi_user_syscall::SysError> {
    const O_ACCMODE: u64 = 0o3;
    const O_WRONLY: u64 = 0o1;
    const O_RDWR: u64 = 0o2;
    const O_CREAT: u64 = 0o100;
    const O_EXCL: u64 = 0o200;
    const O_TRUNC: u64 = 0o1000;
    const SUPPORTED: u64 = O_ACCMODE | O_CREAT | O_EXCL | O_TRUNC;
    if flags & !SUPPORTED != 0 {
        return Err(sys_error(mochi_user_syscall::EINVAL));
    }
    let mut options = match flags & O_ACCMODE {
        0 => posix::OPEN_READ,
        O_WRONLY => posix::OPEN_WRITE,
        O_RDWR => posix::OPEN_READ | posix::OPEN_WRITE,
        _ => return Err(sys_error(mochi_user_syscall::EINVAL)),
    };
    if flags & O_CREAT != 0 {
        options |= posix::OPEN_CREATE;
    }
    if flags & O_EXCL != 0 {
        options |= posix::OPEN_EXCLUSIVE;
    }
    if flags & O_TRUNC != 0 {
        options |= posix::OPEN_TRUNCATE;
    }
    Ok(options)
}

pub fn open_path(
    path: &str,
    flags: u64,
    mode: u64,
) -> Result<platform::handle::Handle, mochi_user_syscall::SysError> {
    let options = translate_open_flags(flags)?;
    let mode = u32::try_from(mode).map_err(|_| sys_error(mochi_user_syscall::EINVAL))?;
    with_client(|client| client.open_at(OpenAtBase::ProcessRoot, options, mode, path))
        .map(|opened| opened.handle)
}

pub fn close(handle: platform::handle::Handle) -> Result<(), mochi_user_syscall::SysError> {
    platform::handle::close(handle)
}

pub fn sync(handle: platform::handle::Handle) -> Result<(), mochi_user_syscall::SysError> {
    with_client(|client| client.fsync(attachment(handle)))
}

pub fn create_dir(path: &str, mode: u64) -> Result<(), mochi_user_syscall::SysError> {
    let mode = u32::try_from(mode).map_err(|_| sys_error(mochi_user_syscall::EINVAL))?;
    with_client(|client| client.mkdir_at(OpenAtBase::ProcessRoot, mode, path))
}

pub fn created_node(handle: platform::handle::Handle) -> Result<u64, mochi_user_syscall::SysError> {
    let status = with_client(|client| client.fstat(attachment(handle)))?;
    mochios_posix_client::file_revision(status)
        .map(|revision| revision.node_id)
        .ok_or_else(|| sys_error(mochi_user_syscall::EIO))
}

pub fn remove_created(path: &str, node: u64) -> Result<(), mochi_user_syscall::SysError> {
    with_client(|client| client.unlink_at_checked(StatAtBase::ProcessRoot, 0, path, Some(node)))
}

pub fn remove(path: &str) -> Result<(), mochi_user_syscall::SysError> {
    with_client(|client| client.unlink_at(StatAtBase::ProcessRoot, 0, path))
}

pub fn path_exists(path: &str) -> Result<bool, mochi_user_syscall::SysError> {
    match with_client(|client| client.stat_at(StatAtBase::ProcessRoot, 0, path)) {
        Ok(_) => Ok(true),
        Err(error) if error.raw() == mochi_user_syscall::ENOENT as i64 => Ok(false),
        Err(error) => Err(error),
    }
}

pub fn read_to_end_path(path: &str) -> Result<Vec<u8>, mochi_user_syscall::SysError> {
    let handle = open_path(path, 0, 0)?;
    let mut output = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        match platform::handle::read(handle, &mut buffer) {
            Ok(0) => break,
            Ok(length) => output.extend_from_slice(&buffer[..length]),
            Err(error) => {
                let _ = close(handle);
                return Err(error);
            }
        }
    }
    close(handle)?;
    Ok(output)
}

pub fn read_dir_names(path: &str) -> Result<Vec<String>, mochi_user_syscall::SysError> {
    let handle = with_client(|client| {
        client.open_at(
            OpenAtBase::ProcessRoot,
            posix::OPEN_READ | posix::OPEN_DIRECTORY,
            0,
            path,
        )
    })?
    .handle;
    let mut output = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let length = match platform::handle::read(handle, &mut buffer) {
            Ok(length) => length,
            Err(error) => {
                let _ = close(handle);
                return Err(error);
            }
        };
        if length == 0 {
            break;
        }
        for entry in DirectoryEntries::new(&buffer[..length]) {
            let entry = match entry {
                Ok(entry) => entry,
                Err(_) => {
                    let _ = close(handle);
                    return Err(sys_error(mochi_user_syscall::EIO));
                }
            };
            if entry.name != "." && entry.name != ".." {
                output.push(entry.name.to_string());
            }
        }
    }
    close(handle)?;
    Ok(output)
}

fn file_length(handle: platform::handle::Handle) -> Result<u64, mochi_user_syscall::SysError> {
    let status = with_client(|client| client.fstat(attachment(handle)))?;
    u64::try_from(status.size).map_err(|_| sys_error(mochi_user_syscall::EIO))
}

pub fn index_mpkg(
    path: &str,
) -> Result<platform::package::MpkgIndex, mochi_user_syscall::SysError> {
    let handle = open_path(path, 0, 0)?;
    let result = platform::package::index_mpkg_reader(
        &mut platform::package::NativeMpkgReader::from_borrowed_handle(handle, file_length),
    );
    let close_result = close(handle);
    match result {
        Ok(index) => {
            close_result?;
            Ok(index)
        }
        Err(error) => Err(error),
    }
}

pub fn read_mpkg_range(
    path: &str,
    offset: u64,
    size: u64,
) -> Result<Vec<u8>, mochi_user_syscall::SysError> {
    let handle = open_path(path, 0, 0)?;
    let result = platform::package::read_mpkg_range_reader(
        &mut platform::package::NativeMpkgReader::from_borrowed_handle(handle, file_length),
        offset,
        size,
    );
    let close_result = close(handle);
    match result {
        Ok(bytes) => {
            close_result?;
            Ok(bytes)
        }
        Err(error) => Err(error),
    }
}

pub fn regular_revision(
    path: &str,
) -> Result<mochios_posix_client::FileRevision, mochi_user_syscall::SysError> {
    let status = with_client(|client| {
        client.stat_at(StatAtBase::ProcessRoot, posix::STAT_NOFOLLOW, path)
    })?;
    mochios_posix_client::file_revision(status).ok_or_else(|| sys_error(mochi_user_syscall::EINVAL))
}

pub fn link_backup(target: &str, backup: &str) -> Result<(), mochi_user_syscall::SysError> {
    with_client(|client| {
        client.link_at(StatAtBase::ProcessRoot, target, StatAtBase::ProcessRoot, backup, 0)
    })
}

pub(super) fn replacement_guard(
    source: mochios_posix_client::FileRevision,
    source_node: u64,
    destination: mochios_posix_client::FileRevision,
    target_node: u64,
) -> Result<mochios_posix_client::RenameGuard, mochi_user_syscall::SysError> {
    if source.node_id != source_node || destination.node_id != target_node || source_node == target_node {
        return Err(sys_error(mochi_user_syscall::EAGAIN));
    }
    Ok(mochios_posix_client::RenameGuard {
        source,
        destination: Some(destination),
    })
}

pub fn replace_regular(
    from: &str,
    source_node: u64,
    to: &str,
    target_node: u64,
) -> Result<(), mochi_user_syscall::SysError> {
    // Linking the backup can change ctime. Read both guards after linking.
    let source = regular_revision(from)?;
    let destination = regular_revision(to)?;
    let guard = replacement_guard(source, source_node, destination, target_node)?;
    with_client(|client| {
        client.rename_at_checked(
            StatAtBase::ProcessRoot,
            from,
            StatAtBase::ProcessRoot,
            to,
            Some(guard),
        )
    }).map(|_| ())
}

// Limit scratch space to one shared provider transfer, off the service stack.
pub(super) fn transfer_buffer(size: u64) -> Result<Vec<u8>, mochi_user_syscall::SysError> {
    let len = size.min(mnu_abi::provider::MAX_SHARED_READ_LEN as u64) as usize;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| sys_error(mochi_user_syscall::ENOMEM))?;
    bytes.resize(len, 0);
    Ok(bytes)
}

pub(super) fn hash_exact(
    size: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<usize, mochi_user_syscall::SysError>,
) -> Result<[u8; 32], mochi_user_syscall::SysError> {
    use sha2::{Digest, Sha256};

    let mut buffer = transfer_buffer(size)?;
    let mut hash = Sha256::new();
    let mut offset = 0;
    while offset < size {
        let wanted = (size - offset).min(buffer.len() as u64) as usize;
        let count = read(offset, &mut buffer[..wanted])?;
        if count == 0 || count > wanted {
            return Err(sys_error(mochi_user_syscall::EIO));
        }
        hash.update(&buffer[..count]);
        offset += count as u64;
    }
    // Never accept a valid prefix of a longer file, including an empty prefix.
    if read(offset, &mut [0])? != 0 {
        return Err(sys_error(mochi_user_syscall::EIO));
    }
    Ok(hash.finalize().into())
}
