//! A single parent handle, scoped to one signed dependency capture. Walk
//! each directory component with NOFOLLOW before retaining the parent. Every
//! leaf still requires a fresh open, including when reusing library bytes.
use mochi_user_syscall::SysError;
use mochios_posix_protocol as flags;

pub(crate) fn open<D>(
    path: &str,
    directory: Option<&mut Option<(String, D)>>,
    mut open_at: impl FnMut(Option<&D>, &str, u32) -> Result<D, SysError>,
    read_only: impl FnOnce(&D) -> bool,
) -> Result<D, SysError> {
    let relative = path
        .strip_prefix('/')
        .filter(|name| mochi_user_platform::package::resources::valid_resource_name(name))
        .ok_or_else(|| SysError::from_raw(-13))?;
    let (parent, leaf) = relative.rsplit_once('/').unwrap_or(("", relative));
    let file = flags::OPEN_READ | flags::OPEN_NOFOLLOW | flags::OPEN_NONBLOCK;
    let dir = file | flags::OPEN_DIRECTORY;
    let directory = directory.filter(|_| path.starts_with("/system/libraries/"));
    if let Some((name, handle)) = directory.as_deref().and_then(Option::as_ref) {
        if name == parent {
            return open_at(Some(handle), leaf, file);
        }
    }

    let mut current = open_at(None, "/", dir)?;
    if !parent.is_empty() {
        for part in parent.split('/') {
            current = open_at(Some(&current), part, dir)?;
        }
    }
    let opened = open_at(Some(&current), leaf, file)?;
    if let Some(slot) = directory {
        if read_only(&current) {
            *slot = Some((parent.to_owned(), current));
        }
    }
    Ok(opened)
}
