//! Only native Stable applications with fully comparable authority are eligible.
use super::*;

pub(super) fn stable(v: &str) -> Option<[u64; 3]> {
    let mut parts = v.split('.');
    let mut number = || {
        let s = parts.next()?;
        if !s.bytes().all(|c| c.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
            return None;
        }
        s.parse::<u64>().ok()
    };
    let result = [number()?, number()?, number()?];
    parts.next().is_none().then_some(result)
}

pub(super) fn comparable(m: &platform::package::PackageManifest) -> bool {
    m.application.is_some()
        && m.linux.is_none()
        && m.package_kind.as_deref() == Some("application")
        && m.package_architecture.as_deref() == Some("x86_64")
        && m.package_abi.as_deref() == Some("mochios-1")
        && m.interactive_capabilities.is_empty()
        && m.executable_exports.is_empty()
        && m.executable_dependencies.is_empty()
        && m.resource_dependencies.is_empty()
        && m.resource_exports.is_empty()
        && m.library_dependencies.is_empty()
        && m.binaries.len() == 1
        && m.binaries[0].capability_profile.is_none()
        && m.binaries[0].executable_dependencies.is_empty()
        && m.binaries[0].executable_exports.is_empty()
        && m.binaries[0].resource_dependencies.is_empty()
        && m.binaries[0].resource_exports.is_empty()
        && m.binaries[0].driver_class.is_none()
        && stable(&m.package_version).is_some()
}

pub(super) fn compatible(
    old: &platform::package::PackageManifest,
    new: &platform::package::PackageManifest,
) -> bool {
    if !comparable(old) || !comparable(new) {
        return false;
    }
    let a = &old.binaries[0];
    let b = &new.binaries[0];
    old.package_id == new.package_id
        && old.vendor == new.vendor
        && old.install_provenance == new.install_provenance
        && old.application.as_ref().map(|v| &v.entry) == new.application.as_ref().map(|v| &v.entry)
        && a.path == b.path
        && a.file == b.file
        && a.kind == b.kind
        && b.requires
            .iter()
            .all(|permission| a.requires.contains(permission))
        && new.files.iter().all(|f| {
            old.files
                .iter()
                .any(|o| o.path == f.path && o.id == f.id && o.mode == f.mode)
        })
        && new.files.len() == old.files.len()
        && stable(&new.package_version) > stable(&old.package_version)
}

pub(super) fn store(peer: &MeasuredPeer) -> bool {
    let c = &peer.context;
    c.provenance == 1
        && c.subject_key_id == [0; 32]
        && c.package_id.get(..c.package_id_len as usize) == Some(b"org.mochios.appstore")
        && c.developer_id.get(..c.developer_id_len as usize) == Some(b"org.mochios.system")
}

// The receipt is separate from the downloadable manifest. Bind to the exact
// installed base and account incarnation, not just the ID or a reusable UID.
pub(super) fn receipt(uid: u32, digest: [u8; 32], enabled: bool) -> Result<[u8; 45], Error> {
    let generation = posix_io::with_client(|c| c.account_generation(uid))?;
    if generation == 0 {
        return Err(denied());
    }
    let mut bytes = [0; 45];
    bytes[..4].copy_from_slice(&uid.to_le_bytes());
    bytes[4..12].copy_from_slice(&generation.to_le_bytes());
    bytes[12..44].copy_from_slice(&digest);
    bytes[44] = u8::from(enabled);
    Ok(bytes)
}
pub(super) fn path(id: &str) -> String {
    alloc::format!("{ROOT}/store-{id}")
}
pub(super) fn clear(id: &str) -> Result<(), Error> {
    match posix_io::remove(&path(id)) {
        Err(e) if e.raw() == -2 => Ok(()),
        other => other,
    }
}
pub(super) fn save(id: &str, uid: u32, enabled: bool) -> Result<(), Error> {
    let (digest, _, _) = base(id)?.ok_or_else(denied)?;
    let bytes = receipt(uid, digest, enabled)?;
    clear(id)?;
    write_file(&path(id), &bytes, 0o600)
}
pub(super) fn state(id: &str, uid: u32, digest: [u8; 32]) -> Result<bool, Error> {
    trusted_directory(ROOT, true)?;
    let file = path(id);
    trusted_record(&file)?;
    let raw = posix_io::read_to_end_path(&file)?;
    let enabled = raw.last() == Some(&1);
    if raw.as_slice() != receipt(uid, digest, enabled)? {
        return Err(denied());
    }
    Ok(enabled)
}
pub(crate) fn flags(sender: u64, id: &str) -> u32 {
    let result = (|| -> Result<bool, Error> {
        let peer = platform::execution_peer::capture(sender)?;
        if !store(&peer) {
            return Err(denied());
        }
        let uid = session(sender)?.effective_uid;
        let (digest, _, _) = base(id)?.ok_or_else(denied)?;
        state(id, uid, digest)
    })();
    match result {
        Ok(true) => {
            package_protocol::PACKAGE_FLAG_STORE | package_protocol::PACKAGE_FLAG_AUTO_UPDATE
        }
        Ok(false) => package_protocol::PACKAGE_FLAG_STORE,
        Err(_) => 0,
    }
}

pub(super) fn idle(old: &platform::package::PackageManifest) -> Result<(), Error> {
    let processes = platform::process::list(1024)?;
    if processes.is_empty() || processes.len() >= 1024 {
        return Err(denied());
    }
    for process in processes {
        if process.pid == 0 || process.thread_count == 0 {
            continue;
        }
        let handle = Reference(platform::process::open_handle_for_process_id(
            process.pid,
            platform::handle::HANDLE_RIGHT_WAIT,
        )?);
        let image = platform::process::image_info(Some(handle.0))?;
        if image.digest_kind != mnu_abi::PROCESS_IMAGE_DIGEST_SHA256 {
            continue;
        }
        for file in &old.files {
            if file.digest.len() != 64 || !file.digest.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(denied());
            }
            if file
                .digest
                .as_bytes()
                .chunks_exact(2)
                .zip(image.digest)
                .all(|(hex, b)| {
                    core::str::from_utf8(hex)
                        .ok()
                        .and_then(|s| u8::from_str_radix(s, 16).ok())
                        == Some(b)
                })
            {
                return Err(Error::from_raw(-11));
            }
        }
    }
    Ok(())
}
