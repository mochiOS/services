//! Bounded integrity verification of explicitly delegated native RAM images.
use alloc::vec::Vec;
use mochi_user_platform as p;
use mochi_user_syscall::{EACCES, EINVAL, NativeError, SysError};
use mochios_elf_signature::{
    PublicKeyResolver, SignatureKind, SuppliedPublicKey, VerificationLimits, verify_image,
};

const MAX_IMAGE: usize = mnu_abi::exec::MAX_CAPTURED_IMAGE_BYTES;
const MAX_HEADERS: usize = 4096;
const MAX_SCAN: usize = 1024 * 1024;
const CHUNK: usize = 256 * 1024;

pub(crate) fn authorize(
    state: &crate::state::CapabilityServiceState,
    sender: u64,
    bytes: &[u8],
    attached: &p::ipc::IpcObjectHandles,
) -> Result<(), SysError> {
    prepare(sender, bytes, attached)?.authorize(state)
}

/// Borrowed receiver reference and immutable command metadata. The caller
/// retains its received Handle until authorize has completed.
pub(crate) struct Source<'a> {
    sender: u64,
    handle: u32,
    length: u64,
    key: &'a str,
    public_key: Option<&'a [u8; 32]>,
}
pub(crate) struct Captured<'a> {
    pub(crate) selection: crate::execution_approval::Selection,
    pub(crate) source: Vec<u8>,
    pub(crate) sender: u64,
    pub(crate) key: &'a str,
}
impl Captured<'_> {
    pub(crate) fn authorize(
        &self,
        policy: &crate::policy::AppPromptPolicy,
    ) -> Result<(), SysError> {
        self.selection.authorize(policy, self.sender, self.key)
    }
}
impl<'a> Source<'a> {
    pub(crate) fn length(&self) -> u64 {
        self.length
    }
    pub(crate) fn authorize(
        self,
        state: &crate::state::CapabilityServiceState,
    ) -> Result<(), SysError> {
        self.captured(state)?.authorize(&state.app_prompt_policy)
    }
    pub(crate) fn captured(
        self,
        state: &crate::state::CapabilityServiceState,
    ) -> Result<Captured<'a>, SysError> {
        let source = capture(self.handle, self.length)?;
        let selection = select_snapshot(state, self.public_key, &source)?;
        Ok(Captured {
            selection,
            source,
            sender: self.sender,
            key: self.key,
        })
    }
}

pub(crate) fn prepare<'a>(
    sender: u64,
    bytes: &'a [u8],
    attached: &p::ipc::IpcObjectHandles,
) -> Result<Source<'a>, SysError> {
    let request = p::capability::signed_image::decode(bytes)
        .map_err(|_| SysError::from_raw(EINVAL as i64))?;
    if !attached.is_user_delivery() || attached.count != 1 {
        return Err(SysError::from_raw(EINVAL as i64));
    }
    let object = attached.handles[0];
    if object.handle == 0 || object.reserved != 0 {
        return Err(SysError::from_raw(EINVAL as i64));
    }
    if object.rights != p::memory_object::READONLY_BUFFER_RIGHTS
        || p::capability::check_thread(sender, "process.spawn") != Ok(1)
    {
        return Err(SysError::from_raw(EACCES as i64));
    }
    Ok(Source {
        handle: object.handle,
        length: request.source_length,
        key: request.identity,
        public_key: request.public_key,
        sender,
    })
}

/// Only measure delegated RAM. The kernel still checks the exact digest of
/// its own final snapshot before committing a replacement or spawn.
pub(crate) fn authorize_installed(
    state: &crate::state::CapabilityServiceState,
    handle: u32,
    length: u64,
    expected: &[u8; 32],
    sender: u64,
    key: &str,
) -> Result<bool, SysError> {
    use sha2::{Digest, Sha256};
    if length <= CHUNK as u64 {
        return Ok(false);
    }
    // Use the caller's hint only to choose storage. Unknown images and
    // interactive requests need an owned snapshot from their first read.
    // Never issue a permit from the hint or the cached manifest.
    if !state.package_index.by_binary.iter().any(|(path, record)| {
        crate::image_catalog::declared_root_binding(&record.manifest, path)
            .is_ok_and(|binding| binding.digest == *expected && binding.size == length)
            && record.manifest.binary_requires(path).is_some_and(|names| {
                !names.iter().any(|name| crate::policy::needs_app_prompt(&state.app_prompt_policy, name))
            })
    }) {
        return Ok(false);
    }
    let mut hash = Sha256::new();
    read_chunks(handle, length, |part| {
        hash.update(part);
        Ok(())
    })?;
    let digest: [u8; 32] = hash.finalize().into();
    if &digest != expected {
        return Err(SysError::from_raw(EACCES as i64));
    }
    let Some(installed) = crate::installed_image::select(
        &state.package_index,
        &digest,
        length,
        crate::persistent_grant::read_file,
    )? else {
        return Ok(false);
    };
    let selection = crate::execution_approval::Selection::Installed(installed);
    // The consent controller and standalone verifier require owned bytes.
    // Fall back to a fresh capture with its own independent digest check.
    if selection.needs_consent(&state.app_prompt_policy) {
        return Ok(false);
    }
    selection.authorize(&state.app_prompt_policy, sender, key)?;
    Ok(true)
}

pub(crate) fn capture(handle: u32, source_length: u64) -> Result<Vec<u8>, SysError> {
    let mut snapshot = Vec::new();
    read_chunks(handle, source_length, |part| {
        if snapshot.is_empty() {
            snapshot.try_reserve_exact(source_length as usize)
                .map_err(|_| SysError::from(NativeError::ResourceUnavailable.into_raw()))?;
        }
        snapshot.extend_from_slice(part);
        Ok(())
    })?;
    Ok(snapshot)
}

fn read_chunks(
    handle: u32,
    source_length: u64,
    mut consume: impl FnMut(&[u8]) -> Result<(), SysError>,
) -> Result<(), SysError> {
    let length = usize::try_from(source_length)
        .ok()
        .filter(|n| *n != 0 && *n <= MAX_IMAGE)
        .ok_or_else(|| SysError::from_raw(EINVAL as i64))?;
    // This generic native query accepts RAM backing only. In particular it
    // rejects both ordinary Providers and Provider-backed VM objects without
    // invoking their owner. Never read an untrusted Provider in this broker.
    if p::memory::object_length(handle as u64)? != source_length {
        return Err(SysError::from_raw(EINVAL as i64));
    }
    let mut chunk = Vec::new();
    chunk
        .try_reserve_exact(length.min(CHUNK))
        .map_err(|_| SysError::from(NativeError::ResourceUnavailable.into_raw()))?;
    chunk.resize(length.min(CHUNK), 0);
    let mut offset = 0;
    while offset < length {
        let end = length.min(offset + CHUNK);
        let count = p::handle::read_at(handle, &mut chunk[..end - offset], offset as u64)?;
        if count == 0 || count > end - offset {
            return Err(SysError::from(NativeError::BackingFailure.into_raw()));
        }
        consume(&chunk[..count])?;
        offset += count;
    }
    let mut extra = [0];
    if p::handle::read_at(handle, &mut extra, length as u64)? != 0
        || p::memory::object_length(handle as u64)? != source_length
    {
        return Err(SysError::from(NativeError::BackingFailure.into_raw()));
    }
    Ok(())
}

pub(crate) fn authorize_snapshot(
    state: &crate::state::CapabilityServiceState,
    sender: u64,
    identity: &str,
    public_key: Option<&[u8; 32]>,
    snapshot: &[u8],
) -> Result<(), SysError> {
    select_snapshot(state, public_key, snapshot)?.authorize(
        &state.app_prompt_policy,
        sender,
        identity,
    )
}

/// Retain the authenticated selection for either immediate attenuation or a
/// service-owned consent continuation. Both paths use the same source gate.
pub(crate) fn select_snapshot(
    state: &crate::state::CapabilityServiceState,
    public_key: Option<&[u8; 32]>,
    snapshot: &[u8],
) -> Result<crate::execution_approval::Selection, SysError> {
    if public_key.is_none() {
        return select_object_snapshot(state, snapshot, None);
    }
    let evidence = verify_snapshot(public_key, snapshot)?;
    crate::standalone_image::select(&evidence).map(crate::execution_approval::Selection::Standalone)
}

/// The sender's digest is only a consistency check. Measure the retained
/// bytes once and use that local measurement for the installed-code lookup.
pub(crate) fn select_object_snapshot(
    state: &crate::state::CapabilityServiceState,
    snapshot: &[u8],
    expected: Option<&[u8; 32]>,
) -> Result<crate::execution_approval::Selection, SysError> {
    use sha2::{Digest, Sha256};

    let digest: [u8; 32] = Sha256::digest(snapshot).into();
    if expected.is_some_and(|value| value != &digest) {
        return Err(SysError::from_raw(EACCES as i64));
    }
    if let Some(selection) = crate::installed_image::select(
        &state.package_index,
        &digest,
        snapshot.len() as u64,
        crate::persistent_grant::read_file,
    )? {
        return Ok(crate::execution_approval::Selection::Installed(selection));
    }

    let evidence = verify_snapshot(None, snapshot)?;
    crate::standalone_image::select(&evidence).map(crate::execution_approval::Selection::Standalone)
}

/// Common bounded signature gate; the consumer separately selects code kind
/// and authority policy. A signature alone never grants developer trust.
pub(crate) fn verify_snapshot<'a>(
    public_key: Option<&[u8; 32]>,
    snapshot: &'a [u8],
) -> Result<mochios_elf_signature::VerifiedImage<'a>, SysError> {
    let key = public_key
        .map(SuppliedPublicKey::new)
        .transpose()
        .map_err(|_| SysError::from_raw(EACCES as i64))?;
    let evidence = verify_image(
        &snapshot,
        key.as_ref().map(|k| k as &dyn PublicKeyResolver),
        &VerificationLimits {
            max_image_bytes: MAX_IMAGE,
            max_section_headers: MAX_HEADERS,
            max_program_headers: MAX_HEADERS,
            max_note_scan_bytes: MAX_SCAN,
            max_name_scan_bytes: MAX_SCAN,
        },
    )
    .map_err(|_| SysError::from_raw(EACCES as i64))?;
    // A supplied key must actually have verified the signature. Neither kind
    // establishes developer trust, an identity override, or additional grants.
    if key.is_some() && evidence.signature().kind != SignatureKind::Ed25519 {
        return Err(SysError::from_raw(EACCES as i64));
    }
    Ok(evidence)
}
