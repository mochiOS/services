//! Startup-scoped resource authority. Text is never a grant, and a token is
//! useful only to the measured code and publisher for which it was issued.
use crate::{
    captured_libraries::{self, Binding, Libraries},
    image_catalog::{Catalog, ResourceSet},
    resolver::ApplicationIdentity,
};
use mochi_user_platform as p;
use mochios_posix_client::{ObjectHandleAttachment, OpenAtBase};
use p::capability::resources as wire;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, OnceLock},
};
type Error = p::syscall::SysError;
const RIGHTS: u64 = mnu_abi::HANDLE_RIGHT_DUPLICATE | mnu_abi::HANDLE_RIGHT_TRANSFER;
struct Grant {
    identity: ApplicationIdentity,
    image: [u8; 32],
    sets: Vec<ResourceSet>,
    libraries: Option<Arc<Libraries>>,
    executable_owner: Option<(crate::resolver::VerifiedManifest, String)>,
}
struct Registry {
    endpoint: u32,
    next: u64,
    grants: BTreeMap<u64, Grant>,
}
static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
fn error(code: i64) -> Error {
    Error::from_raw(code)
}
pub(crate) fn initialize(endpoint: u32) -> Result<(), Error> {
    REGISTRY
        .set(Mutex::new(Registry {
            endpoint,
            next: 1,
            grants: BTreeMap::new(),
        }))
        .map_err(|_| error(-5))
}
pub(crate) struct Token {
    handle: u32,
    endpoint: u32,
}
impl Drop for Token {
    fn drop(&mut self) {
        let _ = p::handle::close(self.handle);
    }
}
impl Token {
    pub(crate) fn handles(&self) -> [mnu_abi::process_create::HandleGrant; 2] {
        use mnu_abi::process_create::HandleGrant;
        [
            HandleGrant {
                key: wire::ROOT_KEY,
                source: self.handle,
                target: 0,
                rights: RIGHTS,
            },
            HandleGrant {
                key: wire::CONTROL_KEY,
                source: self.endpoint,
                target: 0,
                rights: mnu_abi::HANDLE_RIGHT_SEND | RIGHTS,
            },
        ]
    }
}
/// Called only by the trusted launcher after catalog verification. No public
/// request can issue a token from arbitrary manifest or digest text.
pub(crate) fn issue(catalog: &Catalog, prepared: &[u8]) -> Result<Option<Token>, Error> {
    issue_with(catalog, None, || Sha256::digest(prepared).into())
}

pub(crate) fn issue_measured(catalog: &Catalog, digest: &[u8; 32]) -> Result<Option<Token>, Error> {
    issue_with(catalog, None, || *digest)
}

pub(crate) fn issue_linked(
    catalog: &Catalog,
    digest: &[u8; 32],
    libraries: &Arc<Libraries>,
) -> Result<Option<Token>, Error> {
    issue_with(catalog, Some(libraries), || *digest)
}

fn issue_with(
    catalog: &Catalog,
    libraries: Option<&Arc<Libraries>>,
    measure: impl FnOnce() -> [u8; 32],
) -> Result<Option<Token>, Error> {
    let sets = catalog.resource_sets();
    if sets.is_empty() {
        return Ok(None);
    }
    let image = measure();
    let executable_owner = catalog.executable_owner();
    // Retain no library bytes in leaf processes. The native last-reference
    // notification releases the parent's snapshot together with its grant.
    let libraries = libraries
        .filter(|pool| {
            pool.shareable()
                && executable_owner
                    .as_ref()
                    .and_then(|(owner, path)| owner.manifest.binary(path))
                    .is_some_and(|binary| {
                        !binary.executable_dependencies.is_empty()
                            || !binary.executable_exports.is_empty()
                    })
        })
        .cloned();
    let mutex = REGISTRY.get().ok_or_else(|| error(-11))?;
    let mut registry = mutex.lock().map_err(|_| error(-5))?;
    if registry.grants.len() >= 256
        || registry
            .grants
            .values()
            .map(|g| g.sets.iter().map(|s| s.files.len()).sum::<usize>())
            .sum::<usize>()
            + sets.iter().map(|s| s.files.len()).sum::<usize>()
            > 65536
    {
        return Err(error(-28));
    }
    let id = registry.next;
    registry.next = id
        .checked_add(1)
        .filter(|next| *next < 1u64 << 62)
        .ok_or_else(|| error(-28))?;
    let handle = p::handle::create_provider_object(registry.endpoint, id, RIGHTS)?;
    let endpoint = registry.endpoint;
    registry.grants.insert(
        id,
        Grant {
            identity: catalog.identity().clone(),
            image,
            sets,
            executable_owner,
            libraries,
        },
    );
    Ok(Some(Token { handle, endpoint }))
}
fn matches(
    grant: &Grant,
    context: &p::syscall::ThreadSecurityContext,
    image: &p::syscall::ProcessImageInfo,
) -> bool {
    matches_identity(&grant.identity, &grant.image, context, image)
}
pub(crate) fn matches_identity(
    identity: &ApplicationIdentity,
    digest: &[u8; 32],
    context: &p::syscall::ThreadSecurityContext,
    image: &p::syscall::ProcessImageInfo,
) -> bool {
    let provenance = match identity.provenance {
        mochios_signature_protocol::InstallProvenance::BuiltIn => 1,
        mochios_signature_protocol::InstallProvenance::VerifiedPackage => 2,
        mochios_signature_protocol::InstallProvenance::Development => 3,
    };
    image.digest_kind == p::syscall::PROCESS_IMAGE_DIGEST_SHA256
        && image.digest == *digest
        && context.package_id.get(..context.package_id_len as usize)
            == Some(identity.package_id.as_bytes())
        && context
            .developer_id
            .get(..context.developer_id_len as usize)
            == Some(identity.developer_id.as_bytes())
        && context.subject_key_id == identity.subject_key_id
        && context.provenance == provenance
}
/// Validate native startup authority before exposing its retained signed plan.
pub(crate) fn executable_owner(
    sender: u64,
    attached: &p::ipc::IpcObjectHandles,
) -> Result<(crate::resolver::VerifiedManifest, String, u64), Error> {
    if !attached.is_user_delivery() || attached.count != 1 {
        return Err(error(-13));
    }
    let token = attached.handles[0];
    if token.handle == 0 || token.reserved != 0 || token.rights != mnu_abi::HANDLE_RIGHT_TRANSFER {
        return Err(error(-13));
    }
    let id = p::handle::identify_provider_object(token.handle)?;
    let peer = p::execution_peer::capture(sender)?;
    let registry = REGISTRY
        .get()
        .ok_or_else(|| error(-13))?
        .lock()
        .map_err(|_| error(-5))?;
    let grant = registry.grants.get(&id).ok_or_else(|| error(-13))?;
    if !matches(grant, &peer.context, &peer.image) {
        return Err(error(-13));
    }
    let (manifest, path) = grant.executable_owner.clone().ok_or_else(|| error(-13))?;
    Ok((manifest, path, id))
}

/// Called only with the authenticated grant ID from executable_owner. The
/// service serializes SELECT requests. Never hold this lock during file I/O.
pub(crate) fn parent_libraries(parent: u64, spare: usize) -> Result<Option<Arc<Libraries>>, Error> {
    let mut registry = REGISTRY
        .get()
        .ok_or_else(|| error(-13))?
        .lock()
        .map_err(|_| error(-5))?;
    captured_libraries::fit(
        registry.grants.values_mut().map(|g| &mut g.libraries),
        spare,
    );
    let grant = registry.grants.get(&parent).ok_or_else(|| error(-13))?;
    Ok(grant.libraries.clone())
}

/// Receiver-only native release is the sole authority to retire a grant.
pub(crate) fn release(bytes: &[u8], attached: &p::ipc::IpcObjectHandles) -> bool {
    let Ok((header, payload)) = mnu_abi::provider::RequestHeader::decode(bytes) else {
        return false;
    };
    if attached.delivery_flags != mnu_abi::IPC_DELIVERY_NATIVE_OBJECT
        || attached.count != 0
        || header.opcode != mnu_abi::provider::OP_RELEASE
        || !payload.is_empty()
    {
        return false;
    }
    if let Some(registry) = REGISTRY.get()
        && let Ok(mut registry) = registry.lock()
    {
        registry.grants.remove(&header.object_id);
    }
    true
}
/// Returns an owned normal filesystem reference, or no reference for CHECK.
pub(crate) fn request(
    sender: u64,
    bytes: &[u8],
    attached: &p::ipc::IpcObjectHandles,
) -> Result<Option<ObjectHandleAttachment<u32>>, Error> {
    if !attached.is_user_delivery() || attached.count != 1 {
        return Err(error(-13));
    }
    let token = attached.handles[0];
    if token.handle == 0 || token.reserved != 0 || token.rights != mnu_abi::HANDLE_RIGHT_TRANSFER {
        return Err(error(-13));
    }
    let id = p::handle::identify_provider_object(token.handle)?;
    let request = wire::decode(bytes).map_err(|_| error(-22))?;
    let peer = p::execution_peer::capture(sender)?;
    let set = {
        let registry = REGISTRY
            .get()
            .ok_or_else(|| error(-13))?
            .lock()
            .map_err(|_| error(-5))?;
        let grant = registry.grants.get(&id).ok_or_else(|| error(-13))?;
        if !matches(grant, &peer.context, &peer.image) {
            return Err(error(-13));
        }
        grant
            .sets
            .iter()
            .find(|set| set.alias == request.alias)
            .ok_or_else(|| error(-13))?
            .clone()
    };
    if request.operation == wire::CHECK {
        return Ok(None);
    }
    let selected = || set.files.iter().filter(|file| {
        request.operation != wire::OPEN || file.name == request.name
    });
    let mut layout = tree_stream::Layout::default();
    for file in selected() {
        layout.add(&file.name, file.size).map_err(|_| error(-27))?;
    }
    if request.operation == wire::OPEN && layout.count != 1 {
        return Err(error(-2));
    }
    // The writable handle stays private until every signed digest matches.
    let output = p::memory_object::MemoryObject::create_resizable(layout.len as u64)?;
    let mut position = 0;
    let mut emit = |mut data: &[u8]| -> Result<(), Error> {
        while !data.is_empty() {
            let n = p::handle::write_at(output.handle(), data, position)?;
            if n == 0 || n > data.len() {
                return Err(error(-5));
            }
            position += n as u64;
            data = &data[n..];
        }
        Ok(())
    };
    emit(&layout.header())?;
    let mut buffer = vec![0u8; 32 * 1024];
    for file in selected() {
        emit(&tree_stream::entry(&file.name, file.size))?;
        emit(file.name.as_bytes())?;
        let (owner, _) = open_checked(&file.path, file.size as usize, 0, None)?;
        let mut hash = Sha256::new();
        let mut offset = 0u64;
        while offset < file.size {
            let limit = buffer.len().min((file.size - offset) as usize);
            let n = p::handle::read_at(owner.0.handle, &mut buffer[..limit], offset)?;
            if n == 0 || n > limit {
                return Err(error(-5));
            }
            hash.update(&buffer[..n]);
            emit(&buffer[..n])?;
            offset += n as u64;
        }
        if p::handle::read_at(owner.0.handle, &mut [0], offset)? != 0
            || !file.digest.eq_ignore_ascii_case(&format!("sha256:{:x}", hash.finalize()))
        {
            return Err(error(-13));
        }
    }
    if position != layout.len as u64 {
        return Err(error(-5));
    }
    let ram = crate::app_image::attenuate(output)?;
    let root = crate::persistent_grant::with_client(|client| {
        client.create_readonly_tree(
            ObjectHandleAttachment {
                handle: ram.handle(),
                rights: mnu_abi::HANDLE_RIGHT_READ | mnu_abi::HANDLE_RIGHT_TRANSFER,
            },
            layout.len,
        )
    })
    .map_err(|error| {
        let _ = p::logger::write_status_fmt(format_args!(
            "capability.service: resource directory import failed raw={}\n",
            error.raw()
        ));
        error
    })?;
    struct Reference(u32);
    impl Drop for Reference {
        fn drop(&mut self) {
            let _ = p::handle::close(self.0);
        }
    }
    let owner = Reference(root.handle);
    let result = if request.operation == wire::DIRECTORY {
        root
    } else {
        crate::persistent_grant::with_client(|client| {
            client.open_at(
                OpenAtBase::Directory(root),
                mochios_posix_protocol::OPEN_READ,
                0,
                request.name,
            )
        })?
    };
    let result_owner = (result.handle != root.handle).then(|| Reference(result.handle));
    let after = p::execution_peer::capture(sender)?;
    if peer.image != after.image || peer.context != after.context {
        return Err(error(-13));
    }
    if let Some(owner) = result_owner {
        core::mem::forget(owner);
    } else {
        core::mem::forget(owner);
    }
    Ok(Some(result))
}

#[path = "resource_tokens/walk.rs"]
mod walk;

struct Reference(ObjectHandleAttachment<u32>);

impl Drop for Reference {
    fn drop(&mut self) {
        let _ = p::handle::close(self.0.handle);
    }
}

mod tree_stream;

pub(crate) fn read_executable(path: &str, limit: usize, bytes: &mut Vec<u8>) -> Result<(), Error> {
    read_with_mode(path, limit, 0o555, Some(bytes), None)?;
    Ok(())
}

/// Only the library walk in this capture may reuse a read-only System parent.
/// No directory handle escapes into a grant or a subsequent launch.
pub(crate) fn library_reader()
-> impl FnMut(&str, usize, Option<&mut Vec<u8>>) -> Result<Option<Binding>, Error> {
    let mut directory = None;
    move |path, size, bytes| read_with_mode(path, size, 0o444, bytes, Some(&mut directory))
}

fn read_with_mode(
    path: &str,
    limit: usize,
    required_mode: u32,
    bytes: Option<&mut Vec<u8>>,
    directory: Option<&mut Option<(String, Reference)>>,
) -> Result<Option<Binding>, Error> {
    let (owner, binding) = open_checked(path, limit, required_mode, directory)?;
    let file = owner.0;
    let Some(bytes) = bytes else {
        return Ok(binding);
    };
    let start = bytes.len();
    bytes.try_reserve_exact(limit).map_err(|_| error(-12))?;
    bytes.resize(start + limit, 0);
    let bytes = &mut bytes[start..];
    let mut offset = 0;
    while offset < limit {
        let end = limit.min(offset + mnu_abi::provider::MAX_SHARED_READ_LEN);
        let n = p::handle::read_at(file.handle, &mut bytes[offset..end], offset as u64)?;
        if n == 0 || n > end - offset {
            return Err(error(-5));
        }
        offset += n;
    }
    // Detect appended bytes as well as truncation; the hash below binds the
    // captured content even when a privileged package update races this read.
    let mut probe = [0];
    if p::handle::read_at(file.handle, &mut probe, limit as u64)? != 0 {
        return Err(error(-13));
    }
    drop(owner);
    Ok(binding)
}

fn open_checked(
    path: &str,
    limit: usize,
    required_mode: u32,
    directory: Option<&mut Option<(String, Reference)>>,
) -> Result<(Reference, Option<Binding>), Error> {
    let owner = walk::open(
        path,
        directory,
        |base, name, options| {
            let base = base.map_or(OpenAtBase::ProcessRoot, |parent| {
                OpenAtBase::Directory(parent.0)
            });
            crate::persistent_grant::with_client(|client| client.open_at(base, options, 0, name))
                .map(Reference)
        },
        |parent| {
            crate::persistent_grant::with_client(|client| client.volume_status(parent.0))
                .is_ok_and(|volume| volume.flags == mochios_filesystem_protocol::volume_status::READ_ONLY)
        },
    )?;
    let file = owner.0;
    let status = crate::persistent_grant::with_client(|client| client.fstat(file))?;
    if status.mode & 0o170000 != 0o100000
        || status.mode & required_mode != required_mode
        || status.size != limit as i64
    {
        return Err(error(-13));
    }
    // Query the volume of the exact retained file, never the mount of a
    // second path lookup. Missing volume metadata disables reuse only.
    let binding = if required_mode == 0o444 && path.starts_with("/system/libraries/") {
        crate::persistent_grant::with_client(|client| client.volume_status(file))
            .ok()
            .and_then(|volume| Binding::new(path, status, volume))
    } else {
        None
    };
    Ok((owner, binding))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn grant() -> Grant {
        Grant {
            identity: ApplicationIdentity {
                package_id: "org.example.app".into(),
                developer_id: "org.example.publisher".into(),
                subject_key_id: [7; 32],
                provenance: mochios_signature_protocol::InstallProvenance::VerifiedPackage,
            },
            image: [3; 32],
            sets: Vec::new(),
            libraries: None,
            executable_owner: None,
        }
    }
    fn peer() -> (
        p::syscall::ThreadSecurityContext,
        p::syscall::ProcessImageInfo,
    ) {
        let mut context = p::syscall::ThreadSecurityContext::default();
        context.provenance = 2;
        context.subject_key_id = [7; 32];
        let package = b"org.example.app";
        let developer = b"org.example.publisher";
        context.package_id_len = package.len() as u16;
        context.package_id[..package.len()].copy_from_slice(package);
        context.developer_id_len = developer.len() as u16;
        context.developer_id[..developer.len()].copy_from_slice(developer);
        (
            context,
            p::syscall::ProcessImageInfo {
                process_id: 10,
                image_revision: 0,
                digest_kind: p::syscall::PROCESS_IMAGE_DIGEST_SHA256,
                reserved: 0,
                digest: [3; 32],
            },
        )
    }
    #[test]
    fn token_requires_exact_measured_image_and_publisher_identity() {
        let grant = grant();
        let (context, image) = peer();
        assert!(matches(&grant, &context, &image));
        let mut changed = image;
        changed.digest[0] ^= 1;
        assert!(!matches(&grant, &context, &changed));
        changed = image;
        changed.digest_kind = 0;
        assert!(!matches(&grant, &context, &changed));
        for n in 0..5 {
            let mut changed = context;
            match n {
                0 => changed.subject_key_id[0] ^= 1,
                1 => changed.package_id_len -= 1,
                2 => changed.developer_id_len -= 1,
                3 => changed.provenance = 1,
                _ => changed.package_id[0] ^= 1,
            };
            assert!(!matches(&grant, &changed, &image));
        }
    }
    #[test]
    fn only_native_last_reference_release_can_retire_tokens() {
        initialize(0).unwrap();
        REGISTRY
            .get()
            .unwrap()
            .lock()
            .unwrap()
            .grants
            .insert(42, grant());
        let header = mnu_abi::provider::RequestHeader {
            opcode: mnu_abi::provider::OP_RELEASE,
            object_id: 42,
            argument: 0,
            basis: 0,
            length: 0,
            data_length: 0,
        };
        let mut bytes = [0; mnu_abi::provider::REQUEST_HEADER_LEN];
        let n = header.encode(&[], &mut bytes).unwrap();
        let mut delivery = p::ipc::IpcObjectHandles::default();
        assert!(!release(&bytes[..n], &delivery));
        delivery.delivery_flags = mnu_abi::IPC_DELIVERY_ENDPOINT_HANDLE;
        assert!(!release(&bytes[..n], &delivery));
        assert!(
            REGISTRY
                .get()
                .unwrap()
                .lock()
                .unwrap()
                .grants
                .contains_key(&42)
        );
        delivery.delivery_flags = mnu_abi::IPC_DELIVERY_NATIVE_OBJECT;
        assert!(release(&bytes[..n], &delivery));
        assert!(
            !REGISTRY
                .get()
                .unwrap()
                .lock()
                .unwrap()
                .grants
                .contains_key(&42)
        );
    }
}
