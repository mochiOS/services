//! Authorize a measured image through a common policy. Explicit code tokens
//! use one broker-owned link. Ordinary exec retains independent replay.
use crate::{app_image, image_catalog::Catalog};
use mochi_user_platform as p;
use mochi_user_syscall::{EACCES, EINVAL, SysError};
use mochios_posix_client::{
    ObjectHandleAttachment,
    image_preparation::{Environment, Preparation, replay},
    linked_image, process_image,
};
use sha2::{Digest, Sha256};
fn denied() -> SysError {
    SysError::from_raw(EACCES as i64)
}

pub(crate) fn length(bytes: &[u8]) -> Result<u64, SysError> {
    p::capability::prepared_exec::decode(bytes)
        .map(|(_, n, _)| n)
        .map_err(|_| SysError::from_raw(EINVAL as i64))
}

pub(crate) fn authorize(
    state: &crate::state::CapabilityServiceState,
    sender: u64,
    request: &[u8],
    attached: &p::ipc::IpcObjectHandles,
) -> Result<(), SysError> {
    authorize_impl(state, sender, request, attached, false).map(|_| ())
}

pub(crate) fn authorize_resources(
    state: &crate::state::CapabilityServiceState,
    sender: u64,
    request: &[u8],
    attached: &p::ipc::IpcObjectHandles,
) -> Result<Option<crate::resource_tokens::Token>, SysError> {
    authorize_impl(state, sender, request, attached, true)
}
pub(crate) struct Linked {
    image: p::memory_object::MemoryObject,
    metadata: p::memory_object::MemoryObject,
    resources: crate::resource_tokens::Token,
}

impl Linked {
    pub(crate) fn reply(&self, sender: u64) {
        let mut objects = p::ipc::IpcObjectHandles::default();
        objects.count = 4;
        for (i, file) in [&self.image, &self.metadata].into_iter().enumerate() {
            objects.handles[i] = p::ipc::IpcObjectHandle {
                handle: file.handle(),
                reserved: 0,
                rights: mnu_abi::HANDLE_RIGHT_READ,
            };
        }
        for (i, grant) in self.resources.handles().iter().enumerate() {
            objects.handles[i + 2] = p::ipc::IpcObjectHandle {
                handle: grant.source,
                reserved: 0,
                rights: grant.rights,
            };
        }
        let _ = p::ipc::reply_object_handles(sender, &0u64.to_le_bytes(), &objects);
    }
}

enum Input<'a> {
    Replay {
        handle: u32,
        length: u64,
        expected: &'a [u8; 32],
        resources: bool,
    },
    Token {
        token: u32,
        environment: Environment<'a>,
        registry: &'a mut crate::execution_requests::Registry,
    },
}
enum Authorized {
    Replay(Option<crate::resource_tokens::Token>),
    Linked(Linked),
}

pub(crate) fn link(
    state: &crate::state::CapabilityServiceState,
    sender: u64,
    request: &[u8],
    attached: &p::ipc::IpcObjectHandles,
    registry: &mut crate::execution_requests::Registry,
) -> Result<Linked, SysError> {
    use p::capability::executables as wire;
    let token = crate::executable_tokens::checked_token(attached)?;
    let [library_path, preload, audit] =
        wire::decode_link(request).map_err(|_| SysError::from_raw(EINVAL as i64))?;
    let input = Input::Token {
        token,
        environment: Environment {
            library_path,
            preload,
            audit,
        },
        registry,
    };
    match authorize_input(state, sender, wire::LINK_KEY, input)? {
        Authorized::Linked(linked) => Ok(linked),
        _ => Err(denied()),
    }
}

fn authorize_impl(
    state: &crate::state::CapabilityServiceState,
    sender: u64,
    request: &[u8],
    attached: &p::ipc::IpcObjectHandles,
    resources: bool,
) -> Result<Option<crate::resource_tokens::Token>, SysError> {
    let (key, length, expected) = p::capability::prepared_exec::decode(request)
        .map_err(|_| SysError::from_raw(EINVAL as i64))?;
    if !attached.is_user_delivery() || attached.count != 1 {
        return Err(denied());
    }
    let object = attached.handles[0];
    if object.handle == 0 || object.reserved != 0 || object.rights != p::handle::HANDLE_RIGHT_READ {
        return Err(denied());
    }
    let input = Input::Replay {
        handle: object.handle,
        length,
        expected,
        resources,
    };
    match authorize_input(state, sender, key, input)? {
        Authorized::Replay(token) => Ok(token),
        _ => Err(denied()),
    }
}

fn authorize_input(
    state: &crate::state::CapabilityServiceState,
    sender: u64,
    key: &str,
    input: Input<'_>,
) -> Result<Authorized, SysError> {
    if p::capability::check_thread(sender, "process.spawn")? != 1 {
        return Err(denied());
    }
    let before = p::execution_peer::capture(sender)?;
    let session_process =
        p::execution_peer::ProcessReference(p::process::open_handle_for_endpoint(
            sender,
            p::handle::HANDLE_RIGHT_WAIT | p::handle::HANDLE_RIGHT_TRANSFER,
        )?);
    if p::process::handle_status(session_process.0)?.process_id != before.image.process_id {
        return Err(denied());
    }
    let credentials = crate::persistent_grant::with_client(|client| {
        client.process_session_info(ObjectHandleAttachment {
            handle: session_process.0,
            rights: p::handle::HANDLE_RIGHT_WAIT,
        })
    })?;
    let _reservation;
    let record;
    let code;
    enum Source<'a> {
        Replay(&'a [u8], &'a [u8; 32], bool),
        Captured(&'a crate::executable_tokens::Code, Environment<'a>),
    }
    let (source, mode) = match input {
        Input::Replay {
            handle,
            length,
            expected,
            resources,
        } => {
            record = crate::signed_image::capture(handle, length)?;
            (
                replay::original(&record).map_err(app_image::status)?,
                Source::Replay(&record, expected, resources),
            )
        }
        Input::Token {
            token,
            registry,
            environment,
        } => {
            code = crate::executable_tokens::acquire(token, &before)?;
            _reservation = registry.reserve_image(sender, code.len() as u64)?;
            (code.root(), Source::Captured(&code, environment))
        }
    };
    let original_digest = Sha256::digest(source).into();
    let selection = crate::installed_image::select(
        &state.package_index,
        &original_digest,
        source.len() as u64,
        crate::persistent_grant::read_file,
    )?
    .ok_or_else(denied)?;
    let (verified, path, capabilities) =
        selection.for_preparation(&state.app_prompt_policy, &before.context)?;
    // Never turn source authentication into additional authority. The native
    // replacement mechanism repeats attenuation at permit publication/commit.
    for name in &capabilities {
        if p::capability::check_thread(sender, name)? != 1 {
            return Err(denied());
        }
    }
    let catalog = Catalog::resolve(verified, &path, |id| {
        let record = state.package_index.by_package.get(id).ok_or_else(denied)?;
        crate::resolver::verified_manifest(
            &record.manifest_path,
            crate::persistent_grant::read_file,
        )
    })?;
    let mechanisms;
    let reader;
    let mut replay_owner = Preparation::default();
    let mut direct_owner = Preparation::default();
    let mut destination = app_image::LinkDestination::default();
    let prepared = match mode {
        Source::Replay(bytes, _, _) => {
            mechanisms = app_image::Mechanisms(&catalog, None);
            reader = replay::Replay::new(&mechanisms, bytes).map_err(app_image::status)?;
            reader.measure(&mut replay_owner, credentials.into())
        }
        Source::Captured(pool, environment) => {
            mechanisms = app_image::Mechanisms(&catalog, Some(&pool.libraries));
            direct_owner.measure_captured_into(
                &mechanisms,
                pool.libraries.bytes(),
                source,
                environment,
                credentials.into(),
                &mut destination,
            )
        }
    }
    .map_err(app_image::status)?;
    let digest: [u8; 32] = Sha256::digest(prepared.bytes).into();
    let (objects, executable) = (prepared.loaded_objects, prepared.executable);
    // Finish every fallible output allocation before publishing a permit.
    let authorized = match mode {
        Source::Replay(_, expected, resources) => {
            if &digest != expected {
                return Err(denied());
            }
            Authorized::Replay(if resources {
                crate::resource_tokens::issue_measured(&catalog, &digest)?
            } else {
                None
            })
        }
        Source::Captured(pool, _) => {
            let process = process_image::Process {
                image: prepared.executable,
                identity: credentials.into(),
                lifecycle: prepared.lifecycle,
                tls: prepared.tls,
                indirect: prepared.indirect,
                loaded_objects: prepared.loaded_objects,
            };
            let size = linked_image::encoded_len(process).ok_or_else(|| SysError::from_raw(-7))?;
            let mut metadata = Vec::new();
            metadata
                .try_reserve_exact(size)
                .map_err(|_| SysError::from_raw(-12))?;
            metadata.resize(size, 0);
            linked_image::encode(process, &mut metadata).ok_or_else(denied)?;
            Authorized::Linked(Linked {
                image: if prepared.in_place {
                    destination.finish()?
                } else {
                    app_image::readonly(prepared.bytes)?
                },
                metadata: app_image::readonly(&metadata)?,
                resources: crate::resource_tokens::issue_linked(
                    &catalog,
                    &digest,
                    &pool.libraries,
                )?
                .ok_or_else(denied)?,
            })
        }
    };
    let after = p::execution_peer::capture(sender)?;
    let current = crate::persistent_grant::with_client(|client| {
        client.process_session_info(ObjectHandleAttachment {
            handle: session_process.0,
            rights: p::handle::HANDLE_RIGHT_WAIT,
        })
    })?;
    if before.image != after.image || before.context != after.context || credentials != current {
        return Err(denied());
    }
    crate::resolver::authorize_image_digest(
        sender,
        key,
        catalog.identity(),
        &capabilities,
        p::service::ExecutionClass::Unprivileged,
        &digest,
        if key == mochi_user_platform::capability::SPAWN_IMAGE_KEY {
                mnu_abi::exec::EXEC_AUTHORIZATION_KIND_SPAWN_IMAGE
            } else {
                mnu_abi::exec::EXEC_AUTHORIZATION_KIND_IMAGE_REPLACE
            },
    )?;
    // A child launch must never publish diagnostics for the parent's next exec.
    if key != p::capability::SPAWN_IMAGE_KEY
        && let Some(revision) = before.image.image_revision.checked_add(1)
    {
        if let Err(error) = crate::image_diagnostics::publish(
            session_process.0,
            revision,
            &catalog,
            source,
            &digest,
            objects,
            executable.map(|image| image.load_bias).unwrap_or(0),
            credentials.real_uid,
        ) {
            p::logln!(
                "capability.service: exec diagnostic metadata unavailable: {:?}",
                error
            );
        }
    }
    Ok(authorized)
}
