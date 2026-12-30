use crate::{app_image, image_catalog::Catalog, resolver::VerifiedManifest};
use alloc::{string::String, vec, vec::Vec};
use mochi_user_platform as platform;
use mochios_posix_client::image_preparation::{
    self, Environment, Preparation, Source, scoped::Scoped,
};
use mochios_posix_client::launch_arguments::ENVIRONMENT_PREFIX;
use mochios_posix_client::{Client, EndpointTransport, ObjectHandleAttachment};
use sha2::{Digest, Sha256};

type Error = platform::syscall::SysError;
fn invalid() -> Error {
    Error::from_raw(platform::syscall::EINVAL as i64)
}

/// Remote argv can provide environment values, but never source Handle numbers
/// or authorization metadata. Inherited objects are explicit local references,
/// authenticated and owned in this process's Handle table.
pub(crate) fn metadata(
    path: &str,
    items: &[String],
    endpoint: u32,
    random: [u8; 16],
) -> Result<Vec<u8>, Error> {
    metadata_for_process(
        path,
        items,
        endpoint,
        random,
        mochios_posix_client::process_image::Process::default(),
    )
}

/// The prepared process data is local loader output. Remote launcher items
/// retain their existing argv/environment-only contract and cannot set it.
pub(crate) fn metadata_for_process(
    path: &str,
    items: &[String],
    endpoint: u32,
    random: [u8; 16],
    process: mochios_posix_client::process_image::Process<'_>,
) -> Result<Vec<u8>, Error> {
    metadata_impl(path, items, endpoint, random, process, None)
}
fn metadata_impl<'a>(
    path: &str,
    items: &[String],
    endpoint: u32,
    random: [u8; 16],
    process: mochios_posix_client::process_image::Process<'_>,
    mapped: Option<(
        &mut mochios_posix_client::startup_metadata::Owner<app_image::Mechanisms<'a>>,
        &app_image::Mechanisms<'a>,
    )>,
) -> Result<Vec<u8>, Error> {
    let arguments = Arguments::legacy(path, items)?;
    metadata_vectors(
        path,
        &arguments.arguments,
        &arguments.environment,
        endpoint,
        random,
        process,
        mapped,
        None,
        None,
        None,
    )
}

/// Already separated argv/envp from the shared request. Arguments that happen
/// to resemble the legacy metadata prefix remain ordinary argument bytes.
pub(crate) fn metadata_for_vectors(
    path: &str,
    arguments: &[&[u8]],
    environment: &[&[u8]],
    endpoint: u32,
    random: [u8; 16],
    process: mochios_posix_client::process_image::Process<'_>,
    stdio: &crate::app_stdio::Stdio,
) -> Result<Vec<u8>, Error> {
    metadata_vectors(
        path,
        arguments,
        environment,
        endpoint,
        random,
        process,
        None,
        Some(stdio),
        None,
        None,
    )
}

fn metadata_vectors<'a>(
    path: &str,
    arguments: &[&[u8]],
    environment: &[&[u8]],
    endpoint: u32,
    random: [u8; 16],
    process: mochios_posix_client::process_image::Process<'_>,
    mapped: Option<(
        &mut mochios_posix_client::startup_metadata::Owner<app_image::Mechanisms<'a>>,
        &app_image::Mechanisms<'a>,
    )>,
    stdio: Option<&crate::app_stdio::Stdio>,
    resources: Option<&crate::resource_tokens::Token>,
    protected: Option<u32>,
) -> Result<Vec<u8>, Error> {
    use mnu_abi::process_create::{self, HandleGrant};
    let mut startup = vec![0; process_create::MAX_REQUEST_BYTES];
    let length = if let Some((owner, mechanisms)) = mapped {
        let n = owner
            .encode(
                mechanisms,
                &arguments,
                &environment,
                path.as_bytes(),
                random,
                &[],
                process,
                &mut startup,
            )
            .map_err(app_image::status)?;
        owner
            .attach(&mut startup, n, &[])
            .map_err(app_image::status)?
    } else {
        mochios_posix_client::process_image::encode_initial_stack_for_process(
            &arguments,
            &environment,
            path.as_bytes(),
            random,
            &[],
            process,
            &mut startup,
        )
        .map_err(|_| invalid())?
    };
    let mut result = vec![0; process_create::MAX_REQUEST_BYTES];
    // Native labels are bounded display hints, never executable identity. Keep
    // the full path as identity; an application's bundle name labels its task.
    let label = path
        .rsplit('/')
        .find(|part| part.ends_with(".app"))
        .or_else(|| path.rsplit('/').find(|part| !part.is_empty()))
        .ok_or_else(invalid)?;
    let mut label_length = label.len().min(process_create::MAX_LABEL_BYTES);
    while !label.is_char_boundary(label_length) {
        label_length -= 1;
    }
    let mut handles = vec![HandleGrant {
        key: mochios_posix_protocol::CONTROL_HANDLE_KEY,
        source: endpoint,
        target: 0,
        rights: mnu_abi::HANDLE_RIGHT_SEND
            | mnu_abi::HANDLE_RIGHT_DUPLICATE
            | mnu_abi::HANDLE_RIGHT_TRANSFER,
    }];
    if let Some(source) = protected {
        handles.push(HandleGrant {
            key: platform::domain::PROTECTED,
            source,
            target: 0,
            rights: mnu_abi::HANDLE_RIGHT_SEND,
        });
    }
    if let Some(resources) = resources { handles.extend(resources.handles()); }
    let mut values = Vec::new();
    if let Some(stdio) = stdio {
        handles.extend(stdio.handles());
        values.extend(stdio.values());
    }
    let length = process_create::encode(
        path,
        &label[..label_length],
        &startup[..length],
        &handles,
        &values,
        &mut result,
    )
    .map_err(|_| invalid())?;
    result.truncate(length);
    Ok(result)
}

struct Reference(u32);
impl Drop for Reference {
    fn drop(&mut self) {
        let _ = platform::handle::close(self.0);
    }
}

pub(crate) struct Arguments<'a> {
    pub path: &'a str,
    pub arguments: Vec<&'a [u8]>,
    pub environment: Vec<&'a [u8]>,
}

impl<'a> Arguments<'a> {
    pub(crate) fn legacy(path: &'a str, items: &'a [String]) -> Result<Self, Error> {
        let mut result = Self {
            path,
            arguments: vec![path.as_bytes()],
            environment: Vec::new(),
        };
        for item in items {
            if item.as_bytes().contains(&0) {
                return Err(invalid());
            }
            if let Some(value) = item.strip_prefix(ENVIRONMENT_PREFIX) {
                if value
                    .split_once('=')
                    .is_none_or(|(name, _)| name.is_empty())
                {
                    return Err(invalid());
                }
                result.environment.push(value.as_bytes());
            } else if item.starts_with("__MNU_EXEC_") {
                return Err(invalid());
            } else {
                result.arguments.push(item.as_bytes());
            }
        }
        Ok(result)
    }
}

pub(crate) fn launch(
    trusted_images: &crate::trusted_images::TrustedImages,
    arguments: &Arguments<'_>,
    endpoint: u32,
    sender: u64,
    expected_requester: u64,
    scope: ObjectHandleAttachment<u32>,
    verified: VerifiedManifest,
    capabilities: &[String],
    stdio: Option<&crate::app_stdio::Stdio>,
    load_library: impl FnMut(&str) -> Result<VerifiedManifest, Error>,
) -> Result<u64, Error> {
    let path = arguments.path;
    let client = Client::new(EndpointTransport::new(endpoint));
    let root = client
        .read_scope_open_executable(scope, true, path)
        .map_err(app_image::remote)
        .map_err(app_image::status)?;
    let root = Reference(root.handle);
    let bytes = app_image::capture(root.0)?;
    let catalog = Catalog::resolve(verified, path, load_library)?;
    catalog.validate(Source::Root, &bytes)?;
    launch_captured(
        Some(trusted_images),
        arguments,
        endpoint,
        sender,
        expected_requester,
        scope,
        &bytes,
        &catalog,
        capabilities,
        stdio,
        false,
    )
}

/// Consume the retained code/catalog of an authenticated operation. There is
/// no executable pathname reopen after the administrator has approved it.
pub(crate) fn launch_captured(
    trusted_images: Option<&crate::trusted_images::TrustedImages>,
    arguments: &Arguments<'_>,
    endpoint: u32,
    sender: u64,
    expected_requester: u64,
    scope: ObjectHandleAttachment<u32>,
    bytes: &[u8],
    catalog: &Catalog,
    capabilities: &[String],
    stdio: Option<&crate::app_stdio::Stdio>,
    administrator: bool,
) -> Result<u64, Error> {
    let path = arguments.path;
    let mut random = [0; 16];
    if platform::syscall::call2(
        platform::syscall::SyscallNumber::RandomFill,
        random.as_mut_ptr() as u64,
        random.len() as u64,
    )? != random.len() as u64
    {
        return Err(Error::from_raw(platform::syscall::EIO as i64));
    }
    let requester = Reference(platform::process::open_handle_for_endpoint(
        sender,
        mnu_abi::HANDLE_RIGHT_WAIT | mnu_abi::HANDLE_RIGHT_TRANSFER,
    )?);
    if platform::process::handle_status(requester.0)?.process_id != expected_requester {
        return Err(Error::from_raw(platform::syscall::EACCES as i64));
    }
    let client = Client::new(EndpointTransport::new(endpoint));
    let dynamic = image_preparation::needs_preparation_bytes(&bytes).map_err(app_image::status)?;
    let source = app_image::readonly(&bytes)?;
    let mechanisms = app_image::Mechanisms(&catalog, None);
    let reader =
        Scoped::new(&client, scope, &mechanisms, app_image::remote).map_err(app_image::status)?;
    let mut owner = Preparation::default();
    let prepared = if dynamic {
        let environment = |name: &str| {
            arguments.environment.iter().find_map(|value| {
                let value = core::str::from_utf8(value).ok()?;
                value
                    .strip_prefix(name)?
                    .strip_prefix('=')
                    .map(str::as_bytes)
            })
        };
        let declared_library_path = catalog.library_path()?;
        Some(
            reader
                .prepare(
                    &mut owner,
                    source.handle(),
                    Environment {
                        library_path: environment("LD_LIBRARY_PATH").or(declared_library_path.as_deref()),
                        preload: environment("LD_PRELOAD"),
                        audit: environment("LD_AUDIT"),
                    },
                )
                .map_err(app_image::status)?,
        )
    } else {
        None
    };
    let image = prepared
        .as_ref()
        .map(|image| image.image)
        .unwrap_or(source.handle());
    let output = prepared.as_ref().map(|image| image.bytes).unwrap_or(&bytes);
    // Bind all three consumers to the same immutable loader output. Native
    // process creation still checks the image against the authorization.
    let digest: [u8; 32] = Sha256::digest(output).into();
    let resources = crate::resource_tokens::issue_measured(catalog, &digest)?;
    let mut metadata_owner = mochios_posix_client::startup_metadata::Owner::default();
    let metadata = metadata_vectors(
        path,
        &arguments.arguments,
        &arguments.environment,
        endpoint,
        random,
        mochios_posix_client::process_image::Process {
            image: prepared.as_ref().and_then(|image| image.executable),
            identity: if administrator {
                Default::default()
            } else {
                reader.identity()
            },
            lifecycle: prepared
                .as_ref()
                .map(|image| image.lifecycle)
                .unwrap_or(&[]),
            tls: prepared.as_ref().map(|image| image.tls).unwrap_or(&[]),
            indirect: prepared.as_ref().map(|image| image.indirect).unwrap_or(&[]),
            loaded_objects: prepared.as_ref().map(|image| image.loaded_objects).unwrap_or(&[]),
        },
        Some((&mut metadata_owner, &mechanisms)),
        stdio,
        resources.as_ref(),
        if catalog.requests_protected_domain() {
            platform::handle::inherited(platform::domain::PROTECTED).ok()
        } else {
            None
        },
    )?;
    crate::resolver::authorize_image_digest(
        0,
        path,
        catalog.identity(),
        capabilities,
        platform::service::ExecutionClass::Unprivileged,
        &digest,
        mnu_abi::exec::EXEC_AUTHORIZATION_KIND_SPAWN,
    )?;
    let process = Reference(platform::process::create_stopped(image, &metadata)?);
    let result = (|| {
        let id = platform::process::handle_status(process.0)?.process_id;
        crate::persistent_grant::with_client(|client| {
            client.register_launched_child_credentials(
                scope,
                ObjectHandleAttachment {
                    handle: requester.0,
                    rights: mnu_abi::HANDLE_RIGHT_WAIT,
                },
                ObjectHandleAttachment {
                    handle: process.0,
                    rights: mnu_abi::HANDLE_RIGHT_WAIT | mnu_abi::HANDLE_RIGHT_SIGNAL,
                },
                administrator.then_some(mochios_posix_protocol::SessionInfo {
                    real_uid: 0,
                    effective_uid: 0,
                    real_gid: 0,
                    effective_gid: 0,
                    umask: 0o022,
                }),
            )
        })?;
        if let Some(trusted_images) = trusted_images {
            trusted_images.record_created(
                catalog.identity(),
                catalog.manifest_digest(),
                &bytes,
                output,
                process.0,
            )?;
        }
        if let Err(error) = crate::image_diagnostics::publish(
            process.0, 0, catalog, bytes, &digest,
            prepared.as_ref().map(|image| image.loaded_objects).unwrap_or(&[]),
            prepared.as_ref().and_then(|image| image.executable).map(|image| image.load_bias).unwrap_or(0),
            reader.identity().real_uid,
        ) {
            platform::logln!("capability.service: launch diagnostic metadata unavailable: {:?}", error);
        }
        platform::process::resume_handle(process.0)?;
        Ok(id)
    })();
    if result.is_err() {
        let _ = platform::process::terminate_handle(process.0, 127);
        // Registration may have succeeded even when its reply was lost. Ask
        // the service to reclaim our own launch; never use an arbitrary PID.
        if let Err(error) = crate::persistent_grant::with_client(|client| {
            client.abort_launched_child(ObjectHandleAttachment {
                handle: process.0,
                rights: mnu_abi::HANDLE_RIGHT_WAIT,
            })
        }) {
            if error.raw() != mochios_posix_protocol::STATUS_EPERM as i64 {
                platform::logln!("capability.service: failed launch cleanup: {error:?}");
            }
        }
    }
    result
}
