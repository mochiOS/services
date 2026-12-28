#![cfg_attr(target_os = "mochios", feature(allocator_api))]

#[cfg(target_os = "mochios")]
mod process_control;

#[cfg(target_os = "mochios")]
mod process_timer_native;
#[cfg(target_os = "mochios")]
mod timer_callback_native;

#[cfg(target_os = "mochios")]
mod cpu_sleep_native;

#[cfg(target_os = "mochios")]
mod resource_policy_native;

#[cfg(target_os = "mochios")]
mod named_semaphore_native;

#[cfg(target_os = "mochios")]
mod shared_memory_native;

#[cfg(target_os = "mochios")]
mod shared_memory_provider;

#[cfg(target_os = "mochios")]
mod socket_native;
#[cfg(target_os = "mochios")]
mod socket_tcp_native;

#[cfg(target_os = "mochios")]
mod fifo_native;

#[cfg(target_os = "mochios")]
mod socket_path_native;
#[cfg(target_os = "mochios")]
mod path_policy_native;

#[cfg(target_os = "mochios")]
mod socket_accept_native;

#[cfg(target_os = "mochios")]
mod socket_connect_native;

#[cfg(target_os = "mochios")]
mod socket_receive_wait_native;

#[cfg(target_os = "mochios")]
mod socket_record_native;

#[cfg(target_os = "mochios")]
mod socket_route_native;
#[cfg(target_os = "mochios")]
mod socket_transfer_native;
#[cfg(target_os = "mochios")]
mod socket_gc_native;

#[cfg(target_os = "mochios")]
mod terminal_namespace_native;

#[cfg(all(target_os = "mochios", mochios_fifo_inode_probe_187))]
#[path = "../tests/support/native_fifo_inode.rs"]
mod native_fifo_inode;

#[cfg(target_os = "mochios")]
const PTY_SYNC_MAGIC: [u8; 4] = *b"PTYS";

#[cfg(target_os = "mochios")]
const PTY_IDENTIFY_MAGIC: [u8; 4] = *b"PTYI";
const PTY_MASTER_IDENTIFY_MAGIC: [u8; 4] = *b"PTYM";

#[cfg(target_os = "mochios")]
const PTY_WAKE_MAGIC: [u8; 4] = *b"PTYW";

#[cfg(target_os = "mochios")]
fn main() {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use mochi_user_platform as platform;
    use mochios_filesystem_protocol as filesystem_protocol;
    use mochios_posix_protocol as protocol;
    use posix_service::{AttachedObject, PosixService};

    let _ = platform::logger::init_from_env();
    platform::logln!("posix.service: start");
    let Some(ready_target) = platform::service_ready::take_bootstrap_target() else {
        platform::logln!("posix.service: missing ready target");
        platform::process::exit(1);
    };
    let endpoint_handle = match platform::ipc::create_handle() {
        Ok(handle) => handle,
        Err(error) => {
            platform::logln!(
                "posix.service: endpoint handle creation failed errno={}",
                error.raw()
            );
            platform::process::exit(1);
        }
    };
    let ptys = Arc::new(Mutex::new(posix_service::pty::PtyManager::new()));
    let mut shared_memory_backend = match shared_memory_provider::start() {
        Ok(backend) => backend,
        Err(error) => {
            platform::logln!("posix.service: shared-memory provider startup failed errno={}", error);
            platform::process::exit(1);
        }
    };
    let service_state = Arc::new(Mutex::new(PosixService::new().with_monotonic_clock(|| {
        platform::time::monotonic_nanoseconds().map_err(|_| protocol::STATUS_EIO)
    })));
    let socket_endpoint = match socket_native::start(Arc::clone(&service_state)) {
        Ok(endpoint) => endpoint,
        Err(error) => {
            platform::logln!("posix.service: socket provider startup failed errno={}", error);
            platform::process::exit(1);
        }
    };
    let provider_endpoint_handle = match start_pty_provider(
        Arc::clone(&ptys),
        Arc::clone(&service_state),
        endpoint_handle,
    ) {
        Ok(handle) => handle,
        Err(error) => {
            platform::logln!("posix.service: provider worker failed errno={}", error);
            platform::process::exit(1);
        }
    };
    let delegated_rights = platform::handle::HANDLE_RIGHT_SEND
        | platform::handle::HANDLE_RIGHT_DUPLICATE
        | platform::handle::HANDLE_RIGHT_TRANSFER;
    let service_process_id = match platform::process::current_execution_identity() {
        Ok(context) => context.process_id,
        Err(error) => {
            platform::logln!(
                "posix.service: current execution identity failed errno={}",
                error.raw()
            );
            platform::process::exit(1);
        }
    };

    let mut service = service_state.lock().unwrap();
    let bootstrap = platform::handle::inherited(protocol::BOOTSTRAP_PROCESS_HANDLE_KEY)
        .and_then(|handle| {
            let required =
                platform::handle::HANDLE_RIGHT_WAIT | platform::handle::HANDLE_RIGHT_SIGNAL;
            if platform::handle::rights(handle)? != required {
                return Err(platform::syscall::SysError::from_raw(-22));
            }
            platform::process::handle_status(handle).map(|status| (handle, status.process_id))
        });
    match bootstrap {
        Ok((handle, process_id)) => {
            // Userspace boot policy, never copied from kernel UID/GID fields.
            if let Err(error) = service.initialize_bootstrap_process(
                posix_service::AuthenticatedProcess { handle, process_id },
                0,
                0,
                &[],
            ) {
                platform::logln!("posix.service: bootstrap registration failed errno={error}");
                platform::process::exit(1);
            }
        }
        Err(error) => {
            platform::logln!(
                "posix.service: missing or invalid bootstrap process errno={}",
                error.raw()
            );
            platform::process::exit(1);
        }
    }
    drop(service);
    let filesystem_endpoint =
        match platform::handle::inherited(filesystem_protocol::CONTROL_HANDLE_KEY) {
            Ok(endpoint) => endpoint,
            Err(error) => {
                platform::logln!(
                    "posix.service: missing filesystem endpoint errno={}",
                    error.raw()
                );
                platform::process::exit(1);
            }
        };
    let mut filesystem = RuntimeFilesystem {
        namespace_policy: mochios_filesystem_protocol::namespace_policy::NamespacePolicy::unrestricted(),
        endpoint: filesystem_endpoint,
        device_endpoint: Some(provider_endpoint_handle),
        fifo_endpoint: None,
    };
    let mut _fifo_worker = match fifo_native::Worker::start(filesystem_endpoint) {
        Ok(worker) => worker,
        Err(error) => {
            platform::logln!("posix.service: FIFO provider startup failed errno={error}");
            let _ = platform::service_ready::notify(ready_target, error);
            platform::process::exit(1);
        }
    };
    filesystem.fifo_endpoint = Some(_fifo_worker.endpoint());
    #[cfg(mochios_fifo_inode_probe_187)]
    {
        native_fifo_inode::run(&filesystem, &mut _fifo_worker);
        _fifo_worker =
            fifo_native::Worker::start(filesystem_endpoint).expect("restart diagnostic FIFO owner");
        filesystem.fifo_endpoint = Some(_fifo_worker.endpoint());
    }
    let _pty_namespace = match terminal_namespace_native::prepare(&filesystem) {
        Ok(directory) => directory,
        Err(error) => {
            platform::logln!("posix.service: terminal namespace setup failed errno={error}");
            let _ = platform::service_ready::notify(ready_target, error);
            platform::process::exit(1);
        }
    };
    let pty_publisher = match posix_service::terminal_publication::Publisher::start(
        _pty_namespace.object,
        filesystem_endpoint,
        provider_endpoint_handle,
        service_process_id,
    ) {
        Ok(publisher) => publisher,
        Err(error) => {
            platform::logln!("posix.service: terminal publisher startup failed errno={error}");
            let _ = platform::service_ready::notify(ready_target, error);
            platform::process::exit(1);
        }
    };
    let mut processes = RuntimeProcesses {
        signal_threads: BTreeMap::new(),
    };
    if let Err(error) =
        platform::service_ready::notify_handle(ready_target, 0, endpoint_handle, delegated_rights)
    {
        platform::logln!(
            "posix.service: endpoint publication failed errno={}",
            error.raw()
        );
        platform::process::exit(1);
    }
    platform::logln!("posix.service: endpoint ready");
    let mut pending_waits = Vec::new();
    let mut pending_lock_waits = Vec::new();
    let mut pending_signal_waits = Vec::new();
    let mut callback_waits = timer_callback_native::Waits::default();
    let mut cpu_sleeps = cpu_sleep_native::Registry::new();
    // Native ThreadHandles are not yet wait-many targets. Observe their
    // lifecycle periodically, not by scanning every handle on every RPC.
    let mut thread_sweep_deadline_ms = 0;
    let mut cpu_sweep_deadline_ms = 0;
    let mut clock_failure_reported = false;
    let mut request_bytes = vec![0u8; protocol::MAX_MESSAGE_LEN];
    let mut response_bytes = vec![0u8; protocol::MAX_MESSAGE_LEN];
    let mut read_scopes = posix_service::read_scope::Registry::default();
    let mut process_domains = posix_service::process_domain::Registry::default();
    loop {
        let mut service = service_state.lock().unwrap();
        let mut clock_failed = false;
        if let Err(error) = service.refresh_child_exit_notifications(&mut processes) {
            platform::logln!(
                "posix.service: child lifecycle refresh failed errno={}",
                error
            );
        }
        if let Err(error) = service.reap_abandoned_forks(&mut filesystem, &mut processes) {
            platform::logln!(
                "posix.service: abandoned fork cleanup failed errno={}",
                error
            );
        }
        if let Err(error) = service.reap_orphans(&mut filesystem, &mut processes) {
            platform::logln!("posix.service: orphan reap pending errno={}", error);
        }
        if let Err(error) = service.reap_discarded_children(&mut filesystem, &mut processes) {
            platform::logln!(
                "posix.service: discarded child reap pending errno={}",
                error
            );
        }
        if let Err(error) = service.refresh_record_lock_execs(&mut processes, None) {
            platform::logln!("posix.service: exec lock observation pending errno={}", error);
        }
        service.release_unused_record_lock_files(&mut filesystem);
        if let Err(error) = service.expire_alarms() {
            if !clock_failure_reported {
                platform::logln!("posix.service: alarm clock failed errno={}", error);
                clock_failure_reported = true;
            }
            clock_failed = true;
        }
        let process_timer_observation = service.has_observable_process_timers()
            || !cpu_sleeps.is_empty();
        let cpu_deadline = if service.has_finite_cpu_limits() || service.has_cpu_timers()
            || process_timer_observation {
            match platform::time::monotonic_milliseconds() {
                Ok(now) => {
                    // Timers use a 10 ms observation cadence even when no
                    // finite CPU budget or further client RPC exists.
                    let interval = if service.has_cpu_timers() || process_timer_observation {
                        posix_service::process_timer_reactor::OBSERVATION_INTERVAL_MS
                    } else {
                        posix_service::cpu_limit::SWEEP_INTERVAL_MS
                    };
                    cpu_sweep_deadline_ms = cpu_sweep_deadline_ms.min(now.saturating_add(interval));
                    if now >= cpu_sweep_deadline_ms {
                        if let Err(error) = service.enforce_cpu_limits(&mut processes) {
                            platform::logln!(
                                "posix.service: CPU budget observation failed errno={}",
                                error
                            );
                        }
                        if let Err(error) = service.expire_cpu_timers(&mut processes) {
                            platform::logln!(
                                "posix.service: CPU timer observation failed errno={}", error
                            );
                        }
                        if let Err(error) = service.observe_process_timers(&mut processes) {
                            if !clock_failure_reported {
                                platform::logln!(
                                    "posix.service: process timer observation failed errno={}", error
                                );
                                clock_failure_reported = true;
                            }
                            clock_failed = true;
                        }
                        if let Err(error) = cpu_sleeps.observe(&mut service, &mut processes) {
                            if !clock_failure_reported {
                                platform::logln!("posix.service: CPU sleep observation failed errno={}", error);
                                clock_failure_reported = true;
                            }
                            clock_failed = true;
                        }
                        cpu_sweep_deadline_ms = now.saturating_add(interval);
                    }
                    cpu_sweep_deadline_ms.saturating_mul(1_000_000)
                }
                Err(error) => {
                    if !clock_failure_reported {
                        platform::logln!(
                            "posix.service: CPU budget clock failed errno={}",
                            error.raw()
                        );
                        clock_failure_reported = true;
                    }
                    clock_failed = true;
                    platform::syscall::HANDLE_WAIT_INFINITE
                }
            }
        } else {
            cpu_sweep_deadline_ms = 0;
            platform::syscall::HANDLE_WAIT_INFINITE
        };
        deliver_process_resume_notifications(&mut service, &mut processes);
        if let Err(error) = service.refresh_child_notifications(&mut processes) {
            platform::logln!(
                "posix.service: deferred child notification pending errno={}",
                error
            );
        }
        complete_pending_signal_waits(&mut pending_signal_waits, &mut service, &mut processes);
        complete_pending_lock_waits(&mut pending_lock_waits, &mut service, &mut processes);
        service.release_unused_record_lock_files(&mut filesystem);
        callback_waits.observe(&mut service, &mut processes);
        complete_pending_waits(
            &mut pending_waits,
            &mut service,
            &mut filesystem,
            &mut processes,
        );
        deliver_signal_notifications(&mut service, &mut processes.signal_threads);
        let deadline = if processes.signal_threads.is_empty() {
            platform::syscall::HANDLE_WAIT_INFINITE
        } else {
            match platform::time::monotonic_milliseconds() {
                Ok(now) => {
                    if now >= thread_sweep_deadline_ms {
                        reap_signal_threads(&mut service, &mut processes.signal_threads);
                        thread_sweep_deadline_ms = now.saturating_add(1_000);
                    }
                    if processes.signal_threads.is_empty() {
                        platform::syscall::HANDLE_WAIT_INFINITE
                    } else {
                        thread_sweep_deadline_ms.saturating_mul(1_000_000)
                    }
                }
                Err(error) => {
                    if !clock_failure_reported {
                        platform::logln!(
                            "posix.service: thread lifecycle clock failed errno={}",
                            error.raw()
                        );
                        clock_failure_reported = true;
                    }
                    clock_failed = true;
                    platform::syscall::HANDLE_WAIT_INFINITE
                }
            }
        };
        // A failed image observation or native resume must retry even without
        // a process exit or another RPC. Use the existing native wait deadline.
        let child_notification_deadline = if service.has_deferred_child_notifications()
            || service.process_resume_notification_processes().next().is_some()
            || service.has_record_lock_execs()
            || !pending_lock_waits.is_empty()
        {
            match platform::time::monotonic_nanoseconds() {
                Ok(now) => now.saturating_add(10_000_000),
                Err(_) => {
                    clock_failed = true;
                    platform::syscall::HANDLE_WAIT_INFINITE
                }
            }
        } else {
            platform::syscall::HANDLE_WAIT_INFINITE
        };
        let deadline = pending_signal_waits
            .iter()
            .filter_map(|wait: &PendingSignalWait| wait.deadline)
            .fold(
                deadline.min(cpu_deadline).min(child_notification_deadline),
                u64::min,
            )
            .min(
                service.next_alarm_deadline()
                    .unwrap_or(platform::syscall::HANDLE_WAIT_INFINITE),
            );
        let lifecycle_handles = service.child_lifecycle_handles();
        if !clock_failed {
            clock_failure_reported = false;
        }
        drop(service);
        match wait_for_request_or_child(endpoint_handle, lifecycle_handles, deadline, clock_failed) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(error) => {
                platform::logln!("posix.service: lifecycle wait failed errno={}", error);
                platform::thread::yield_now();
                continue;
            }
        }
        let mut received_handles = platform::ipc::IpcObjectHandles::default();
        let message = match platform::ipc::wait_object_handles(
            endpoint_handle as u64,
            &mut request_bytes,
            &mut received_handles,
        ) {
            Ok(message) => message,
            Err(_) => {
                platform::thread::yield_now();
                continue;
            }
        };
        let sender = message >> 32;
        let length = (message & 0xffff_ffff) as usize;
        if let Some(bytes) = request_bytes.get(..length)
            && bytes.starts_with(&mochios_filesystem_protocol::readonly_tree::MAGIC)
        {
            // Generic byte import, not a privileged pathname lookup. Keep
            // borrowed incoming references separate from received reply owners.
            let incoming = received_handles;
            let mut forwarded = platform::ipc::IpcObjectHandles::default();
            forwarded.count = incoming.count;
            forwarded.handles = incoming.handles;
            let mut reply = [0; 8];
            let valid = incoming.is_user_delivery() && incoming.count == 1
                && bytes.len() == mochios_filesystem_protocol::readonly_tree::REQUEST_LEN;
            let result = if valid { platform::ipc::call_object_handles(filesystem_endpoint, bytes, &mut reply, &mut forwarded) }
                else { Err(platform::syscall::SysError::from_raw(-22)) };
            // Native IPC packs the reply peer in the high word. Only the low
            // word is the byte count, just as in EndpointTransport.
            if result.is_ok_and(|message| message & 0xffff_ffff == 8)
                && forwarded.delivery_flags == 0
            {
                let _ = platform::ipc::reply_object_handles(sender, &reply, &forwarded);
            } else {
                let _ = platform::logger::write_status_fmt(format_args!(
                    "posix.service: readonly tree forwarding failed result={result:?} flags={} count={}\n",
                    forwarded.delivery_flags, forwarded.count
                ));
                let _ = platform::ipc::reply(sender, &(-5i64).to_le_bytes());
            }
            for object in incoming.handles.iter().take(incoming.count as usize) { let _ = platform::handle::close(object.handle); }
            if result.is_ok() {
                for object in forwarded.handles.iter().take(forwarded.count as usize) { let _ = platform::handle::close(object.handle); }
            }
            continue;
        }
        if let Some(bytes) = request_bytes.get(..length)
            && bytes.starts_with(&mnu_abi::provider::MAGIC.to_le_bytes())
        {
            // Only native final-reference delivery can retire a scope. A
            // regular IPC sender cannot forge a release by guessing its ID.
            let domain = mnu_abi::provider::RequestHeader::decode(bytes).is_ok_and(|(header, _)| {
                header.object_id >= posix_service::process_domain::ID_BASE
            });
            let result = if domain {
                process_domains.release_native(
                    bytes, received_handles.delivery_flags, received_handles.count as usize,
                )
            } else {
                read_scopes.release_native(
                    bytes, received_handles.delivery_flags, received_handles.count as usize,
                    &mut filesystem,
                )
            };
            for attachment in received_handles.handles.iter().take(received_handles.count as usize) {
                let _ = platform::handle::close(attachment.handle);
            }
            if let Ok((header, _)) = mnu_abi::provider::RequestHeader::decode(bytes) {
                if !(received_handles.delivery_flags == mnu_abi::IPC_DELIVERY_NATIVE_OBJECT
                    && header.opcode == mnu_abi::provider::OP_RELEASE)
                {
                    let response = mnu_abi::provider::ResponseHeader {
                        opcode: header.opcode, object_id: header.object_id,
                        status: result.err().unwrap_or(protocol::STATUS_EPERM) as i64,
                        value: 0, data_length: 0,
                    };
                    if let Ok(length) = response.encode(&[], &mut response_bytes) {
                        let _ = platform::ipc::reply(sender, &response_bytes[..length]);
                    }
                }
            } else {
                // Malformed ordinary calls still need a reply. Never leave
                // a sender blocked simply because it supplied provider magic.
                let response = invalid_response(0);
                if let Ok(length) = protocol::encode(response.header, &[], &mut response_bytes) {
                    let _ = platform::ipc::reply(sender, &response_bytes[..length]);
                }
            }
            continue;
        }
        let attached_count = (received_handles.count as usize).min(received_handles.handles.len());
        let attachments_valid = attached_count == received_handles.count as usize
            && received_handles
                .handles
                .iter()
                .take(attached_count)
                .all(|attachment| attachment.handle != 0 && attachment.reserved == 0);
        let attachments: Vec<AttachedObject<u32>> = received_handles
            .handles
            .iter()
            .take(attached_count)
            .map(|attachment| AttachedObject {
                handle: attachment.handle,
                rights: attachment.rights,
            })
            .collect();
        let sender_process = platform::ipc::endpoint_owner_process(sender).ok();
        let peer = sender_process.and_then(|process_id| {
            let service = service_state.lock().ok()?;
            service.registered_peer(process_id)
        });
        let decoded = request_bytes
            .get(..length)
            .and_then(|bytes| protocol::decode(bytes).ok());
        filesystem.namespace_policy = if decoded.is_some_and(|(header, _)| {
            posix_service::path_query::supports(header.opcode)
                || posix_service::path_mutation::supports(header.opcode)
                || posix_service::path_pair::supports(header.opcode)
                || posix_service::directory_request::supports(header.opcode)
                || matches!(header.opcode, protocol::OP_OPEN_AT | protocol::OP_SOCKET_CONNECT | protocol::read_scope::OP_CREATE)
        }) { path_policy_native::capture(sender) }
        else { mochios_filesystem_protocol::namespace_policy::NamespacePolicy::denied() };
        // Reconcile successful native image changes before any request can
        // apply credentials or open resources. Do not interpret a client
        // startup notification as proof that replacement committed.
        let mut request_image = None;
        let image_state_error = if let (Some(peer), Some(_), true) =
            (peer, decoded, attachments_valid)
        {
            match service_state.lock() {
                Ok(mut service) => service
                    .refresh_image_state(peer, &mut processes)
                    .and_then(|()| service.capture_request_image(peer))
                    .map(|image| request_image = Some(image))
                    .err(),
                Err(_) => Some(protocol::STATUS_EIO),
            }
        } else {
            None
        };
        if let (Some(status), Some((header, _))) = (image_state_error, decoded) {
            // Nothing has been retained or opened yet. Retire every incoming
            // reference and return the observation error without policy work.
            for attachment in received_handles.handles.iter().take(attached_count) {
                let _ = platform::handle::close(attachment.handle);
            }
            let response = status_response(header.request_id, status);
            if let Ok(length) = protocol::encode(response.header, &[], &mut response_bytes) {
                let _ = platform::ipc::reply(sender, &response_bytes[..length]);
            }
            continue;
        }
        // Do not hold POSIX state across provider RPC: concurrent terminal I/O
        // must be able to acquire that same state to authorize its caller.
        let identified_controller = if peer.is_some()
            && attachments_valid
            && attachments.len() == 2
            && attachments[0].rights
                == (platform::handle::HANDLE_RIGHT_CONTROL
                    | platform::handle::HANDLE_RIGHT_TRANSFER)
            && attachments[1].rights == platform::handle::HANDLE_RIGHT_WAIT
            && decoded.is_some_and(|(header, payload)| {
                header.opcode == protocol::OP_TERMINAL_PROCESS_FOREGROUND
                    && header.flags == 0
                    && header.status == 0
                    && payload.is_empty()
            }) {
            Some(identify_pty_object(
                provider_endpoint_handle,
                attachments[0].handle,
                true,
            ))
        } else {
            None
        };
        let identified_terminal = if peer.is_some()
            && attachments_valid
            && attachments.len() == 1
            && attachments[0].rights == platform::handle::HANDLE_RIGHT_TRANSFER
            && decoded.is_some_and(|(header, _)| matches!(
                header.opcode,
                protocol::OP_TERMINAL_ACQUIRE | protocol::OP_TERMINAL_RELEASE
                    | protocol::OP_TERMINAL_GET_FOREGROUND | protocol::OP_TERMINAL_SET_FOREGROUND
                    | protocol::OP_TERMINAL_GET_SESSION
            ))
        {
            Some(identify_pty_terminal(
                provider_endpoint_handle,
                attachments[0].handle,
            ))
        } else {
            None
        };
        // Provider queries must not run under service_state: a queued native
        // terminal request can be waiting for that same mutex for job control.
        let metadata_providers = [Some(provider_endpoint_handle), filesystem.fifo_endpoint];
        let inspected_file = if peer.is_some()
            && request_image.is_some()
            && attachments_valid
            && attachments.len() == 1
            && decoded.is_some_and(|(header, payload)| {
                header.opcode == protocol::OP_FSTAT && header.flags == 0
                    && header.status == 0 && payload.is_empty()
            })
        {
            let source = received_handles.handles[0];
            Some(posix_service::filesystem_metadata::through_provider(
                source,
                |object| posix_service::FilesystemBackend::fstat(
                    &mut filesystem,
                    AttachedObject { handle: object.handle, rights: object.rights },
                ),
                |object| query_provider_metadata(
                    metadata_providers, object, platform::handle::HANDLE_RIGHT_TRANSFER,
                ),
                |handle| { let _ = platform::handle::close(handle); },
            ))
        } else {
            None
        };
        let inspected_volume = if peer.is_some()
            && request_image.is_some()
            && attachments_valid
            && attachments.len() == 1
            && decoded.is_some_and(|(header, payload)| {
                header.opcode == protocol::OP_VOLUME_STATUS_HANDLE && header.flags == 0
                    && header.status == 0 && payload.is_empty()
            })
        {
            let source = received_handles.handles[0];
            Some(posix_service::filesystem_metadata::through_provider(
                source,
                |object| posix_service::FilesystemBackend::volume_status(
                    &mut filesystem,
                    AttachedObject { handle: object.handle, rights: object.rights },
                ),
                |object| query_provider_metadata(
                    metadata_providers, object, platform::handle::HANDLE_RIGHT_TRANSFER,
                ),
                |handle| { let _ = platform::handle::close(handle); },
            ))
        } else {
            None
        };
        let prepared_record_lock = if let (Some(_), Some((header, payload)), true, Some(_)) =
            (peer, decoded, attachments_valid, request_image)
        {
            if header.opcode == protocol::OP_RECORD_LOCK {
                Some(posix_service::record_lock_request::inspect(
                    header, payload, &attachments, &mut filesystem,
                    |file| {
                        let position = platform::handle::seek(
                            file.handle, 0, platform::handle::HANDLE_SEEK_CURRENT,
                        ).map_err(|error| protocol::status::normalize_failure(error.raw()))?;
                        i64::try_from(position).map_err(|_| posix_service::STATUS_EOVERFLOW)
                    },
                ))
            } else { None }
        } else { None };
        let prepared_lock_wait = if let (Some(_), Some((header, payload)), true, Some(_)) =
            (peer, decoded, attachments_valid, request_image)
        {
            if header.opcode == protocol::OP_RECORD_LOCK_WAIT {
                Some(posix_service::record_lock_wait_request::inspect(
                    header, payload, &attachments, &mut filesystem,
                    |file| {
                        let position = platform::handle::seek(
                            file.handle, 0, platform::handle::HANDLE_SEEK_CURRENT,
                        ).map_err(|error| protocol::status::normalize_failure(error.raw()))?;
                        i64::try_from(position).map_err(|_| posix_service::STATUS_EOVERFLOW)
                    },
                ))
            } else { None }
        } else { None };
        let prepared_wait_interrupt = if let (Some(peer), Some((header, payload)), true, Some(_)) =
            (peer, decoded, attachments_valid, request_image)
        {
            if header.opcode == protocol::OP_THREAD_WAIT_INTERRUPT {
                Some(posix_service::thread_wait_interrupt::inspect(peer, header, payload, &attachments,
                    |handle| platform::thread::handle_status(handle)
                        .map_err(|error| process_control::lifecycle_failure(error.raw()))))
            } else { None }
        } else { None };
        let prepared_lock_exec = if let (Some(_), Some((header, payload)), true, Some(_)) =
            (peer, decoded, attachments_valid, request_image)
        {
            if header.opcode == protocol::OP_RECORD_LOCK_EXEC {
                Some(posix_service::record_lock_exec_request::inspect(
                    header, payload, &attachments, &mut filesystem,
                ))
            } else { None }
        } else { None };
        let granted_pty = if let (Some(peer), Some((header, payload)), true, Some(_)) =
            (peer, decoded, attachments_valid, request_image)
        {
            if header.opcode == protocol::OP_PTY_GRANT_MASTER {
                Some(posix_service::pty_grant::execute(
                    &service_state, peer, header, payload, &attachments,
                    |source| posix_service::pty_grant_ipc::query(
                        provider_endpoint_handle,
                        platform::ipc::IpcObjectHandle {
                            handle: source.handle, reserved: 0, rights: source.rights,
                        },
                    ),
                    |name, uid, gid| pty_publisher.grant(name, uid, gid),
                ))
            } else { None }
        } else { None };
        let opened_pty = if peer.is_some()
            && request_image.is_some()
            && attachments_valid
            && decoded.is_some_and(|(header, _)| {
                matches!(header.opcode, protocol::OP_PTY_OPEN | protocol::OP_PTY_OPEN_MASTER)
            })
        {
            let (header, payload) = decoded.unwrap();
            Some(posix_service::pty_request::execute(
                header,
                payload,
                &attachments,
                || {
                    let publish = |pair| {
                        posix_service::terminal_publication::publish_created_pair(
                            &ptys,
                            provider_endpoint_handle,
                            pair,
                            &pty_publisher,
                            peer.unwrap(),
                        )
                    };
                    if header.opcode == protocol::OP_PTY_OPEN_MASTER {
                        posix_service::pty_master::open(
                            &ptys,
                            header.request_id,
                            |object, rights| {
                                platform::handle::create_provider_object(
                                    provider_endpoint_handle, object, rights,
                                )
                                .map_err(|error| protocol::status::normalize_failure(error.raw()))
                            },
                            |pair| sync_pty_provider(provider_endpoint_handle, pair),
                            publish,
                            |handle| { let _ = platform::handle::close(handle); },
                        )
                    } else {
                        open_pty_response(
                            &ptys,
                            provider_endpoint_handle,
                            header.request_id,
                            publish,
                        )
                    }
                },
            ))
        } else {
            None
        };
        let fifo_notification = if let (Some(_), Some((header, payload)), true, Some(_)) =
            (peer, decoded, attachments_valid, request_image)
        {
            if header.opcode == protocol::OP_FIFO_WAIT {
                Some(posix_service::fifo_request::execute(
                    header,
                    payload,
                    &attachments,
                    |source, condition| {
                        posix_service::fifo_wait_ipc::query(
                            filesystem.fifo_endpoint.ok_or(-5)?,
                            mnu_abi::IpcObjectHandle {
                                handle: source.handle,
                                reserved: 0,
                                rights: source.rights,
                            },
                            condition,
                        )
                    },
                    |handle| { let _ = platform::handle::close(handle); },
                ))
            } else {
                None
            }
        } else {
            None
        };
        let opened_socket = if let (Some(peer), Some((header, payload)), true, Some(_)) =
            (peer, decoded, attachments_valid, request_image)
        {
            if matches!(
                header.opcode,
                protocol::OP_SOCKET_CREATE
                    | protocol::OP_SOCKET_PAIR
                    | protocol::OP_SOCKET_ACCEPT
                    | protocol::OP_SOCKET_CONNECT
                    | protocol::OP_SOCKET_RECEIVE_WAIT
                    | protocol::OP_SOCKET_RECORD_ENDPOINT
            ) {
                let result = if header.flags != 0 || header.status != 0 {
                    Err(-22)
                } else if header.opcode == protocol::OP_SOCKET_RECORD_ENDPOINT {
                    if !attachments.is_empty() || !payload.is_empty() {
                        Err(-22)
                    } else {
                        socket_record_native::endpoint_reference(socket_endpoint)
                            .map(|handles| (handles, Vec::new()))
                    }
                } else if header.opcode == protocol::OP_SOCKET_RECEIVE_WAIT {
                    if attachments.len() != 1 || payload.len() != 8 {
                        Err(-22)
                    } else {
                        let mut handles = Vec::new();
                        match handles.try_reserve(1) {
                            Err(_) => Err(-12),
                            Ok(()) => socket_receive_wait_native::register(
                                socket_endpoint,
                                attachments[0],
                                u64::from_le_bytes(payload.try_into().unwrap()),
                            )
                            .map(|handle| {
                                handles.push(handle);
                                (handles, Vec::new())
                            }),
                        }
                    }
                } else if header.opcode == protocol::OP_SOCKET_CONNECT {
                    if attachments.len() != 1 {
                        Err(-22)
                    } else {
                        protocol::socket::Address::decode(payload)
                            .map_err(|_| -22)
                            .and_then(|address| {
                                socket_connect_native::connect(
                                    socket_endpoint,
                                    peer.process_id,
                                    filesystem.namespace_policy,
                                    attachments[0],
                                    address,
                                )
                            })
                    }
                } else if header.opcode == protocol::OP_SOCKET_ACCEPT {
                    if attachments.len() != 1 {
                        Err(-22)
                    } else {
                        protocol::socket::Accept::decode(payload)
                            .map_err(|_| -22)
                            .and_then(|request| {
                                let mut handles = Vec::new();
                                handles.try_reserve(1).map_err(|_| -12)?;
                                let (opened, address) = socket_accept_native::accept(
                                    socket_endpoint,
                                    peer.process_id,
                                    attachments[0],
                                    request,
                                )?;
                                handles.push(opened);
                                Ok((handles, address))
                            })
                    }
                } else {
                    protocol::socket::Create::decode(payload)
                        .map_err(|_| -22)
                        .and_then(|create| {
                            let factory = if create.domain == protocol::socket::Domain::Ipv4
                                && matches!(create.kind, protocol::socket::Kind::Datagram | protocol::socket::Kind::Stream)
                                && header.opcode == protocol::OP_SOCKET_CREATE
                            {
                                if attachments.len() != 1 { return Err(-13); }
                                Some(attachments[0])
                            } else {
                                if !attachments.is_empty() { return Err(-22); }
                                None
                            };
                            socket_native::create(
                                socket_endpoint,
                                peer.process_id,
                                create,
                                header.opcode == protocol::OP_SOCKET_PAIR,
                                factory,
                            )
                        })
                        .map(|handles| (handles, Vec::new()))
                };
                Some(match result {
                    Ok((handles, payload)) => {
                        let mut response = status_response(header.request_id, 0);
                        response.header.payload_len = payload.len() as u32;
                        response.payload = payload;
                        posix_service::ObjectResponse { response, handles }
                    }
                    Err(error) => posix_service::ObjectResponse {
                        response: status_response(header.request_id, error),
                        handles: Vec::new(),
                    },
                })
            } else {
                None
            }
        } else {
            None
        };
        let prepared_filesystem = if let (Some(peer), Some((header, payload)), true) =
            (peer, decoded, attachments_valid)
        {
            if posix_service::read_scope::supports(header.opcode) && request_image.is_some() {
                Some(read_scopes.execute(
                    &service_state, peer, header, payload, &attachments, &mut filesystem,
                    |id| platform::handle::create_provider_object(
                        endpoint_handle, id, protocol::read_scope::TOKEN_RIGHTS,
                    ).map_err(|error| protocol::status::normalize_failure(error.raw())),
                    |handle| platform::handle::identify_provider_object(handle)
                        .map_err(|error| protocol::status::normalize_failure(error.raw())),
                ))
            } else if header.opcode == protocol::OP_OPEN_AT && request_image.is_some() {
                Some(posix_service::open_request::execute(
                    &service_state,
                    peer,
                    header,
                    payload,
                    &attachments,
                    &mut filesystem,
                ))
            } else if posix_service::path_query::supports(header.opcode) && request_image.is_some() {
                Some(posix_service::path_query::execute(
                    &service_state,
                    peer,
                    header,
                    payload,
                    &attachments,
                    &mut filesystem,
                ))
            } else if posix_service::path_mutation::supports(header.opcode) && request_image.is_some() {
                Some(posix_service::path_mutation::execute(
                    &service_state,
                    peer,
                    header,
                    payload,
                    &attachments,
                    &mut filesystem,
                ))
            } else if posix_service::path_pair::supports(header.opcode) && request_image.is_some() {
                Some(posix_service::path_pair::execute(
                    &service_state,
                    peer,
                    header,
                    payload,
                    &attachments,
                    &mut filesystem,
                ))
            } else if posix_service::file_request::supports(header.opcode) && request_image.is_some() {
                Some(posix_service::file_request::execute(
                    &service_state,
                    peer,
                    header,
                    payload,
                    &attachments,
                    &mut filesystem,
                ))
            } else {
                None
            }
        } else {
            None
        };
        let prepared_directory = if let (Some(peer), Some((header, payload)), true) =
            (peer, decoded, attachments_valid)
        {
            if posix_service::directory_request::supports(header.opcode) && request_image.is_some() {
                Some(posix_service::directory_request::execute(
                    &service_state,
                    peer,
                    header,
                    payload,
                    &attachments,
                    &mut filesystem,
                ))
            } else {
                None
            }
        } else {
            None
        };
        let mut service = service_state.lock().unwrap();
        if attachments_valid
            && attachments.is_empty()
            && sender_process == Some(service_process_id)
            && request_bytes.get(..length) == Some(&PTY_WAKE_MAGIC[..])
        {
            continue;
        }
        let mut retained_handle = None;
        let object_response = match (peer, decoded, attachments_valid) {
            (Some(peer), Some(_), true) if prepared_wait_interrupt.is_some() => {
                let validation = request_image.ok_or(protocol::STATUS_EPERM)
                    .and_then(|image| validate_pending_request_image(sender, peer, image, &mut service, &mut processes));
                Some(posix_service::thread_wait_interrupt::finish(&mut service, peer,
                    prepared_wait_interrupt.unwrap(), validation))
            }
            (Some(peer), Some((header, _)), true) if prepared_lock_wait.is_some() => {
                let prepared = prepared_lock_wait.unwrap();
                let epoch = prepared.epoch().unwrap_or(0);
                let file = prepared.file_key();
                let result = (|| {
                    pending_lock_waits.try_reserve(1).map_err(|_| -37)?;
                    let image = request_image.ok_or(protocol::STATUS_EPERM)?;
                    let identity = platform::ipc::endpoint_execution_identity(sender)
                        .map_err(|error| process_control::lifecycle_failure(error.raw()))?;
                    let validation = validate_pending_request_image(
                        sender, peer, image, &mut service, &mut processes,
                    ).and_then(|()| match file {
                        Some(file) => service.refresh_record_lock_execs(&mut processes, Some(file)).map(|_| ()),
                        None => Ok(()),
                    });
                    let (completion, retained) = posix_service::record_lock_wait_request::finish(
                        &mut service, peer, identity, prepared, validation, &mut filesystem,
                        || reply_record_lock_wait(sender, header.request_id, Ok(())),
                    );
                    retained_handle = retained;
                    if let posix_service::record_lock_wait::Completion::Pending(token) = completion? {
                        pending_lock_waits.push(PendingLockWait {
                            sender, peer, image, identity, epoch, token,
                            request_id: header.request_id,
                            file: file.expect("admitted lock wait has an observed file"),
                        });
                    }
                    Ok::<(), i32>(())
                })();
                match result {
                    Ok(()) => None,
                    Err(error) => Some(posix_service::ObjectResponse {
                        response: status_response(header.request_id, error), handles: Vec::new(),
                    }),
                }
            }
            (Some(peer), Some(_), true) if prepared_record_lock.is_some() => {
                let prepared = prepared_record_lock.unwrap();
                let validation = request_image.ok_or(protocol::STATUS_EPERM)
                    .and_then(|image| validate_pending_request_image(
                        sender, peer, image, &mut service, &mut processes,
                    )).and_then(|()| {
                        match prepared.file_key() {
                            Some(file) => service.refresh_record_lock_execs(&mut processes, Some(file)).map(|_| ()),
                            None => Ok(()),
                        }
                    });
                let (response, retained) = posix_service::record_lock_request::finish(
                    &mut service, peer, prepared, validation, &mut filesystem,
                );
                retained_handle = retained;
                Some(response)
            }
            (Some(peer), Some(_), true) if prepared_lock_exec.is_some() => {
                let validation = request_image.ok_or(protocol::STATUS_EPERM)
                    .and_then(|image| validate_pending_request_image(
                        sender, peer, image, &mut service, &mut processes,
                    ));
                Some(posix_service::record_lock_exec_request::finish(
                    &mut service, peer, prepared_lock_exec.unwrap(), validation,
                ))
            }
            (Some(peer), Some(_), true) if prepared_directory.is_some() => {
                let validation = request_image
                    .ok_or(protocol::STATUS_EPERM)
                    .and_then(|image| {
                        validate_pending_request_image(
                            sender, peer, image, &mut service, &mut processes,
                        )
                    });
                Some(posix_service::directory_request::finish(
                    &mut service,
                    peer,
                    prepared_directory.unwrap(),
                    validation,
                    &mut filesystem,
                ))
            }
            (Some(peer), Some(_), true) if prepared_filesystem.is_some() => {
                let validation = request_image
                    .ok_or(protocol::STATUS_EPERM)
                    .and_then(|image| {
                        validate_pending_request_image(
                            sender, peer, image, &mut service, &mut processes,
                        )
                    });
                Some(posix_service::open_request::finish(
                    prepared_filesystem.unwrap(),
                    validation,
                    &mut filesystem,
                ))
            }
            (Some(peer), Some((header, _)), true) if inspected_file.is_some() => {
                let result = request_image.ok_or(protocol::STATUS_EPERM)
                    .and_then(|image| validate_pending_request_image(
                        sender, peer, image, &mut service, &mut processes,
                    ))
                    .and_then(|()| inspected_file.unwrap());
                Some(posix_service::filesystem_metadata::fstat_response(header.request_id, result))
            }
            (Some(peer), Some((header, _)), true) if inspected_volume.is_some() => {
                let result = request_image.ok_or(protocol::STATUS_EPERM)
                    .and_then(|image| validate_pending_request_image(
                        sender, peer, image, &mut service, &mut processes,
                    ))
                    .and_then(|()| inspected_volume.unwrap());
                Some(posix_service::filesystem_metadata::volume_status_response(header.request_id, result))
            }
            (Some(peer), Some(_), true) if opened_socket.is_some() => {
                let validation = request_image
                    .ok_or(protocol::STATUS_EPERM)
                    .and_then(|image| {
                        validate_pending_request_image(
                            sender, peer, image, &mut service, &mut processes,
                        )
                    });
                Some(posix_service::open_request::finish(
                    opened_socket.unwrap(),
                    validation,
                    &mut filesystem,
                ))
            }
            (Some(_peer), Some((header, payload)), true)
                if header.opcode == protocol::OP_SHARED_MEMORY_BACKING =>
            {
                let result = if header.flags != 0 || header.status != 0
                    || payload.len() != 4 || attachments.len() != 1 {
                    Err(-22)
                } else {
                    match u32::from_le_bytes(payload.try_into().unwrap()) {
                        0 => shared_memory_provider::mapping(shared_memory_backend.endpoint, false, attachments[0]),
                        1 => shared_memory_provider::mapping(shared_memory_backend.endpoint, true, attachments[0]),
                        _ => Err(-22),
                    }
                };
                Some(match result {
                    Ok(opened) => posix_service::ObjectResponse {
                        response: status_response(header.request_id, 0), handles: vec![opened],
                    },
                    Err(error) => posix_service::ObjectResponse {
                        response: status_response(header.request_id, error), handles: Vec::new(),
                    },
                })
            }
            (Some(peer), Some((header, payload)), true)
                if matches!(header.opcode, protocol::OP_SHARED_MEMORY_OPEN | protocol::OP_SHARED_MEMORY_UNLINK) =>
            {
                Some(service.handle_shared_memory(peer, header, payload, &attachments,
                    &mut shared_memory_backend))
            }
            (Some(peer), Some((header, payload)), true)
                if header.opcode == protocol::OP_RESOURCE_POLICY =>
            {
                Some(service.handle_resource_policy(peer, header, payload, &attachments,
                    &mut resource_policy_native::NativeFactory))
            }
            (Some(peer), Some((header, payload)), true)
                if matches!(header.opcode, protocol::OP_SEMAPHORE_OPEN | protocol::OP_SEMAPHORE_UNLINK) =>
            {
                Some(service.handle_named_semaphore(peer, header, payload, &attachments,
                    &mut named_semaphore_native::NativeBacking))
            }
            (Some(peer), Some((header, payload)), true)
                if header.opcode == protocol::OP_SIGNAL_THREAD_DEQUEUE && attachments.is_empty() =>
            {
                let result = (|| {
                    if header.flags != 0 || header.status != 0 || !payload.is_empty() {
                        return Err(posix_service::STATUS_EINVAL);
                    }
                    let image = request_image.ok_or(protocol::STATUS_EPERM)?;
                    let identity = platform::ipc::endpoint_execution_identity(sender)
                        .map_err(|_| protocol::STATUS_EPERM)?;
                    service.dequeue_signal_with_timers(peer, image, identity, &mut processes,
                        |delivery| reply_signal_dequeue(sender, header.request_id, delivery))
                })();
                match result {
                    Ok(_) => None,
                    Err(status) => Some(posix_service::ObjectResponse {
                        response: status_response(header.request_id, status), handles: Vec::new(),
                    }),
                }
            }
            (Some(peer), Some((header, payload)), true)
                if matches!(
                    header.opcode,
                    protocol::OP_SIGNAL_THREAD_MASK
                        | protocol::OP_SIGNAL_THREAD_PENDING
                        | protocol::OP_SIGNAL_THREAD_RAISE
                        | protocol::OP_SIGNAL_THREAD_FAULT
                        | protocol::OP_SIGNAL_DELIVERY_ORIGIN
                        | protocol::OP_SIGNAL_THREAD_EPOCH
                        | protocol::OP_SIGNAL_IMAGE_STARTED
                )
                    && attachments.is_empty() =>
            {
                let response = match platform::ipc::endpoint_execution_identity(sender) {
                    Ok(identity) => {
                        service.handle_thread_signal_request(peer, identity, header, payload)
                    }
                    Err(_) => invalid_response(header.request_id),
                };
                Some(posix_service::ObjectResponse {
                    response,
                    handles: Vec::new(),
                })
            }
            (Some(peer), Some((header, payload)), true)
                if header.opcode == protocol::OP_SET_PROCESS_GROUP =>
            {
                Some(service.handle_process_group_request(
                    peer, header, payload, &attachments, &mut processes,
                ))
            }
            (Some(peer), Some((header, payload)), true)
                if matches!(header.opcode, protocol::OP_PROCESS_CPU_SLEEP | protocol::OP_THREAD_CPU_SLEEP) =>
            {
                let result = request_image.ok_or(protocol::STATUS_EPERM).and_then(|image| {
                    cpu_sleep_native::begin(&mut cpu_sleeps, &mut service, peer, image,
                        platform::ipc::endpoint_execution_identity(sender).ok(),
                        header, payload, &attachments, &mut processes, sender)
                });
                match result {
                    Ok(_) => None,
                    Err(status) => Some(posix_service::ObjectResponse {
                        response: status_response(header.request_id, status), handles: Vec::new(),
                    }),
                }
            }
            (Some(peer), Some((header, payload)), true)
                if header.opcode == protocol::OP_TIMER_THREAD_WAIT =>
            {
                let result = request_image.ok_or(protocol::STATUS_EPERM).and_then(|image| {
                    callback_waits.begin(&mut service, &mut processes, sender, peer,
                        image, header, payload, &attachments)
                });
                match result {
                    Ok(()) => None,
                    Err(status) => Some(posix_service::ObjectResponse {
                        response: status_response(header.request_id, status),
                        handles: Vec::new(),
                    }),
                }
            }
            (Some(peer), Some((header, payload)), true)
                if matches!(header.opcode, protocol::OP_TIMER_CREATE | protocol::OP_TIMER_CREATE_PROCESS_CPU) =>
            {
                let result = request_image
                    .ok_or(protocol::STATUS_EPERM)
                    .and_then(|image| {
                        service.create_process_timer_with_reply(
                            peer,
                            image,
                            platform::ipc::endpoint_execution_identity(sender).ok(),
                            header,
                            payload,
                            &attachments,
                            &mut processes,
                            |id| reply_timer_created(sender, header.request_id, id),
                        )
                    });
                match result {
                    Ok(_) => None,
                    Err(status) => Some(posix_service::ObjectResponse {
                        response: status_response(header.request_id, status),
                        handles: Vec::new(),
                    }),
                }
            }
            (Some(peer), Some((header, payload)), true)
                if matches!(header.opcode,
                    protocol::OP_TIMER_DELETE
                    | protocol::OP_TIMER_GET | protocol::OP_TIMER_SET | protocol::OP_TIMER_OVERRUN) =>
            {
                Some(match request_image {
                    Some(image) => service.handle_process_timer_request(
                        peer,
                        image,
                        header,
                        payload,
                        &attachments,
                        &mut processes,
                    ),
                    None => posix_service::ObjectResponse {
                        response: status_response(header.request_id, protocol::STATUS_EPERM),
                        handles: Vec::new(),
                    },
                })
            }
            (Some(peer), Some((header, payload)), true)
                if matches!(
                    header.opcode, protocol::OP_CPU_TIMER_GET | protocol::OP_CPU_TIMER_SET
                ) =>
            {
                Some(service.handle_cpu_timer_request(
                    peer, header, payload, &attachments, &mut processes,
                ))
            }
            (Some(peer), Some((header, payload)), true)
                if header.opcode == protocol::OP_PROCESS_CPU_CLOCK =>
            {
                Some(service.handle_process_clock(peer, header, payload, &attachments, &mut processes))
            }
            (Some(peer), Some(_), true) if fifo_notification.is_some() => {
                let validation = request_image.ok_or(protocol::STATUS_EPERM)
                    .and_then(|image| validate_pending_request_image(
                        sender, peer, image, &mut service, &mut processes,
                    ));
                Some(posix_service::open_request::finish(
                    fifo_notification.unwrap(), validation, &mut filesystem,
                ))
            }
            (Some(peer), Some(_), true) if granted_pty.is_some() =>
            {
                let validation = request_image.ok_or(protocol::STATUS_EPERM)
                    .and_then(|image| validate_pending_request_image(
                        sender, peer, image, &mut service, &mut processes,
                    ));
                Some(posix_service::open_request::finish(
                    granted_pty.unwrap(), validation, &mut filesystem,
                ))
            }
            (Some(peer), Some(_), true) if opened_pty.is_some() =>
            {
                let validation = request_image.ok_or(protocol::STATUS_EPERM)
                    .and_then(|image| validate_pending_request_image(
                        sender, peer, image, &mut service, &mut processes,
                    ));
                Some(posix_service::open_request::finish(
                    opened_pty.unwrap(), validation, &mut filesystem,
                ))
            }
            (Some(peer), Some((header, payload)), true)
                if header.opcode == protocol::process_domain::OP_CREATE =>
            {
                let result = (|| {
                    if header.flags != 0 || header.status != 0 || !payload.is_empty() {
                        return Err(posix_service::STATUS_EINVAL);
                    }
                    let roots = attachments.iter().copied()
                        .map(posix_service::process_domain_native::authenticate)
                        .collect::<Result<Vec<_>, _>>()?;
                    process_domains.create(
                        &mut service, peer, &roots,
                        |left, right| platform::handle::same_object(left, right)
                            .map_err(|error| protocol::status::normalize_failure(error.raw())),
                        |id| platform::handle::create_provider_object(
                            endpoint_handle, id, protocol::process_domain::TOKEN_RIGHTS,
                        ).map_err(|error| protocol::status::normalize_failure(error.raw())),
                    )
                })();
                Some(match result {
                    Ok(object) => posix_service::ObjectResponse {
                        response: success_response(header.request_id), handles: vec![object],
                    },
                    Err(status) => posix_service::ObjectResponse {
                        response: status_response(header.request_id, status), handles: Vec::new(),
                    },
                })
            }
            (Some(peer), Some((header, payload)), true)
                if header.opcode == protocol::process_domain::OP_CONTAINS =>
            {
                let result = (|| {
                    if header.flags != 0 || header.status != 0 || !payload.is_empty()
                        || attachments.len() != 2
                        || attachments[0].rights != protocol::process_domain::ATTACH_RIGHTS
                    {
                        return Err(posix_service::STATUS_EINVAL);
                    }
                    let id = platform::handle::identify_provider_object(attachments[0].handle)
                        .map_err(|error| protocol::status::normalize_failure(error.raw()))?;
                    let process = posix_service::process_domain_native::authenticate(attachments[1])?;
                    process_domains.contains(
                        &service, peer, id, process,
                        |left, right| platform::handle::same_object(left, right)
                            .map_err(|error| protocol::status::normalize_failure(error.raw())),
                    )
                })();
                let response = match result {
                    Ok(member) => {
                        let mut response = success_response(header.request_id);
                        response.payload = vec![u8::from(member)];
                        response.header.payload_len = 1;
                        response
                    }
                    Err(status) => status_response(header.request_id, status),
                };
                Some(posix_service::ObjectResponse { response, handles: Vec::new() })
            }
            (Some(peer), Some((header, payload)), true)
                if header.opcode == protocol::process_domain::OP_SPAWN =>
            {
                let status = (|| {
                    if header.flags != 0 || header.status != 0 || attachments.len() != 2
                        || attachments[0].rights != protocol::process_domain::ATTACH_RIGHTS
                    { return Err(posix_service::STATUS_EINVAL); }
                    let id = platform::handle::identify_provider_object(attachments[0].handle)
                        .map_err(|error| protocol::status::normalize_failure(error.raw()))?;
                    let status = platform::process::handle_status(attachments[1].handle)
                        .map_err(|error| process_control::lifecycle_failure(error.raw()))?;
                    let child = posix_service::validate_fork_child(attachments[1], status)?;
                    let mut groups = [0; protocol::MAX_SUPPLEMENTARY_GROUPS];
                    let (uid, gid, count) = protocol::decode_spawn_credentials(payload, &mut groups)
                        .map_err(|_| posix_service::STATUS_EINVAL)?;
                    process_domains.adopt_spawned_child(
                        &mut service, peer, id, child, uid, gid, &groups[..count], &mut filesystem,
                    )
                })();
                if status.is_ok() { retained_handle = Some(attachments[1].handle); }
                Some(posix_service::ObjectResponse {
                    response: status_response(header.request_id, status.err().unwrap_or(0)),
                    handles: Vec::new(),
                })
            }
            (Some(peer), Some((header, payload)), true)
                if matches!(header.opcode, protocol::OP_PROCESS_SESSION_INFO | protocol::OP_PRESENTATION_IMAGES)
                    && header.status == 0
                    && header.flags == 0
                    && payload.is_empty()
                    && attachments.len() == 1 =>
            {
                let inspected = if header.opcode == protocol::OP_PRESENTATION_IMAGES {
                    presentation_images(&service, peer, attachments[0])
                } else {
                    inspect_sender_process(&service, peer, attachments[0])
                };
                let response = match inspected {
                    Ok(payload) => posix_service::Response {
                        header: protocol::Header {
                            opcode: protocol::OP_STATUS,
                            request_id: header.request_id,
                            payload_len: payload.len() as u32,
                            ..Default::default()
                        },
                        payload,
                    },
                    Err(status) => status_response(header.request_id, status),
                };
                Some(posix_service::ObjectResponse {
                    response,
                    handles: Vec::new(),
                })
            }
            (Some(_peer), Some((header, payload)), true)
                if header.opcode == protocol::OP_NETWORK_ENDPOINT_GET =>
            {
                let result = (|| {
                    if header.flags != 0 || header.status != 0
                        || !payload.is_empty() || !attachments.is_empty()
                    {
                        return Err(-22);
                    }
                    let mut handles = Vec::new();
                    handles.try_reserve(1).map_err(|_| -12)?;
                    let rights = protocol::network::client_endpoint_rights();
                    let handle = platform::handle::duplicate(
                        service.network_endpoint().ok_or(-6)?, rights,
                    ).map_err(|error| protocol::status::normalize_failure(error.raw()))?;
                    handles.push(posix_service::OpenedObject { handle, rights });
                    Ok(handles)
                })();
                Some(match result {
                    Ok(handles) => posix_service::ObjectResponse {
                        response: success_response(header.request_id), handles,
                    },
                    Err(status) => posix_service::ObjectResponse {
                        response: status_response(header.request_id, status), handles: Vec::new(),
                    },
                })
            }
            (Some(peer), Some((header, payload)), true)
                if header.opcode == protocol::OP_ACCOUNT_ENDPOINT_INSTALL =>
            {
                let status = posix_service::account_bootstrap::install(
                    &mut service,
                    peer,
                    header,
                    payload,
                    &attachments,
                );
                if status.is_ok() {
                    retained_handle = Some(attachments[0].handle);
                    platform::logln!("posix.service: account endpoint installed");
                }
                Some(posix_service::ObjectResponse {
                    response: status_response(header.request_id, status.err().unwrap_or(0)),
                    handles: Vec::new(),
                })
            }
            (Some(_peer), Some((header, payload)), true)
                if matches!(header.opcode, protocol::OP_ACCOUNT_LOOKUP | protocol::OP_GROUP_LOOKUP) =>
            {
                let result = (|| {
                    if header.flags != 0 || header.status != 0 || !attachments.is_empty() {
                        return Err(-22);
                    }
                    let transport = mochios_posix_client::SyscallEndpointTransport::new(
                        service.account_endpoint().ok_or(-6)?,
                    );
                    let map_error = |error: platform::syscall::SysError| {
                        protocol::status::normalize_failure(error.raw())
                    };
                    if header.opcode == protocol::OP_GROUP_LOOKUP {
                        posix_service::account_lookup::lookup_group(
                            &transport, header.request_id, payload, map_error,
                        )
                    } else {
                        posix_service::account_lookup::lookup(
                            &transport, header.request_id, payload, map_error,
                        )
                    }
                })();
                Some(posix_service::ObjectResponse {
                    response: match result {
                        Ok(payload) => posix_service::Response {
                            header: protocol::Header {
                                payload_len: payload.len() as u32,
                                ..success_response(header.request_id).header
                            },
                            payload,
                        },
                        Err(status) => status_response(header.request_id, status),
                    },
                    handles: Vec::new(),
                })
            }
            (Some(peer), Some((header, payload)), true)
                if header.opcode == protocol::OP_NETWORK_ENDPOINT_INSTALL =>
            {
                let status = posix_service::network_bootstrap::install(
                    &mut service, peer, header, payload, &attachments,
                );
                if status.is_ok() {
                    retained_handle = Some(attachments[0].handle);
                    platform::logln!("posix.service: network endpoint installed");
                }
                Some(posix_service::ObjectResponse {
                    response: status_response(header.request_id, status.err().unwrap_or(0)),
                    handles: Vec::new(),
                })
            }
            (Some(peer), Some((header, payload)), true)
                if header.opcode == protocol::OP_PROCESS_INITIALIZE
                    && header.flags == 0
                    && attachments.len() == 1 =>
            {
                let status = initialize_sender_process(&mut service, peer, attachments[0], payload);
                if status.is_ok() {
                    retained_handle = Some(attachments[0].handle);
                }
                Some(posix_service::ObjectResponse {
                    response: match status {
                        Ok(()) => success_response(header.request_id),
                        Err(status) => status_response(header.request_id, status),
                    },
                    handles: Vec::new(),
                })
            }
            (Some(peer), Some((header, payload)), true)
                if header.opcode == protocol::read_scope::OP_REGISTER_CHILD
                    && header.flags == 0
                    && header.status == 0
                    && (payload.is_empty() || payload.len() == protocol::SESSION_INFO_LEN)
                    && attachments.len() == 3 =>
            {
                let status = (|| {
                    let expected = [
                        protocol::read_scope::ATTACH_RIGHTS,
                        platform::handle::HANDLE_RIGHT_WAIT,
                        platform::handle::HANDLE_RIGHT_WAIT | platform::handle::HANDLE_RIGHT_SIGNAL,
                    ];
                    if attachments
                        .iter()
                        .zip(expected)
                        .any(|(object, rights)| object.rights != rights)
                    {
                        return Err(posix_service::STATUS_EINVAL);
                    }
                    let id = platform::handle::identify_provider_object(attachments[0].handle)
                        .map_err(|error| protocol::status::normalize_failure(error.raw()))?;
                    let requester = platform::process::handle_status(attachments[1].handle)
                        .map_err(|error| protocol::status::normalize_failure(error.raw()))?;
                    let child = platform::process::handle_status(attachments[2].handle)
                        .map_err(|error| protocol::status::normalize_failure(error.raw()))?;
                    if requester.state == platform::process::PROCESS_STATE_EXITED
                        || child.state == platform::process::PROCESS_STATE_EXITED
                    {
                        return Err(protocol::STATUS_ESRCH);
                    }
                    let credentials = if payload.is_empty() {
                        None
                    } else {
                        let credentials = protocol::decode_session_info(payload)
                            .map_err(|_| posix_service::STATUS_EINVAL)?;
                        if credentials.umask & !0o777 != 0 {
                            return Err(posix_service::STATUS_EINVAL);
                        }
                        Some(credentials)
                    };
                    read_scopes.register_child_credentials(
                        id,
                        &mut service,
                        peer,
                        posix_service::AuthenticatedProcess {
                            handle: attachments[1].handle,
                            process_id: requester.process_id,
                        },
                        posix_service::AuthenticatedProcess {
                            handle: attachments[2].handle,
                            process_id: child.process_id,
                        },
                        &mut filesystem,
                        &mut processes,
                        credentials,
                    )
                })();
                if status.is_ok() {
                    retained_handle = Some(attachments[2].handle);
                }
                Some(posix_service::ObjectResponse {
                    response: status_response(header.request_id, status.err().unwrap_or(0)),
                    handles: Vec::new(),
                })
            }
            (Some(peer), Some((header, payload)), true)
                if header.opcode == protocol::OP_PROCESS_LAUNCHED
                    && header.flags == 0
                    && payload.is_empty()
                    && attachments.len() == 2 =>
            {
                let status = adopt_launched_child(
                    &mut service,
                    peer,
                    attachments[0],
                    attachments[1],
                    &mut filesystem,
                );
                if status.is_ok() {
                    retained_handle = Some(attachments[1].handle);
                }
                Some(posix_service::ObjectResponse {
                    response: match status {
                        Ok(()) => success_response(header.request_id),
                        Err(status) => status_response(header.request_id, status),
                    },
                    handles: Vec::new(),
                })
            }
            (Some(peer), Some((header, payload)), true)
                if matches!(
                    header.opcode,
                    protocol::OP_PROCESS_TREE_TERMINATE | protocol::OP_PROCESS_TREE_RECLAIM
                ) && header.flags == 0
                    && payload.is_empty()
                    && attachments.len() == 1 =>
            {
                let status =
                    process_control::authenticated_tree_root(attachments[0]).and_then(|root| {
                        if header.opcode == protocol::OP_PROCESS_TREE_TERMINATE {
                            service.begin_launched_tree_termination(peer, root, &mut processes)
                        } else {
                            service.reclaim_launched_tree(
                                peer,
                                root,
                                &mut filesystem,
                                &mut processes,
                            )
                        }
                    });
                Some(posix_service::ObjectResponse {
                    response: match status {
                        Ok(()) => success_response(header.request_id),
                        Err(status) => status_response(header.request_id, status),
                    },
                    handles: Vec::new(),
                })
            }
            (Some(peer), Some((header, payload)), true)
                if header.opcode == protocol::OP_PROCESS_LAUNCH_ABORT
                    && header.flags == 0
                    && payload.is_empty()
                    && attachments.len() == 1 =>
            {
                let status = if attachments[0].rights != platform::handle::HANDLE_RIGHT_WAIT {
                    Err(posix_service::STATUS_EINVAL)
                } else {
                    platform::process::handle_status(attachments[0].handle)
                        .map_err(|error| process_control::lifecycle_failure(error.raw()))
                        .and_then(|status| {
                            service.abort_launched_child(
                                peer,
                                posix_service::AuthenticatedProcess {
                                    handle: attachments[0].handle,
                                    process_id: status.process_id,
                                },
                                &mut filesystem,
                                &mut processes,
                            )
                        })
                };
                Some(posix_service::ObjectResponse {
                    response: match status {
                        Ok(()) => success_response(header.request_id),
                        Err(status) => status_response(header.request_id, status),
                    },
                    handles: Vec::new(),
                })
            }
            (Some(peer), Some((header, payload)), true)
                if header.opcode == protocol::OP_PROCESS_HAS_TERMINAL
                    && header.flags == 0
                    && header.status == 0
                    && payload.is_empty()
                    && attachments.len() == 1 =>
            {
                let result = posix_service::process_domain_native::authenticate(attachments[0])
                    .and_then(|process| {
                        service.process_has_terminal(peer, process, |a, b| {
                            platform::handle::same_object(a, b)
                                .map_err(|e| protocol::status::normalize_failure(e.raw()))
                        })
                    });
                let response = match result {
                    Ok(included) => posix_service::Response {
                        header: protocol::Header {
                            payload_len: 1,
                            ..success_response(header.request_id).header
                        },
                        payload: vec![u8::from(included)],
                    },
                    Err(status) => status_response(header.request_id, status),
                };
                Some(posix_service::ObjectResponse {
                    response,
                    handles: Vec::new(),
                })
            }
            (Some(peer), Some((header, _)), true)
                if header.opcode == protocol::OP_TERMINAL_PROCESS_FOREGROUND
                    && identified_controller.is_some() =>
            {
                let result = identified_controller.unwrap().and_then(|terminal| {
                    let process =
                        posix_service::process_domain_native::authenticate(attachments[1])?;
                    service.terminal_process_foreground(peer, process, terminal, |a, b| {
                        platform::handle::same_object(a, b)
                            .map_err(|error| protocol::status::normalize_failure(error.raw()))
                    })
                });
                let response = match result {
                    Ok(included) => posix_service::Response {
                        header: protocol::Header {
                            payload_len: 1,
                            ..success_response(header.request_id).header
                        },
                        payload: vec![u8::from(included)],
                    },
                    Err(status) => status_response(header.request_id, status),
                };
                Some(posix_service::ObjectResponse {
                    response,
                    handles: Vec::new(),
                })
            }
            (Some(peer), Some((header, payload)), true)
                if matches!(
                    header.opcode,
                    protocol::OP_TERMINAL_ACQUIRE
                        | protocol::OP_TERMINAL_RELEASE
                        | protocol::OP_TERMINAL_GET_FOREGROUND
                        | protocol::OP_TERMINAL_GET_SESSION
                        | protocol::OP_TERMINAL_SET_FOREGROUND
                ) && attachments.len() == 1
                    && attachments[0].rights == platform::handle::HANDLE_RIGHT_TRANSFER =>
            {
                let response =
                    match identified_terminal.unwrap() {
                        Ok(terminal_id) => {
                            match platform::ipc::endpoint_execution_identity(sender) {
                                Ok(identity) => service.handle_terminal(
                                    peer, identity, header, payload, terminal_id,
                                ),
                                Err(_) => invalid_response(header.request_id),
                            }
                        }
                        Err(status) => status_response(header.request_id, status),
                    };
                Some(posix_service::ObjectResponse {
                    response,
                    handles: Vec::new(),
                })
            }
            (Some(peer), Some((header, payload)), true)
                if header.opcode == protocol::OP_SIGNAL_THREAD_SEND
                    && header.flags == 0
                    && attachments.len() == 1 =>
            {
                let attached = attachments[0];
                let required =
                    platform::handle::HANDLE_RIGHT_WAIT | platform::handle::HANDLE_RIGHT_SIGNAL;
                let result = if attached.rights & required != required {
                    Err(protocol::STATUS_EPERM)
                } else {
                    platform::ipc::endpoint_execution_identity(sender)
                        .map_err(|_| protocol::STATUS_EPERM)
                        .and_then(|identity| {
                            platform::thread::handle_status(attached.handle)
                                .map_err(|error| error.raw() as i32)
                                .and_then(|target| {
                                    service.send_thread_signal(peer, identity, target, attached.rights, payload)
                                })
                        })
                };
                Some(posix_service::ObjectResponse {
                    response: match result {
                        Ok(()) => success_response(header.request_id),
                        Err(error) => status_response(header.request_id, error),
                    },
                    handles: Vec::new(),
                })
            }
            (Some(peer), Some((header, payload)), true)
                if header.opcode == protocol::OP_SIGNAL_THREAD_REGISTER
                    && header.flags == 0
                    && payload.is_empty()
                    && attachments.len() == 1 =>
            {
                let thread = attachments[0];
                let status = platform::thread::handle_status(thread.handle).ok();
                // Inspect only the kernel-authenticated sender endpoint; never
                // import kernel credentials or reinterpret its number as a TID.
                let sender_context = platform::ipc::endpoint_execution_identity(sender)
                    .ok()
                    .filter(|context| context.process_id == peer.process_id);
                let registered_thread = sender_context.as_ref().zip(status.as_ref())
                    .filter(|(context, status)| {
                        posix_service::signal_thread_registration_matches(
                            context,
                            status,
                            thread.rights,
                        )
                    })
                    .and_then(|(context, _)| {
                        service.signal_thread_ready(peer, *context).ok().map(|_| context.thread_id)
                    });
                if let Some(thread_id) = registered_thread {
                    if let Some(previous) = processes.signal_threads.insert(
                        thread_id,
                        RegisteredSignalThread {
                            process_id: peer.process_id,
                            handle: thread.handle,
                        },
                    ) {
                        let _ = platform::handle::close(previous.handle);
                    }
                    retained_handle = Some(thread.handle);
                    Some(posix_service::ObjectResponse {
                        response: success_response(header.request_id),
                        handles: Vec::new(),
                    })
                } else {
                    Some(posix_service::ObjectResponse {
                        response: invalid_response(header.request_id),
                        handles: Vec::new(),
                    })
                }
            }
            (Some(peer), Some((header, payload)), true)
                if header.opcode == protocol::OP_PROCESS_STOPPED
                    && header.flags == 0
                    && attachments.is_empty() =>
            {
                let status = service
                    .report_process_stopped(peer, payload, &mut processes)
                    .map(|_| protocol::STATUS_OK)
                    .unwrap_or_else(|status| status);
                Some(posix_service::ObjectResponse {
                    response: status_response(header.request_id, status),
                    handles: Vec::new(),
                })
            }
            (Some(peer), Some((header, payload)), true)
                if header.opcode == protocol::OP_PROCESS_SIGNALED
                    && header.flags == 0
                    && attachments.is_empty() =>
            {
                let status = service
                    .report_process_signaled(peer, payload, &mut processes)
                    .map(|_| protocol::STATUS_OK)
                    .unwrap_or_else(|status| status);
                Some(posix_service::ObjectResponse {
                    response: status_response(header.request_id, status),
                    handles: Vec::new(),
                })
            }
            (Some(peer), Some((header, payload)), true)
                if matches!(
                    header.opcode,
                    protocol::OP_SIGNAL_THREAD_WAIT_INFO | protocol::OP_SIGNAL_THREAD_TIMED_WAIT
                )
                    && header.flags == 0
                    && attachments.is_empty() =>
            {
                let parsed = if header.opcode == protocol::OP_SIGNAL_THREAD_TIMED_WAIT {
                    protocol::signal_wait::decode_timed_request(payload)
                        .map(|(mask, epoch, deadline)| (mask, epoch, Some(deadline)))
                } else {
                    protocol::decode_signal_wait_request(payload)
                        .map(|(mask, epoch)| (mask, epoch, None))
                }
                .map_err(|_| posix_service::STATUS_EINVAL)
                .and_then(|(mask, epoch, deadline)| {
                    let identity = platform::ipc::endpoint_execution_identity(sender)
                        .map_err(|_| protocol::STATUS_EPERM)?;
                    Ok((identity, mask, epoch, deadline))
                });
                let result = parsed.and_then(|(identity, mask, epoch, deadline)| {
                    let image = request_image.ok_or(protocol::STATUS_EPERM)?;
                    // Bound deferred requests and disallow duplicates before
                    // consuming any signal, including malicious async sends.
                    if pending_signal_waits.len() >= 1024
                        || pending_signal_waits.iter().any(|wait: &PendingSignalWait| {
                            wait.identity == identity
                        })
                    {
                        return Err(protocol::STATUS_EAGAIN);
                    }
                    validate_pending_request_image(
                        sender, peer, image, &mut service, &mut processes,
                    )?;
                    let now = if deadline.is_some() {
                        platform::time::monotonic_nanoseconds().map_err(|_| protocol::STATUS_EIO)?
                    } else {
                        0
                    };
                    match service.poll_wait_signal_info_with_timers(
                        peer, image, identity, mask, epoch, deadline, now, &mut processes,
                        |accepted| reply_signal_wait(sender, header.request_id, Ok(accepted)),
                    ) {
                        Ok(posix_service::SignalWaitCompletion::Pending) => {
                            pending_signal_waits.push(PendingSignalWait {
                                sender,
                                peer,
                                identity,
                                request_id: header.request_id,
                                mask,
                                epoch,
                                deadline,
                                image,
                            });
                            Ok(posix_service::SignalWaitCompletion::Pending)
                        }
                        result => result,
                    }
                });
                match result {
                    Ok(_) => None,
                    Err(error) => Some(posix_service::ObjectResponse {
                        response: signal_wait_response(
                            header.request_id,
                            Err(error),
                        ),
                        handles: Vec::new(),
                    }),
                }
            }
            (Some(peer), Some((header, payload)), true)
                if matches!(
                    header.opcode,
                    protocol::OP_WAIT_CHILD
                        | protocol::OP_WAIT_CHILD_GUARDED
                        | protocol::OP_WAIT_CHILD_INFO
                        | protocol::OP_WAIT_CHILD_USAGE
                )
                    && header.flags == 0
                    && attachments.is_empty() =>
            {
                let detailed = header.opcode == protocol::OP_WAIT_CHILD_INFO;
                let with_usage = header.opcode == protocol::OP_WAIT_CHILD_USAGE;
                let parsed = if header.opcode != protocol::OP_WAIT_CHILD {
                    protocol::decode_guarded_wait_request(payload)
                        .map_err(|_| posix_service::STATUS_EINVAL)
                        .and_then(|(request, epoch)| {
                            let identity = platform::ipc::endpoint_execution_identity(sender)
                                .map_err(|_| posix_service::STATUS_EINVAL)?;
                            Ok((request, Some((identity, epoch))))
                        })
                } else {
                    protocol::decode_wait_request(payload)
                        .map(|request| (request, None))
                        .map_err(|_| posix_service::STATUS_EINVAL)
                };
                let parsed = parsed.and_then(|(request, guard)| {
                    request_image
                        .map(|image| (request, guard, image))
                        .ok_or(protocol::STATUS_EPERM)
                });
                match parsed {
                    Ok((request, guard, image)) => {
                        let validated = validate_pending_request_image(
                            sender, peer, image, &mut service, &mut processes,
                        )
                        .and_then(|()| match guard {
                            Some((identity, epoch)) => {
                                service.validate_wait_delivery_epoch(peer, identity, epoch)
                            }
                            None => Ok(()),
                        });
                        match validated.and_then(|()| {
                            if with_usage {
                                service.wait_child_usage_with_reply(
                                    peer, request, &mut filesystem, &mut processes,
                                    |info, usage| reply_wait_usage(sender, header.request_id, info, usage),
                                )
                            } else {
                                service.wait_child_info_with_reply(
                                    peer, request, &mut filesystem, &mut processes,
                                    |info| reply_wait_info(sender, header.request_id, Ok(info), detailed),
                                )
                            }
                        }) {
                            Err(protocol::STATUS_EAGAIN) => {
                                pending_waits.push(PendingWait {
                                    sender,
                                    peer,
                                    request_id: header.request_id,
                                    request,
                                    guard,
                                    detailed,
                                    with_usage,
                                    image,
                                });
                                None
                            }
                            Ok(_) => None,
                            Err(error) => Some(posix_service::ObjectResponse {
                                response: wait_info_response(header.request_id, Err(error), detailed),
                                handles: Vec::new(),
                            }),
                        }
                    }
                    Err(error) => Some(posix_service::ObjectResponse {
                        response: wait_info_response(header.request_id, Err(error), detailed),
                        handles: Vec::new(),
                    }),
                }
            }
            (Some(peer), Some((header, payload)), true)
                if matches!(
                    header.opcode,
                    protocol::OP_PROCESS_SPAWNED | protocol::OP_FORK_COMMIT | protocol::OP_SPAWN_COMMIT
                ) && header.flags == 0
                    && header.status == 0
                    && attachments.len() == 1 =>
            {
                match adopt_sender_child(
                    &mut service,
                    peer,
                    attachments[0],
                    header.opcode,
                    payload,
                    &mut filesystem,
                ) {
                    Ok(()) => {
                        retained_handle = Some(attachments[0].handle);
                        Some(posix_service::ObjectResponse {
                            response: success_response(header.request_id),
                            handles: Vec::new(),
                        })
                    }
                    Err(status) => {
                        let mut response = invalid_response(header.request_id);
                        response.header.status = status;
                        Some(posix_service::ObjectResponse {
                            response,
                            handles: Vec::new(),
                        })
                    }
                }
            }
            (Some(peer), Some((header, payload)), true) => {
                Some(service.handle_objects(peer, header, payload, &attachments, &mut filesystem))
            }
            (_, Some((header, _)), _) => Some(posix_service::ObjectResponse {
                response: invalid_response(header.request_id),
                handles: Vec::new(),
            }),
            _ => Some(posix_service::ObjectResponse {
                response: invalid_response(0),
                handles: Vec::new(),
            }),
        };
        for attachment in received_handles.handles.iter().take(attached_count) {
            if Some(attachment.handle) != retained_handle {
                let _ = platform::handle::close(attachment.handle);
            }
        }
        let Some(object_response) = object_response else {
            continue;
        };
        let prepared_fork = if decoded
            .is_some_and(|(header, _)| header.opcode == protocol::OP_FORK_PREPARE)
            && object_response.response.header.status == 0
        {
            peer.zip(protocol::fork::decode_token(&object_response.response.payload).ok())
        } else {
            None
        };
        let reply_queued = if let Ok(response_len) = protocol::encode(
            object_response.response.header,
            &object_response.response.payload,
            &mut response_bytes,
        ) {
            if object_response.handles.is_empty() {
                platform::ipc::reply(sender, &response_bytes[..response_len]).is_ok()
            } else {
                let mut outgoing = platform::ipc::IpcObjectHandles::default();
                outgoing.count = object_response.handles.len() as u32;
                for (slot, opened) in outgoing
                    .handles
                    .iter_mut()
                    .zip(object_response.handles.iter())
                {
                    *slot = platform::ipc::IpcObjectHandle {
                        handle: opened.handle,
                        reserved: 0,
                        rights: opened.rights,
                    };
                }
                platform::ipc::reply_object_handles(
                    sender,
                    &response_bytes[..response_len],
                    &outgoing,
                )
                .is_ok()
            }
        } else {
            false
        };
        // Enqueue success is not a client acknowledgment. Unacknowledged
        // preparations remain bounded and are also reclaimed on owner exit.
        if !reply_queued {
            if let Some((peer, token)) = prepared_fork {
                let _ = service.cancel_fork(peer, token, &mut filesystem);
            }
        }
        for opened in object_response.handles {
            let _ = platform::handle::close(opened.handle);
        }
    }
}

#[cfg(target_os = "mochios")]
fn start_pty_provider(
    ptys: std::sync::Arc<std::sync::Mutex<posix_service::pty::PtyManager>>,
    service: std::sync::Arc<std::sync::Mutex<posix_service::PosixService<u32>>>,
    control_endpoint: u32,
) -> Result<u32, i64> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI64, Ordering};

    use mochi_user_platform as platform;

    let startup = Arc::new(AtomicI64::new(0));
    let worker_startup = Arc::clone(&startup);
    std::thread::Builder::new()
        .name("posix-pty-provider".to_owned())
        .spawn(move || {
            let endpoint = match platform::ipc::create_handle() {
                Ok(endpoint) => endpoint,
                Err(error) => {
                    worker_startup.store(error.raw(), Ordering::Release);
                    return;
                }
            };
            let identity = match platform::process::current_execution_identity() {
                Ok(identity) => identity,
                Err(error) => {
                    worker_startup.store(error.raw(), Ordering::Release);
                    return;
                }
            };
            worker_startup.store(i64::from(endpoint), Ordering::Release);
            run_pty_provider(endpoint, control_endpoint, ptys, service, identity.process_id);
        })
        .map_err(|_| -5)?;
    loop {
        match startup.load(Ordering::Acquire) {
            0 => platform::thread::yield_now(),
            value if value < 0 => return Err(value),
            value => return u32::try_from(value).map_err(|_| -5),
        }
    }
}

#[cfg(target_os = "mochios")]
fn run_pty_provider(
    endpoint: u32,
    control_endpoint: u32,
    ptys: std::sync::Arc<std::sync::Mutex<posix_service::pty::PtyManager>>,
    service: std::sync::Arc<std::sync::Mutex<posix_service::PosixService<u32>>>,
    service_process_id: u64,
) -> ! {
    use mnu_abi::provider;
    use mochi_user_platform as platform;

    let mut request = vec![0u8; provider::REQUEST_HEADER_LEN + provider::MAX_DATA_LEN];
    let mut response = vec![0u8; provider::RESPONSE_HEADER_LEN + provider::MAX_DATA_LEN];
    loop {
        let mut attachments = platform::ipc::IpcObjectHandles::default();
        let message = match platform::ipc::wait_object_handles(
            u64::from(endpoint),
            &mut request,
            &mut attachments,
        ) {
            Ok(message) => message,
            Err(_) => {
                platform::thread::yield_now();
                continue;
            }
        };
        let sender = message >> 32;
        let length = (message & 0xffff_ffff) as usize;
        let request_length = length.min(request.len());
        let count = (attachments.count as usize).min(attachments.handles.len());
        if request[..request_length].starts_with(&mochios_filesystem_protocol::device_metadata::MAGIC) {
            posix_service::pty_metadata_ipc::serve(
                &ptys, sender, &request[..request_length], attachments,
            );
            continue;
        }
        if request[..request_length].starts_with(&mochios_filesystem_protocol::device_observation::MAGIC) {
            posix_service::pty_observation::serve(
                &ptys, sender, &request[..request_length], attachments,
            );
            continue;
        }
        if request[..request_length].starts_with(&mochios_filesystem_protocol::device_open::MAGIC) {
            posix_service::pty_open::serve(
                &ptys, endpoint, sender, &request[..request_length], attachments,
            );
            continue;
        }
        if request[..request_length].starts_with(&mochios_posix_protocol::pty_factory::MAGIC) {
            posix_service::pty_factory::serve(
                &ptys, endpoint, sender, &request[..request_length], attachments,
            );
            continue;
        }
        if request[..request_length].starts_with(&posix_service::pty_grant_ipc::MAGIC) {
            posix_service::pty_grant_ipc::serve(
                &ptys, sender, &request[..request_length], attachments,
            );
            continue;
        }
        if request[..request_length] == PTY_MASTER_IDENTIFY_MAGIC {
            let status = ptys
                .lock()
                .map_err(|_| 5)
                .and_then(|manager| {
                    posix_service::terminal_identity::lookup_master(
                        &manager,
                        &attachments,
                        |handle| {
                            platform::handle::identify_provider_object(handle)
                                .map_err(|error| error.raw())
                        },
                    )
                })
                .and_then(|id| i64::try_from(id).map_err(|_| 75))
                .unwrap_or_else(|errno| -i64::from(errno));
            for attachment in attachments.handles.iter().take(count) {
                let _ = platform::handle::close(attachment.handle);
            }
            let _ = platform::ipc::reply(sender, &status.to_le_bytes());
            continue;
        }
        if request[..request_length] == PTY_IDENTIFY_MAGIC {
            let status = ptys
                .lock()
                .map_err(|_| 5)
                .and_then(|manager| {
                    posix_service::terminal_identity::lookup(&manager, &attachments, |handle| {
                        platform::handle::identify_provider_object(handle)
                            .map_err(|error| error.raw())
                    })
                })
                .and_then(|terminal_id| i64::try_from(terminal_id).map_err(|_| 75))
                .unwrap_or_else(|errno| -(i64::from(errno)));
            for attachment in attachments.handles.iter().take(count) {
                let _ = platform::handle::close(attachment.handle);
            }
            let _ = platform::ipc::reply(sender, &status.to_le_bytes());
            continue;
        }
        for attachment in attachments.handles.iter().take(count) {
            let _ = platform::handle::close(attachment.handle);
        }
        if request[..request_length].starts_with(&PTY_SYNC_MAGIC) {
            let identity = platform::ipc::endpoint_execution_identity(sender).ok();
            let status = handle_pty_sync_request(
                &ptys,
                &request[..request_length],
                identity,
                service_process_id,
                attachments.count,
            );
            let _ = platform::ipc::reply(sender, &status.to_le_bytes());
            continue;
        }
        let decoded_provider = provider::RequestHeader::decode(&request[..request_length]).ok();
        if attachments.delivery_flags != mnu_abi::IPC_DELIVERY_NATIVE_OBJECT {
            if let Some((header, _)) = decoded_provider {
                if let Ok(length) = (provider::ResponseHeader {
                    opcode: header.opcode,
                    object_id: header.object_id,
                    status: -13,
                    value: 0,
                    data_length: 0,
                })
                .encode(&[], &mut response)
                {
                    let _ = platform::ipc::reply(sender, &response[..length]);
                }
            }
            continue;
        }
        let access = decoded_provider.as_ref().and_then(|(header, _)| {
            ptys.lock().ok()?.job_control_access(*header)
        });
        let mut policy = if access.is_some() {
            service.lock().ok()
        } else {
            None
        };
        if let Some((terminal_id, reading, stop_write)) = access {
            let status = platform::ipc::endpoint_execution_identity(sender)
                .map_err(|_| -13)
                .and_then(|identity| {
                    policy.as_mut().ok_or(-5)?.authorize_terminal_io(
                        identity, terminal_id, reading, stop_write,
                    )
                });
            if let Err(status) = status {
                // The mutation and signal enqueue are serialized with all
                // session/group/mask changes. Wake the owner after unlocking;
                // never synchronously call it while it may identify a PTY.
                drop(policy);
                let _ = platform::ipc::send(u64::from(control_endpoint), &PTY_WAKE_MAGIC);
                if let Some((header, _)) = decoded_provider {
                    if let Ok(length) = (provider::ResponseHeader {
                        opcode: header.opcode,
                        object_id: header.object_id,
                        status: i64::from(status),
                        value: 0,
                        data_length: 0,
                    }).encode(&[], &mut response) {
                        let _ = platform::ipc::reply(sender, &response[..length]);
                    }
                }
                continue;
            }
        }
        let (response_len, signal_states, terminal_signals) = if let Ok(mut manager) = ptys.lock() {
            let object_ids = provider::RequestHeader::decode(&request[..request_length])
                .ok()
                .and_then(|(header, _)| manager.signal_object_ids(header.object_id).ok());
            let response_len = posix_service::pty::handle_provider_request(
                &mut manager,
                &request[..request_length],
                &mut response,
            );
            let signal_states = object_ids.map(|ids| {
                ids.into_iter()
                    .map(|object_id| (object_id, manager.signals(object_id).ok()))
                    .collect::<Vec<_>>()
            });
            let mut terminal_signals = Vec::new();
            while let Some(signal) = manager.take_terminal_signal() {
                terminal_signals.push(signal);
            }
            (response_len, signal_states, terminal_signals)
        } else {
            (None, None, Vec::new())
        };
        drop(policy);
        for signal in terminal_signals {
            let _ = notify_terminal_signal(&service, control_endpoint, signal);
        }
        if let Some(signal_states) = signal_states {
            for (object_id, signals) in signal_states {
                if let Some(signals) = signals {
                    let _ = platform::handle::signal_provider_object(
                        object_id,
                        signals,
                        posix_service::pty::READINESS_SIGNALS & !signals,
                    );
                }
            }
        }
        if let Some(response_len) = response_len {
            let _ = platform::ipc::reply(sender, &response[..response_len]);
        }
    }
}

#[cfg(target_os = "mochios")]
fn notify_terminal_signal(
    state: &std::sync::Mutex<posix_service::PosixService<u32>>,
    control_endpoint: u32,
    event: posix_service::pty::TerminalSignal,
) -> Result<(), i32> {
    use mochi_user_platform as platform;

    {
        // Events originate in the provider-owned PTY manager, never in an
        // external request's self-reported terminal ID or process identity.
        let mut service = state.lock().map_err(|_| -5)?;
        if event.signal == mochios_posix_protocol::SIGNAL_HUP {
            service.hangup_terminal(event.terminal_id)?;
        } else {
            service.signal_terminal_foreground_group(event.terminal_id, event.signal)?;
        }
    }
    platform::ipc::send(u64::from(control_endpoint), &PTY_WAKE_MAGIC)
        .map(|_| ())
        .map_err(|error| mochios_posix_protocol::status::normalize_failure(error.raw()))
}

#[cfg(target_os = "mochios")]
fn identify_pty_terminal(endpoint: u32, terminal: u32) -> Result<u64, i32> {
    identify_pty_object(endpoint, terminal, false)
}

#[cfg(target_os = "mochios")]
fn identify_pty_object(endpoint: u32, terminal: u32, master: bool) -> Result<u64, i32> {
    use mochi_user_platform as platform;

    let mut attachments = platform::ipc::IpcObjectHandles::default();
    attachments.count = 1;
    attachments.handles[0] = platform::ipc::IpcObjectHandle {
        handle: terminal,
        reserved: 0,
        rights: platform::handle::HANDLE_RIGHT_TRANSFER
            | if master {
                platform::handle::HANDLE_RIGHT_CONTROL
            } else {
                0
            },
    };
    let mut response = [0u8; 8];
    let message = platform::ipc::call_object_handles(
        endpoint,
        if master {
            &PTY_MASTER_IDENTIFY_MAGIC
        } else {
            &PTY_IDENTIFY_MAGIC
        },
        &mut response,
        &mut attachments,
    )
    .map_err(|error| mochios_posix_protocol::status::normalize_failure(error.raw()))?;
    let returned_count = (attachments.count as usize).min(attachments.handles.len());
    for attachment in attachments.handles.iter().take(returned_count) {
        if attachment.handle != 0 {
            let _ = platform::handle::close(attachment.handle);
        }
    }
    if attachments.count != 0 || message & 0xffff_ffff != response.len() as u64 {
        return Err(-5);
    }
    let value = i64::from_le_bytes(response);
    if value == 0 {
        return Err(mochios_posix_protocol::STATUS_EIO);
    }
    if value < 0 {
        return Err(mochios_posix_protocol::status::normalize_failure(value));
    }
    u64::try_from(value).map_err(|_| -5)
}

#[cfg(target_os = "mochios")]
fn handle_pty_sync_request(
    ptys: &std::sync::Mutex<posix_service::pty::PtyManager>,
    request: &[u8],
    sender: Option<mnu_abi::ExecutionIdentity>,
    service_process_id: u64,
    attached_count: u32,
) -> i64 {
    use mochi_user_platform as platform;

    let pair = match posix_service::pty::authorize_sync_request(
        request,
        sender,
        service_process_id,
        attached_count,
    ) {
        Ok(pair) => pair,
        Err(error) => return -(i64::from(error)),
    };
    let master = pair.master_object_id;
    let slave = pair.slave_object_id;
    let manager = match ptys.lock() {
        Ok(manager) => manager,
        Err(_) => return -5,
    };
    if manager.object_ids(master) != Ok([master, slave]) {
        return -9;
    }
    let live_objects = match manager.signal_object_ids(master) {
        Ok(objects) => objects,
        Err(error) => return -(i64::from(error)),
    };
    for object_id in live_objects {
        let signals = match manager.signals(object_id) {
            Ok(signals) => signals,
            Err(errno) => return -(i64::from(errno)),
        };
        if let Err(error) = platform::handle::signal_provider_object(
            object_id,
            signals,
            posix_service::pty::READINESS_SIGNALS & !signals,
        ) {
            return error.raw();
        }
    }
    0
}

#[cfg(target_os = "mochios")]
fn sync_pty_provider(endpoint: u32, pair: posix_service::pty::PtyPair) -> Result<(), i32> {
    use mochi_user_platform as platform;

    let mut request = [0u8; 20];
    request[..4].copy_from_slice(&PTY_SYNC_MAGIC);
    request[4..12].copy_from_slice(&pair.master_object_id.to_le_bytes());
    request[12..20].copy_from_slice(&pair.slave_object_id.to_le_bytes());
    let mut response = [0u8; 8];
    let message = platform::ipc::call(u64::from(endpoint), &request, &mut response)
        .map_err(|error| mochios_posix_protocol::status::normalize_failure(error.raw()))?;
    if message & 0xffff_ffff != response.len() as u64 {
        return Err(-5);
    }
    let status = i64::from_le_bytes(response);
    if status == 0 {
        Ok(())
    } else if status < 0 {
        Err(mochios_posix_protocol::status::normalize_failure(status))
    } else {
        Err(mochios_posix_protocol::STATUS_EIO)
    }
}

#[cfg(target_os = "mochios")]
fn open_pty_response(
    ptys: &std::sync::Mutex<posix_service::pty::PtyManager>,
    endpoint: u32,
    request_id: u64,
    publish: impl FnOnce(posix_service::pty::PtyPair) -> Result<(), i32>,
) -> posix_service::ObjectResponse<u32> {
    use mochi_user_platform as platform;

    let pair = match ptys.lock().unwrap().open() {
        Ok(pair) => pair,
        Err(status) => {
            return posix_service::ObjectResponse {
                response: status_response(request_id, -status),
                handles: Vec::new(),
            };
        }
    };
    let rights = platform::handle::HANDLE_RIGHT_READ
        | platform::handle::HANDLE_RIGHT_WRITE
        | platform::handle::HANDLE_RIGHT_WAIT
        | platform::handle::HANDLE_RIGHT_CONTROL
        | platform::handle::HANDLE_RIGHT_DUPLICATE
        | platform::handle::HANDLE_RIGHT_TRANSFER;
    let master =
        match platform::handle::create_provider_object(endpoint, pair.master_object_id, rights) {
            Ok(handle) => handle,
            Err(error) => {
                ptys.lock().unwrap().discard(pair);
                return posix_service::ObjectResponse {
                    response: status_response(
                        request_id,
                        mochios_posix_protocol::status::normalize_failure(error.raw()),
                    ),
                    handles: Vec::new(),
                };
            }
        };
    let slave =
        match platform::handle::create_provider_object(endpoint, pair.slave_object_id, rights) {
            Ok(handle) => handle,
            Err(error) => {
                let _ = platform::handle::close(master);
                ptys.lock().unwrap().discard(pair);
                return posix_service::ObjectResponse {
                    response: status_response(
                        request_id,
                        mochios_posix_protocol::status::normalize_failure(error.raw()),
                    ),
                    handles: Vec::new(),
                };
            }
        };
    if let Err(status) = sync_pty_provider(endpoint, pair) {
        let _ = platform::handle::close(master);
        let _ = platform::handle::close(slave);
        ptys.lock().unwrap().discard(pair);
        return posix_service::ObjectResponse {
            response: status_response(request_id, status),
            handles: Vec::new(),
        };
    }
    if let Err(status) = publish(pair) {
        let _ = platform::handle::close(master);
        let _ = platform::handle::close(slave);
        ptys.lock().unwrap().discard(pair);
        return posix_service::ObjectResponse {
            response: status_response(request_id, status),
            handles: Vec::new(),
        };
    }
    posix_service::ObjectResponse {
        response: success_response(request_id),
        handles: vec![
            posix_service::OpenedObject {
                handle: master,
                rights,
            },
            posix_service::OpenedObject {
                handle: slave,
                rights,
            },
        ],
    }
}

#[cfg(target_os = "mochios")]
#[derive(Clone, Copy)]
struct RegisteredSignalThread {
    process_id: u64,
    handle: u32,
}

#[cfg(target_os = "mochios")]
fn signal_thread_terminated(
    service: &mut posix_service::PosixService<u32>,
    thread_id: u64,
    thread: RegisteredSignalThread,
) -> bool {
    use mochi_user_platform as platform;

    // Retain native NotFound until retire_signal_thread authenticates the
    // reclamation proof. A POSIX ESRCH is not equivalent evidence.
    let status = platform::thread::handle_status(thread.handle)
        .map_err(|error| i32::try_from(error.raw()).unwrap_or(-5));
    match service.retire_signal_thread(
        mnu_abi::ExecutionIdentity {
            process_id: thread.process_id,
            thread_id,
        },
        status,
    ) {
        Ok(terminated) => terminated,
        Err(error) => {
            platform::logln!("posix.service: thread lifecycle observation failed errno={error}");
            false
        }
    }
}

#[cfg(target_os = "mochios")]
fn reap_signal_threads(
    service: &mut posix_service::PosixService<u32>,
    threads: &mut std::collections::BTreeMap<u64, RegisteredSignalThread>,
) {
    threads.retain(|&thread_id, thread| {
        if signal_thread_terminated(service, thread_id, *thread) {
            !close_retired_signal_thread(thread_id, *thread)
        } else {
            true
        }
    });
}

#[cfg(target_os = "mochios")]
fn close_retired_signal_thread(thread_id: u64, thread: RegisteredSignalThread) -> bool {
    use mochi_user_platform as platform;

    if let Err(error) = platform::handle::close(thread.handle) {
        // A lifecycle observation does not discard our native reference.
        // Keep ownership on every close failure; POSIX EBADF (of either sign)
        // is not proof that this particular reference was released.
        platform::logln!(
            "posix.service: retired thread handle close failed errno={}",
            error.raw()
        );
        return false;
    }
    let _ = platform::logger::write_status_fmt(format_args!(
        "posix.service: reclaimed signal thread pid={} tid={}\n",
        thread.process_id, thread_id
    ));
    true
}

#[cfg(target_os = "mochios")]
fn deliver_signal_notifications(
    service: &mut posix_service::PosixService<u32>,
    threads: &mut std::collections::BTreeMap<u64, RegisteredSignalThread>,
) {
    use mochi_user_platform as platform;

    let targets: Vec<_> = service.thread_signal_notification_threads().collect();
    for (process_id, thread_id) in targets {
        let Some(thread) = threads.get(&thread_id).copied() else {
            continue;
        };
        if thread.process_id != process_id {
            continue;
        }
        if platform::thread::interrupt(thread.handle, 0).is_ok() {
            service.acknowledge_thread_signal_notification(process_id, thread_id);
        } else if signal_thread_terminated(service, thread_id, thread)
            && close_retired_signal_thread(thread_id, thread)
        {
            threads.remove(&thread_id);
        }
    }

    let processes: Vec<u64> = service.signal_notification_processes().collect();
    for process_id in processes {
        let mut delivered = false;
        let mut stale = Vec::new();
        for (&thread_id, thread) in threads.iter() {
            if thread.process_id != process_id {
                continue;
            }
            match platform::thread::interrupt(thread.handle, 0) {
                Ok(()) => delivered = true,
                Err(_) if signal_thread_terminated(service, thread_id, *thread) => {
                    stale.push(thread_id)
                }
                Err(_) => {}
            }
        }
        for thread_id in stale {
            if let Some(thread) = threads.get(&thread_id).copied() {
                if close_retired_signal_thread(thread_id, thread) {
                    threads.remove(&thread_id);
                }
            }
        }
        if delivered {
            service.acknowledge_signal_notification(process_id);
        }
    }
}

#[cfg(target_os = "mochios")]
fn deliver_process_resume_notifications(
    service: &mut posix_service::PosixService<u32>,
    processes: &mut RuntimeProcesses,
) {
    let pending: Vec<u64> = service.process_resume_notification_processes().collect();
    for process_id in pending {
        let _ = service.apply_process_resume(process_id, processes);
    }
}

#[cfg(target_os = "mochios")]
#[derive(Clone, Copy)]
struct PendingSignalWait {
    sender: u64,
    peer: posix_service::PeerIdentity,
    identity: mnu_abi::ExecutionIdentity,
    request_id: u64,
    mask: u64,
    epoch: u64,
    deadline: Option<u64>,
    image: posix_service::RequestImage,
}

#[cfg(target_os = "mochios")]
fn validate_pending_request_image(
    sender: u64,
    peer: posix_service::PeerIdentity,
    image: posix_service::RequestImage,
    service: &mut posix_service::PosixService<u32>,
    processes: &mut RuntimeProcesses,
) -> Result<(), i32> {
    // Endpoint generations also reject a request whose original thread exited
    // without replacing its image. Never resolve a self-reported PID/TID.
    let identity = mochi_user_platform::ipc::endpoint_execution_identity(sender)
        .map_err(|error| process_control::lifecycle_failure(error.raw()))?;
    if identity.process_id != peer.process_id {
        return Err(mochios_posix_protocol::STATUS_EPERM);
    }
    service.validate_request_image(peer, image, processes)
}

#[cfg(target_os = "mochios")]
fn reply_signal_dequeue(
    sender: u64,
    request_id: u64,
    delivery: mochios_posix_protocol::SignalDelivery,
) -> bool {
    use mochios_posix_protocol as protocol;
    let mut payload = [0; protocol::SIGNAL_DELIVERY_LEN];
    if protocol::encode_signal_delivery(delivery, &mut payload).is_err() { return false }
    let header = protocol::Header {
        opcode: protocol::OP_STATUS, request_id, payload_len: payload.len() as u32,
        ..Default::default()
    };
    let mut bytes = [0; protocol::HEADER_LEN + protocol::SIGNAL_DELIVERY_LEN];
    match protocol::encode(header, &payload, &mut bytes) {
        Ok(length) => mochi_user_platform::ipc::reply(sender, &bytes[..length]).is_ok(),
        Err(_) => false,
    }
}

#[cfg(target_os = "mochios")]
fn reply_timer_created(sender: u64, request_id: u64, id: u64) -> bool {
    use mochios_posix_protocol as protocol;
    let payload = id.to_le_bytes();
    let header = protocol::Header {
        opcode: protocol::OP_STATUS,
        request_id,
        payload_len: payload.len() as u32,
        ..Default::default()
    };
    let mut bytes = [0; protocol::HEADER_LEN + 8];
    match protocol::encode(header, &payload, &mut bytes) {
        Ok(length) => mochi_user_platform::ipc::reply(sender, &bytes[..length]).is_ok(),
        Err(_) => false,
    }
}

#[cfg(target_os = "mochios")]
fn reply_signal_wait(
    sender: u64,
    request_id: u64,
    result: Result<mochios_posix_protocol::signal_wait::Accepted, i32>,
) -> bool {
    use mochi_user_platform as platform;
    use mochios_posix_protocol as protocol;

    let was_success = result.is_ok();
    let response = signal_wait_response(request_id, result);
    let publishes_signal = !was_success || response.header.status == 0;
    let mut bytes = vec![0; protocol::HEADER_LEN + protocol::signal_wait::MAX_LEN];
    match protocol::encode(response.header, &response.payload, &mut bytes) {
        Ok(length) => platform::ipc::reply(sender, &bytes[..length]).is_ok() && publishes_signal,
        Err(_) => false,
    }
}

#[cfg(target_os = "mochios")]
fn complete_pending_signal_waits(
    pending: &mut Vec<PendingSignalWait>,
    service: &mut posix_service::PosixService<u32>,
    processes: &mut RuntimeProcesses,
) {
    use mochi_user_platform as platform;
    use mochios_posix_protocol as protocol;

    let mut index = 0;
    while index < pending.len() {
        let wait = pending[index];
        let result = validate_pending_request_image(
            wait.sender, wait.peer, wait.image, service, processes,
        )
        .and_then(|()| {
            if wait.deadline.is_some() {
                platform::time::monotonic_nanoseconds().map_err(|_| protocol::STATUS_EIO)
            } else {
                Ok(0)
            }
        })
        .and_then(|now| {
            service.poll_wait_signal_info_with_timers(
                wait.peer, wait.image, wait.identity, wait.mask, wait.epoch, wait.deadline, now, processes,
                |accepted| reply_signal_wait(wait.sender, wait.request_id, Ok(accepted)),
            )
        });
        match result {
            Ok(posix_service::SignalWaitCompletion::Pending) => {
                index += 1;
                continue;
            }
            Err(error) => {
                reply_signal_wait(wait.sender, wait.request_id, Err(error));
            }
            Ok(_) => {}
        }
        pending.swap_remove(index);
    }
}

#[cfg(target_os = "mochios")]
fn signal_wait_response(
    request_id: u64,
    result: Result<mochios_posix_protocol::signal_wait::Accepted, i32>,
) -> posix_service::Response {
    use mochios_posix_protocol as protocol;
    match result {
        Ok(accepted) => {
            let mut payload = vec![0; protocol::signal_wait::encoded_len(accepted)];
            if protocol::signal_wait::encode(accepted, &mut payload).is_err() {
                return status_response(request_id, protocol::STATUS_EIO);
            }
            posix_service::Response {
                header: protocol::Header {
                    opcode: protocol::OP_STATUS,
                    request_id,
                    payload_len: payload.len() as u32,
                    ..Default::default()
                },
                payload,
            }
        }
        Err(error) => status_response(request_id, error),
    }
}

#[cfg(target_os = "mochios")]
#[derive(Clone, Copy)]
struct PendingWait {
    sender: u64,
    peer: posix_service::PeerIdentity,
    request_id: u64,
    request: mochios_posix_protocol::WaitRequest,
    guard: Option<(mnu_abi::ExecutionIdentity, u64)>,
    detailed: bool,
    with_usage: bool,
    image: posix_service::RequestImage,
}

#[cfg(target_os = "mochios")]
#[derive(Clone, Copy)]
struct PendingLockWait {
    sender: u64,
    peer: posix_service::PeerIdentity,
    image: posix_service::RequestImage,
    identity: mnu_abi::ExecutionIdentity,
    epoch: u64,
    token: posix_service::record_lock_wait::Token,
    request_id: u64,
    file: posix_service::record_lock::FileKey,
}

#[cfg(target_os = "mochios")]
fn reply_record_lock_wait(sender: u64, request_id: u64, result: Result<(), i32>) -> bool {
    use mochios_posix_protocol as protocol;
    let mut body = [0; protocol::record_lock::REPLY_LEN];
    let payload = if result.is_ok() {
        if protocol::record_lock::encode_reply(protocol::record_lock::Reply::Done, &mut body)
            .is_err()
        {
            return false;
        }
        &body[..]
    } else {
        &[]
    };
    let header = protocol::Header {
        opcode: protocol::OP_STATUS,
        request_id,
        status: result.err().unwrap_or(0),
        payload_len: payload.len() as u32,
        ..Default::default()
    };
    let mut bytes = [0; protocol::HEADER_LEN + protocol::record_lock::REPLY_LEN];
    match protocol::encode(header, payload, &mut bytes) {
        Ok(length) => mochi_user_platform::ipc::reply(sender, &bytes[..length]).is_ok(),
        Err(_) => false,
    }
}

#[cfg(target_os = "mochios")]
fn complete_pending_lock_waits(
    pending: &mut Vec<PendingLockWait>,
    service: &mut posix_service::PosixService<u32>,
    processes: &mut RuntimeProcesses,
) {
    use posix_service::record_lock_wait::Completion;
    let mut index = 0;
    while index < pending.len() {
        let job = pending[index];
        let validation =
            validate_pending_request_image(job.sender, job.peer, job.image, service, processes)
                .and_then(|()| {
                    service.validate_wait_delivery_epoch(job.peer, job.identity, job.epoch)
                })
                .and_then(|()| {
                    service
                        .refresh_record_lock_execs(processes, Some(job.file))
                        .map(|_| ())
                });
        let result = match validation {
            Ok(()) => service.retry_record_lock_wait_with_reply(job.peer, job.token, || {
                reply_record_lock_wait(job.sender, job.request_id, Ok(()))
            }),
            Err(error) => {
                let _ = service.cancel_record_lock_wait(job.peer, job.token);
                Err(error)
            }
        };
        if matches!(result, Ok(Completion::Pending(_))) {
            index += 1;
            continue;
        }
        if let Err(error) = result {
            reply_record_lock_wait(job.sender, job.request_id, Err(error));
        }
        pending.swap_remove(index);
    }
}

#[cfg(target_os = "mochios")]
fn reply_wait_info(
    sender: u64,
    request_id: u64,
    result: Result<mochios_posix_protocol::WaitInfo, i32>,
    detailed: bool,
) -> bool {
    use mochi_user_platform as platform;
    use mochios_posix_protocol as protocol;

    let was_success = result.is_ok();
    let response = wait_info_response(request_id, result, detailed);
    // An encoding fallback may produce an error response, not a successful
    // publication of the selected event. Never consume on that fallback.
    let publishes_event = !was_success || response.header.status == 0;
    let mut bytes = [0; protocol::HEADER_LEN + protocol::WAIT_INFO_LEN];
    match protocol::encode(response.header, &response.payload, &mut bytes) {
        Ok(length) => platform::ipc::reply(sender, &bytes[..length]).is_ok() && publishes_event,
        Err(_) => false,
    }
}

#[cfg(target_os = "mochios")]
fn complete_pending_waits(
    pending: &mut Vec<PendingWait>,
    service: &mut posix_service::PosixService<u32>,
    filesystem: &mut RuntimeFilesystem,
    processes: &mut RuntimeProcesses,
) {
    use mochi_user_platform as platform;
    use mochios_posix_protocol as protocol;

    let mut index = 0;
    while index < pending.len() {
        let wait = pending[index];
        let validated = validate_pending_request_image(
            wait.sender, wait.peer, wait.image, service, processes,
        )
        .and_then(|()| match wait.guard {
            Some((identity, epoch)) => {
                service.validate_wait_delivery_epoch(wait.peer, identity, epoch)
            }
            None => Ok(()),
        });
        let result = validated.and_then(|()| {
            if wait.with_usage {
                service.wait_child_usage_with_reply(
                    wait.peer, wait.request, filesystem, processes,
                    |info, usage| reply_wait_usage(wait.sender, wait.request_id, info, usage),
                )
            } else {
                service.wait_child_info_with_reply(
                    wait.peer, wait.request, filesystem, processes,
                    |info| reply_wait_info(wait.sender, wait.request_id, Ok(info), wait.detailed),
                )
            }
        });
        if result == Err(protocol::STATUS_EAGAIN) {
            index += 1;
            continue;
        }
        if let Err(error) = result {
            reply_wait_info(wait.sender, wait.request_id, Err(error), wait.detailed);
        }
        pending.swap_remove(index);
    }
}

#[cfg(target_os = "mochios")]
fn wait_for_request_or_child(
    endpoint: u32,
    lifecycle_handles: Vec<u32>,
    deadline: u64,
    clock_failed: bool,
) -> Result<bool, i64> {
    use mochi_user_platform::{process, syscall};

    let mut items = Vec::with_capacity(1 + lifecycle_handles.len());
    items.push(syscall::HandleWaitItem {
        handle: endpoint,
        interests: syscall::HANDLE_SIGNAL_READABLE,
        ..syscall::HandleWaitItem::default()
    });
    for handle in lifecycle_handles {
        items.push(syscall::HandleWaitItem {
            handle,
            interests: syscall::HANDLE_SIGNAL_TERMINATED,
            ..syscall::HandleWaitItem::default()
        });
    }
    // ClockRead failure must not block endpoint processing, invent a new
    // expiration, or discard an outstanding timer. Native polling checks
    // readiness without needing an absolute user-space clock observation.
    let deadline = if clock_failed {
        syscall::HANDLE_WAIT_POLL
    } else {
        deadline
    };
    match process::wait_many(&mut items, deadline) {
        Ok(index) => Ok(index == 0),
        Err(error) if error.native_error() == Some(mnu_abi::status::Error::NotReady) => {
            if clock_failed {
                // Relative native sleep needs no ClockRead. Only back off
                // while idle, after the caller has released POSIX state.
                if mochi_user_platform::thread::sleep_milliseconds(1).is_err() {
                    mochi_user_platform::thread::yield_now();
                }
            }
            Ok(false)
        }
        Err(error) => Err(error.raw()),
    }
}

#[cfg(target_os = "mochios")]
fn initialize_sender_process(
    service: &mut posix_service::PosixService<u32>,
    peer: posix_service::PeerIdentity,
    process: posix_service::AttachedObject<u32>,
    payload: &[u8],
) -> Result<(), i32> {
    use mochi_user_platform as platform;
    let required = platform::handle::HANDLE_RIGHT_WAIT | platform::handle::HANDLE_RIGHT_SIGNAL;
    if process.rights != required {
        return Err(posix_service::STATUS_EINVAL);
    }
    let status = platform::process::handle_status(process.handle)
        .map_err(|error| mochios_posix_protocol::status::normalize_failure(error.raw()))?;
    let mut groups = [0; mochios_posix_protocol::MAX_SUPPLEMENTARY_GROUPS];
    let (uid, gid, count) = mochios_posix_protocol::decode_spawn_credentials(payload, &mut groups)
        .map_err(|_| posix_service::STATUS_EINVAL)?;
    service.initialize_process(
        peer,
        posix_service::AuthenticatedProcess {
            handle: process.handle,
            process_id: status.process_id,
        },
        uid,
        gid,
        &groups[..count],
    )
}

#[cfg(target_os = "mochios")]
fn presentation_images(
    service: &posix_service::PosixService<u32>,
    peer: posix_service::PeerIdentity,
    process: posix_service::AttachedObject<u32>,
) -> Result<Vec<u8>, i32> {
    use mochi_user_platform as platform;
    if process.rights != platform::handle::HANDLE_RIGHT_WAIT
        || service.session(peer.process_id).map(|s| s.effective_uid) != Some(0)
    { return Err(mochios_posix_protocol::STATUS_EPERM); }
    let mut image = platform::process::image_info(Some(process.handle)).map_err(|e| e.raw() as i32)?;
    let uid = service.session(image.process_id).ok_or(mochios_posix_protocol::STATUS_ESRCH)?.effective_uid;
    let mut chain = Vec::new();
    for _ in 0..mochios_posix_protocol::MAX_PRESENTATION_IMAGES {
        if image.digest_kind != mnu_abi::PROCESS_IMAGE_DIGEST_SHA256 { break; }
        chain.extend_from_slice(&image.digest);
        let Some(parent) = service.parent_id(image.process_id) else { break };
        if parent == 0 || service.session(parent).map(|s| s.effective_uid) != Some(uid) { break; }
        let Some(handle) = service.process_handle(parent) else { break };
        let Ok(next) = platform::process::image_info(Some(handle)) else { break };
        if next.process_id != parent { break; }
        image = next;
    }
    Ok(chain)
}

#[cfg(target_os = "mochios")]
fn inspect_sender_process(
    service: &posix_service::PosixService<u32>,
    peer: posix_service::PeerIdentity,
    process: posix_service::AttachedObject<u32>,
) -> Result<Vec<u8>, i32> {
    use mochi_user_platform as platform;
    if process.rights != platform::handle::HANDLE_RIGHT_WAIT {
        return Err(posix_service::STATUS_EINVAL);
    }
    let status =
        platform::process::handle_status(process.handle).map_err(|error| error.raw() as i32)?;
    service.inspect_process_session(
        peer,
        posix_service::AuthenticatedProcess {
            handle: process.handle,
            process_id: status.process_id,
        },
    )
}

#[cfg(target_os = "mochios")]
fn adopt_sender_child(
    service: &mut posix_service::PosixService<u32>,
    peer: posix_service::PeerIdentity,
    process: posix_service::AttachedObject<u32>,
    opcode: u16,
    payload: &[u8],
    filesystem: &mut RuntimeFilesystem,
) -> Result<(), i32> {
    use mochi_user_platform as platform;

    let required_rights =
        platform::handle::HANDLE_RIGHT_WAIT | platform::handle::HANDLE_RIGHT_SIGNAL;
    if process.rights != required_rights {
        return Err(posix_service::STATUS_EINVAL);
    }
    let status =
        platform::process::handle_status(process.handle).map_err(|error| error.raw() as i32)?;
    let child = posix_service::validate_fork_child(process, status)?;
    match opcode {
        mochios_posix_protocol::OP_FORK_COMMIT => {
            let token = mochios_posix_protocol::fork::decode_token(payload)
                .map_err(|_| posix_service::STATUS_EINVAL)?;
            service.commit_fork(peer, token, child)
        }
        mochios_posix_protocol::OP_SPAWN_COMMIT => {
            let (token, defaults) = mochios_posix_protocol::fork::decode_spawn(payload)
                .map_err(|_| posix_service::STATUS_EINVAL)?;
            service.commit_spawn(peer, token, child, defaults)
        }
        mochios_posix_protocol::OP_PROCESS_SPAWNED => {
            let mut groups = [0; mochios_posix_protocol::MAX_SUPPLEMENTARY_GROUPS];
            let (uid, gid, count) =
                mochios_posix_protocol::decode_spawn_credentials(payload, &mut groups)
                    .map_err(|_| posix_service::STATUS_EINVAL)?;
            service.adopt_spawned_child(peer, child, uid, gid, &groups[..count], filesystem)
        }
        _ => Err(posix_service::STATUS_EINVAL),
    }
}

#[cfg(target_os = "mochios")]
fn adopt_launched_child(
    service: &mut posix_service::PosixService<u32>,
    peer: posix_service::PeerIdentity,
    requester: posix_service::AttachedObject<u32>,
    child: posix_service::AttachedObject<u32>,
    filesystem: &mut RuntimeFilesystem,
) -> Result<(), i32> {
    use mochi_user_platform as platform;
    if requester.rights != platform::handle::HANDLE_RIGHT_WAIT
        || child.rights
            != platform::handle::HANDLE_RIGHT_WAIT | platform::handle::HANDLE_RIGHT_SIGNAL
    {
        return Err(posix_service::STATUS_EINVAL);
    }
    let parent_status =
        platform::process::handle_status(requester.handle).map_err(|error| error.raw() as i32)?;
    let child_status =
        platform::process::handle_status(child.handle).map_err(|error| error.raw() as i32)?;
    if parent_status.state == platform::process::PROCESS_STATE_EXITED
        || child_status.state == platform::process::PROCESS_STATE_EXITED
    {
        return Err(mochios_posix_protocol::STATUS_ESRCH);
    }
    service.adopt_launched_child(
        peer,
        posix_service::AuthenticatedProcess {
            handle: requester.handle,
            process_id: parent_status.process_id,
        },
        posix_service::AuthenticatedProcess {
            handle: child.handle,
            process_id: child_status.process_id,
        },
        filesystem,
    )
}

#[cfg(target_os = "mochios")]
fn invalid_response(request_id: u64) -> posix_service::Response {
    status_response(request_id, posix_service::STATUS_EINVAL)
}

#[cfg(target_os = "mochios")]
fn status_response(request_id: u64, status: i32) -> posix_service::Response {
    posix_service::Response {
        header: mochios_posix_protocol::Header {
            opcode: mochios_posix_protocol::OP_STATUS,
            request_id,
            status,
            ..mochios_posix_protocol::Header::default()
        },
        payload: Vec::new(),
    }
}

#[cfg(target_os = "mochios")]
fn success_response(request_id: u64) -> posix_service::Response {
    posix_service::Response {
        header: mochios_posix_protocol::Header {
            opcode: mochios_posix_protocol::OP_STATUS,
            request_id,
            status: mochios_posix_protocol::STATUS_OK,
            ..mochios_posix_protocol::Header::default()
        },
        payload: Vec::new(),
    }
}

#[cfg(target_os = "mochios")]
fn wait_info_response(
    request_id: u64,
    result: Result<mochios_posix_protocol::WaitInfo, i32>,
    detailed: bool,
) -> posix_service::Response {
    use mochios_posix_protocol as protocol;
    if !detailed {
        return wait_response(request_id, result.map(|info| info.result));
    }
    match result {
        Ok(info) => {
            let mut payload = vec![0; protocol::WAIT_INFO_LEN];
            if protocol::encode_wait_info(info, &mut payload).is_err() {
                return invalid_response(request_id);
            }
            posix_service::Response {
                header: protocol::Header {
                    opcode: protocol::OP_STATUS,
                    request_id,
                    payload_len: payload.len() as u32,
                    ..Default::default()
                },
                payload,
            }
        }
        Err(status) => status_response(request_id, status),
    }
}

#[cfg(target_os = "mochios")]
fn reply_wait_usage(
    sender: u64,
    request_id: u64,
    info: mochios_posix_protocol::WaitInfo,
    usage: posix_service::WaitedChildUsage,
) -> bool {
    use mochios_posix_protocol as protocol;
    let observation = protocol::wait_usage::Observation {
        info,
        usage: protocol::wait_usage::Usage {
            cpu: protocol::WaitedChildCpuUsage {
                user_ticks: usage.cpu.user_ticks,
                kernel_ticks: usage.cpu.kernel_ticks,
                ticks_per_second: usage.cpu.ticks_per_second,
            },
            peak_resident_bytes: usage.peak_resident_bytes,
        },
    };
    let mut payload = [0; protocol::wait_usage::LEN];
    if protocol::wait_usage::encode(observation, &mut payload).is_err() {
        reply_wait_info(sender, request_id, Err(protocol::STATUS_EIO), false);
        return false;
    }
    let header = protocol::Header {
        opcode: protocol::OP_STATUS,
        request_id,
        payload_len: payload.len() as u32,
        ..Default::default()
    };
    let mut bytes = [0; protocol::HEADER_LEN + protocol::wait_usage::LEN];
    match protocol::encode(header, &payload, &mut bytes) {
        Ok(length) => mochi_user_platform::ipc::reply(sender, &bytes[..length]).is_ok(),
        Err(_) => false,
    }
}

#[cfg(target_os = "mochios")]
fn wait_response(
    request_id: u64,
    result: Result<mochios_posix_protocol::WaitResult, i32>,
) -> posix_service::Response {
    use mochios_posix_protocol as protocol;

    match result {
        Ok(result) => {
            let mut payload = vec![0u8; protocol::WAIT_RESULT_LEN];
            if protocol::encode_wait_result(result, &mut payload).is_err() {
                return invalid_response(request_id);
            }
            posix_service::Response {
                header: protocol::Header {
                    opcode: protocol::OP_STATUS,
                    request_id,
                    payload_len: payload.len() as u32,
                    status: protocol::STATUS_OK,
                    ..protocol::Header::default()
                },
                payload,
            }
        }
        Err(status) => posix_service::Response {
            header: protocol::Header {
                opcode: protocol::OP_STATUS,
                request_id,
                status,
                ..protocol::Header::default()
            },
            payload: Vec::new(),
        },
    }
}

#[cfg(target_os = "mochios")]
struct RuntimeFilesystem {
    namespace_policy: mochios_filesystem_protocol::namespace_policy::NamespacePolicy,
    endpoint: mochi_user_platform::handle::Handle,
    device_endpoint: Option<mochi_user_platform::handle::Handle>,
    fifo_endpoint: Option<mochi_user_platform::handle::Handle>,
}

#[cfg(target_os = "mochios")]
fn query_provider_metadata(
    providers: [Option<u32>; 2],
    source: mnu_abi::IpcObjectHandle,
    rights: u64,
) -> Result<posix_service::OpenedObject<u32>, i32> {
    for endpoint in providers.into_iter().flatten() {
        match posix_service::pty_metadata_ipc::query(endpoint, source, rights) {
            Err(-9) => continue,
            result => return result,
        }
    }
    Err(-9)
}

#[cfg(target_os = "mochios")]
struct RuntimeProcesses {
    signal_threads: std::collections::BTreeMap<u64, RegisteredSignalThread>,
}

#[cfg(target_os = "mochios")]
impl posix_service::process_timer_request::ClockBackend<u32> for RuntimeProcesses {
    fn timer_thread_target(&mut self, process: u32, handle: u32) -> Result<u64, i32> {
        let owner = mochi_user_platform::process::handle_status(process)
            .map_err(|error| process_control::lifecycle_failure(error.raw()))?;
        let target = process_timer_native::thread_target(owner.process_id, handle)?;
        // Timers use the retained registration after the request attachment is
        // closed. Never retain the numeric selector of a borrowed attachment.
        self.timer_thread_clock(process, target)?;
        Ok(target)
    }
    fn timer_thread_clock(
        &mut self,
        process: u32,
        target: u64,
    ) -> Result<posix_service::process_timer_request::Reading, i32> {
        let owner = mochi_user_platform::process::handle_status(process)
            .map_err(|error| process_control::lifecycle_failure(error.raw()))?;
        let thread = self
            .signal_threads
            .get(&target)
            .ok_or(mochios_posix_protocol::STATUS_ESRCH)?;
        if owner.process_id != thread.process_id {
            return Err(mochios_posix_protocol::STATUS_EPERM);
        }
        process_timer_native::read_thread(owner.process_id, target, thread.handle)
    }
    fn timer_clock(
        &mut self, process: u32, clock: posix_service::process_timer::Clock,
    ) -> Result<posix_service::process_timer_request::Reading, i32> {
        process_timer_native::read(process, clock)
    }
}

#[cfg(target_os = "mochios")]
impl posix_service::ProcessBackend<u32> for RuntimeProcesses {
    fn image_status(&mut self, process: u32) -> Result<mnu_abi::ProcessStatus, i32> {
        mochi_user_platform::process::handle_status(process)
            .map_err(|error| process_control::lifecycle_failure(error.raw()))
    }

    fn memory_usage(&mut self, process: u32) -> Result<mnu_abi::ProcessMemoryUsage, i32> {
        mochi_user_platform::syscall::execution::memory_usage(Some(process))
            .map_err(|error| process_control::lifecycle_failure(error.raw()))
    }

    fn execution_usage(&mut self, process: u32) -> Result<mnu_abi::ProcessExecutionUsage, i32> {
        mochi_user_platform::process::execution_usage(Some(process))
            .map_err(|error| process_control::lifecycle_failure(error.raw()))
    }

    fn status(&mut self, process: u32) -> Result<posix_service::ProcessLifecycle, i32> {
        use mochi_user_platform as platform;

        let status = platform::process::handle_status(process)
            .map_err(|error| process_control::lifecycle_failure(error.raw()))?;
        if status.process_id == 0 || status.reserved != 0 {
            return Err(mochios_posix_protocol::STATUS_EIO);
        }
        match status.state {
            platform::syscall::PROCESS_STATE_RUNNING => Ok(posix_service::ProcessLifecycle::Running),
            platform::syscall::PROCESS_STATE_EXITED => Ok(posix_service::ProcessLifecycle::Exited {
                exit_code: status.exit_code,
            }),
            _ => Err(mochios_posix_protocol::STATUS_EIO),
        }
    }

    fn suspend(&mut self, process: u32) -> Result<(), i32> {
        mochi_user_platform::process::suspend_handle(process)
            .map_err(|error| process_control::lifecycle_failure(error.raw()))
    }

    fn resume(&mut self, process: u32) -> Result<(), i32> {
        mochi_user_platform::process::resume_handle(process)
            .map_err(|error| process_control::lifecycle_failure(error.raw()))
    }

    fn terminate(&mut self, process: u32, exit_code: u64) -> Result<(), i32> {
        mochi_user_platform::process::terminate_handle(process, exit_code)
            .map_err(|error| process_control::lifecycle_failure(error.raw()))
    }

    fn release(&mut self, process: u32) {
        let _ = mochi_user_platform::handle::close(process);
    }
}

#[cfg(target_os = "mochios")]
type FilesystemMutationRequest = (
    mochios_filesystem_protocol::Header,
    Vec<u8>,
    mochi_user_platform::ipc::IpcObjectHandles,
);

#[cfg(target_os = "mochios")]
impl RuntimeFilesystem {
    fn metadata_call(
        &mut self,
        file: posix_service::AttachedObject<u32>,
        header: mochios_filesystem_protocol::Header,
        payload: &[u8],
    ) -> Result<(), i32> {
        let providers = [self.device_endpoint, self.fifo_endpoint];
        posix_service::filesystem_metadata::mutate_through_provider(
            mnu_abi::IpcObjectHandle {
                handle: file.handle,
                reserved: 0,
                rights: file.rights,
            },
            |object| {
                self.empty_call(
                    header,
                    payload,
                    controlled_file_handle(posix_service::AttachedObject {
                        handle: object.handle,
                        rights: object.rights,
                    })?,
                )
            },
            |object| {
                query_provider_metadata(providers, object, object.rights)
            },
            |handle| {
                let _ = mochi_user_platform::handle::close(handle);
            },
        )
    }

    fn open_request(
        &self,
        request: &posix_service::PreparedOpen,
        paths: posix_service::PathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<FilesystemMutationRequest, i32> {
        use mochios_filesystem_protocol as filesystem;
        let flags = request.filesystem_flags(paths.base.is_some());
        let header = filesystem::Header {
            opcode: filesystem::OP_OPEN_AT,
            request_id: 1,
            flags,
            mode: request.mode,
            ..filesystem::Header::default()
        };
        let payload = self.credential_payload(
            request.effective_uid,
            request.effective_gid,
            &request.supplementary_groups,
            Self::explicit_base_policy(request.base, paths.base),
            &request.path,
        )?;
        let header = filesystem::Header {
            length: payload.len() as u32,
            ..header
        };
        let handles = Self::path_handles(paths)?;
        Ok((header, payload, handles))
    }

    fn truncate_handle_request(
        &self,
        file: posix_service::AttachedObject<mochi_user_platform::handle::Handle>,
        length: u64,
        growth_ceiling: u64,
    ) -> Result<FilesystemMutationRequest, i32> {
        use mochios_filesystem_protocol as filesystem;

        Ok((
            filesystem::Header {
                opcode: filesystem::OP_TRUNCATE_HANDLE,
                request_id: 6,
                offset: length,
                node_id: growth_ceiling,
                flags: filesystem::TRUNCATE_GROWTH_BOUNDED,
                ..filesystem::Header::default()
            },
            Vec::new(),
            file_handle_with_rights(file, mnu_abi::HANDLE_RIGHT_WRITE)?,
        ))
    }

    fn truncate_path_request(
        &self,
        request: &posix_service::PreparedTruncate,
        paths: posix_service::PathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<FilesystemMutationRequest, i32> {
        use mochios_filesystem_protocol as filesystem;

        let mut flags = filesystem::TRUNCATE_AT_ROOT_ATTACHED | filesystem::TRUNCATE_GROWTH_BOUNDED;
        if paths.base.is_some() {
            flags |= filesystem::TRUNCATE_AT_BASE_ATTACHED;
        }
        let payload = self.credential_payload(
            request.effective_uid,
            request.effective_gid,
            &request.supplementary_groups,
            Self::explicit_base_policy(request.base, paths.base),
            &request.path,
        )?;
        Ok((
            filesystem::Header {
                opcode: filesystem::OP_TRUNCATE_AT,
                request_id: 13,
                open_id: request.length,
                node_id: request.growth_ceiling,
                length: payload.len() as u32,
                flags,
                ..filesystem::Header::default()
            },
            payload,
            Self::path_handles(paths)?,
        ))
    }

    fn append_admission(
        header: &mut mochios_filesystem_protocol::Header,
        handles: &mut mochi_user_platform::ipc::IpcObjectHandles,
        ticket: Option<posix_service::AttachedObject<u32>>,
    ) -> Result<(), i32> {
        use mochi_user_platform as platform;
        use mochios_filesystem_protocol as filesystem;
        header.flags |= filesystem::MUTATION_ADMISSION;
        if let Some(ticket) = ticket {
            if ticket.handle == 0
                || ticket.rights != posix_service::mutation_admission::TICKET_RIGHTS
            {
                return Err(-13);
            }
            let index = handles.count as usize;
            if index >= handles.handles.len() {
                return Err(-22);
            }
            handles.handles[index] = platform::ipc::IpcObjectHandle {
                handle: ticket.handle,
                reserved: 0,
                rights: ticket.rights,
            };
            handles.count += 1;
            header.flags |= filesystem::MUTATION_ADMISSION_ATTACHED;
        }
        Ok(())
    }

    fn continuation_open(
        &self,
        prepared: &posix_service::PreparedOpen,
        paths: posix_service::PathObjects<u32>,
        ticket: Option<posix_service::AttachedObject<u32>>,
    ) -> Result<posix_service::OpenCompletion<u32>, posix_service::MutationError<u32>> {
        use mochios_filesystem_protocol as filesystem;
        let (mut header, payload, mut handles) = self.open_request(prepared, paths)?;
        header.flags |= filesystem::OPEN_AT_RETAIN_FIFO;
        Self::append_admission(&mut header, &mut handles, ticket)?;
        let mut request = vec![0; filesystem::HEADER_LEN + payload.len()];
        let length = filesystem::encode(header, &payload, &mut request).map_err(|_| -22)?;
        let mut response = vec![0; filesystem::HEADER_LEN + filesystem::NODE_STATUS_LEN];
        let result = (|| {
            let native = self
                .call(&request[..length], &mut response, &mut handles)
                .map_err(|error| mochios_posix_protocol::status::normalize_failure(error.raw()))?;
            let (reply, payload) = posix_service::filesystem_transport::reply_frame(
                &response,
                native,
                header.request_id,
            )?;
            posix_service::filesystem_open::finish(
                reply,
                header.request_id,
                payload,
                &mut handles,
                prepared,
                |reply, payload, metadata, access, nonblocking| {
                    let Some(endpoint) = self.fifo_endpoint else {
                        close_runtime_handles(&metadata);
                        return Err(-5);
                    };
                    fifo_native::open(
                        endpoint, reply, payload, metadata, access, nonblocking,
                        prepared.options & mochios_posix_protocol::OPEN_APPEND != 0,
                    )
                },
            )
        })();
        close_runtime_handles(&handles);
        result
    }

    fn mutation_call(
        &self,
        (mut header, payload, mut handles): FilesystemMutationRequest,
        ticket: Option<posix_service::AttachedObject<u32>>,
        success_objects: usize,
    ) -> Result<Option<posix_service::OpenedObject<u32>>, posix_service::MutationError<u32>> {
        use mochios_filesystem_protocol as filesystem;
        use posix_service::{
            MutationError, OpenedObject,
            filesystem_transport::{MutationReply, mutation_status},
        };
        Self::append_admission(&mut header, &mut handles, ticket)?;
        let mut request = vec![0; filesystem::HEADER_LEN + payload.len()];
        let length = filesystem::encode(header, &payload, &mut request).map_err(|_| -22)?;
        let mut reply = [0; filesystem::HEADER_LEN];
        if !self
            .call(&request[..length], &mut reply, &mut handles)
            .is_ok_and(|result| result as u32 as usize == filesystem::HEADER_LEN)
        {
            close_runtime_handles(&handles);
            return Err(MutationError::Failed(-5));
        }
        let result = filesystem::decode(&reply)
            .map_err(|_| -5)
            .and_then(|(response, payload)| {
                mutation_status(
                    response,
                    header.request_id,
                    payload,
                    &handles,
                    success_objects,
                )
            });
        match result {
            Ok(kind) => {
                let object = (handles.count == 1).then(|| OpenedObject {
                    handle: handles.handles[0].handle,
                    rights: handles.handles[0].rights,
                });
                // Returned references now belong to the response, not cleanup.
                match kind {
                    MutationReply::Ready => Ok(object),
                    MutationReply::Wait => Err(MutationError::Wait(object.ok_or(-5)?)),
                }
            }
            Err(status) => {
                close_runtime_handles(&handles);
                Err(MutationError::Failed(status))
            }
        }
    }

    fn call(
        &self,
        request: &[u8],
        reply: &mut [u8],
        handles: &mut mochi_user_platform::ipc::IpcObjectHandles,
    ) -> mochi_user_platform::syscall::SysResult<u64> {
        use mochi_user_platform::syscall::SysError;
        use posix_service::filesystem_transport::{call_native, reply_frame};
        let (header, _) = mochios_filesystem_protocol::decode(request).map_err(|_| {
            // No call occurred; these are still borrowed request references.
            *handles = Default::default();
            SysError::from_raw(-22)
        })?;
        let result = call_native(handles, |exchanged| {
            mochi_user_platform::ipc::call_object_handles(self.endpoint, request, reply, exchanged)
        })?;
        // Returned attachments remain owned by the caller even if framing is
        // malformed. Its existing error path closes them, never request Handles.
        reply_frame(reply, result, header.request_id)
            .map_err(|error| SysError::from_raw(i64::from(error)))?;
        Ok(result)
    }

    fn explicit_base_policy(base: mochios_posix_protocol::OpenBase, object: Option<posix_service::AttachedObject<u32>>) -> u32 {
        if base != mochios_posix_protocol::OpenBase::AttachedDirectory { return 0; }
        1 | if object.is_some_and(|o| o.rights & mnu_abi::HANDLE_RIGHT_WRITE != 0) { 1 << 8 } else { 0 }
    }

    fn credential_payload(
        &self,
        effective_uid: u32,
        effective_gid: u32,
        supplementary_groups: &[u32],
        explicit_read_bases: u32,
        payload: &[u8],
    ) -> Result<Vec<u8>, i32> {
        use mochios_filesystem_protocol as filesystem;

        let mut encoded = vec![0u8; filesystem::CREDENTIALS_MAX_LEN + payload.len()];
        let length = filesystem::encode_scoped_credentials_payload(
            effective_uid,
            effective_gid,
            supplementary_groups,
            filesystem::namespace_policy::NamespacePolicy { explicit_read_bases: explicit_read_bases & 3, explicit_write_bases: (explicit_read_bases >> 8) & 3, ..self.namespace_policy },
            payload,
            &mut encoded,
        )
        .map_err(|_| -22)?;
        encoded.truncate(length);
        Ok(encoded)
    }

    fn create_node_at(
        &self,
        opcode: u16,
        request: &posix_service::PreparedNodeCreation,
        paths: posix_service::PathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<(), i32> {
        use mochios_filesystem_protocol as filesystem;

        let mut flags = filesystem::MKDIR_AT_ROOT_ATTACHED;
        if paths.base.is_some() {
            flags |= filesystem::MKDIR_AT_BASE_ATTACHED;
        }
        let payload = self.credential_payload(
            request.effective_uid,
            request.effective_gid,
            &request.supplementary_groups,
            Self::explicit_base_policy(request.base, paths.base),
            &request.path,
        )?;
        self.empty_call(
            filesystem::Header {
                opcode,
                request_id: 10,
                length: payload.len() as u32,
                flags,
                mode: request.mode,
                ..filesystem::Header::default()
            },
            &payload,
            Self::path_handles(paths)?,
        )
    }

    fn empty_call(
        &self,
        header: mochios_filesystem_protocol::Header,
        payload: &[u8],
        mut handles: mochi_user_platform::ipc::IpcObjectHandles,
    ) -> Result<(), i32> {
        use mochios_filesystem_protocol as filesystem;

        let mut request = vec![0u8; filesystem::HEADER_LEN + payload.len()];
        let request_len = filesystem::encode(header, payload, &mut request).map_err(|_| -22)?;
        let mut response = [0u8; filesystem::HEADER_LEN];
        if !self
            .call(&request[..request_len], &mut response, &mut handles)
            .is_ok_and(|result| result as u32 as usize == filesystem::HEADER_LEN)
        {
            close_runtime_handles(&handles);
            return Err(-5);
        }
        let (response, payload) = match filesystem::decode(&response) {
            Ok(decoded) => decoded,
            Err(_) => {
                close_runtime_handles(&handles);
                return Err(-5);
            }
        };
        let status = posix_service::filesystem_transport::metadata_status(
            response,
            header.request_id,
            payload,
            handles.count as usize,
            0,
        );
        close_runtime_handles(&handles);
        status?;
        Ok(())
    }

    fn payload_call(
        &self,
        header: mochios_filesystem_protocol::Header,
        payload: &[u8],
        mut handles: mochi_user_platform::ipc::IpcObjectHandles,
    ) -> Result<Vec<u8>, i32> {
        use mochios_filesystem_protocol as filesystem;

        let mut request = vec![0u8; filesystem::HEADER_LEN + payload.len()];
        let request_len = filesystem::encode(header, payload, &mut request).map_err(|_| -22)?;
        let mut response = vec![0u8; filesystem::HEADER_LEN + filesystem::MAX_PATH_LEN];
        if self
            .call(&request[..request_len], &mut response, &mut handles)
            .is_err()
        {
            close_runtime_handles(&handles);
            return Err(-5);
        }
        let (response, payload) = match filesystem::decode(&response) {
            Ok(decoded) => decoded,
            Err(_) => {
                close_runtime_handles(&handles);
                return Err(-5);
            }
        };
        if handles.count != 0 {
            close_runtime_handles(&handles);
            return Err(-5);
        }
        if response.opcode != filesystem::OP_STATUS || response.status != 0 {
            return Err(if response.status < 0 {
                response.status
            } else {
                -5
            });
        }
        Ok(payload.to_vec())
    }

    fn status_call(
        &self,
        header: mochios_filesystem_protocol::Header,
        payload: &[u8],
        mut handles: mochi_user_platform::ipc::IpcObjectHandles,
    ) -> Result<mochios_filesystem_protocol::NodeStatus, i32> {
        use mochios_filesystem_protocol as filesystem;

        let mut request = vec![0u8; filesystem::HEADER_LEN + payload.len()];
        let request_len = filesystem::encode(header, payload, &mut request).map_err(|_| -22)?;
        let mut response = vec![0u8; filesystem::HEADER_LEN + filesystem::NODE_STATUS_LEN];
        if self
            .call(&request[..request_len], &mut response, &mut handles)
            .is_err()
        {
            close_runtime_handles(&handles);
            return Err(-5);
        }
        let (response, payload) = match filesystem::decode(&response) {
            Ok(decoded) => decoded,
            Err(_) => {
                close_runtime_handles(&handles);
                return Err(-5);
            }
        };
        if handles.count != 0 {
            close_runtime_handles(&handles);
            return Err(-5);
        }
        if response.opcode != filesystem::OP_STATUS || response.status != 0 {
            return Err(if response.status < 0 {
                response.status
            } else {
                -5
            });
        }
        filesystem::decode_node_status(payload).map_err(|_| -5)
    }

    fn open_call(
        &self,
        header: mochios_filesystem_protocol::Header,
        path: &[u8],
        mut handles: mochi_user_platform::ipc::IpcObjectHandles,
    ) -> Result<posix_service::OpenedObject<mochi_user_platform::handle::Handle>, i32> {
        use mochios_filesystem_protocol as filesystem;

        let mut request = vec![0u8; filesystem::HEADER_LEN + path.len()];
        let request_len = filesystem::encode(header, path, &mut request).map_err(|_| -22)?;
        let mut reply = vec![0u8; filesystem::HEADER_LEN];
        if !self
            .call(&request[..request_len], &mut reply, &mut handles)
            .is_ok_and(|result| result as u32 as usize == filesystem::HEADER_LEN)
        {
            close_runtime_handles(&handles);
            return Err(-5);
        }
        let (response, payload) = match filesystem::decode(&reply) {
            Ok(decoded) => decoded,
            Err(_) => {
                close_runtime_handles(&handles);
                return Err(-5);
            }
        };
        if let Err(error) = posix_service::filesystem_transport::metadata_status(
            response,
            header.request_id,
            payload,
            handles.count as usize,
            1,
        ) {
            close_runtime_handles(&handles);
            return Err(error);
        }
        if handles.count != 1 || handles.handles[0].reserved != 0 {
            close_runtime_handles(&handles);
            return Err(-5);
        }
        let opened = handles.handles[0];
        Ok(posix_service::OpenedObject {
            handle: opened.handle,
            rights: opened.rights,
        })
    }

    fn path_handles(
        paths: posix_service::PathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<mochi_user_platform::ipc::IpcObjectHandles, i32> {
        use mochi_user_platform as platform;

        let required =
            platform::handle::HANDLE_RIGHT_READ | platform::handle::HANDLE_RIGHT_TRANSFER;
        let mut handles = platform::ipc::IpcObjectHandles::default();
        for object in [Some(paths.root), paths.base].into_iter().flatten() {
            if object.rights & required != required {
                return Err(-13);
            }
            let index = handles.count as usize;
            handles.handles[index] = platform::ipc::IpcObjectHandle {
                handle: object.handle,
                reserved: 0,
                rights: required | (object.rights & platform::handle::HANDLE_RIGHT_WRITE),
            };
            handles.count += 1;
        }
        Ok(handles)
    }

    fn rename_path_handles(
        paths: posix_service::RenamePathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<mochi_user_platform::ipc::IpcObjectHandles, i32> {
        use mochi_user_platform as platform;

        let required =
            platform::handle::HANDLE_RIGHT_READ | platform::handle::HANDLE_RIGHT_TRANSFER;
        let mut handles = platform::ipc::IpcObjectHandles::default();
        for object in [Some(paths.root), paths.old_base, paths.new_base]
            .into_iter()
            .flatten()
        {
            if object.rights & required != required {
                return Err(-13);
            }
            let index = handles.count as usize;
            handles.handles[index] = platform::ipc::IpcObjectHandle {
                handle: object.handle,
                reserved: 0,
                rights: required | (object.rights & platform::handle::HANDLE_RIGHT_WRITE),
            };
            handles.count += 1;
        }
        Ok(handles)
    }
}

#[cfg(target_os = "mochios")]
fn single_file_handle(
    file: posix_service::AttachedObject<mochi_user_platform::handle::Handle>,
) -> Result<mochi_user_platform::ipc::IpcObjectHandles, i32> {
    file_handle_with_rights(file, 0)
}

#[cfg(target_os = "mochios")]
fn file_handle_with_rights(
    file: posix_service::AttachedObject<mochi_user_platform::handle::Handle>,
    rights: u64,
) -> Result<mochi_user_platform::ipc::IpcObjectHandles, i32> {
    use mochi_user_platform as platform;
    let required = rights | platform::handle::HANDLE_RIGHT_TRANSFER;
    if file.rights & required != required {
        return Err(-13);
    }
    let mut handles = platform::ipc::IpcObjectHandles::default();
    handles.count = 1;
    handles.handles[0] = platform::ipc::IpcObjectHandle {
        handle: file.handle,
        reserved: 0,
        rights: required,
    };
    Ok(handles)
}

#[cfg(target_os = "mochios")]
fn controlled_file_handle(
    file: posix_service::AttachedObject<mochi_user_platform::handle::Handle>,
) -> Result<mochi_user_platform::ipc::IpcObjectHandles, i32> {
    file_handle_with_rights(file, mnu_abi::HANDLE_RIGHT_CONTROL)
}

#[cfg(target_os = "mochios")]
impl posix_service::FilesystemBackend<mochi_user_platform::handle::Handle> for RuntimeFilesystem {
    fn namespace_policy(&self) -> mochios_filesystem_protocol::namespace_policy::NamespacePolicy { self.namespace_policy }
    fn replace_namespace_policy(&mut self, policy: mochios_filesystem_protocol::namespace_policy::NamespacePolicy) -> mochios_filesystem_protocol::namespace_policy::NamespacePolicy {
        core::mem::replace(&mut self.namespace_policy, policy)
    }

    fn same_object(&mut self, left: u32, right: u32) -> Result<bool, i32> {
        mochi_user_platform::handle::same_object(left, right)
            .map_err(|error| mochios_posix_protocol::status::normalize_failure(error.raw()))
    }
    fn open_at_continuation(
        &mut self,
        request: &posix_service::PreparedOpen,
        paths: posix_service::PathObjects<u32>,
        ticket: Option<posix_service::AttachedObject<u32>>,
    ) -> Result<posix_service::OpenCompletion<u32>, posix_service::MutationError<u32>> {
        self.continuation_open(request, paths, ticket)
    }
    fn open_session_root(
        &mut self,
        effective_uid: u32,
        effective_gid: u32,
        supplementary_groups: &[u32],
    ) -> Result<posix_service::SessionDirectories<mochi_user_platform::handle::Handle>, i32> {
        use mochi_user_platform as platform;
        use mochios_filesystem_protocol as filesystem;

        let payload =
            self.credential_payload(effective_uid, effective_gid, supplementary_groups, 0, b"/")?;
        let open_root = || {
            self.open_call(
                filesystem::Header {
                    opcode: filesystem::OP_OPEN_AT,
                    request_id: 1,
                    length: payload.len() as u32,
                    flags: filesystem::OPEN_AT_SEARCH | filesystem::OPEN_AT_DIRECTORY,
                    ..filesystem::Header::default()
                },
                &payload,
                platform::ipc::IpcObjectHandles::default(),
            )
        };
        let root = open_root()?;
        let cwd = match open_root() {
            Ok(cwd) => cwd,
            Err(status) => {
                let _ = platform::handle::close(root.handle);
                return Err(status);
            }
        };
        Ok(posix_service::SessionDirectories {
            root: posix_service::AttachedObject {
                handle: root.handle,
                rights: root.rights,
            },
            cwd: posix_service::AttachedObject {
                handle: cwd.handle,
                rights: cwd.rights,
            },
        })
    }

    fn open_at(
        &mut self,
        request: &posix_service::PreparedOpen,
        paths: posix_service::PathObjects<u32>,
    ) -> Result<posix_service::OpenedObject<u32>, i32> {
        let (header, payload, handles) = self.open_request(request, paths)?;
        self.open_call(header, &payload, handles)
            .map_err(posix_service::mutation_filesystem_status)
    }

    fn open_at_admitted(
        &mut self,
        request: &posix_service::PreparedOpen,
        paths: posix_service::PathObjects<u32>,
        ticket: Option<posix_service::AttachedObject<u32>>,
    ) -> Result<posix_service::OpenedObject<u32>, posix_service::MutationError<u32>> {
        self.mutation_call(self.open_request(request, paths)?, ticket, 1)?
            .ok_or(posix_service::MutationError::Failed(-5))
    }

    fn open_directory_at(
        &mut self,
        request: &posix_service::PreparedStat,
        paths: posix_service::PathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<posix_service::OpenedObject<mochi_user_platform::handle::Handle>, i32> {
        use mochios_filesystem_protocol as filesystem;

        let mut flags = filesystem::OPEN_AT_ROOT_ATTACHED
            | filesystem::OPEN_AT_DIRECTORY
            | filesystem::OPEN_AT_SEARCH;
        if paths.base.is_some() {
            flags |= filesystem::OPEN_AT_BASE_ATTACHED;
        }
        let payload = self.credential_payload(
            request.effective_uid,
            request.effective_gid,
            &request.supplementary_groups,
            Self::explicit_base_policy(request.base, paths.base),
            &request.path,
        )?;
        self.open_call(
            filesystem::Header {
                opcode: filesystem::OP_OPEN_AT,
                request_id: 21,
                length: payload.len() as u32,
                flags,
                ..filesystem::Header::default()
            },
            &payload,
            Self::path_handles(paths)?,
        )
    }

    fn volume_status_at(
        &mut self,
        request: &posix_service::PreparedStat,
        paths: posix_service::PathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<mochios_filesystem_protocol::volume_status::Status, i32> {
        use mochios_filesystem_protocol as filesystem;
        let flags = filesystem::STAT_AT_ROOT_ATTACHED
            | if paths.base.is_some() {
                filesystem::STAT_AT_BASE_ATTACHED
            } else {
                0
            };
        let handles = Self::path_handles(paths)?;
        let payload = self.credential_payload(
            request.effective_uid,
            request.effective_gid,
            &request.supplementary_groups,
            Self::explicit_base_policy(request.base, paths.base),
            &request.path,
        )?;
        let bytes = self.payload_call(
            filesystem::Header {
                opcode: filesystem::OP_VOLUME_STATUS_AT,
                request_id: 22,
                flags,
                length: payload.len() as u32,
                ..Default::default()
            },
            &payload,
            handles,
        )?;
        filesystem::volume_status::Status::decode(&bytes).ok_or(-5)
    }

    fn path_limits_at(
        &mut self,
        request: &posix_service::PreparedStat,
        paths: posix_service::PathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<mochios_filesystem_protocol::object_limits::Limits, i32> {
        use mochios_filesystem_protocol as filesystem;
        let flags = filesystem::STAT_AT_ROOT_ATTACHED
            | if paths.base.is_some() {
                filesystem::STAT_AT_BASE_ATTACHED
            } else {
                0
            };
        let handles = Self::path_handles(paths)?;
        let payload = self.credential_payload(
            request.effective_uid,
            request.effective_gid,
            &request.supplementary_groups,
            Self::explicit_base_policy(request.base, paths.base),
            &request.path,
        )?;
        let bytes = self.payload_call(
            filesystem::Header {
                opcode: filesystem::OP_OBJECT_LIMITS_AT,
                request_id: 22,
                flags,
                length: payload.len() as u32,
                ..Default::default()
            },
            &payload,
            handles,
        )?;
        filesystem::object_limits::Limits::decode(&bytes).ok_or(-5)
    }

    fn terminal_limits_at(
        &mut self,
        request: &posix_service::PreparedStat,
        paths: posix_service::PathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<mochios_posix_protocol::terminal_limits::Limits, i32> {
        use mochios_filesystem_protocol as filesystem;
        let flags = filesystem::STAT_AT_ROOT_ATTACHED
            | if paths.base.is_some() {
                filesystem::STAT_AT_BASE_ATTACHED
            } else {
                0
            };
        let handles = Self::path_handles(paths)?;
        let mut body = filesystem::device_observation::Request {
            selector: mochios_posix_protocol::PTY_QUERY_LIMITS,
            capacity: mochios_posix_protocol::terminal_limits::RESPONSE_LEN as u32,
        }
        .encode()
        .to_vec();
        body.extend_from_slice(&request.path);
        let payload = self.credential_payload(
            request.effective_uid,
            request.effective_gid,
            &request.supplementary_groups,
            Self::explicit_base_policy(request.base, paths.base),
            &body,
        )?;
        let bytes = self.payload_call(
            filesystem::Header {
                opcode: filesystem::OP_DEVICE_OBSERVATION_AT,
                request_id: 22,
                flags,
                length: payload.len() as u32,
                ..Default::default()
            },
            &payload,
            handles,
        )
        .map_err(|status| if status == -95 { -22 } else { status })?;
        mochios_posix_protocol::terminal_limits::Limits::decode(&bytes).map_err(|_| -5)
    }

    fn canonical_path_at(
        &mut self,
        request: &posix_service::PreparedStat,
        paths: posix_service::PathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<Vec<u8>, i32> {
        use mochios_filesystem_protocol as filesystem;
        let flags = filesystem::STAT_AT_ROOT_ATTACHED
            | if paths.base.is_some() {
                filesystem::STAT_AT_BASE_ATTACHED
            } else {
                0
            };
        let handles = Self::path_handles(paths)?;
        let payload = self.credential_payload(
            request.effective_uid,
            request.effective_gid,
            &request.supplementary_groups,
            Self::explicit_base_policy(request.base, paths.base),
            &request.path,
        )?;
        self.payload_call(
            filesystem::Header {
                opcode: filesystem::OP_CANONICAL_PATH_AT,
                request_id: 22,
                flags,
                length: payload.len() as u32,
                ..Default::default()
            },
            &payload,
            handles,
        )
    }

    fn stat_at(
        &mut self,
        request: &posix_service::PreparedStat,
        paths: posix_service::PathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<mochios_posix_protocol::FileStatus, i32> {
        use mochios_filesystem_protocol as filesystem;
        use mochios_posix_protocol as posix;
        let mut flags = filesystem::STAT_AT_ROOT_ATTACHED;
        if paths.base.is_some() {
            flags |= filesystem::STAT_AT_BASE_ATTACHED;
        }
        if request.flags & posix::STAT_NOFOLLOW != 0 {
            flags |= filesystem::STAT_AT_NOFOLLOW;
        }
        let handles = Self::path_handles(paths)?;
        let payload = self.credential_payload(
            request.effective_uid,
            request.effective_gid,
            &request.supplementary_groups,
            Self::explicit_base_policy(request.base, paths.base),
            &request.path,
        )?;
        let status = self.status_call(
            filesystem::Header {
                opcode: filesystem::OP_STAT_AT,
                request_id: 2,
                length: payload.len() as u32,
                flags,
                ..filesystem::Header::default()
            },
            &payload,
            handles,
        )?;
        filesystem_status_to_posix(status)
    }

    fn fstat(
        &mut self,
        file: posix_service::AttachedObject<mochi_user_platform::handle::Handle>,
    ) -> Result<mochios_posix_protocol::FileStatus, i32> {
        use mochi_user_platform as platform;
        use mochios_filesystem_protocol as filesystem;

        if file.rights & platform::handle::HANDLE_RIGHT_TRANSFER == 0 {
            return Err(-13);
        }
        let mut handles = platform::ipc::IpcObjectHandles::default();
        handles.count = 1;
        handles.handles[0] = platform::ipc::IpcObjectHandle {
            handle: file.handle,
            reserved: 0,
            rights: platform::handle::HANDLE_RIGHT_TRANSFER,
        };
        let status = self.status_call(
            filesystem::Header {
                opcode: filesystem::OP_STAT_HANDLE,
                request_id: 3,
                ..filesystem::Header::default()
            },
            &[],
            handles,
        )?;
        filesystem_status_to_posix(status)
    }

    fn volume_status(
        &mut self,
        file: posix_service::AttachedObject<u32>,
    ) -> Result<mochios_filesystem_protocol::volume_status::Status, i32> {
        use mochios_filesystem_protocol as filesystem;
        if file.rights & mnu_abi::HANDLE_RIGHT_TRANSFER == 0 {
            return Err(-13);
        }
        let mut handles = mnu_abi::IpcObjectHandles::default();
        handles.count = 1;
        handles.handles[0] = mnu_abi::IpcObjectHandle {
            handle: file.handle,
            reserved: 0,
            rights: mnu_abi::HANDLE_RIGHT_TRANSFER,
        };
        let bytes = self.payload_call(
            filesystem::Header {
                opcode: filesystem::OP_VOLUME_STATUS_HANDLE,
                request_id: 23,
                ..Default::default()
            },
            &[],
            handles,
        )?;
        filesystem::volume_status::Status::decode(&bytes).ok_or(-5)
    }

    fn ftruncate(
        &mut self,
        file: posix_service::AttachedObject<u32>,
        length: u64,
        growth_ceiling: u64,
    ) -> Result<(), i32> {
        let (header, payload, handles) =
            self.truncate_handle_request(file, length, growth_ceiling)?;
        self.empty_call(header, &payload, handles)
            .map_err(posix_service::truncate_filesystem_status)
    }

    fn ftruncate_admitted(
        &mut self,
        file: posix_service::AttachedObject<u32>,
        length: u64,
        growth_ceiling: u64,
        ticket: Option<posix_service::AttachedObject<u32>>,
    ) -> Result<(), posix_service::MutationError<u32>> {
        self.mutation_call(
            self.truncate_handle_request(file, length, growth_ceiling)?,
            ticket,
            0,
        )
        .map(|_| ())
        .map_err(|error| error.map_status(posix_service::truncate_filesystem_status))
    }

    fn futimens(
        &mut self,
        file: posix_service::AttachedObject<mochi_user_platform::handle::Handle>,
        times: mochios_posix_protocol::file_time::Update,
        effective_uid: u32,
        effective_gid: u32,
        supplementary_groups: &[u32],
    ) -> Result<(), i32> {
        use mochios_filesystem_protocol as filesystem;
        let mut body = [0; filesystem::TIME_UPDATE_LEN];
        filesystem::encode_time_update(posix_service::filesystem_times::translate(times), &mut body)
            .map_err(|_| -22)?;
        let payload =
            self.credential_payload(effective_uid, effective_gid, supplementary_groups, 0, &body)?;
        self.metadata_call(
            file,
            filesystem::Header {
                opcode: filesystem::OP_SET_TIMES_HANDLE,
                request_id: 43,
                length: payload.len() as u32,
                ..Default::default()
            },
            &payload,
        )
    }

    fn fchmod(
        &mut self,
        file: posix_service::AttachedObject<mochi_user_platform::handle::Handle>,
        mode: u32,
        effective_uid: u32,
        effective_gid: u32,
        supplementary_groups: &[u32],
    ) -> Result<(), i32> {
        use mochios_filesystem_protocol as filesystem;

        let payload =
            self.credential_payload(effective_uid, effective_gid, supplementary_groups, 0, &[])?;
        self.metadata_call(
            file,
            filesystem::Header {
                opcode: filesystem::OP_CHMOD_HANDLE,
                request_id: 18,
                length: payload.len() as u32,
                mode,
                ..filesystem::Header::default()
            },
            &payload,
        )
    }

    fn fchown(
        &mut self,
        file: posix_service::AttachedObject<mochi_user_platform::handle::Handle>,
        uid: u32,
        gid: u32,
        effective_uid: u32,
        effective_gid: u32,
        supplementary_groups: &[u32],
    ) -> Result<(), i32> {
        use mochios_filesystem_protocol as filesystem;

        let payload =
            self.credential_payload(effective_uid, effective_gid, supplementary_groups, 0, &[])?;
        self.metadata_call(
            file,
            filesystem::Header {
                opcode: filesystem::OP_CHOWN_HANDLE,
                request_id: 19,
                node_id: u64::from(uid) | (u64::from(gid) << 32),
                length: payload.len() as u32,
                ..filesystem::Header::default()
            },
            &payload,
        )
    }

    fn fsync(
        &mut self,
        file: posix_service::AttachedObject<mochi_user_platform::handle::Handle>,
    ) -> Result<(), i32> {
        use mochios_filesystem_protocol as filesystem;

        self.empty_call(
            filesystem::Header {
                opcode: filesystem::OP_SYNC_HANDLE,
                request_id: 7,
                ..filesystem::Header::default()
            },
            &[],
            single_file_handle(file)?,
        )
    }

    fn mkdir_at(
        &mut self,
        request: &posix_service::PreparedNodeCreation,
        paths: posix_service::PathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<(), i32> {
        self.create_node_at(mochios_filesystem_protocol::OP_MKDIR_AT, request, paths)
    }

    fn mkfifo_at(
        &mut self,
        request: &posix_service::PreparedNodeCreation,
        paths: posix_service::PathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<(), i32> {
        self.create_node_at(mochios_filesystem_protocol::OP_CREATE_FIFO_AT, request, paths)
    }

    fn unlink_at(
        &mut self,
        request: &posix_service::PreparedUnlink,
        paths: posix_service::PathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<(), i32> {
        use mochios_filesystem_protocol as filesystem;
        use mochios_posix_protocol as posix;

        let mut flags = filesystem::UNLINK_AT_ROOT_ATTACHED;
        if request.expected_node.is_some() {
            flags |= filesystem::UNLINK_AT_MATCH_NODE;
        }
        if paths.base.is_some() {
            flags |= filesystem::UNLINK_AT_BASE_ATTACHED;
        }
        if request.flags & posix::UNLINK_REMOVE_DIRECTORY != 0 {
            flags |= filesystem::UNLINK_AT_REMOVE_DIRECTORY;
        }
        let payload = self.credential_payload(
            request.effective_uid,
            request.effective_gid,
            &request.supplementary_groups,
            Self::explicit_base_policy(request.base, paths.base),
            &request.path,
        )?;
        self.empty_call(
            filesystem::Header {
                opcode: filesystem::OP_UNLINK_AT,
                node_id: request.expected_node.unwrap_or_default(),
                request_id: 11,
                length: payload.len() as u32,
                flags,
                ..filesystem::Header::default()
            },
            &payload,
            Self::path_handles(paths)?,
        )
    }

    fn rename_at(
        &mut self,
        request: &posix_service::PreparedRename,
        paths: posix_service::RenamePathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<Option<mochios_posix_protocol::FileStatus>, i32> {
        use mochios_filesystem_protocol as filesystem;

        let mut flags = filesystem::RENAME_AT_ROOT_ATTACHED;
        if paths.old_base.is_some() {
            flags |= filesystem::RENAME_AT_OLD_BASE_ATTACHED;
        }
        if paths.new_base.is_some() {
            flags |= filesystem::RENAME_AT_NEW_BASE_ATTACHED;
        }
        let old_length = u32::try_from(request.old_path.len()).map_err(|_| -22)?;
        let mut operation = Vec::new();
        if let Some(guard) = request.guard {
            flags |= filesystem::RENAME_AT_GUARDED;
            operation.extend_from_slice(&guard.encode());
        }
        operation.extend_from_slice(&request.old_path);
        operation.extend_from_slice(&request.new_path);
        let payload = self.credential_payload(
            request.effective_uid,
            request.effective_gid,
            &request.supplementary_groups,
            Self::explicit_base_policy(request.old_base, paths.old_base) | (Self::explicit_base_policy(request.new_base, paths.new_base) << 1),
            &operation,
        )?;
        let header = filesystem::Header {
            opcode: filesystem::OP_RENAME_AT,
            request_id: 12,
            length: payload.len() as u32,
            flags,
            mode: old_length,
            ..filesystem::Header::default()
        };
        let handles = Self::rename_path_handles(paths)?;
        if request.guard.is_some() {
            let published = self.status_call(header, &payload, handles)?;
            filesystem_status_to_posix(published).map(Some)
        } else {
            self.empty_call(header, &payload, handles)?;
            Ok(None)
        }
    }

    fn link_at(
        &mut self,
        request: &posix_service::PreparedLink,
        paths: posix_service::RenamePathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<(), i32> {
        use mochios_filesystem_protocol as filesystem;
        use mochios_posix_protocol as posix;

        let mut flags = filesystem::LINK_AT_ROOT_ATTACHED;
        if paths.old_base.is_some() {
            flags |= filesystem::LINK_AT_OLD_BASE_ATTACHED;
        }
        if paths.new_base.is_some() {
            flags |= filesystem::LINK_AT_NEW_BASE_ATTACHED;
        }
        if request.flags & posix::LINK_FOLLOW_SOURCE != 0 {
            flags |= filesystem::LINK_AT_FOLLOW_SOURCE;
        }
        let old_length = u32::try_from(request.old_path.len()).map_err(|_| -22)?;
        let mut operation = Vec::with_capacity(request.old_path.len() + request.new_path.len());
        operation.extend_from_slice(&request.old_path);
        operation.extend_from_slice(&request.new_path);
        let payload = self.credential_payload(
            request.effective_uid,
            request.effective_gid,
            &request.supplementary_groups,
            Self::explicit_base_policy(request.old_base, paths.old_base) | (Self::explicit_base_policy(request.new_base, paths.new_base) << 1),
            &operation,
        )?;
        self.empty_call(
            filesystem::Header {
                opcode: filesystem::OP_LINK_AT,
                request_id: 20,
                length: payload.len() as u32,
                flags,
                mode: old_length,
                ..filesystem::Header::default()
            },
            &payload,
            Self::rename_path_handles(paths)?,
        )
    }

    fn truncate_at(
        &mut self,
        request: &posix_service::PreparedTruncate,
        paths: posix_service::PathObjects<u32>,
    ) -> Result<(), i32> {
        let (header, payload, handles) = self.truncate_path_request(request, paths)?;
        self.empty_call(header, &payload, handles)
            .map_err(posix_service::truncate_filesystem_status)
    }

    fn truncate_at_admitted(
        &mut self,
        request: &posix_service::PreparedTruncate,
        paths: posix_service::PathObjects<u32>,
        ticket: Option<posix_service::AttachedObject<u32>>,
    ) -> Result<(), posix_service::MutationError<u32>> {
        self.mutation_call(self.truncate_path_request(request, paths)?, ticket, 0)
            .map(|_| ())
            .map_err(|error| error.map_status(posix_service::truncate_filesystem_status))
    }

    fn symlink_at(
        &mut self,
        request: &posix_service::PreparedSymlink,
        paths: posix_service::PathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<(), i32> {
        use mochios_filesystem_protocol as filesystem;

        let mut flags = filesystem::SYMLINK_AT_ROOT_ATTACHED;
        if paths.base.is_some() {
            flags |= filesystem::SYMLINK_AT_BASE_ATTACHED;
        }
        let target_length = u32::try_from(request.target.len()).map_err(|_| -22)?;
        let mut operation = Vec::with_capacity(request.target.len() + request.link_path.len());
        operation.extend_from_slice(&request.target);
        operation.extend_from_slice(&request.link_path);
        let payload = self.credential_payload(
            request.effective_uid,
            request.effective_gid,
            &request.supplementary_groups,
            Self::explicit_base_policy(request.base, paths.base),
            &operation,
        )?;
        self.empty_call(
            filesystem::Header {
                opcode: filesystem::OP_SYMLINK_AT,
                request_id: 14,
                length: payload.len() as u32,
                flags,
                mode: target_length,
                ..filesystem::Header::default()
            },
            &payload,
            Self::path_handles(paths)?,
        )
    }

    fn readlink_at(
        &mut self,
        request: &posix_service::PreparedReadlink,
        paths: posix_service::PathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<Vec<u8>, i32> {
        use mochios_filesystem_protocol as filesystem;

        let mut flags = filesystem::READLINK_AT_ROOT_ATTACHED;
        if paths.base.is_some() {
            flags |= filesystem::READLINK_AT_BASE_ATTACHED;
        }
        let payload = self.credential_payload(
            request.effective_uid,
            request.effective_gid,
            &request.supplementary_groups,
            Self::explicit_base_policy(request.base, paths.base),
            &request.path,
        )?;
        self.payload_call(
            filesystem::Header {
                opcode: filesystem::OP_READLINK_AT,
                request_id: 15,
                length: payload.len() as u32,
                flags,
                ..filesystem::Header::default()
            },
            &payload,
            Self::path_handles(paths)?,
        )
    }

    fn utimens_at(
        &mut self,
        request: &posix_service::PreparedFileTimes,
        paths: posix_service::PathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<(), i32> {
        use mochios_filesystem_protocol as filesystem;
        let target = &request.target;
        let mut flags = filesystem::SET_TIMES_AT_ROOT_ATTACHED;
        if paths.base.is_some() {
            flags |= filesystem::SET_TIMES_AT_BASE_ATTACHED;
        }
        if target.flags & mochios_posix_protocol::STAT_NOFOLLOW != 0 {
            flags |= filesystem::SET_TIMES_AT_NOFOLLOW;
        }
        let mut body = vec![0; filesystem::TIME_UPDATE_LEN];
        filesystem::encode_time_update(
            posix_service::filesystem_times::translate(request.times), &mut body,
        )
        .map_err(|_| -22)?;
        body.extend_from_slice(&target.path);
        let payload = self.credential_payload(
            target.effective_uid,
            target.effective_gid,
            &target.supplementary_groups,
            u32::from(target.base == mochios_posix_protocol::OpenBase::AttachedDirectory),
            &body,
        )?;
        self.empty_call(
            filesystem::Header {
                opcode: filesystem::OP_SET_TIMES_AT,
                request_id: 42,
                length: payload.len() as u32,
                flags,
                ..Default::default()
            },
            &payload,
            Self::path_handles(paths)?,
        )
    }

    fn chmod_at(
        &mut self,
        request: &posix_service::PreparedChmod,
        paths: posix_service::PathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<(), i32> {
        use mochios_filesystem_protocol as filesystem;

        let mut flags = filesystem::CHMOD_AT_ROOT_ATTACHED;
        if paths.base.is_some() {
            flags |= filesystem::CHMOD_AT_BASE_ATTACHED;
        }
        let payload = self.credential_payload(
            request.effective_uid,
            request.effective_gid,
            &request.supplementary_groups,
            Self::explicit_base_policy(request.base, paths.base),
            &request.path,
        )?;
        self.empty_call(
            filesystem::Header {
                opcode: filesystem::OP_CHMOD_AT,
                request_id: 16,
                length: payload.len() as u32,
                flags,
                mode: request.mode,
                ..filesystem::Header::default()
            },
            &payload,
            Self::path_handles(paths)?,
        )
    }

    fn chown_at(
        &mut self,
        request: &posix_service::PreparedChown,
        paths: posix_service::PathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<(), i32> {
        use mochios_filesystem_protocol as filesystem;
        use mochios_posix_protocol as posix;

        let mut flags = filesystem::CHOWN_AT_ROOT_ATTACHED;
        if paths.base.is_some() {
            flags |= filesystem::CHOWN_AT_BASE_ATTACHED;
        }
        if request.flags & posix::CHOWN_NOFOLLOW != 0 {
            flags |= filesystem::CHOWN_AT_NOFOLLOW;
        }
        let payload = self.credential_payload(
            request.effective_uid,
            request.effective_gid,
            &request.supplementary_groups,
            Self::explicit_base_policy(request.base, paths.base),
            &request.path,
        )?;
        self.empty_call(
            filesystem::Header {
                opcode: filesystem::OP_CHOWN_AT,
                request_id: 17,
                node_id: u64::from(request.uid) | (u64::from(request.gid) << 32),
                length: payload.len() as u32,
                flags,
                ..filesystem::Header::default()
            },
            &payload,
            Self::path_handles(paths)?,
        )
    }

    fn access_at(
        &mut self,
        request: &posix_service::PreparedAccess,
        paths: posix_service::PathObjects<mochi_user_platform::handle::Handle>,
    ) -> Result<(), i32> {
        use mochios_filesystem_protocol as filesystem;
        use mochios_posix_protocol as posix;
        let mut flags = filesystem::ACCESS_AT_ROOT_ATTACHED;
        if paths.base.is_some() {
            flags |= filesystem::ACCESS_AT_BASE_ATTACHED;
        }
        for (source, target) in [
            (posix::ACCESS_READ, filesystem::ACCESS_AT_READ),
            (posix::ACCESS_WRITE, filesystem::ACCESS_AT_WRITE),
            (posix::ACCESS_EXECUTE, filesystem::ACCESS_AT_EXECUTE),
        ] {
            if request.modes & source != 0 {
                flags |= target;
            }
        }
        if request.flags & posix::ACCESS_NOFOLLOW != 0 {
            flags |= filesystem::ACCESS_AT_NOFOLLOW;
        }
        let handles = Self::path_handles(paths)?;
        let payload = self.credential_payload(
            request.uid,
            request.gid,
            &request.supplementary_groups,
            Self::explicit_base_policy(request.base, paths.base),
            &request.path,
        )?;
        self.empty_call(
            filesystem::Header {
                opcode: filesystem::OP_ACCESS_AT,
                request_id: 4,
                length: payload.len() as u32,
                flags,
                ..filesystem::Header::default()
            },
            &payload,
            handles,
        )
    }

    fn retain_object(
        &mut self,
        object: posix_service::AttachedObject<mochi_user_platform::handle::Handle>,
    ) -> Result<posix_service::AttachedObject<mochi_user_platform::handle::Handle>, i32> {
        use mochi_user_platform as platform;

        if object.rights & platform::handle::HANDLE_RIGHT_DUPLICATE == 0 {
            return Err(-13);
        }
        let handle = platform::handle::duplicate(object.handle, object.rights)
            .map_err(|error| mochios_posix_protocol::status::normalize_failure(error.raw()))?;
        Ok(posix_service::AttachedObject {
            handle,
            rights: object.rights,
        })
    }

    fn release_object(
        &mut self,
        object: posix_service::AttachedObject<mochi_user_platform::handle::Handle>,
    ) {
        let _ = mochi_user_platform::handle::close(object.handle);
    }

    fn directory_path(
        &mut self,
        root: posix_service::AttachedObject<mochi_user_platform::handle::Handle>,
        directory: posix_service::AttachedObject<mochi_user_platform::handle::Handle>,
    ) -> Result<Vec<u8>, i32> {
        use mochios_filesystem_protocol as filesystem;

        let header = filesystem::Header {
            opcode: filesystem::OP_PATH_HANDLE,
            request_id: 5,
            ..filesystem::Header::default()
        };
        let mut request = [0u8; filesystem::HEADER_LEN];
        let request_len = filesystem::encode(header, &[], &mut request).map_err(|_| -22)?;
        let mut response = vec![0u8; filesystem::MAX_MESSAGE_LEN];
        let mut handles = Self::path_handles(posix_service::PathObjects {
            root,
            base: Some(directory),
        })?;
        let received = match self.call(&request[..request_len], &mut response, &mut handles) {
            Ok(received) => received,
            Err(_) => {
                close_runtime_handles(&handles);
                return Err(-5);
            }
        };
        close_runtime_handles(&handles);
        let length = (received & 0xffff_ffff) as usize;
        let bytes = response.get(..length).ok_or(-5)?;
        let (response, payload) = filesystem::decode(bytes).map_err(|_| -5)?;
        if response.opcode != filesystem::OP_STATUS || response.status != 0 {
            return Err(if response.status == 0 {
                -5
            } else {
                response.status
            });
        }
        Ok(payload.to_vec())
    }
}

#[cfg(target_os = "mochios")]
fn filesystem_status_to_posix(
    status: mochios_filesystem_protocol::NodeStatus,
) -> Result<mochios_posix_protocol::FileStatus, i32> {
    posix_service::filesystem_metadata::translate(status)
}

#[cfg(target_os = "mochios")]
fn close_runtime_handles(handles: &mochi_user_platform::ipc::IpcObjectHandles) {
    for handle in handles.handles.iter().take(handles.count as usize) {
        let _ = mochi_user_platform::handle::close(handle.handle);
    }
}

#[cfg(not(target_os = "mochios"))]
fn main() {}
