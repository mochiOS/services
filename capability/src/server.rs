use alloc::string::String;
use alloc::vec::Vec;

use mochi_user_platform as platform;
use sha2::{Digest, Sha256};

use crate::app_spawn::{SPAWN_APP_OPCODE, spawn_application_from_manifest};
use crate::persistent_grant::{
    authorize_persistent_capability, has_persistent_grant, install_posix_endpoint,
};
use crate::policy::needs_app_prompt;
use crate::resolver::{
    CapabilityDenyReason, encode_exec_authorization_args, encode_identity_args, encode_nul_list,
    resolve_capabilities_for_path,
};
use crate::state::CapabilityServiceState;

const REPLY_OK: u64 = 0;

// This protocol carries positive POSIX wire errors, not native mechanism tags
// or newlib C errno values. Only successful replies may carry zero.
fn error_status(error: mochi_user_syscall::SysError) -> u64 {
    u64::from(mochios_posix_protocol::status::normalize_failure(error.raw()).unsigned_abs())
}

fn capability_reply(sender: u64, status: u64) {
    let status = if status == REPLY_OK {
        REPLY_OK
    } else {
        error_status(mochi_user_syscall::SysError::from_raw(status as i64))
    };
    let _ = platform::ipc::reply(sender, &status.to_le_bytes());
}

fn retained_reply(reply: crate::execution_requests::Reply) {
    if reply.spawn {
        reply_spawn(
            reply.target,
            reply.result.and_then(|()| {
                reply
                    .process
                    .ok_or_else(|| mochi_user_syscall::SysError::from_raw(-5))
            }),
        );
    } else {
        capability_reply(
            reply.target,
            reply.result.err().map(error_status).unwrap_or(REPLY_OK),
        );
    }
}

/// Both image transports converge after one bounded authenticated capture.
/// Return a presentation only when the registry owns the original call.
fn dispatch_captured(
    captured: crate::signed_image::Captured<'_>,
    policy: &crate::policy::AppPromptPolicy,
    generation: u64,
    reservation: crate::execution_requests::Reservation<'_>,
    controller: &mut crate::consent::Controller,
    frontends: &mut crate::execution_frontend::Frontends,
    authority: &mut impl crate::execution_frontend::Authority,
) -> Result<Option<(crate::consent::Offer, Option<u64>)>, mochi_user_syscall::SysError> {
    if !captured.selection.needs_consent(policy) {
        captured.authorize(policy)?;
        return Ok(None);
    }
    // Consent may install new grants only on the existing replacement path.
    if captured.key == platform::capability::SPAWN_IMAGE_KEY {
        return Err(mochi_user_syscall::SysError::from(
            mochi_user_syscall::NativeError::Unsupported.into_raw(),
        ));
    }
    let requester = crate::consent_peer::capture(captured.sender)?;
    if captured
        .selection
        .authorize_remembered(&requester, captured.key)?
    {
        return Ok(None);
    }
    frontends
        .begin(
            reservation,
            controller,
            captured.selection,
            captured.source,
            requester,
            captured.key,
            generation,
            platform::time::monotonic_nanoseconds()?,
            authority,
        )
        .map(Some)
}

fn deliver_prompt(
    requests: &mut crate::execution_requests::Registry,
    controller: &mut crate::consent::Controller,
    frontends: &mut crate::execution_frontend::Frontends,
    authority: &mut impl crate::execution_frontend::Authority,
    offer: crate::consent::Offer,
    destination: Option<u64>,
) {
    let Some(destination) = destination else {
        return;
    };
    let result = (|| {
        let mut bytes = [0; platform::capability::consent::question::MAX_BYTES];
        let length = requests.write_prompt(
            offer.correlation,
            frontends.presenter_instance(offer.correlation)?,
            platform::time::monotonic_nanoseconds()?,
            &mut bytes,
        )?;
        platform::ipc::reply(destination, &bytes[..length]).map(|_| ())
    })();
    if result.is_err() {
        frontends.cancel(
            requests,
            controller,
            mochi_user_syscall::NativeError::PeerClosed,
            authority,
            retained_reply,
        );
    }
}

fn receive_failure(
    requests: &mut crate::execution_requests::Registry,
    controller: &mut crate::consent::Controller,
    error: mochi_user_syscall::SysError,
) -> ! {
    requests.abort(controller, error, retained_reply);
    platform::logln!(
        "capability.service: receive wait failed raw={}",
        error.raw()
    );
    platform::process::exit(1)
}

fn close_received_handles(handles: &platform::ipc::IpcObjectHandles) {
    let count = core::cmp::min(handles.count as usize, handles.handles.len());
    for attached in &handles.handles[..count] {
        if attached.handle != 0 {
            let _ = platform::handle::close(attached.handle);
        }
    }
}

fn reply_capabilities(sender: u64, result: Result<Vec<String>, mochi_user_syscall::SysError>) {
    let (status, capabilities) = match result {
        Ok(caps) => (REPLY_OK, encode_nul_list(&caps)),
        Err(err) => {
            let status = error_status(err);
            (status, Vec::new())
        }
    };
    let reply = platform::capability::encode_resolve_capabilities_reply(status, &capabilities);
    let _ = platform::ipc::reply(sender, &reply);
}

fn reply_execution_security(
    sender: u64,
    result: Result<(Vec<String>, Vec<String>), mochi_user_syscall::SysError>,
) {
    let (status, identity, capabilities) = match result {
        Ok((identity, capabilities)) => (
            REPLY_OK,
            encode_nul_list(&identity),
            encode_nul_list(&capabilities),
        ),
        Err(error) => (error_status(error), Vec::new(), Vec::new()),
    };
    let reply = platform::capability::encode_resolve_execution_security_reply(
        status,
        &identity,
        &capabilities,
    );
    match reply {
        Ok(reply) => {
            let _ = platform::ipc::reply(sender, &reply);
        }
        Err(_) => capability_reply(sender, mochi_user_syscall::EINVAL),
    }
}

fn reply_spawn(sender: u64, result: Result<u64, mochi_user_syscall::SysError>) {
    let mut reply = [0u8; 16];
    match result {
        Ok(pid) => {
            reply[..8].copy_from_slice(&0u64.to_le_bytes());
            reply[8..16].copy_from_slice(&pid.to_le_bytes());
        }
        Err(err) => {
            reply[..8].copy_from_slice(&error_status(err).to_le_bytes());
        }
    }
    let _ = platform::ipc::reply(sender, &reply);
}

fn parse_persistent_query(
    buf: &[u8],
) -> Result<platform::capability::CapabilityRequest, mochi_user_syscall::SysError> {
    platform::capability::decode_request(buf)
        .map_err(|_| mochi_user_syscall::SysError::from_raw(mochi_user_syscall::EINVAL as i64))
}

/// Initialize the common native endpoint before any stopped child can receive
/// startup-scoped resource references. Serving begins after bootstrap launches.
pub(crate) fn initialize_endpoint() -> Result<u32, mochi_user_syscall::SysError> {
    platform::ipc::create()?;
    let endpoint = platform::ipc::create_handle()?;
    crate::resource_tokens::initialize(endpoint)?;
    crate::executable_tokens::initialize(endpoint)?;
    Ok(endpoint)
}

pub(crate) fn serve_capability_requests(mut state: CapabilityServiceState, receive_object: u32) -> ! {
    // An authenticated handoff permanently replaces this bootstrap reader.
    let mut authorization_reader: crate::resolver::FileReader = crate::bootstrap_file::read_file;
    let mut execution_requests = match crate::execution_requests::Registry::new() {
        Ok(registry) => registry,
        Err(error) => {
            platform::logln!(
                "capability.service: execution retention allocation failed raw={}",
                error.raw()
            );
            platform::process::exit(1)
        }
    };
    platform::logln!("capability.service: ready");
    let mut buf = zeroize::Zeroizing::new([0u8; 8192]);
    let mut wait_items =
        [mochi_user_syscall::HandleWaitItem::default(); mnu_abi::HANDLE_WAIT_MANY_MAX_ITEMS];
    let mut input_authority: Option<crate::consent_input::Channel> = None;
    let mut display_authority: Option<crate::consent_presentation::Channel> = None;
    let mut desktop_sessions = crate::consent_presentation::Sessions::default();
    let mut frontends = crate::execution_frontend::Frontends::new();
    let mut standard_apps = crate::standard_apps::Controller::default();
    let package_approvals = alloc::rc::Rc::new(core::cell::RefCell::new(
        crate::package_approval::Registry::default(),
    ));
    #[cfg(mochios_presentation_probe_307)]
    let mut presentation_probe: Option<crate::presentation_probe::Probe> = None;
    #[cfg(mochios_consent_input_probe_306)]
    let mut input_probe: Option<crate::consent_input_probe::Probe> = None;
    loop {
        use zeroize::Zeroize;
        buf.zeroize();
        package_approvals.borrow_mut().maintain(
            platform::time::monotonic_nanoseconds().unwrap_or(u64::MAX),
            state.authorization_generation,
        );
        // Check deadlines before every receive, including under message load.
        if execution_requests.len() != 0 {
            execution_requests.invalidate_policy(
                &mut state.consent,
                state.authorization_generation,
                retained_reply,
            );
            let now = match platform::time::monotonic_nanoseconds() {
                Ok(now) => now,
                Err(error) => receive_failure(&mut execution_requests, &mut state.consent, error),
            };
            if let Err(error) = execution_requests.expire(&mut state.consent, now, retained_reply) {
                receive_failure(&mut execution_requests, &mut state.consent, error);
            }
            execution_requests.reap(
                &mut state.consent,
                |handle| {
                    platform::process::handle_status(handle)
                        .map(|status| status.state == mnu_abi::PROCESS_STATE_EXITED)
                },
                retained_reply,
            );
        }
        {
            let mut authority = crate::execution_frontend::native::Native {
                trusted: &state.trusted_images,
                sessions: &desktop_sessions,
                display: display_authority.as_ref(),
                input: input_authority.as_mut(),
            };
            frontends.maintain(
                &mut execution_requests,
                &mut state.consent,
                &mut authority,
                retained_reply,
            );
        }
        let mut attached = platform::ipc::IpcObjectHandles::default();
        let msg = match platform::ipc::try_wait_object_handles(&mut buf[..], &mut attached) {
            Ok(msg) => msg,
            Err(error)
                if error.raw() == mochi_user_syscall::NativeError::NotReady.into_raw() as i64 =>
            {
                let mut count = match execution_requests.wait_items(receive_object, &mut wait_items)
                {
                    Ok(count) => count,
                    Err(error) => {
                        receive_failure(&mut execution_requests, &mut state.consent, error)
                    }
                };
                frontends.process_handles(|handle| {
                    // MAX_PENDING source owners plus three frontend owners
                    // fit in the existing generic wait-many ABI bound.
                    assert!(count < wait_items.len());
                    wait_items[count] = mochi_user_syscall::HandleWaitItem {
                        handle,
                        interests: mnu_abi::HANDLE_SIGNAL_TERMINATED,
                        ..Default::default()
                    };
                    count += 1;
                });
                package_approvals.borrow().processes(|handle| {
                    assert!(count < wait_items.len());
                    wait_items[count] = mochi_user_syscall::HandleWaitItem {
                        handle,
                        interests: mnu_abi::HANDLE_SIGNAL_TERMINATED,
                        ..Default::default()
                    };
                    count += 1;
                });
                let deadline = execution_requests
                    .next_deadline()
                    .unwrap_or(mnu_abi::HANDLE_WAIT_INFINITE)
                    .min(package_approvals.borrow().deadline());
                if let Err(error) = platform::process::wait_many(&mut wait_items[..count], deadline)
                {
                    if error.raw() != mochi_user_syscall::NativeError::NotReady.into_raw() as i64 {
                        receive_failure(&mut execution_requests, &mut state.consent, error);
                    }
                }
                continue;
            }
            Err(error) => receive_failure(&mut execution_requests, &mut state.consent, error),
        };
        let sender = msg >> 32;
        let len = (msg & 0xffff_ffff) as usize;
        let slice = &buf[..len.min(buf.len())];
        let opcode = if slice.len() >= 4 {
            u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])
        } else {
            0
        };
        if opcode == mnu_abi::provider::MAGIC {
            let released = crate::executable_tokens::release(slice, &attached) || crate::resource_tokens::release(slice, &attached);
            close_received_handles(&attached);
            if !released { capability_reply(sender, 13); }
            continue;
        }
        if opcode == platform::capability::application_data::OPCODE {
            let result = crate::application_data::request(sender, slice, &attached);
            close_received_handles(&attached);
            match result {
                Ok(object) => {
                    let mut objects = platform::ipc::IpcObjectHandles::default(); objects.count = 1;
                    objects.handles[0] = platform::ipc::IpcObjectHandle { handle: object.handle, reserved: 0, rights: object.rights };
                    let _ = platform::ipc::reply_object_handles(sender, &0i64.to_le_bytes(), &objects);
                    let _ = platform::handle::close(object.handle);
                }
                Err(error) => { let _ = platform::ipc::reply(sender, &(-(error_status(error) as i64)).to_le_bytes()); }
            }
            continue;
        }
        if opcode == platform::capability::executables::LINK_OPCODE {
            let result = crate::replayed_exec::link(
                &state, sender, slice, &attached, &mut execution_requests,
            );
            close_received_handles(&attached);
            match result {
                Ok(linked) => linked.reply(sender),
                Err(error) => capability_reply(sender, error_status(error)),
            }
            continue;
        }
        if opcode == platform::capability::executables::OPCODE {
            let result = crate::executable_tokens::request(&state, sender, slice, &attached);
            close_received_handles(&attached);
            match result {
                Ok(object) => {
                    let mut objects = platform::ipc::IpcObjectHandles::default(); objects.count = 1;
                    objects.handles[0] = platform::ipc::IpcObjectHandle { handle: object.handle, reserved: 0, rights: object.rights };
                    let _ = platform::ipc::reply_object_handles(sender, &0i64.to_le_bytes(), &objects);
                    let _ = platform::handle::close(object.handle);
                }
                Err(error) => { let _ = platform::ipc::reply(sender, &(-(error_status(error) as i64)).to_le_bytes()); }
            }
            continue;
        }
        if opcode == platform::capability::resources::OPCODE {
            let result = crate::resource_tokens::request(sender, slice, &attached);
            close_received_handles(&attached);
            match result {
                Ok(Some(object)) => {
                    let mut objects = platform::ipc::IpcObjectHandles::default(); objects.count = 1;
                    objects.handles[0] = platform::ipc::IpcObjectHandle { handle: object.handle, reserved: 0, rights: object.rights };
                    let _ = platform::ipc::reply_object_handles(sender, &0i64.to_le_bytes(), &objects);
                    let _ = platform::handle::close(object.handle);
                }
                Ok(None) => { let _ = platform::ipc::reply(sender, &0i64.to_le_bytes()); }
                Err(error) => { let _ = platform::ipc::reply(sender, &(-(error_status(error) as i64)).to_le_bytes()); }
            }
            continue;
        }
        if opcode == platform::pci::MAGIC {
            let result = if attached.count == 0 && attached.is_user_delivery() {
                crate::pci_resources::request(sender, slice)
            } else {
                Err(mochi_user_syscall::SysError::from_raw(-22))
            };
            close_received_handles(&attached);
            let mut reply = [0; 16];
            let (status, value) = match result {
                Ok(value) => (0i64, u64::from(value)),
                Err(error) => (error.raw(), 0),
            };
            reply[..8].copy_from_slice(&status.to_le_bytes());
            reply[8..].copy_from_slice(&value.to_le_bytes());
            let _ = platform::ipc::reply(sender, &reply);
            continue;
        }
        #[cfg(mochios_presentation_probe_307)]
        if matches!(
            opcode,
            crate::presentation_probe::HELLO | crate::presentation_probe::STATUS
        ) {
            let result = (|| {
                if slice.len() != 4 || attached.count != 0 || !attached.is_user_delivery() {
                    return Err(mochi_user_syscall::SysError::from_raw(-22));
                }
                let channel = display_authority
                    .as_ref()
                    .ok_or_else(|| mochi_user_syscall::SysError::from_raw(-13))?;
                if opcode == crate::presentation_probe::HELLO {
                    if presentation_probe.is_some() {
                        return Err(mochi_user_syscall::SysError::from_raw(-16));
                    }
                    let (probe, reply) = crate::presentation_probe::Probe::begin(
                        sender,
                        &state.trusted_images,
                        channel,
                    )?;
                    presentation_probe = Some(probe);
                    Ok(reply)
                } else {
                    presentation_probe
                        .as_ref()
                        .ok_or_else(|| mochi_user_syscall::SysError::from_raw(-2))?
                        .status(sender, &state.trusted_images, channel)
                }
            })();
            close_received_handles(&attached);
            match result {
                Ok(reply) => {
                    let _ = platform::ipc::reply(sender, &reply);
                }
                Err(error) => capability_reply(sender, error_status(error)),
            }
            continue;
        }
        #[cfg(mochios_process_domain_probe_308)]
        if opcode == u32::from_le_bytes(*b"DM08") {
            let result = (|| {
                if slice.len() != 4 || attached.count != 0 || !attached.is_user_delivery() {
                    return Err(mochi_user_syscall::SysError::from_raw(-22));
                }
                let requester = crate::consent_peer::capture(sender)?;
                let channel = display_authority
                    .as_ref()
                    .ok_or_else(|| mochi_user_syscall::SysError::from_raw(-13))?;
                desktop_sessions.authenticate_member(channel, &requester)?;
                if state.trusted_images.role(&requester)?
                    != Some(crate::trusted_images::Role::TextPrompt)
                {
                    return Err(mochi_user_syscall::SysError::from_raw(-13));
                }
                Ok(())
            })();
            close_received_handles(&attached);
            capability_reply(sender, result.err().map_or(0, error_status));
            continue;
        }
        if opcode == platform::capability::presentation::SESSION_OPCODE {
            let result = (|| {
                if !attached.is_user_delivery() {
                    return Err(mochi_user_syscall::SysError::from_raw(
                        mochi_user_syscall::EACCES as i64,
                    ));
                }
                let context =
                    platform::capability::presentation::decode_session(slice).map_err(|_| {
                        mochi_user_syscall::SysError::from_raw(mochi_user_syscall::EINVAL as i64)
                    })?;
                let domain = if context.active {
                    if attached.count != 1
                        || attached.handles[0].handle == 0
                        || attached.handles[0].reserved != 0
                        || attached.handles[0].rights != platform::handle::HANDLE_RIGHT_TRANSFER
                    {
                        return Err(mochi_user_syscall::SysError::from_raw(-22));
                    }
                    let domain =
                        crate::consent_presentation::DomainReference(attached.handles[0].handle);
                    attached.handles[0] = Default::default();
                    attached.count = 0;
                    Some(domain)
                } else {
                    if attached.count != 0 {
                        return Err(mochi_user_syscall::SysError::from_raw(-22));
                    }
                    None
                };
                // Revoke pending observations before any remote publication.
                // No renderer reply can keep a previous session alive.
                let generation = state.authorization_generation;
                desktop_sessions.publish(
                    sender,
                    context,
                    domain,
                    &state.trusted_images,
                    &mut display_authority,
                    || {
                        execution_requests.cancel_all(
                            &mut state.consent,
                            mochi_user_syscall::NativeError::AccessDenied,
                            retained_reply,
                        );
                        state.consent.observe(
                            |_, _, _| crate::consent::Current {
                                requester: None,
                                presenter: None,
                                input: None,
                                session: None,
                                policy_generation: generation,
                                foreground: false,
                            },
                            |_, _| {},
                        );
                        if let Some(channel) = input_authority.as_mut() {
                            let _ = channel.cancel();
                        }
                    },
                )?;
                Ok(())
            })();
            close_received_handles(&attached);
            capability_reply(sender, result.err().map_or(0, error_status));
            continue;
        }
        #[cfg(mochios_consent_input_probe_306)]
        if opcode == crate::consent_input_probe::START {
            if slice.len() != 4
                || attached.count != 0
                || !attached.is_user_delivery()
                || platform::capability::check_thread(sender, "capabilities.manage") != Ok(1)
            {
                close_received_handles(&attached);
                capability_reply(sender, 13);
                continue;
            }
            let (probe, event) = crate::consent_input_probe::Probe::start(
                sender,
                &mut state.consent,
                input_authority.as_mut().expect("installed input authority"),
            )
            .expect("native consent input probe start");
            input_probe = Some(probe);
            let _ = platform::ipc::reply(
                sender,
                &platform::capability::input_authority::encode_event(event).unwrap(),
            );
            continue;
        }
        if opcode == platform::capability::input_authority::INSTALL_OPCODE {
            let result = (|| {
                if slice.len() != 4
                    || attached.count != 0
                    || !attached.is_user_delivery()
                    || platform::capability::check_thread(sender, "capabilities.manage") != Ok(1)
                    || state.consent.len() != 0
                {
                    return Err(mochi_user_syscall::SysError::from_raw(
                        mochi_user_syscall::EACCES as i64,
                    ));
                }
                if let Some(channel) = &input_authority {
                    channel.current()?;
                } else {
                    input_authority = Some(crate::consent_input::Channel::connect(
                        &state.trusted_images,
                    )?);
                }
                Ok(())
            })();
            close_received_handles(&attached);
            capability_reply(sender, result.err().map_or(0, error_status));
            continue;
        }
        if opcode == platform::capability::input_authority::EVENT_OPCODE {
            let result = (|| {
                if attached.count != 0 || !attached.is_user_delivery() {
                    return Err(mochi_user_syscall::SysError::from_raw(
                        mochi_user_syscall::EACCES as i64,
                    ));
                }
                let channel = input_authority.as_mut().ok_or_else(|| {
                    mochi_user_syscall::SysError::from_raw(mochi_user_syscall::EACCES as i64)
                })?;
                let event = channel.receive(sender, slice)?;
                let transition = event.observation.transition.into();
                state
                    .consent
                    .input(
                        channel.route().source,
                        event.correlation,
                        channel.route(),
                        event.observation.serial,
                        transition,
                        platform::time::monotonic_nanoseconds()?,
                    )
                    .map_err(|_| {
                        mochi_user_syscall::SysError::from_raw(mochi_user_syscall::EACCES as i64)
                    })?;
                frontends.observe_text_input(event);
                #[cfg(mochios_consent_input_probe_306)]
                if let Some(probe) = input_probe.as_mut() {
                    if probe
                        .observe(event, &mut state.consent, channel)
                        .expect("native input evidence checks")
                    {
                        input_probe = None;
                    }
                }
                Ok(())
            })();
            close_received_handles(&attached);
            capability_reply(sender, result.err().map_or(0, error_status));
            continue;
        }
        #[cfg(mochios_verified_launch_probe_305)]
        if opcode == u32::from_le_bytes(*b"MR05") {
            let role = crate::consent_peer::capture(sender)
                .and_then(|peer| state.trusted_images.role(&peer));
            let status = if slice.len() == 4
                && attached.count == 0
                && matches!(role, Ok(Some(crate::trusted_images::Role::TextPrompt)))
            {
                0
            } else {
                mochi_user_syscall::EACCES
            };
            close_received_handles(&attached);
            capability_reply(sender, status);
            continue;
        }
        if opcode == platform::capability::consent::frontend::TEXT_POLL_OPCODE
            || opcode == platform::capability::consent::frontend::TEXT_RELEASE_OPCODE
        {
            use platform::capability::consent::{frontend as wire, prompt};
            let mut output = [0; platform::capability::consent::question::MAX_BYTES];
            let result = (|| {
                let release = wire::decode_text_poll(slice)
                    .map_err(|_| mochi_user_syscall::SysError::from_raw(-22))?;
                if !attached.is_user_delivery()
                    || attached.count != 1
                    || attached.handles[0].handle == 0
                    || attached.handles[0].reserved != 0
                    || attached.handles[0].rights
                        != (platform::handle::HANDLE_RIGHT_CONTROL
                            | platform::handle::HANDLE_RIGHT_TRANSFER)
                {
                    return Err(mochi_user_syscall::SysError::from_raw(-22));
                }
                let peer = crate::consent_peer::capture(sender)?;
                let mut authority = crate::execution_frontend::native::Native {
                    trusted: &state.trusted_images,
                    sessions: &desktop_sessions,
                    display: display_authority.as_ref(),
                    input: input_authority.as_mut(),
                };
                if release {
                    frontends.release_text(
                        &mut execution_requests,
                        &mut state.consent,
                        &peer,
                        attached.handles[0].handle,
                        &mut authority,
                        retained_reply,
                    )?;
                    Ok(None)
                } else {
                    let master = crate::consent_peer::ProcessReference(attached.handles[0].handle);
                    attached.handles[0].handle = 0;
                    match frontends.poll_text(peer, master, &authority)? {
                        Some(correlation) => execution_requests
                            .write_prompt(
                                correlation,
                                frontends.presenter_instance(correlation)?,
                                platform::time::monotonic_nanoseconds()?,
                                &mut output,
                            )
                            .map(Some),
                        None => Ok(None),
                    }
                }
            })();
            close_received_handles(&attached);
            match result {
                Ok(Some(length)) => {
                    let _ = platform::ipc::reply(sender, &output[..length]);
                }
                Ok(None) => capability_reply(sender, REPLY_OK),
                Err(reason) => capability_reply(sender, error_status(reason)),
            }
            continue;
        }
        if opcode == platform::capability::consent::frontend::WAIT_OPCODE
            || opcode == platform::capability::consent::frontend::COMMAND_OPCODE
            || opcode == platform::capability::administrator::AUTHENTICATE_OPCODE
        {
            use platform::capability::consent::frontend as wire;
            let result = (|| {
                if attached.count != 0 || !attached.is_user_delivery() {
                    return Err(mochi_user_syscall::SysError::from_raw(-22));
                }
                let peer = crate::consent_peer::capture(sender)?;
                let mut authority = crate::execution_frontend::native::Native {
                    trusted: &state.trusted_images,
                    sessions: &desktop_sessions,
                    display: display_authority.as_ref(),
                    input: input_authority.as_mut(),
                };
                if opcode == wire::WAIT_OPCODE {
                    let kind = wire::decode_wait(slice)
                        .map_err(|_| mochi_user_syscall::SysError::from_raw(-22))?;
                    if kind != wire::Kind::Graphical {
                        return Err(mochi_user_syscall::SysError::from_raw(-22));
                    }
                    frontends.wait(peer, kind, &authority)?;
                    Ok(true)
                } else {
                    let credentials =
                        if opcode == platform::capability::administrator::AUTHENTICATE_OPCODE {
                            Some(
                                platform::capability::administrator::decode_credentials(slice)
                                    .map_err(|_| mochi_user_syscall::SysError::from_raw(-22))?,
                            )
                        } else {
                            None
                        };
                    let (correlation, action) = if let Some(credentials) = &credentials {
                        (
                            credentials.correlation,
                            wire::Action::Decide(platform::capability::consent::Choice::AllowOnce),
                        )
                    } else {
                        wire::decode(slice)
                            .map_err(|_| mochi_user_syscall::SysError::from_raw(-22))?
                    };
                    frontends.command_credentials(
                        &mut execution_requests,
                        &mut state.consent,
                        &peer,
                        correlation,
                        action,
                        state.authorization_generation,
                        platform::time::monotonic_nanoseconds()?,
                        &mut authority,
                        retained_reply,
                        credentials,
                    )?;
                    Ok(false)
                }
            })();
            close_received_handles(&attached);
            match result {
                Ok(true) => {}
                Ok(false) => capability_reply(sender, 0),
                Err(reason) => capability_reply(sender, error_status(reason)),
            }
            continue;
        }
        if opcode == platform::capability::consent::prompt::FETCH_OPCODE {
            use platform::capability::consent::prompt;
            let mut output = [0; platform::capability::consent::question::MAX_BYTES];
            let result = (|| {
                if attached.count != 0 || !attached.is_user_delivery() {
                    return Err(mochi_user_syscall::SysError::from_raw(-22));
                }
                let correlation = prompt::decode_fetch(slice)
                    .map_err(|_| mochi_user_syscall::SysError::from_raw(-22))?;
                let presenter = crate::consent_peer::capture(sender)?;
                execution_requests.write_prompt(
                    correlation,
                    presenter.instance,
                    platform::time::monotonic_nanoseconds()?,
                    &mut output,
                )
            })();
            close_received_handles(&attached);
            match result {
                Ok(length) => {
                    let _ = platform::ipc::reply(sender, &output[..length]);
                }
                Err(error) => capability_reply(sender, error_status(error)),
            }
            continue;
        }
        if opcode == platform::capability::INSTALL_POSIX_ENDPOINT_OPCODE {
            let valid_attachment = attached.is_user_delivery()
                && attached.count == 1
                && attached.handles[0].handle != 0
                && attached.handles[0].reserved == 0
                && attached.handles[0].rights & platform::handle::HANDLE_RIGHT_SEND != 0;
            let status = if slice.len() != core::mem::size_of::<u32>() || !valid_attachment {
                mochi_user_syscall::EINVAL
            } else if platform::capability::check_thread(sender, "capabilities.manage") != Ok(1) {
                mochi_user_syscall::EACCES
            } else {
                let endpoint = attached.handles[0].handle;
                attached.handles[0].handle = 0;
                install_posix_endpoint(endpoint)
                    .and_then(|_| {
                        authorization_reader = crate::persistent_grant::read_file;
                        // Mutable Data packages become visible only through
                        // the runtime filesystem and authenticated session.
                        state.refresh_package_index()
                    })
                    .map(|_| REPLY_OK)
                    .unwrap_or_else(error_status)
            };
            close_received_handles(&attached);
            if status != REPLY_OK {
                let _ = platform::write_fmt(
                    platform::io::STDERR,
                    format_args!(
                        "capability.service: POSIX endpoint handoff failed status={}\n",
                        status as i64
                    ),
                );
            }
            capability_reply(sender, status);
            continue;
        }
        if opcode == mochios_package_protocol::provisioning::OPCODE {
            use mochios_package_protocol::provisioning as wire;
            let result = (|| {
                let request = wire::decode_request(slice)
                    .map_err(|_| mochi_user_syscall::SysError::from_raw(-22))?;
                if !attached.is_user_delivery() { return Err(mochi_user_syscall::SysError::from_raw(-13)); }
                let peer = crate::consent_peer::capture(sender)?;
                if !crate::standard_apps::trusted(&peer) {
                    return Err(mochi_user_syscall::SysError::from_raw(-13));
                }
                let authority = crate::execution_frontend::native::Native {
                    trusted: &state.trusted_images, sessions: &desktop_sessions,
                    display: display_authority.as_ref(), input: None,
                };
                let session = crate::execution_frontend::Authority::session(&authority, &peer)?;
                let account = crate::execution_grant::requester_account(&peer)?;
                let now = platform::time::monotonic_nanoseconds()?;
                standard_apps.reconcile(&state.package_index)?;
                if matches!(request, wire::Request::Authorize) {
                    // Capture the same native immutable plan used by interactive
                    // approval. Only the policy decision differs, never commit.
                    let prepared = crate::package_approval::Prepared::capture(&peer,
                        &platform::capability::administrator::PACKAGE_OPCODE.to_le_bytes(), &mut attached)?;
                    let binding = standard_apps.authorize(&peer, session, account, now,
                        &prepared.bytes, state.authorization_generation)?;
                    prepared.approve_provisioned(&package_approvals, &peer, binding,
                        now.checked_add(mochios_package_protocol::transaction::TIMEOUT_NS)
                            .ok_or_else(|| mochi_user_syscall::SysError::from_raw(-22))?, account)?;
                    capability_reply(sender, REPLY_OK);
                } else {
                    if attached.count != 0 { return Err(mochi_user_syscall::SysError::from_raw(-22)); }
                    standard_apps.request(request, &peer, session, account, now)?;
                    let mut bytes = [0; wire::MAX_SNAPSHOT];
                    let n = standard_apps.snapshot(&mut bytes)?;
                    let _ = platform::ipc::reply(sender, &bytes[..n]);
                }
                Ok(())
            })();
            close_received_handles(&attached);
            if let Err(reason) = result { capability_reply(sender, error_status(reason)); }
            continue;
        }
        if opcode == platform::capability::administrator::PACKAGE_CONNECT_OPCODE {
            let result = if slice.len() == 4 && attached.count == 0 && attached.is_user_delivery() {
                crate::package_approval::connect()
            } else {
                Err(mochi_user_syscall::SysError::from_raw(-22))
            };
            close_received_handles(&attached);
            match result {
                Ok((endpoint, canonical)) => {
                    let mut response = [0; 16];
                    response[8..16].copy_from_slice(&canonical.to_le_bytes());
                    let mut objects = platform::ipc::IpcObjectHandles::default();
                    objects.count = 1;
                    objects.handles[0] = platform::ipc::IpcObjectHandle {
                        handle: endpoint.0,
                        reserved: 0,
                        rights: platform::handle::HANDLE_RIGHT_SEND
                            | platform::handle::HANDLE_RIGHT_TRANSFER,
                    };
                    let _ = platform::ipc::reply_object_handles(sender, &response, &objects);
                }
                Err(reason) => capability_reply(sender, error_status(reason)),
            }
            continue;
        }
        if opcode == platform::capability::administrator::PACKAGE_CONSUME_OPCODE {
            let authority = crate::execution_frontend::native::Native {
                trusted: &state.trusted_images,
                sessions: &desktop_sessions,
                display: display_authority.as_ref(),
                input: None,
            };
            let result = package_approvals.borrow_mut().consume(
                sender,
                slice,
                &attached,
                state.authorization_generation,
                platform::time::monotonic_nanoseconds().unwrap_or(u64::MAX),
                &mut standard_apps,
                |peer| crate::execution_frontend::Authority::session(&authority, peer),
            );
            close_received_handles(&attached);
            capability_reply(sender, result.err().map(error_status).unwrap_or(REPLY_OK));
            continue;
        }
        if opcode == platform::capability::administrator::OPERATION_OPCODE
            || opcode == platform::capability::administrator::RUN_OPCODE
            || opcode == platform::capability::administrator::PACKAGE_OPCODE
        {
            let spawn = opcode == platform::capability::administrator::RUN_OPCODE;
            let result = (|| {
                // Do not capture another ELF while the protected seat is in
                // use. Keep unauthenticated requests outside the I/O path.
                if frontends.busy() {
                    return Err(mochi_user_syscall::SysError::from(
                        mochi_user_syscall::NativeError::NotReady.into_raw(),
                    ));
                }
                let requester = crate::consent_peer::capture(sender)?;
                let (request, source) = if spawn {
                    crate::administrator::Request::run(
                        &state.package_index,
                        &requester,
                        slice,
                        &mut attached,
                    )?
                } else if opcode == platform::capability::administrator::PACKAGE_OPCODE {
                    use mochios_package_protocol::transaction;
                    use sha2::{Digest, Sha256};
                    let prepared = crate::package_approval::Prepared::capture(&requester, slice, &mut attached)?;
                    // Only package.service can describe this handle. It checks the
                    // opt-in receipt at PREPARE and again at COMMIT.
                    let plan = transaction::decode_plan(&prepared.bytes, 0)
                        .map_err(|_| mochi_user_syscall::SysError::from_raw(-22))?;
                    if plan.mutation == transaction::Mutation::AutomaticUpdate {
                        if !crate::standard_apps::trusted(&requester) {
                            return Err(mochi_user_syscall::SysError::from_raw(-13));
                        }
                        let authority = crate::execution_frontend::native::Native {
                            trusted: &state.trusted_images, sessions: &desktop_sessions,
                            display: display_authority.as_ref(), input: None,
                        };
                        let session = crate::execution_frontend::Authority::session(&authority, &requester)?;
                        let account = crate::execution_grant::requester_account(&requester)?;
                        let digest = Sha256::digest(&prepared.bytes).into();
                        let binding = crate::consent::Binding {
                            requester: requester.instance, session,
                            policy_generation: state.authorization_generation,
                            source_digest: plan.source_digest, prepared_digest: digest,
                            requirements_digest: digest, action: crate::consent::Action::Operation,
                        };
                        let deadline = platform::time::monotonic_nanoseconds()?.checked_add(transaction::TIMEOUT_NS)
                            .ok_or_else(|| mochi_user_syscall::SysError::from_raw(-22))?;
                        prepared.approve(&package_approvals, &requester, binding, deadline, account)?;
                        capability_reply(sender, REPLY_OK);
                        return Ok(());
                    }
                    crate::administrator::Request::package(
                        &requester,
                        prepared,
                        alloc::rc::Rc::clone(&package_approvals),
                    )?
                } else {
                    if attached.count != 0 || !attached.is_user_delivery() {
                        return Err(mochi_user_syscall::SysError::from_raw(-22));
                    }
                    crate::administrator::Request::managed(&requester, slice)?
                };
                let reservation = execution_requests.reserve(sender, source.len())?;
                let mut authority = crate::execution_frontend::native::Native {
                    trusted: &state.trusted_images,
                    sessions: &desktop_sessions,
                    display: display_authority.as_ref(),
                    input: input_authority.as_mut(),
                };
                let (offer, destination) = frontends.begin(
                    reservation,
                    &mut state.consent,
                    crate::execution_approval::Selection::Administration(alloc::boxed::Box::new(
                        request,
                    )),
                    source,
                    requester,
                    "administrator",
                    state.authorization_generation,
                    platform::time::monotonic_nanoseconds()?,
                    &mut authority,
                )?;
                deliver_prompt(
                    &mut execution_requests,
                    &mut state.consent,
                    &mut frontends,
                    &mut authority,
                    offer,
                    destination,
                );
                Ok(())
            })();
            close_received_handles(&attached);
            if let Err(reason) = result {
                if spawn {
                    reply_spawn(sender, Err(reason));
                } else {
                    capability_reply(sender, error_status(reason));
                }
            }
            continue;
        }
        if opcode == platform::capability::application_launch::OPCODE {
            let result = (|| {
                if !attached.is_user_delivery()
                    || attached.count != 4
                    || attached.handles[0].handle == 0
                    || attached.handles[0].reserved != 0
                    || attached.handles[0].rights
                        != mochios_posix_protocol::read_scope::ATTACH_RIGHTS
                {
                    return Err(mochi_user_syscall::SysError::from_raw(
                        mochi_user_syscall::EINVAL as i64,
                    ));
                }
                let request =
                    platform::capability::application_launch::decode(slice).map_err(|_| {
                        mochi_user_syscall::SysError::from_raw(mochi_user_syscall::EINVAL as i64)
                    })?;
                let stdio =
                    crate::app_stdio::Stdio::new(&attached.handles[1..4], request.stdio_metadata)?;
                let endpoint = crate::persistent_grant::launch_endpoint()?;
                let result = crate::app_spawn::spawn_application_with_stdio(
                    &state.package_index,
                    &state.app_prompt_policy,
                    &state.trusted_images,
                    sender,
                    request,
                    endpoint,
                    mochios_posix_client::ObjectHandleAttachment {
                        handle: attached.handles[0].handle,
                        rights: attached.handles[0].rights,
                    },
                    &stdio,
                );
                let _ = platform::handle::close(endpoint);
                result
            })();
            close_received_handles(&attached);
            reply_spawn(sender, result);
            continue;
        }
        if opcode == SPAWN_APP_OPCODE {
            let required = platform::handle::HANDLE_RIGHT_SEND
                | platform::handle::HANDLE_RIGHT_DUPLICATE
                | platform::handle::HANDLE_RIGHT_TRANSFER;
            let valid = attached.count == 2
                && attached.is_user_delivery()
                && attached.handles[0].handle != 0
                && attached.handles[0].reserved == 0
                && attached.handles[0].rights == required
                && attached.handles[1].handle != 0
                && attached.handles[1].reserved == 0
                && attached.handles[1].rights == mochios_posix_protocol::read_scope::ATTACH_RIGHTS;
            let result = if valid {
                spawn_application_from_manifest(
                    &state.package_index,
                    &state.app_prompt_policy,
                    &state.trusted_images,
                    sender,
                    slice,
                    attached.handles[0].handle,
                    mochios_posix_client::ObjectHandleAttachment {
                        handle: attached.handles[1].handle,
                        rights: attached.handles[1].rights,
                    },
                )
            } else {
                Err(mochi_user_syscall::SysError::from_raw(
                    mochi_user_syscall::EINVAL as i64,
                ))
            };
            close_received_handles(&attached);
            reply_spawn(sender, result);
            continue;
        }
        if opcode == platform::capability::library_image::VERIFY_OPCODE {
            let result = crate::library_image::verify(&state, sender, slice, &attached);
            close_received_handles(&attached);
            let reply = match result {
                Ok(digest) => platform::capability::library_image::reply(0, Some(&digest)),
                Err(error) => platform::capability::library_image::reply(error_status(error), None),
            };
            let _ = platform::ipc::reply(sender, &reply);
            continue;
        }
        if opcode == platform::capability::prepared_exec::WITH_RESOURCES_OPCODE {
            let result = (|| {
                let length = crate::replayed_exec::length(slice)?;
                let _reservation = execution_requests.reserve_image(sender, length)?;
                crate::replayed_exec::authorize_resources(&state, sender, slice, &attached)
            })();
            close_received_handles(&attached);
            match result {
                Ok(Some(token)) => {
                    let mut objects = platform::ipc::IpcObjectHandles::default(); objects.count = 2;
                    for (index, grant) in token.handles().iter().enumerate() {
                        objects.handles[index] = platform::ipc::IpcObjectHandle { handle: grant.source, reserved: 0, rights: grant.rights };
                    }
                    let _ = platform::ipc::reply_object_handles(sender, &0u64.to_le_bytes(), &objects);
                }
                Ok(None) => capability_reply(sender, 13),
                Err(error) => capability_reply(sender, error_status(error)),
            }
            continue;
        }
        if opcode == platform::capability::prepared_exec::OPCODE {
            let result = (|| {
                let length = crate::replayed_exec::length(slice)?;
                let _reservation = execution_requests.reserve_image(sender, length)?;
                crate::replayed_exec::authorize(&state, sender, slice, &attached)
            })();
            close_received_handles(&attached);
            capability_reply(
                sender,
                result.map(|_| REPLY_OK).unwrap_or_else(error_status),
            );
            continue;
        }
        if opcode == platform::capability::AUTHORIZE_EXEC_OBJECT_OPCODE {
            let result =
                crate::object_image::prepare(sender, slice, &attached).and_then(|source| {
                    let reservation = execution_requests.reserve_image(sender, source.length())?;
                    if source.authorize_installed(&state)? {
                        return Ok(false);
                    }
                    let captured = source.captured(&state)?;
                    let mut authority = crate::execution_frontend::native::Native {
                        trusted: &state.trusted_images,
                        sessions: &desktop_sessions,
                        display: display_authority.as_ref(),
                        input: input_authority.as_mut(),
                    };
                    let deferred = dispatch_captured(
                        captured,
                        &state.app_prompt_policy,
                        state.authorization_generation,
                        reservation,
                        &mut state.consent,
                        &mut frontends,
                        &mut authority,
                    )?;
                    if let Some((offer, destination)) = deferred {
                        deliver_prompt(
                            &mut execution_requests,
                            &mut state.consent,
                            &mut frontends,
                            &mut authority,
                            offer,
                            destination,
                        );
                        Ok(true)
                    } else {
                        Ok(false)
                    }
                });
            close_received_handles(&attached);
            match result {
                Ok(true) => {}
                Ok(false) => capability_reply(sender, REPLY_OK),
                Err(reason) => capability_reply(sender, error_status(reason)),
            }
            continue;
        }
        if opcode == platform::capability::signed_image::AUTHORIZE_OPCODE {
            let result =
                crate::signed_image::prepare(sender, slice, &attached).and_then(|source| {
                    let reservation = execution_requests.reserve_image(sender, source.length())?;
                    let captured = source.captured(&state)?;
                    let mut authority = crate::execution_frontend::native::Native {
                        trusted: &state.trusted_images,
                        sessions: &desktop_sessions,
                        display: display_authority.as_ref(),
                        input: input_authority.as_mut(),
                    };
                    let deferred = dispatch_captured(
                        captured,
                        &state.app_prompt_policy,
                        state.authorization_generation,
                        reservation,
                        &mut state.consent,
                        &mut frontends,
                        &mut authority,
                    )?;
                    if let Some((offer, destination)) = deferred {
                        deliver_prompt(
                            &mut execution_requests,
                            &mut state.consent,
                            &mut frontends,
                            &mut authority,
                            offer,
                            destination,
                        );
                        Ok(true)
                    } else {
                        Ok(false)
                    }
                });
            close_received_handles(&attached);
            match result {
                Ok(true) => {}
                Ok(false) => capability_reply(sender, REPLY_OK),
                Err(reason) => capability_reply(sender, error_status(reason)),
            }
            continue;
        }
        if opcode == platform::capability::native_launch::OPCODE {
            let result = crate::native_launch::create(&state, sender, slice, &attached, authorization_reader);
            close_received_handles(&attached);
            match result {
                Ok(process) => {
                    let mut objects = platform::ipc::IpcObjectHandles::default();
                    objects.count = 1;
                    objects.handles[0] = platform::ipc::IpcObjectHandle {
                        handle: process, reserved: 0,
                        rights: platform::handle::HANDLE_RIGHT_WAIT | platform::handle::HANDLE_RIGHT_SIGNAL | platform::handle::HANDLE_RIGHT_DUPLICATE | platform::handle::HANDLE_RIGHT_TRANSFER,
                    };
                    if platform::ipc::reply_object_handles(sender, &0u64.to_le_bytes(), &objects).is_err() {
                        crate::native_bootstrap::discard_stopped(process);
                    } else { let _ = platform::handle::close(process); }
                }
                Err(error) => capability_reply(sender, error_status(error)),
            }
            continue;
        }
        if attached.count != 0 || !attached.is_user_delivery() {
            close_received_handles(&attached);
            capability_reply(sender, mochi_user_syscall::EINVAL);
            continue;
        }
        if opcode == platform::capability::AUTHORIZE_CAPTURED_IMAGE_OPCODE {
            let result = crate::object_image::authorize_captured(sender, slice);
            capability_reply(sender, result.err().map(error_status).unwrap_or(REPLY_OK));
            continue;
        }
        if opcode == platform::capability::RESOLVE_CAPABILITIES_OPCODE {
            let result = platform::capability::decode_resolve_capabilities_request(slice)
                .map_err(|_| {
                    mochi_user_syscall::SysError::from_raw(mochi_user_syscall::EINVAL as i64)
                })
                .and_then(|path| {
                    resolve_capabilities_for_path(&state.package_index, path, authorization_reader)
                });
            reply_capabilities(sender, result);
            continue;
        }
        if opcode == platform::capability::PREPARE_EXECUTION_IMAGE_OPCODE {
            let result = platform::capability::decode_prepare_execution_image_request(slice)
                .map_err(|_| {
                    mochi_user_syscall::SysError::from_raw(mochi_user_syscall::EINVAL as i64)
                })
                .and_then(|(class, path)| {
                    crate::prepared_image::prepare(
                        &state,
                        sender,
                        class,
                        path,
                        authorization_reader,
                    )
                });
            match result {
                Ok(image) => {
                    let mut handles = platform::ipc::IpcObjectHandles::default();
                    handles.count = 1;
                    handles.handles[0] = platform::ipc::IpcObjectHandle {
                        handle: image.handle(),
                        reserved: 0,
                        rights: platform::handle::HANDLE_RIGHT_READ,
                    };
                    let _ =
                        platform::ipc::reply_object_handles(sender, &0u64.to_le_bytes(), &handles);
                    // On success IPC owns the receiver reference. On failure
                    // only this local owner exists; either way Drop is correct.
                }
                Err(error) => capability_reply(sender, error_status(error)),
            }
            continue;
        }
        if opcode == platform::capability::RESOLVE_EXECUTION_SECURITY_OPCODE {
            let result = platform::capability::decode_resolve_execution_security_request(slice)
                .map_err(|_| {
                    mochi_user_syscall::SysError::from_raw(mochi_user_syscall::EINVAL as i64)
                })
                .and_then(|(execution_class_raw, path)| {
                    crate::broker_launch::resolve(
                        &state.package_index,
                        &state.trusted_images,
                        sender,
                        execution_class_raw,
                        path,
                        authorization_reader,
                    )
                });
            reply_execution_security(sender, result);
            continue;
        }
        if opcode == platform::capability::AUTHORIZE_EXEC_OPCODE {
            let result = platform::capability::decode_authorize_exec_request(slice)
                .map_err(|_| {
                    mochi_user_syscall::SysError::from_raw(mochi_user_syscall::EINVAL as i64)
                })
                .and_then(|path| {
                    if state.package_index.duplicate {
                        return Err(mochi_user_syscall::SysError::from_raw(
                            mochi_user_syscall::EACCES as i64,
                        ));
                    }
                    let record = state.package_index.by_binary.get(path).ok_or_else(|| {
                        mochi_user_syscall::SysError::from_raw(mochi_user_syscall::EACCES as i64)
                    })?;
                    let verified = crate::resolver::verified_manifest(
                        &record.manifest_path,
                        crate::persistent_grant::read_file,
                    )?;
                    let mut capability_decision = verified.decide_capabilities(path)?;
                    let identity = &verified.identity;
                    let requester_context = crate::persistent_grant::requester_context(sender)?;
                    let package_id = identity.package_id.as_bytes();
                    let developer_id = identity.developer_id.as_bytes();
                    if package_id.len() > requester_context.package_id.len()
                        || developer_id.len() > requester_context.developer_id.len()
                    {
                        return Err(mochi_user_syscall::SysError::from_raw(
                            mochi_user_syscall::EINVAL as i64,
                        ));
                    }
                    let requester_package_len = requester_context.package_id_len as usize;
                    let requester_developer_len = requester_context.developer_id_len as usize;
                    let same_identity = requester_package_len <= requester_context.package_id.len()
                        && requester_developer_len <= requester_context.developer_id.len()
                        && &requester_context.package_id[..requester_package_len] == package_id
                        && &requester_context.developer_id[..requester_developer_len]
                            == developer_id
                        && requester_context.subject_key_id == identity.subject_key_id
                        && requester_context.provenance == identity.provenance as u8;
                    let mut target_context = crate::requester_context::RequesterContext::default();
                    target_context.effective_uid = requester_context.effective_uid;
                    target_context.effective_gid = requester_context.effective_gid;
                    target_context.account_generation = requester_context.account_generation;
                    target_context.package_id_len = package_id.len() as u16;
                    target_context.developer_id_len = developer_id.len() as u16;
                    target_context.package_id[..package_id.len()].copy_from_slice(package_id);
                    target_context.developer_id[..developer_id.len()].copy_from_slice(developer_id);
                    target_context.subject_key_id = identity.subject_key_id;
                    target_context.provenance = identity.provenance as u8;
                    let mut user_allowed = Vec::new();
                    let mut caller_allowed = Vec::new();
                    for capability in &capability_decision.requested {
                        let already_held =
                            platform::capability::check_thread(sender, capability) == Ok(1);
                        let user_grantable =
                            platform::capability::capability_from_string(capability)
                                == platform::capability::CapabilityClass::UserGrantable;
                        let policy_allows = user_grantable
                            && !needs_app_prompt(&state.app_prompt_policy, capability);
                        let user_authorized = !user_grantable
                            || same_identity
                            || has_persistent_grant(&target_context, capability, None)
                            || policy_allows;

                        if already_held {
                            caller_allowed.push(capability.clone());
                        }
                        if user_authorized {
                            user_allowed.push(capability.clone());
                        }
                    }
                    capability_decision = capability_decision
                        .apply_runtime_constraints(&user_allowed, &caller_allowed);
                    if !capability_decision.is_allowed() {
                        platform::logln!(
                            "capability.service: exec denied path={} reason={:?} denied={:?}",
                            path,
                            capability_decision.deny_reason,
                            capability_decision.denied
                        );
                        let errno = if capability_decision.deny_reason
                            == Some(CapabilityDenyReason::UnknownCapability)
                        {
                            mochi_user_syscall::EINVAL
                        } else {
                            mochi_user_syscall::EACCES
                        };
                        return Err(mochi_user_syscall::SysError::from_raw(errno as i64));
                    }
                    let caps = capability_decision.effective;
                    let mut identity_items = Vec::new();
                    encode_identity_args(identity, &mut identity_items);
                    let executable =
                        verified.read_image(path, crate::persistent_grant::read_file)?;
                    let digest = Sha256::digest(&executable);
                    let mut digest_hex = String::with_capacity(64);
                    for byte in digest {
                        use core::fmt::Write;
                        let _ = write!(digest_hex, "{byte:02x}");
                    }
                    identity_items.push(alloc::format!(
                        "{}{digest_hex}",
                        mnu_abi::exec::EXECUTABLE_DIGEST_PREFIX
                    ));
                    identity_items.push(alloc::format!(
                        "{}{}",
                        mnu_abi::exec::EXEC_AUTHORIZATION_KIND_PREFIX,
                        mnu_abi::exec::EXEC_AUTHORIZATION_KIND_IMAGE_REPLACE
                    ));
                    identity_items.push(alloc::format!(
                        "{}unprivileged",
                        mnu_abi::exec::EXEC_AUTHORIZATION_CLASS_PREFIX
                    ));
                    let identity_nul = encode_exec_authorization_args(&identity_items)?;
                    let caps_nul = encode_nul_list(&caps);
                    platform::service::authorize_exec_for_requester(
                        sender,
                        path,
                        &identity_nul,
                        &caps_nul,
                    )
                    .map(|_| ())
                });
            capability_reply(
                sender,
                result.map(|_| REPLY_OK).unwrap_or_else(error_status),
            );
            continue;
        }
        if opcode == platform::capability::PACKAGE_INDEX_CHANGED_OPCODE {
            let status = if slice.len() != core::mem::size_of::<u32>() {
                mochi_user_syscall::EINVAL
            } else if platform::capability::check_thread(sender, "package.install") != Ok(1) {
                mochi_user_syscall::EACCES
            } else {
                state
                    .refresh_package_index()
                    .map(|_| REPLY_OK)
                    .unwrap_or_else(error_status)
            };
            capability_reply(sender, status);
            continue;
        }
        if opcode == platform::capability::CAPABILITY_DECISION_OPCODE {
            // An authenticated presenter is not evidence of a fresh user act.
            // Only the transaction/input-authority controller may authorize it.
            capability_reply(
                sender,
                mochi_user_syscall::NativeError::Unsupported.into_raw(),
            );
            continue;
        }
        if opcode == platform::capability::CAPABILITY_PERSISTENT_QUERY_OPCODE {
            let status = parse_persistent_query(slice)
                .and_then(|request| {
                    authorize_persistent_capability(&state.package_index, sender, &request)
                })
                .map(|_| REPLY_OK)
                .unwrap_or_else(error_status);
            capability_reply(sender, status);
            continue;
        }
        capability_reply(sender, mochi_user_syscall::EINVAL);
    }
}
