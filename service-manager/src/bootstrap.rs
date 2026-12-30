// Bootstrap has no guaranteed stderr descriptor. Status logging must remain
// fallible and use Logger throughout startup, including its error paths.
macro_rules! boot_status {
    ($($arguments:tt)*) => { boot_status(format_args!($($arguments)*)) };
}

use alloc::collections::VecDeque;
use mochi_user_platform as platform;

use crate::driver_controller::{DriverControlError, DriverController};
use crate::native_process::NativeProcess;
use crate::orchestration::{BinderReadiness, BootstrapOperations, BootstrapOutcome, MbootStage, orchestrate};
use crate::readiness::{DeferredMessage, ReadyError, ReadyHandshake, ReadyService};
use crate::service_config::FixedService;
use crate::service_launcher;
use crate::session::ActiveSession;
use crate::session_teardown::{SessionTeardown, TeardownError, terminate_owned_root};
use crate::spawn_support::errno;

#[cfg(mochios_input_authority_probe_302)]
#[path = "../../posix/tests/native_input_transport_manager.rs"]
mod input_authority_probe;
#[cfg(mochios_consent_input_probe_306)]
#[path = "../../posix/tests/support/consent_input_manager_306.rs"]
mod consent_input_probe;
#[cfg(mochios_presentation_probe_307)]
#[path = "../../posix/tests/support/presentation_manager_307.rs"]
mod presentation_probe;
#[cfg(mochios_process_domain_probe_308)]
#[path = "../../posix/tests/support/process_domain_manager_308.rs"]
mod process_domain_probe;

struct Runtime {
    logger_endpoint: u64,
    driver_controller: DriverController,
    ready: Option<ReadyHandshake>,
    mboot_agent: Option<(NativeProcess, u64)>,
    deferred_requests: VecDeque<DeferredMessage>,
    permission_prompt: crate::portal::PermissionPrompts,
    execution_prompt: crate::execution_prompt_worker::Presenter,
    iommu_warning: Option<NativeProcess>,
    keychain: Option<NativeProcess>,
    filesystem_endpoint: Option<platform::handle::Handle>,
    posix_endpoint: Option<platform::handle::Handle>,
    raw_input: Option<crate::input_endpoint::Endpoint>,
    session_processes: alloc::collections::BTreeMap<u64, NativeProcess>,
    consent_domain: Option<crate::consent_session::LaunchDomain>,
    unpublished_session_roots: alloc::vec::Vec<u64>,
    defer_update: bool,
    failed_session_cleanup: Option<PendingSessionCleanup>,
}

struct PendingSessionCleanup {
    plan: SessionTeardown,
    client: mochios_posix_client::Client<mochios_posix_client::SyscallEndpointTransport>,
    last_error: Option<u64>,
}

struct PendingLogout {
    action: platform::session_control::Action,
    session: ActiveSession,
    sender: u64,
    plan: SessionTeardown,
    client: mochios_posix_client::Client<mochios_posix_client::SyscallEndpointTransport>,
    acknowledged: bool,
    last_error: Option<u64>,
}

impl Runtime {
    fn launch_update(&mut self, desktop_verified: bool) -> Option<NativeProcess> {
        match service_launcher::spawn_update_service(desktop_verified, self.logger_endpoint, self.posix_endpoint?) {
            Ok(process) => {
                boot_status!("service-manager.service: update.service native process created");
                Some(process)
            }
            Err(error) => {
                boot_status!(
                    "service-manager.service: update.service native spawn failed errno={}",
                    errno(error)
                );
                None
            }
        }
    }

    fn prepare_consent_session(
        &self,
        epoch: &mut crate::consent_session::Epoch,
        session: ActiveSession,
    ) -> Result<(), mochi_user_syscall::SysError> {
        let domain = self.consent_domain.as_ref()
            .filter(|domain| domain.session() == session.id)
            .ok_or_else(|| mochi_user_syscall::SysError::from_raw(-3))?;
        epoch.prepare(session.id, domain)
    }
    fn login_next_session(&mut self, previous: ActiveSession) -> Option<ActiveSession> {
        if self.failed_session_cleanup.is_some()
            || !self.unpublished_session_roots.is_empty()
            || service_launcher::has_failed_launch_cleanup()
        {
            return None;
        }
        let session = self.launch_next_session(previous);
        if session.is_some() {
            self.unpublished_session_roots.clear();
        } else {
            self.schedule_failed_session_cleanup();
        }
        session
    }

    fn schedule_failed_session_cleanup(&mut self) {
        if self.unpublished_session_roots.is_empty() || self.failed_session_cleanup.is_some() {
            return;
        }
        let Some(endpoint) = self.posix_endpoint else {
            // Keep the unpublished roots and owners; never replace authority
            // with a PID lookup or discard them when the endpoint is missing.
            return;
        };
        match SessionTeardown::begin_failed_launch(
            &self.unpublished_session_roots,
            &self.session_processes,
        ) {
            Ok(plan) => {
                self.failed_session_cleanup = Some(PendingSessionCleanup {
                    plan,
                    client: mochios_posix_client::Client::new(
                        mochios_posix_client::SyscallEndpointTransport::new(endpoint),
                    ),
                    last_error: None,
                });
                self.unpublished_session_roots.clear();
            }
            Err(error) => platform::logln!(
                "service-manager.service: failed session cleanup preflight failed: {error:?}"
            ),
        }
    }

    fn retry_failed_session_cleanup(&mut self) {
        let Some(cleanup) = self.failed_session_cleanup.as_mut() else {
            return;
        };
        match cleanup.plan.step(|process_id| {
            terminate_owned_root(&cleanup.client, &mut self.session_processes, process_id)
        }) {
            Ok(true) => self.failed_session_cleanup = None,
            Ok(false) => cleanup.last_error = None,
            Err(error) => {
                let status = match error {
                    mochios_posix_client::ClientError::Transport(error) => errno(error),
                    mochios_posix_client::ClientError::Remote(status) => {
                        status.unsigned_abs() as u64
                    }
                    _ => mochi_user_syscall::EIO,
                };
                if cleanup.last_error != Some(status) {
                    platform::logln!(
                        "service-manager.service: failed session cleanup pending errno={}",
                        status
                    );
                    cleanup.last_error = Some(status);
                }
                let _ = platform::thread::sleep_milliseconds(10);
            }
        }
    }

    fn launch_next_session(&mut self, previous: ActiveSession) -> Option<ActiveSession> {
        let identity = self.authenticate_session(None)?;
        let session_id = previous.next_id();
        let workspace_pid = self.spawn_workspace_session(identity, session_id)?;
        let linux_pid = self
            .launch_session_image(FixedService::Linux, identity, session_id, None)
            .ok();
        match self.launch_session_image(FixedService::Binder, identity, session_id, None) {
            Ok(binder_pid) => ActiveSession::from_process_ids(
                session_id,
                identity,
                linux_pid,
                workspace_pid,
                binder_pid,
            )
            .map_err(|error| {
                boot_status!(
                    "service-manager.service: session identity resolution failed: {:?}",
                    error
                );
            })
            .ok()
            .map(|session| {
                if let Err(error) = self.launch_session_image(
                    FixedService::StandardApplications, identity, session_id, None,
                ) {
                    platform::logln!("service-manager.service: App Store setup spawn failed: {error:?}");
                }
                session
            }),
            Err(error) => {
                platform::logln!(
                    "service-manager.service: Binder.app spawn failed errno={}",
                    errno(error)
                );
                None
            }
        }
    }

    fn launch_session_image(
        &mut self,
        service: FixedService,
        identity: platform::service_ready::SessionIdentity,
        session_id: u64,
        target: Option<platform::service_ready::Target>,
    ) -> Result<u64, mochi_user_syscall::SysError> {
        if self.consent_domain.as_ref().is_none_or(|domain| domain.session() != session_id) {
            self.consent_domain = Some(crate::consent_session::LaunchDomain::create(
                session_id, self.posix_endpoint.ok_or_else(|| mochi_user_syscall::SysError::from_raw(-3))?,
            )?);
        }
        let process = service_launcher::spawn_user_session(
            service,
            self.logger_endpoint,
            identity,
            session_id,
            target,
            self.posix_endpoint,
            self.consent_domain.as_ref().ok_or_else(|| mochi_user_syscall::SysError::from_raw(-3))?.attachment(),
        )?;
        let id = process.process_id();
        self.session_processes.insert(id, process);
        self.unpublished_session_roots.push(id);
        Ok(id)
    }

    fn create(logger_endpoint: u64) -> Result<Self, DriverControlError> {
        Ok(Self {
            logger_endpoint,
            driver_controller: DriverController::create()?,
            ready: None,
            mboot_agent: None,
            deferred_requests: VecDeque::new(),
            permission_prompt: crate::portal::PermissionPrompts::default(),
            execution_prompt: crate::execution_prompt_worker::Presenter::default(),
            iommu_warning: None,
            keychain: None,
            filesystem_endpoint: None,
            posix_endpoint: None,
            raw_input: None,
            session_processes: alloc::collections::BTreeMap::new(),
            consent_domain: None,
            unpublished_session_roots: alloc::vec::Vec::new(),
            defer_update: false,
            failed_session_cleanup: None,
        })
    }

    fn ensure_ready_handshake(&mut self) -> bool {
        if self.ready.is_some() {
            return true;
        }
        match ReadyHandshake::create() {
            Ok(handshake) => {
                self.ready = Some(handshake);
                true
            }
            Err(error) => {
                platform::logln!(
                    "service-manager.service: ready handshake create failed error={:?}",
                    error
                );
                false
            }
        }
    }

    fn wait_ready(
        &mut self,
        service: ReadyService,
        process_id: impl Into<crate::process_watch::ProcessWatchTarget>,
    ) -> bool {
        self.wait_ready_result(service, process_id).is_ok()
    }

    fn wait_ready_result(
        &mut self,
        service: ReadyService,
        process_id: impl Into<crate::process_watch::ProcessWatchTarget>,
    ) -> Result<(), ReadyError> {
        let process_target = process_id.into();
        platform::logln!(
            "service-manager.service: waiting for {} ready",
            service.name()
        );
        let result = match self.ready.as_mut() {
            Some(handshake) => handshake.wait_for_service_ready(service, process_target),
            None => Err(ReadyError::InvalidMessage),
        };
        if service == ReadyService::Network {
            let endpoint = self.ready.as_mut().and_then(|handshake| {
                match handshake.take_network_endpoint(process_target) {
                    Ok(endpoint) => endpoint,
                    Err(error) => {
                        log_ready_error(ReadyService::Network, error);
                        None
                    }
                }
            });
            if let Some(endpoint) = endpoint {
                let installed = self.posix_endpoint.ok_or(-6).and_then(|posix| {
                    let client = mochios_posix_client::Client::new(
                        mochios_posix_client::SyscallEndpointTransport::new(posix),
                    );
                    client
                        .install_network_endpoint(mochios_posix_client::ObjectHandleAttachment {
                            handle: endpoint,
                            rights: mochios_posix_protocol::network::endpoint_rights(),
                        })
                        .map_err(|error| match error {
                            mochios_posix_client::ClientError::Remote(status) => status,
                            mochios_posix_client::ClientError::Transport(error) => {
                                mochios_posix_protocol::status::normalize_failure(error.raw())
                            }
                            _ => -5,
                        })
                });
                #[cfg(mochios_inet_socket_probe_213)]
                if installed.is_ok() {
                    crate::native_inet_socket_probe::run(self.posix_endpoint.unwrap(),endpoint);
                }
                let _ = platform::handle::close(endpoint);
                match installed {
                    Ok(()) => {
                        boot_status!("service-manager.service: network endpoint handed to POSIX");
                        platform::logln!("service-manager.service: network endpoint handed to POSIX");
                    }
                    Err(status) => platform::logln!(
                        "service-manager.service: network endpoint handoff failed status={}",
                        status
                    ),
                }
            }
            if let Some(handshake) = self.ready.as_mut() {
                self.deferred_requests.extend(handshake.take_deferred());
            }
            self.ready = None;
        }
        match result {
            Ok(()) => {
                boot_status!("service-manager.service: {} ready", service.name());
            }
            Err(error) => {
                if let crate::process_watch::ProcessWatchTarget::RetainedHandle(handle) =
                    process_target
                {
                    if let Ok(usage) = platform::process::execution_usage(Some(handle)) {
                        boot_status!(
                            "service-manager.service: {} startup CPU user_ticks={} kernel_ticks={} ticks_per_second={}",
                            service.name(),
                            usage.user_ticks,
                            usage.kernel_ticks,
                            usage.ticks_per_second
                        );
                    }
                }
                log_ready_error(service, error);
            }
        }
        result
    }

    fn spawn_workspace_session(
        &mut self,
        identity: platform::service_ready::SessionIdentity,
        session_id: u64,
    ) -> Option<u64> {
        crate::keychain_control::activate(self.keychain.as_ref()?, identity.uid).ok()?;
        let owns_handshake = self.ready.is_none();
        if !self.ensure_ready_handshake() {
            return None;
        }
        let target = self
            .ready
            .as_ref()
            .map(|handshake| handshake.target(ReadyService::Workspace))?;
        let process_id = match self.launch_session_image(
            FixedService::Workspace,
            identity,
            session_id,
            Some(target),
        ) {
            Ok(process_id) => process_id,
            Err(error) => {
                platform::logln!(
                    "service-manager.service: workspace.service spawn failed errno={}",
                    errno(error)
                );
                return None;
            }
        };
        platform::logln!(
            "service-manager.service: workspace.service spawned pid={}",
            process_id
        );
        let watch = self.session_processes.get(&process_id)?.watch_target();
        let ready = self.wait_ready(ReadyService::Workspace, watch);
        if owns_handshake {
            if let Some(handshake) = self.ready.as_mut() {
                self.deferred_requests.extend(handshake.take_deferred());
            }
            self.ready = None;
        }
        ready.then_some(process_id)
    }

    fn authenticate_session(
        &mut self,
        lock_user: Option<alloc::string::String>,
    ) -> Option<platform::service_ready::SessionIdentity> {
        let mut handshake = match ReadyHandshake::create() {
            Ok(handshake) => handshake,
            Err(error) => {
                platform::logln!(
                    "service-manager.service: secure UI handshake create failed error={:?}",
                    error
                );
                return None;
            }
        };
        let target = handshake.target(ReadyService::SecureUi);
        let process = match service_launcher::spawn_secure_ui(
            self.logger_endpoint,
            target,
            lock_user.map_or(
                service_launcher::LoginMode::AfterLogout,
                service_launcher::LoginMode::Unlock,
            ),
            self.posix_endpoint?,
        ) {
            Ok(process) => process,
            Err(error) => {
                platform::logln!(
                    "service-manager.service: secure-ui.service spawn failed errno={}",
                    errno(error)
                );
                return None;
            }
        };
        match handshake.wait_for_login_complete(process.watch_target()) {
            Ok(identity) => Some(identity),
            Err(error) => {
                log_ready_error(ReadyService::SecureUi, error);
                None
            }
        }
    }
}

impl BootstrapOperations for Runtime {
    type InputProcess = NativeProcess;
    type DisplayProcess = NativeProcess;
    type DriversProcess = NativeProcess;
    type CompositorProcess = NativeProcess;
    type NetworkProcess = NativeProcess;
    type UserProcess = NativeProcess;
    type UpdateProcess = NativeProcess;
    type SecureUiProcess = NativeProcess;

    fn spawn_secure_ui(&mut self) -> Option<Self::SecureUiProcess> {
        let endpoint = self.posix_endpoint?;
        if !self.ensure_ready_handshake() {
            return None;
        }
        let target = self.ready.as_ref()?.target(ReadyService::SecureUi);
        boot_status!("service-manager.service: creating secure-ui.service native process");
        match service_launcher::spawn_secure_ui(
            self.logger_endpoint,
            target,
            service_launcher::LoginMode::Boot,
            endpoint,
        ) {
            Ok(process) => {
                boot_status!("service-manager.service: secure-ui.service native process created");
                Some(process)
            }
            Err(error) => {
                boot_status!(
                    "service-manager.service: secure-ui.service native spawn failed errno={}",
                    errno(error)
                );
                None
            }
        }
    }

    fn spawn_update(&mut self) -> Option<Self::UpdateProcess> {
        use platform::boot::{BOOT_SYSTEM_SLOT_A, BOOT_SYSTEM_SLOT_B};
        if platform::boot::system_slot().is_ok_and(|slot| {
            slot == u64::from(BOOT_SYSTEM_SLOT_A) || slot == u64::from(BOOT_SYSTEM_SLOT_B)
        }) {
            self.defer_update = true;
            return None;
        }
        self.launch_update(false)
    }

    fn spawn_user(&mut self) -> Option<Self::UserProcess> {
        let endpoint = self.posix_endpoint?;
        if !self.ensure_ready_handshake() {
            return None;
        }
        let target = self.ready.as_ref()?.target(ReadyService::User);
        match service_launcher::spawn_user_service(self.logger_endpoint, target, endpoint) {
            Ok(process) => {
                boot_status!("service-manager.service: user.service native process created");
                Some(process)
            }
            Err(error) => {
                boot_status!(
                    "service-manager.service: user.service native spawn failed errno={}",
                    errno(error)
                );
                None
            }
        }
    }

    fn spawn_network(&mut self) -> Option<Self::NetworkProcess> {
        let endpoint = self.posix_endpoint?;
        if !self.ensure_ready_handshake() {
            return None;
        }
        let target = self.ready.as_ref()?.target(ReadyService::Network);
        match service_launcher::spawn_network_service(self.logger_endpoint, target, endpoint) {
            Ok(process) => {
                boot_status!("service-manager.service: network.service native process created");
                Some(process)
            }
            Err(error) => {
                boot_status!(
                    "service-manager.service: network.service native spawn failed errno={}",
                    errno(error)
                );
                None
            }
        }
    }

    fn spawn_compositor(&mut self) -> Option<Self::CompositorProcess> {
        let endpoint = self.posix_endpoint?;
        match service_launcher::spawn_compositor_service(self.logger_endpoint, endpoint) {
            Ok(process) => {
                boot_status!("service-manager.service: compositor.service native process created");
                Some(process)
            }
            Err(error) => {
                boot_status!(
                    "service-manager.service: compositor.service native spawn failed errno={}",
                    errno(error)
                );
                None
            }
        }
    }

    fn spawn_display(&mut self) -> Option<Self::DisplayProcess> {
        let endpoint = self.posix_endpoint?;
        if !self.ensure_ready_handshake() {
            return None;
        }
        let target = self.ready.as_ref()?.target(ReadyService::Display);
        match service_launcher::spawn_display_service(self.logger_endpoint, target, endpoint) {
            Ok(process) => {
                platform::logln!(
                    "service-manager.service: display.driver spawned with retained Process Handle"
                );
                Some(process)
            }
            Err(error) => {
                boot_status!(
                    "service-manager.service: display.driver native spawn failed errno={}",
                    errno(error)
                );
                None
            }
        }
    }

    fn spawn_input(&mut self) -> Option<Self::InputProcess> {
        let endpoint = self.posix_endpoint?;
        if !self.ensure_ready_handshake() {
            return None;
        }
        let target = self.ready.as_ref()?.target(ReadyService::Input);
        match service_launcher::spawn_input_service(self.logger_endpoint, target, endpoint) {
            Ok(process) => {
                platform::logln!(
                    "service-manager.service: input.service spawned with retained Process Handle"
                );
                Some(process)
            }
            Err(error) => {
                boot_status!(
                    "service-manager.service: input.service native spawn failed errno={}",
                    errno(error)
                );
                platform::logln!(
                    "service-manager.service: input.service native spawn failed errno={}",
                    errno(error)
                );
                None
            }
        }
    }
    fn spawn_drivers(&mut self) -> Option<Self::DriversProcess> {
        match service_launcher::spawn_drivers(
            self.logger_endpoint,
            self.driver_controller.target(),
            self.posix_endpoint?,
        ) {
            Ok(process) => {
                platform::logln!(
                    "service-manager.service: drivers.service spawned with retained Process Handle"
                );
                Some(process)
            }
            Err(error) => {
                boot_status!(
                    "service-manager.service: drivers.service spawn failed errno={}",
                    errno(error)
                );
                None
            }
        }
    }

    fn wait_driver_hello(&mut self, process: &Self::DriversProcess) -> bool {
        platform::logln!("service-manager.service: waiting for drivers.service hello");
        match self
            .driver_controller
            .wait_for_hello(process.watch_target())
        {
            Ok(_) => {
                boot_status!("service-manager.service: drivers.service native HELLO received");
                platform::logln!("service-manager.service: drivers.service hello received");
                true
            }
            Err(error) => {
                platform::logln!(
                    "service-manager.service: drivers.service hello failed error={:?}",
                    error
                );
                false
            }
        }
    }

    fn spawn_mboot_agent(&mut self) -> Option<u64> {
        let endpoint = self.posix_endpoint.filter(|endpoint| *endpoint != 0)?;
        let token = match platform::service_ready::generate_token() {
            Ok(token) => token,
            Err(error) => {
                platform::logln!(
                    "service-manager.service: mboot-agent token generation failed errno={}",
                    errno(error)
                );
                return None;
            }
        };
        match service_launcher::spawn_mboot_agent(self.logger_endpoint, token, endpoint) {
            Ok(process) => {
                let process_id = process.process_id();
                self.mboot_agent = Some((process, token));
                boot_status!("service-manager.service: mboot-agent.service native process created");
                platform::logln!(
                    "service-manager.service: mboot-agent.service spawned pid={}",
                    process_id
                );
                Some(process_id)
            }
            Err(error) => {
                boot_status!(
                    "service-manager.service: mboot-agent.service native creation failed errno={}",
                    errno(error)
                );
                platform::logln!(
                    "service-manager.service: mboot-agent.service spawn failed errno={}",
                    errno(error)
                );
                None
            }
        }
    }

    fn notify_mboot_stage(&mut self, stage: MbootStage) {
        let Some((process, token)) = self.mboot_agent.as_ref() else {
            return;
        };
        let request = platform::service_ready::notification(*token, stage as i32);
        if platform::ipc::send(process.process_id(), &request).is_err() {
            platform::logln!(
                "service-manager.service: mboot-agent stage notification failed stage={}",
                stage as i32
            );
        }
    }

    fn start_keychain(&mut self) -> bool {
        let Some(endpoint) = self.posix_endpoint else {
            return false;
        };
        let Some(target) = self
            .ready
            .as_ref()
            .map(|ready| ready.target(ReadyService::Keychain))
        else {
            return false;
        };
        match service_launcher::spawn_keychain_service(self.logger_endpoint, target, endpoint) {
            Ok(process) => {
                let watch = process.watch_target();
                self.keychain = Some(process);
                self.wait_ready(ReadyService::Keychain, watch)
            }
            Err(error) => {
                platform::logln!(
                    "service-manager.service: keychain startup failed errno={}",
                    error.raw()
                );
                false
            }
        }
    }
    fn spawn_fixed(&mut self, service: FixedService) -> Option<u64> {
        let ready_target = match service {
            FixedService::Filesystem => {
                if !self.ensure_ready_handshake() {
                    return None;
                }
                self.ready
                    .as_ref()
                    .map(|handshake| handshake.target(ReadyService::Filesystem))
            }
            FixedService::Posix => {
                if !self.ensure_ready_handshake() {
                    return None;
                }
                self.ready
                    .as_ref()
                    .map(|handshake| handshake.target(ReadyService::Posix))
            }
            FixedService::Input => {
                if !self.ensure_ready_handshake() {
                    return None;
                }
                self.ready
                    .as_ref()
                    .map(|handshake| handshake.target(ReadyService::Input))
            }
            FixedService::Display => self
                .ready
                .as_ref()
                .map(|handshake| handshake.target(ReadyService::Display)),
            FixedService::Network => {
                if !self.ensure_ready_handshake() {
                    return None;
                }
                self.ready
                    .as_ref()
                    .map(|handshake| handshake.target(ReadyService::Network))
            }
            FixedService::User => {
                if !self.ensure_ready_handshake() {
                    return None;
                }
                self.ready
                    .as_ref()
                    .map(|handshake| handshake.target(ReadyService::User))
            }
            FixedService::SecureUi => {
                if !self.ensure_ready_handshake() {
                    return None;
                }
                self.ready
                    .as_ref()
                    .map(|handshake| handshake.target(ReadyService::SecureUi))
            }
            FixedService::MbootAgent
            | FixedService::Keychain
            | FixedService::Compositor
            | FixedService::Linux
            | FixedService::Binder
            | FixedService::Installer
            | FixedService::Update
            | FixedService::Workspace
            | FixedService::StandardApplications => None,
        };
        if matches!(service, FixedService::Display) && ready_target.is_none() {
            platform::logln!(
                "service-manager.service: display.driver spawn failed no ready target"
            );
            return None;
        }
        match service_launcher::spawn_fixed_service(
            service,
            self.logger_endpoint,
            ready_target,
            self.filesystem_endpoint,
            self.posix_endpoint,
        ) {
            Ok(process_id) => {
                boot_status(format_args!(
                    "service-manager.service: {} spawned pid={}",
                    service_name(service),
                    process_id
                ));
                Some(process_id)
            }
            Err(error) => {
                boot_status(format_args!(
                    "service-manager.service: {} spawn failed errno={}",
                    service_name(service),
                    errno(error)
                ));
                None
            }
        }
    }

    fn spawn_user_session(
        &mut self,
        service: FixedService,
        identity: platform::service_ready::SessionIdentity,
        session_id: u64,
    ) -> Option<u64> {
        if service == FixedService::Workspace {
            return self.spawn_workspace_session(identity, session_id);
        }
        let ready_target = if service == FixedService::Binder {
            if !self.ensure_ready_handshake() {
                return None;
            }
            self.ready
                .as_ref()
                .map(|handshake| handshake.target(ReadyService::Binder))
        } else {
            None
        };
        match self.launch_session_image(service, identity, session_id, ready_target) {
            Ok(process_id) => {
                platform::logln!(
                    "service-manager.service: {} spawned pid={}",
                    service_name(service),
                    process_id
                );
                Some(process_id)
            }
            Err(error) => {
                platform::logln!(
                    "service-manager.service: {} spawn failed errno={}",
                    service_name(service),
                    errno(error)
                );
                None
            }
        }
    }

    fn wait_display_ready(&mut self, process: &Self::DisplayProcess) -> bool {
        let ready = self.wait_ready(ReadyService::Display, process.watch_target());
        if ready {
            boot_status!("service-manager.service: display.driver native READY received");
        }
        ready
    }

    fn wait_binder_ready(&mut self, process_id: u64) -> BinderReadiness {
        let Some(process) = self.session_processes.get(&process_id) else {
            return BinderReadiness::Failed;
        };
        match self.wait_ready_result(ReadyService::Binder, process.watch_target()) {
            Ok(()) => {
                #[cfg(mochios_consent_input_probe_306)]
                consent_input_probe::run(self.raw_input.as_ref().expect("raw input ready").0);
                BinderReadiness::Ready
            }
            Err(ReadyError::TimedOut) => BinderReadiness::TimedOut,
            Err(_) => BinderReadiness::Failed,
        }
    }

    fn retire_timed_out_binder(&mut self, process_id: u64) -> bool {
        const MAX_RECLAIM_ATTEMPTS: usize = 100;
        let (Some(endpoint), Some(handshake)) = (self.posix_endpoint, self.ready.as_mut()) else {
            return false;
        };
        if let Err(error) = handshake.rotate_binder_target() {
            boot_status!("service-manager.service: Binder.app could not renew readiness: {error:?}");
            return false;
        }
        let client = mochios_posix_client::Client::new(
            mochios_posix_client::SyscallEndpointTransport::new(endpoint),
        );
        for attempt in 0..MAX_RECLAIM_ATTEMPTS {
            match terminate_owned_root(&client, &mut self.session_processes, process_id) {
                Ok(()) => {
                    self.unpublished_session_roots.retain(|id| *id != process_id);
                    boot_status!("service-manager.service: Binder.app tree reclaimed, retrying startup once");
                    return true;
                }
                Err(mochios_posix_client::ClientError::Remote(mochios_posix_protocol::STATUS_EAGAIN))
                    if attempt + 1 < MAX_RECLAIM_ATTEMPTS =>
                {
                    let _ = platform::thread::sleep_milliseconds(10);
                }
                Err(error) => {
                    boot_status!("service-manager.service: Binder.app startup reclaim incomplete: {error:?}");
                    return false;
                }
            }
        }
        false
    }

    fn wait_filesystem_ready(&mut self, process_id: u64) -> bool {
        boot_status(format_args!(
            "service-manager.service: waiting for filesystem.service ready"
        ));
        let result = self
            .ready
            .as_mut()
            .ok_or(ReadyError::InvalidMessage)
            .and_then(|handshake| {
                handshake.wait_for_endpoint_ready(ReadyService::Filesystem, process_id)
            });
        match result {
            Ok(endpoint) => {
                self.filesystem_endpoint = Some(endpoint);
                boot_status(format_args!(
                    "service-manager.service: filesystem.service ready endpoint={}",
                    endpoint
                ));
                true
            }
            Err(error) => {
                log_ready_error(ReadyService::Filesystem, error);
                false
            }
        }
    }

    fn wait_posix_ready(&mut self, process_id: u64) -> bool {
        boot_status(format_args!(
            "service-manager.service: waiting for posix.service ready"
        ));
        let result = self
            .ready
            .as_mut()
            .ok_or(ReadyError::InvalidMessage)
            .and_then(|handshake| {
                handshake.wait_for_endpoint_ready(ReadyService::Posix, process_id)
            });
        match result {
            Ok(endpoint) => {
                if let Err(error) = platform::handle::set_context_handle(
                    mochios_posix_protocol::CONTROL_HANDLE_KEY,
                    endpoint,
                ) {
                    boot_status(format_args!(
                        "service-manager.service: local POSIX endpoint bind failed status={}",
                        error.raw()
                    ));
                    return false;
                }
                if let Err(error) = crate::spawn_support::install_early_posix_endpoints(
                    endpoint,
                    self.logger_endpoint,
                ) {
                    boot_status(format_args!(
                        "service-manager.service: early POSIX endpoint install failed errno={}",
                        crate::spawn_support::errno(error)
                    ));
                    // Failure here prevents the normal desktop-ready flush.
                    let _ = platform::logger::flush_pending();
                    return false;
                }
                self.posix_endpoint = Some(endpoint);
                boot_status(format_args!(
                    "service-manager.service: posix.service ready endpoint={}",
                    endpoint
                ));
                #[cfg(feature = "native-unix-extension-probe")]
                {
                    #[cfg(feature = "native-executable-reference-probe")]
                    {
                        let Some(user) = self.spawn_user() else { return false; };
                        if !self.wait_user_ready(&user) { return false; }
                        // Retain the authenticated account service throughout the
                        // fixture; run() below does not return.
                        let _user = user;
                        service_launcher::native_unix_extension_launcher::run(self.logger_endpoint, endpoint);
                    }
                    #[cfg(not(feature = "native-executable-reference-probe"))]
                    service_launcher::native_unix_extension_launcher::run(self.logger_endpoint, endpoint);
                }
                #[cfg(not(feature = "native-unix-extension-probe"))]
                true
            }
            Err(error) => {
                log_ready_error(ReadyService::Posix, error);
                false
            }
        }
    }

    fn wait_input_ready(&mut self, process: &Self::InputProcess) -> bool {
        if !self.wait_ready(ReadyService::Input, process.watch_target()) {
            return false;
        }
        match crate::input_endpoint::acquire(process.process_id()) {
            Ok(endpoint) => {
                if let Err(error)=crate::consent_input::install() {
                    platform::logln!("service-manager.service: consent input handoff failed: {error:?}");
                    return false;
                }
                #[cfg(mochios_input_authority_probe_302)]
                input_authority_probe::run(endpoint.0, self.posix_endpoint.unwrap());
                self.raw_input = Some(endpoint);
                true
            }
            Err(error) => {
                platform::logln!("service-manager.service: raw input handoff failed: {error:?}");
                false
            }
        }
    }

    fn wait_user_ready(&mut self, process: &Self::UserProcess) -> bool {
        if !self.wait_ready(ReadyService::User, process.watch_target()) {
            return false;
        }
        let endpoint = match self
            .ready
            .as_mut()
            .map(|ready| ready.take_user_endpoint(process.watch_target()))
        {
            Some(Ok(Some(endpoint))) => endpoint,
            Some(Err(error)) => {
                log_ready_error(ReadyService::User, error);
                return false;
            }
            _ => {
                boot_status!("service-manager.service: user endpoint missing");
                return false;
            }
        };
        let result = self.posix_endpoint.ok_or(-6).and_then(|posix| {
            let client = mochios_posix_client::Client::new(
                mochios_posix_client::SyscallEndpointTransport::new(posix),
            );
            client
                .install_account_endpoint(mochios_posix_client::ObjectHandleAttachment {
                    handle: endpoint,
                    rights: mochios_posix_protocol::ACCOUNT_ENDPOINT_RIGHTS,
                })
                .map_err(|error| match error {
                    mochios_posix_client::ClientError::Remote(status) => status,
                    mochios_posix_client::ClientError::Transport(error) => {
                        mochios_posix_protocol::status::normalize_failure(error.raw())
                    }
                    _ => -5,
                })
        });
        let _ = platform::handle::close(endpoint);
        match result {
            Ok(()) => {
                boot_status!("service-manager.service: user endpoint handed to POSIX");
                true
            }
            Err(status) => {
                boot_status!("service-manager.service: user endpoint handoff failed status={status}");
                false
            }
        }
    }

    fn wait_secure_ui_login(
        &mut self,
        process: &Self::SecureUiProcess,
    ) -> Option<platform::service_ready::SessionIdentity> {
        platform::logln!("service-manager.service: waiting for secure-ui.service login");
        let result = match self.ready.as_mut() {
            Some(handshake) => handshake.wait_for_login_complete(process.watch_target()),
            None => Err(ReadyError::InvalidMessage),
        };
        match result {
            Ok(identity) => {
                platform::logln!("service-manager.service: secure-ui.service login complete");
                Some(identity)
            }
            Err(error) => {
                log_ready_error(ReadyService::SecureUi, error);
                None
            }
        }
    }

    fn start_discovery(&mut self) -> bool {
        let Some(raw_input) = self.raw_input.as_ref() else {
            return false;
        };
        match self.driver_controller.start_discovery(raw_input.0) {
            Ok(()) => {
                platform::logln!("service-manager.service: driver discovery requested");
                true
            }
            Err(error) => {
                platform::logln!(
                    "service-manager.service: driver discovery request failed error={:?}",
                    error
                );
                false
            }
        }
    }

    fn wait_discovery_complete(&mut self, process: &Self::DriversProcess) -> bool {
        let Some(handshake) = self.ready.as_mut() else {
            return false;
        };
        match self
            .driver_controller
            .wait_for_complete(process.watch_target(), handshake, &mut self.deferred_requests)
        {
            Ok(()) => {
                boot_status!("service-manager.service: driver discovery complete");
                true
            }
            Err(error) => {
                boot_status!(
                    "service-manager.service: driver discovery failed error={:?}",
                    error
                );
                false
            }
        }
    }

    fn wait_network_ready(&mut self, process: &Self::NetworkProcess) -> bool {
        self.wait_ready(ReadyService::Network, process.watch_target())
    }

    fn installation_required(&self) -> bool {
        boot_status!("service-manager.service: checking installation state");
        let required = std::fs::metadata("/system/.installed").is_err();
        boot_status!("service-manager.service: installation required={required}");
        required
    }
}

pub(crate) fn run() -> ! {
    boot_status(format_args!("service-manager.service: start"));
    let logger_endpoint = platform::logger::endpoint().map_or(0, |endpoint| endpoint);
    let (outcome, mut runtime) = match Runtime::create(logger_endpoint) {
        Ok(mut runtime) => {
            let outcome = orchestrate(&mut runtime);
            (outcome, Some(runtime))
        }
        Err(error) => {
            boot_status!(
                "service-manager.service: driver controller create failed error={:?}",
                error
            );
            (BootstrapOutcome::initialization_failed(), None)
        }
    };
    boot_status(format_args!(
        "service-manager.service: resident phase reason={:?}",
        outcome.reason
    ));
    if outcome.children.binder.is_some()
        // KVM accelerates the CPU but does not imply an emulated VT-d/AMD-Vi
        // device. Do not show a physical-firmware warning inside a VM.
        && !running_under_hypervisor()
        && platform::memory::framebuffer_info().is_ok_and(|info| {
            info.addr != 0
                && info.format & mnu_abi::hypervisor::FRAMEBUFFER_FORMAT_SHARED_SURFACE == 0
        })
        && let Some(runtime) = runtime.as_mut()
        && let Some(endpoint) = runtime.posix_endpoint
    {
        let vendor = cpu_iommu_vendor();
        match service_launcher::spawn_iommu_warning(logger_endpoint, vendor, endpoint) {
            Ok(process) => {
                runtime.iommu_warning = Some(process);
                platform::logln!(
                    "service-manager.service: hardware acceleration warning native process created"
                );
            }
            Err(error) => platform::logln!(
                "service-manager.service: hardware acceleration warning spawn failed errno={}",
                errno(error)
            ),
        }
    }
    resident(outcome, runtime)
}

fn running_under_hypervisor() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        core::arch::x86_64::__cpuid(1).ecx & (1 << 31) != 0
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

fn cpu_iommu_vendor() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        let leaf = core::arch::x86_64::__cpuid(0);
        let mut vendor = [0u8; 12];
        vendor[0..4].copy_from_slice(&leaf.ebx.to_le_bytes());
        vendor[4..8].copy_from_slice(&leaf.edx.to_le_bytes());
        vendor[8..12].copy_from_slice(&leaf.ecx.to_le_bytes());
        if &vendor == b"AuthenticAMD" {
            return "amd";
        }
    }
    "intel"
}

fn service_name(service: FixedService) -> &'static str {
    match service {
        FixedService::MbootAgent => "mboot-agent.service",
        FixedService::Filesystem => "filesystem.service",
        FixedService::Posix => "posix.service",
        FixedService::Input => "input.service",
        FixedService::Display => "display.driver",
        FixedService::Compositor => "compositor.service",
        FixedService::Network => "network.service",
        FixedService::User => "user.service",
        FixedService::Keychain => "keychain.service",
        FixedService::SecureUi => "secure-ui.service",
        FixedService::Linux => "linux.service",
        FixedService::Binder => "Binder.app",
        FixedService::Installer => "Installer.app",
        FixedService::Update => "update.service",
        FixedService::Workspace => "workspace.service",
        FixedService::StandardApplications => "App Store setup",
    }
}

fn boot_status(message: core::fmt::Arguments<'_>) {
    // Record at the producer, not when Logger later persists its boot buffer.
    // Monotonic time is independent of RTC availability and user clock changes.
    match platform::time::monotonic_milliseconds() {
        Ok(milliseconds) => {
            let _ = platform::logger::write_status_fmt(format_args!(
                "{message} [boot_ms={milliseconds}]\n"
            ));
        }
        Err(_) => {
            let _ = platform::logger::write_status_fmt(format_args!("{message}\n"));
        }
    }
}

fn log_ready_error(service: ReadyService, error: ReadyError) {
    boot_status(format_args!(
        "service-manager.service: {} readiness failed: {:?}",
        service.name(),
        error
    ));
}

fn resident(
    mut outcome: BootstrapOutcome<
        NativeProcess,
        NativeProcess,
        NativeProcess,
        NativeProcess,
        NativeProcess,
        NativeProcess,
        NativeProcess,
        NativeProcess,
    >,
    runtime: Option<Runtime>,
) -> ! {
    let mut runtime = runtime;
    let mut active_session = outcome
        .identity
        .zip(outcome.children.binder)
        .zip(outcome.children.workspace)
        .and_then(|((identity, binder_thread), workspace_thread)| {
            ActiveSession::from_process_ids(
                outcome.session_id,
                identity,
                outcome.children.linux,
                workspace_thread,
                binder_thread,
            )
            .map_err(|error| {
                boot_status!(
                    "service-manager.service: session identity resolution failed: {:?}",
                    error
                );
            })
            .ok()
        });
    let mut request_bytes = [0u8; 1024];
    let mut consent_session = crate::consent_session::Epoch::default();
    let initial_context = active_session.map_or((1, false), |session| (session.id, true));
    boot_status!("service-manager.service: publishing desktop session");
    let initial_publication = (|| {
        if let Some(session) = active_session {
            runtime.as_ref().ok_or_else(|| mochi_user_syscall::SysError::from_raw(-3))?
                .prepare_consent_session(&mut consent_session, session)?;
        }
        consent_session.native(initial_context.0, initial_context.1)
    })();
    boot_status!("service-manager.service: desktop session publication finished success={}", initial_publication.is_ok());
    let mut presenter_prewarm_allowed = initial_publication.is_ok() && active_session.is_some();
    let mut ime_warmup_pending = presenter_prewarm_allowed;
    if let Err(error) = initial_publication {
        platform::logln!("service-manager.service: consent session publication failed: {error:?}");
    } else if active_session.is_some()
        && let Some(runtime) = runtime.as_mut()
    {
        // Presenters depend on this authenticated publication. Starting them
        // beforehand can leave bootstrap waiting on their own session gate.
        crate::portal::prewarm(&mut runtime.permission_prompt, runtime.logger_endpoint);
    }
    #[cfg(mochios_process_domain_probe_308)]
    if let (Some(runtime), Some(session)) = (runtime.as_ref(), active_session) {
        process_domain_probe::run(
            runtime.consent_domain.as_ref().unwrap(),
            runtime.session_processes.get(&session.workspace_pid).unwrap(),
        );
    }
    #[cfg(mochios_presentation_probe_307)]
    if initial_context.1 {
        presentation_probe::run(
            platform::logger::endpoint().unwrap_or(0),
            &mut consent_session,
            initial_context.0,
        );
    }
    if let Some(runtime) = runtime.as_mut() {
        if active_session.is_some() {
            runtime.unpublished_session_roots.clear();
        } else {
            runtime.schedule_failed_session_cleanup();
        }
    }
    let boot_session = active_session.filter(|_| initial_publication.is_ok());
    let mut trial = runtime.as_ref().filter(|runtime| runtime.defer_update).map(|_| {
        crate::shell_recovery::TrialWindow::new(platform::time::monotonic_milliseconds().ok())
    });
    let mut recovery = crate::shell_recovery::ShellRecovery::default();
    let mut pending_logout: Option<PendingLogout> = None;
    boot_status!("service-manager.service: resident requests enabled");
    // Logger persists the boot backlog through POSIX. Keep that disk I/O
    // out of the authenticated desktop publication and its boot status.
    if initial_publication.is_ok() && active_session.is_some() {
        let _ = platform::logger::flush_pending();
    }
    loop {
        service_launcher::retry_failed_launch_cleanup();
        if let Some(runtime) = runtime.as_mut() {
            runtime.retry_failed_session_cleanup();
            // Leave the one-shot storage relay intact while a failed launch
            // is still being reclaimed. Recheck the desktop when it clears.
            if let Some(window) = &trial
                && !service_launcher::has_failed_launch_cleanup()
            {
                let same_session = boot_session.is_some() && active_session == boot_session
                    && pending_logout.is_none();
                if let Some(verified) = window.poll(
                    platform::time::monotonic_milliseconds().ok(),
                    same_session,
                    || boot_session.is_some_and(|session| {
                        [session.binder_pid, session.workspace_pid].iter().all(|pid| {
                            runtime.session_processes.get(pid).is_some_and(NativeProcess::running)
                        })
                    }),
                ) {
                    trial = None;
                    outcome.children.update = runtime.launch_update(verified);
                }
            }
            if pending_logout.is_none()
                && let Some(session) = active_session.as_mut()
                && let Ok(now) = platform::time::monotonic_milliseconds()
                && recovery.due(now)
                && runtime.session_processes.get(&session.binder_pid).is_some_and(NativeProcess::exited)
                && runtime.session_processes.get(&session.workspace_pid).is_some_and(|p| !p.exited())
            {
                recovery.attempt(now);
                match runtime.launch_session_image(FixedService::Binder, session.identity, session.id, None) {
                    Ok(pid) => {
                        runtime.unpublished_session_roots.retain(|id| *id != pid);
                        recovery.retired.push(session.binder_pid);
                        session.binder_pid = pid;
                        platform::logln!("service-manager.service: restarted Binder.app pid={}", pid);
                    }
                    Err(error) => platform::logln!("service-manager.service: Binder restart failed: {error:?}"),
                }
            }
            if presenter_prewarm_allowed && active_session.is_some() && pending_logout.is_none() {
                let permission_prepared = crate::portal::prewarm(
                    &mut runtime.permission_prompt,
                    runtime.logger_endpoint,
                );
                runtime.execution_prompt.maintain(runtime.logger_endpoint);
                // Preserve the initial I/O ordering without waiting here.
                // An explicit input-mode request can still warm up sooner.
                if ime_warmup_pending && permission_prepared {
                    ime_warmup_pending = false;
                    if let Some(input) = runtime.raw_input.as_ref() {
                        if let Err(error) = input.warmup_ime() {
                            platform::logln!("service-manager.service: IME warmup failed: {error:?}");
                        }
                    }
                }
            }
        }
        if let (Some(logout), Some(runtime)) = (pending_logout.as_mut(), runtime.as_mut()) {
            // Binder exits voluntarily on success. Do not acknowledge until
            // all preceding roots have confirmed exit AND released their refs.
            if !logout.acknowledged && logout.plan.pending_root() == Some(logout.session.binder_pid)
            {
                reply_session_status(
                    logout.sender,
                    logout.action,
                    logout.session.id,
                    0,
                );
                logout.acknowledged = true;
            }
            let result = logout.plan.step(|process_id| {
                terminate_owned_root(&logout.client, &mut runtime.session_processes, process_id)
            });
            match result {
                Ok(true) => {
                    let previous = logout.session;
                    let transition = crate::power::Transition::requested(logout.action);
                    pending_logout = None;
                    recovery = Default::default();
                    let _ = active_session.take();
                    if let Some(transition) = transition {
                        transition.finish(runtime.filesystem_endpoint);
                    }
                    // No authentication or new image may precede this gate.
                    active_session = runtime.login_next_session(previous);
                    if let Some(session) = active_session {
                        let publication = runtime.prepare_consent_session(&mut consent_session, session)
                            .and_then(|_| consent_session.native(session.id, true));
                        presenter_prewarm_allowed = publication.is_ok();
                        if let Err(error) = publication {
                            platform::logln!("service-manager.service: consent session publication failed: {error:?}");
                        }
                    }
                }
                Ok(false) => logout.last_error = None,
                Err(error) => {
                    let status = match error {
                        mochios_posix_client::ClientError::Transport(error) => errno(error),
                        mochios_posix_client::ClientError::Remote(status) => {
                            status.unsigned_abs() as u64
                        }
                        _ => mochi_user_syscall::EIO,
                    };
                    if logout.last_error != Some(status) {
                        platform::logln!(
                            "service-manager.service: session termination pending errno={}",
                            status
                        );
                        logout.last_error = Some(status);
                    }
                    // Retain both the session and the failed root's owner;
                    // throttle retries while still servicing incoming IPC.
                    let _ = platform::thread::sleep_milliseconds(10);
                }
            }
        }
        let received = if let Some(deferred) = runtime.as_mut().and_then(|runtime| {
            runtime.deferred_requests.pop_front()
        }) {
            let length = deferred.bytes.len().min(request_bytes.len());
            request_bytes[..length].copy_from_slice(&deferred.bytes[..length]);
            (deferred.sender << 32) | length as u64
        } else {
            match platform::ipc::try_wait(&mut request_bytes) {
                Ok(received) => received,
                Err(error)
                    if error.native_error() == Some(mochi_user_syscall::NativeError::NotReady) =>
                {
                    // Periodic supervision still needs a wakeup without IPC.
                    // A yield alone continuously polls the mailbox and clock.
                    if platform::thread::sleep_milliseconds(1).is_err() {
                        platform::thread::yield_now();
                    }
                    continue;
                }
                Err(_) => {
                    platform::thread::yield_now();
                    continue;
                }
            }
        };
        let sender = received >> 32;
        let length = (received & 0xffff_ffff) as usize;
        let Some(message) = request_bytes.get(..length) else {
            continue;
        };
        if let Ok((session_id, completed)) = platform::session_control::decode_desktop_progress(message) {
            if let Some(window) = trial.as_mut()
                && let Some(session) = boot_session
                && session.id == session_id
                && active_session == boot_session
                && pending_logout.is_none()
                && platform::ipc::endpoint_owner_process(sender).ok() == Some(session.binder_pid)
                && let Ok(now) = platform::time::monotonic_milliseconds()
            {
                window.record_progress(completed, now);
            }
            continue;
        }
        if message.starts_with(platform::storage::management::MAGIC) {
            let result = match (runtime.as_mut(), active_session, pending_logout.is_none()) {
                (Some(runtime), Some(session), true) => crate::portal::manage_storage(
                    message,
                    sender,
                    session,
                    runtime.logger_endpoint,
                    &mut runtime.permission_prompt,
                    &runtime.driver_controller,
                ),
                _ => Err(mochi_user_syscall::EACCES),
            };
            let status = result.err().unwrap_or(0);
            let _ = platform::ipc::reply(sender, &status.to_le_bytes());
            continue;
        }
        if message.starts_with(&mochios_linux_portal_protocol::MAGIC.to_le_bytes()) {
            let available_session = if pending_logout.is_none() {
                active_session
            } else {
                None
            };
            if let Some(runtime) = runtime.as_mut() {
                crate::portal::handle(
                    message,
                    sender,
                    available_session,
                    runtime.logger_endpoint,
                    &mut runtime.permission_prompt,
                );
            } else {
                let mut prompt = crate::portal::PermissionPrompts::default();
                crate::portal::handle(message, sender, available_session, 0, &mut prompt);
            }
            continue;
        }
        let request = request_bytes
            .get(..length)
            .ok_or(())
            .and_then(|bytes| platform::session_control::decode_request(bytes).map_err(|_| ()));
        let Ok(request) = request else {
            reply_session_status(
                sender,
                platform::session_control::Action::Lock,
                1,
                mochi_user_syscall::EINVAL as i32,
            );
            continue;
        };
        let Some(session) = active_session else {
            reply_session_status(
                sender,
                request.action,
                request.session_id,
                mochios_posix_protocol::STATUS_EPERM,
            );
            continue;
        };
        let sender_process = platform::ipc::endpoint_owner_process(sender).ok();
        if sender_process != Some(session.binder_pid) || request.session_id != session.id {
            reply_session_status(
                sender,
                request.action,
                request.session_id,
                mochios_posix_protocol::STATUS_EPERM,
            );
            continue;
        }
        if pending_logout.is_some() {
            reply_session_status(
                sender,
                request.action,
                request.session_id,
                mochi_user_syscall::EAGAIN as i32,
            );
            continue;
        }
        let Some(runtime) = runtime.as_mut() else {
            reply_session_status(
                sender,
                request.action,
                request.session_id,
                mochi_user_syscall::EIO as i32,
            );
            continue;
        };
        use platform::session_control::Action;
        if let Some(transition) = crate::power::Transition::requested(request.action) {
            let supported = runtime.filesystem_endpoint.is_some()
                && runtime.posix_endpoint.is_some()
                && runtime.keychain.is_some()
                && transition.supported();
            if !supported || matches!(request.action, Action::CanShutDown | Action::CanRestart) {
                let status = if supported { 0 } else { mochios_posix_protocol::STATUS_ENOTSUP };
                reply_session_status(sender, request.action, session.id, status);
                continue;
            }
            if crate::power::sync(runtime.filesystem_endpoint).is_err() {
                reply_session_status(sender, request.action, session.id, mochi_user_syscall::EIO as i32);
                continue;
            }
        }
        // Resolve every retained owner before changing the active session.
        // A rejected logout must leave the keychain and consent UI usable.
        enum PreparedAction {
            Lock(alloc::string::String),
            LogOut(PendingLogout),
        }
        let prepared = match request.action {
            platform::session_control::Action::Lock => {
                let Some(user) = service_launcher::session_user(session.identity.uid) else {
                    reply_session_status(sender, request.action, session.id, mochi_user_syscall::EIO as i32);
                    continue;
                };
                PreparedAction::Lock(user.name)
            }
            Action::CanShutDown | Action::CanRestart => unreachable!(),
            Action::ShutDown | Action::Restart | Action::LogOut => {
                let Some(endpoint) = runtime.posix_endpoint else {
                    reply_session_status(
                        sender,
                        request.action,
                        session.id,
                        mochi_user_syscall::EIO as i32,
                    );
                    continue;
                };
                match SessionTeardown::begin(
                    session.linux_pid,
                    session.workspace_pid,
                    session.binder_pid,
                    &runtime.session_processes,
                ).and_then(|plan| plan.include_retired_shells(&recovery.retired, &runtime.session_processes)) {
                    Ok(plan) => PreparedAction::LogOut(PendingLogout {
                        action: request.action,
                        session,
                        sender,
                        plan,
                        client: mochios_posix_client::Client::new(
                            mochios_posix_client::SyscallEndpointTransport::new(endpoint),
                        ),
                        acknowledged: false,
                        last_error: None,
                    }),
                    Err(error) => {
                        reply_session_status(
                            sender,
                            request.action,
                            session.id,
                            match error {
                                TeardownError::InvalidRoot => mochi_user_syscall::EINVAL as i32,
                                TeardownError::MissingOwner => mochios_posix_protocol::STATUS_ESRCH,
                            },
                        );
                        continue;
                    }
                }
            }
        };
        let Some(keychain) = runtime.keychain.as_ref() else {
            reply_session_status(sender, request.action, session.id, mochi_user_syscall::EIO as i32);
            continue;
        };
        let was_active = presenter_prewarm_allowed;
        presenter_prewarm_allowed = false;
        if let Err(error) = consent_session.native(session.id, false) {
            presenter_prewarm_allowed = was_active && consent_session.native(session.id, true).is_ok();
            reply_session_status(sender, request.action, session.id, errno(error) as i32);
            continue;
        }
        if crate::keychain_control::lock(keychain).is_err() {
            // No teardown has started. Republish only a previously active
            // consent domain with a fresh epoch. Never unlock on an IPC error.
            presenter_prewarm_allowed = was_active && consent_session.native(session.id, true).is_ok();
            reply_session_status(
                sender,
                request.action,
                session.id,
                mochi_user_syscall::EIO as i32,
            );
            continue;
        }
        let lock_user = match prepared {
            PreparedAction::LogOut(logout) => {
                pending_logout = Some(logout);
                continue;
            }
            PreparedAction::Lock(name) => name,
        };
        let status =
            match runtime.authenticate_session(Some(lock_user)) {
                Some(identity) if identity == session.identity => {
                    match runtime.keychain.as_ref().map(|process| {
                        crate::keychain_control::activate(process, identity.uid)
                    }) {
                        Some(Ok(())) => 0,
                        _ => mochi_user_syscall::EIO as i32,
                    }
                }
                Some(_) => mochi_user_syscall::EACCES as i32,
                None => mochi_user_syscall::EIO as i32,
            };
        let status = if status == 0 {
            consent_session.native(session.id, true).err()
                .map_or(0, |error| errno(error) as i32)
        } else {
            status
        };
        presenter_prewarm_allowed = status == 0;
        reply_session_status(sender, request.action, session.id, status);
    }
}

fn reply_session_status(
    sender: u64,
    action: platform::session_control::Action,
    session_id: u64,
    status: i32,
) {
    let response =
        platform::session_control::encode_response(platform::session_control::Response {
            action,
            session_id,
            status,
        });
    let _ = platform::ipc::reply(sender, &response);
}
