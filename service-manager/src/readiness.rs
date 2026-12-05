use alloc::collections::VecDeque;
use alloc::vec::Vec;
use mochi_user_platform as platform;

use crate::process_watch::{ProcessWatch, ProcessWatchTarget};
use crate::service_config::{
    BINDER_READY_TIMEOUT_TICKS, INPUT_READY_TIMEOUT_TICKS, NETWORK_READY_TIMEOUT_TICKS,
    SERVICE_READY_TIMEOUT_TICKS,
};
const BOOTSTRAP_MESSAGE_LEN: usize = 1024;

pub(crate) struct DeferredMessage {
    pub(crate) sender: u64,
    pub(crate) bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadyService {
    Filesystem,
    Posix,
    Input,
    Display,
    Network,
    User,
    Keychain,
    SecureUi,
    Workspace,
    Binder,
}

impl ReadyService {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Filesystem => "filesystem.service",
            Self::Posix => "posix.service",
            Self::Input => "input.service",
            Self::Display => "display.driver",
            Self::Network => "network.service",
            Self::User => "user.service",
            Self::Keychain => "keychain.service",
            Self::SecureUi => "secure-ui.service",
            Self::Workspace => "workspace.service",
            Self::Binder => "Binder.app",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadyError {
    InvalidMessage,
    Failed(i32),
    TimedOut,
    ProcessExited(i32),
    Ipc(u64),
    Clock(u64),
    ProcessStatus(crate::process_watch::ProcessWatchError),
}

struct BinderReady {
    token: u64,
    retired: Option<u64>,
    status: platform::service_ready::OneShotStatus,
}

impl BinderReady {
    const fn new(token: u64) -> Self {
        Self { token, retired: None, status: platform::service_ready::OneShotStatus::new() }
    }

    fn rotate(&mut self, token: u64) -> Result<(), ReadyError> {
        if self.retired.is_some() || token == 0 || token == self.token {
            return Err(ReadyError::InvalidMessage);
        }
        self.retired = Some(self.token);
        self.token = token;
        self.status = platform::service_ready::OneShotStatus::new();
        Ok(())
    }

    fn record(&mut self, token: u64, status: i32) -> bool {
        if token == self.token {
            let _ = self.status.record(status);
            true
        } else {
            // Ignore a final notification already queued by the first launch.
            self.retired == Some(token)
        }
    }
}

pub(crate) struct ReadyHandshake {
    endpoint: u64,
    filesystem_token: u64,
    posix_token: u64,
    input_token: u64,
    display_token: u64,
    network_token: u64,
    user_token: u64,
    keychain_token: u64,
    secure_ui_token: u64,
    workspace_token: u64,
    binder: BinderReady,
    filesystem_status: platform::service_ready::OneShotStatus,
    filesystem_endpoint: Option<platform::handle::Handle>,
    posix_status: platform::service_ready::OneShotStatus,
    posix_endpoint: Option<platform::handle::Handle>,
    input_status: platform::service_ready::OneShotStatus,
    display_status: platform::service_ready::OneShotStatus,
    network_status: platform::service_ready::OneShotStatus,
    network_endpoint: Option<platform::handle::Handle>,
    network_endpoint_process: Option<u64>,
    user_status: platform::service_ready::OneShotStatus,
    user_endpoint: Option<platform::handle::Handle>,
    user_endpoint_process: Option<u64>,
    keychain_status: platform::service_ready::OneShotStatus,
    secure_ui_status: platform::service_ready::OneShotStatus,
    workspace_status: platform::service_ready::OneShotStatus,
    deferred: VecDeque<DeferredMessage>,
}

impl ReadyHandshake {
    pub(crate) fn create() -> Result<Self, ReadyError> {
        let endpoint =
            platform::ipc::create().map_err(|error| ReadyError::Ipc(error.raw().unsigned_abs()))?;
        let input_token = platform::service_ready::generate_token()
            .map_err(|error| ReadyError::Ipc(error.raw().unsigned_abs()))?;
        let mut filesystem_token = platform::service_ready::generate_token()
            .map_err(|error| ReadyError::Ipc(error.raw().unsigned_abs()))?;
        if filesystem_token == input_token {
            filesystem_token ^= 0x6d66_7331_a5a5_5a5a;
            if filesystem_token == 0 {
                filesystem_token = 1;
            }
        }
        let mut display_token = platform::service_ready::generate_token()
            .map_err(|error| ReadyError::Ipc(error.raw().unsigned_abs()))?;
        if display_token == input_token || display_token == filesystem_token {
            display_token ^= 0xa5a5_5a5a_d3c3_3c3c;
            if display_token == 0 {
                display_token = 1;
            }
        }
        let mut posix_token = platform::service_ready::generate_token()
            .map_err(|error| ReadyError::Ipc(error.raw().unsigned_abs()))?;
        if [input_token, filesystem_token, display_token].contains(&posix_token) {
            posix_token ^= 0x706f_7369_785f_7376;
            if posix_token == 0 {
                posix_token = 1;
            }
        }
        let mut network_token = platform::service_ready::generate_token()
            .map_err(|error| ReadyError::Ipc(error.raw().unsigned_abs()))?;
        if network_token == input_token
            || network_token == filesystem_token
            || network_token == display_token
            || network_token == posix_token
        {
            network_token ^= 0x3c3c_c3c3_5a5a_a5a5;
            if network_token == 0 {
                network_token = 1;
            }
        }
        let mut user_token = platform::service_ready::generate_token()
            .map_err(|error| ReadyError::Ipc(error.raw().unsigned_abs()))?;
        if user_token == input_token
            || user_token == filesystem_token
            || user_token == display_token
            || user_token == network_token
            || user_token == posix_token
        {
            user_token ^= 0x9696_6969_c3c3_3c3c;
            if user_token == 0 {
                user_token = 1;
            }
        }
        let mut secure_ui_token = platform::service_ready::generate_token()
            .map_err(|error| ReadyError::Ipc(error.raw().unsigned_abs()))?;
        if secure_ui_token == input_token
            || secure_ui_token == filesystem_token
            || secure_ui_token == display_token
            || secure_ui_token == network_token
            || secure_ui_token == user_token
            || secure_ui_token == posix_token
        {
            secure_ui_token ^= 0x5a5a_a5a5_9696_6969;
            if secure_ui_token == 0 {
                secure_ui_token = 1;
            }
        }
        let mut workspace_token = platform::service_ready::generate_token()
            .map_err(|error| ReadyError::Ipc(error.raw().unsigned_abs()))?;
        if [
            filesystem_token,
            posix_token,
            input_token,
            display_token,
            network_token,
            user_token,
            secure_ui_token,
        ]
        .contains(&workspace_token)
        {
            workspace_token ^= 0xc3c3_3c3c_a5a5_5a5a;
            if workspace_token == 0 {
                workspace_token = 1;
            }
        }
        let mut binder_token = platform::service_ready::generate_token()
            .map_err(|error| ReadyError::Ipc(error.raw().unsigned_abs()))?;
        if [
            filesystem_token,
            posix_token,
            input_token,
            display_token,
            network_token,
            user_token,
            secure_ui_token,
            workspace_token,
        ]
        .contains(&binder_token)
        {
            binder_token ^= 0x6969_9696_3c3c_c3c3;
            if binder_token == 0 {
                binder_token = 1;
            }
        }
        let mut keychain_token = 0;
        for _ in 0..32 {
            let token = platform::service_ready::generate_token()
                .map_err(|e| ReadyError::Ipc(e.raw().unsigned_abs()))?;
            if token != 0
                && ![
                    filesystem_token,
                    posix_token,
                    input_token,
                    display_token,
                    network_token,
                    user_token,
                    secure_ui_token,
                    workspace_token,
                    binder_token,
                ]
                .contains(&token)
            {
                keychain_token = token;
                break;
            }
        }
        if keychain_token == 0 {
            return Err(ReadyError::InvalidMessage);
        }
        Ok(Self {
            endpoint,
            filesystem_token,
            posix_token,
            input_token,
            display_token,
            network_token,
            user_token,
            keychain_token,
            secure_ui_token,
            workspace_token,
            binder: BinderReady::new(binder_token),
            filesystem_status: platform::service_ready::OneShotStatus::new(),
            filesystem_endpoint: None,
            posix_status: platform::service_ready::OneShotStatus::new(),
            posix_endpoint: None,
            input_status: platform::service_ready::OneShotStatus::new(),
            display_status: platform::service_ready::OneShotStatus::new(),
            network_status: platform::service_ready::OneShotStatus::new(),
            network_endpoint: None,
            network_endpoint_process: None,
            user_status: platform::service_ready::OneShotStatus::new(),
            user_endpoint: None,
            user_endpoint_process: None,
            keychain_status: platform::service_ready::OneShotStatus::new(),
            secure_ui_status: platform::service_ready::OneShotStatus::new(),
            workspace_status: platform::service_ready::OneShotStatus::new(),
            deferred: VecDeque::new(),
        })
    }

    pub(crate) fn rotate_binder_target(&mut self) -> Result<(), ReadyError> {
        let used = [
            0, self.filesystem_token, self.posix_token, self.input_token, self.display_token,
            self.network_token, self.user_token, self.keychain_token, self.secure_ui_token,
            self.workspace_token, self.binder.token,
        ];
        for _ in 0..32 {
            let token = platform::service_ready::generate_token()
                .map_err(|error| ReadyError::Ipc(error.raw().unsigned_abs()))?;
            if !used.contains(&token) {
                return self.binder.rotate(token);
            }
        }
        Err(ReadyError::InvalidMessage)
    }

    pub(crate) fn take_deferred(&mut self) -> VecDeque<DeferredMessage> {
        core::mem::take(&mut self.deferred)
    }

    /// Other startup waiters may already have received this process's reply.
    /// Retain unrelated calls and route endpoint-bearing notifications through
    /// the same handshake instead of consuming them as driver-control bytes.
    pub(crate) fn wait_for_process_message(
        &mut self,
        target: ProcessWatchTarget,
        timeout: u64,
        deferred: &mut VecDeque<DeferredMessage>,
    ) -> Result<DeferredMessage, ReadyError> {
        let process = ProcessWatch::open(target).map_err(ReadyError::ProcessStatus)?;
        let expected = process.process_id().map_err(ReadyError::ProcessStatus)?;
        let started = current_ticks()?;
        loop {
            if let Some(message) = take_process_message(deferred, expected)
                .or_else(|| take_process_message(&mut self.deferred, expected))
            {
                return Ok(message);
            }
            if let Some(notification) = receive_notification()? {
                self.record_non_session_notification(notification)?;
                if let Some(message) = take_process_message(&mut self.deferred, expected) {
                    return Ok(message);
                }
            }
            if let Some(status) = process.exit_status().map_err(ReadyError::ProcessStatus)? {
                return Err(ReadyError::ProcessExited(status));
            }
            if current_ticks()?.saturating_sub(started) >= timeout {
                return Err(ReadyError::TimedOut);
            }
            platform::thread::yield_now();
        }
    }

    fn record_non_session_notification(
        &mut self,
        notification: ReceivedNotification,
    ) -> Result<(), ReadyError> {
        match notification {
            ReceivedNotification::Ready { token, status } => self.record(token, status),
            ReceivedNotification::Session { .. } => Err(ReadyError::InvalidMessage),
            ReceivedNotification::Endpoint {
                token,
                status,
                endpoint,
                source_process,
            } => {
                if self.record_background_endpoint(token, status, endpoint, source_process)? {
                    return Ok(());
                }
                if token != self.posix_token || status != 0 || self.posix_endpoint.is_some() {
                    let _ = platform::handle::close(endpoint);
                    return if status != 0 {
                        self.record(token, status)
                    } else {
                        Err(ReadyError::InvalidMessage)
                    };
                }
                self.posix_endpoint = Some(endpoint);
                self.record(token, status)
            }
            ReceivedNotification::Deferred(message) => {
                self.deferred.push_back(message);
                Ok(())
            }
        }
    }

    pub(crate) const fn target(&self, service: ReadyService) -> platform::service_ready::Target {
        let token = match service {
            ReadyService::Filesystem => self.filesystem_token,
            ReadyService::Posix => self.posix_token,
            ReadyService::Input => self.input_token,
            ReadyService::Display => self.display_token,
            ReadyService::Network => self.network_token,
            ReadyService::User => self.user_token,
            ReadyService::Keychain => self.keychain_token,
            ReadyService::SecureUi => self.secure_ui_token,
            ReadyService::Workspace => self.workspace_token,
            ReadyService::Binder => self.binder.token,
        };
        platform::service_ready::Target {
            endpoint: self.endpoint,
            token,
        }
    }

    fn status(&self, service: ReadyService) -> Option<i32> {
        match service {
            ReadyService::Filesystem => self.filesystem_status.get(),
            ReadyService::Posix => self.posix_status.get(),
            ReadyService::Input => self.input_status.get(),
            ReadyService::Display => self.display_status.get(),
            ReadyService::Network => self.network_status.get(),
            ReadyService::User => self.user_status.get(),
            ReadyService::Keychain => self.keychain_status.get(),
            ReadyService::SecureUi => self.secure_ui_status.get(),
            ReadyService::Workspace => self.workspace_status.get(),
            ReadyService::Binder => self.binder.status.get(),
        }
    }

    fn record(&mut self, token: u64, status: i32) -> Result<(), ReadyError> {
        let slot = if token == self.filesystem_token {
            &mut self.filesystem_status
        } else if token == self.posix_token {
            &mut self.posix_status
        } else if token == self.input_token {
            &mut self.input_status
        } else if token == self.display_token {
            &mut self.display_status
        } else if token == self.network_token {
            &mut self.network_status
        } else if token == self.keychain_token {
            &mut self.keychain_status
        } else if token == self.user_token {
            &mut self.user_status
        } else if token == self.secure_ui_token {
            &mut self.secure_ui_status
        } else if token == self.workspace_token {
            &mut self.workspace_status
        } else if self.binder.record(token, status) {
            return Ok(());
        } else {
            return Err(ReadyError::InvalidMessage);
        };
        let _ = slot.record(status);
        Ok(())
    }

    pub(crate) fn wait_for_service_ready(
        &mut self,
        service: ReadyService,
        process_target: impl Into<ProcessWatchTarget>,
    ) -> Result<(), ReadyError> {
        self.wait(service, process_target.into(), true)
    }

    pub(crate) fn wait_for_endpoint_ready(
        &mut self,
        service: ReadyService,
        process_target: impl Into<ProcessWatchTarget>,
    ) -> Result<platform::handle::Handle, ReadyError> {
        if !matches!(service, ReadyService::Filesystem | ReadyService::Posix) {
            return Err(ReadyError::InvalidMessage);
        }
        let process = ProcessWatch::open(process_target).map_err(ReadyError::ProcessStatus)?;
        let started = current_ticks()?;
        loop {
            if let Some(status) = self.status(service) {
                ready_result(status)?;
                return self.endpoint_for(service).ok_or(ReadyError::InvalidMessage);
            }
            if let Some(notification) = receive_notification()? {
                match notification {
                    ReceivedNotification::Ready { token, status } => {
                        self.record(token, status)?;
                    }
                    ReceivedNotification::Endpoint {
                        token,
                        status,
                        endpoint,
                        source_process: _,
                    } => {
                        if token != self.token_for(service)
                            || status != 0
                            || self.endpoint_for(service).is_some()
                        {
                            let _ = platform::handle::close(endpoint);
                            if status != 0 {
                                self.record(token, status)?;
                                continue;
                            }
                            return Err(ReadyError::InvalidMessage);
                        }
                        self.set_endpoint(service, endpoint)?;
                        self.record(token, status)?;
                    }
                    ReceivedNotification::Session { .. } => {
                        return Err(ReadyError::InvalidMessage);
                    }
                    ReceivedNotification::Deferred(message) => {
                        self.deferred.push_back(message);
                    }
                }
            }
            if let Some(status) = process.exit_status().map_err(ReadyError::ProcessStatus)? {
                return Err(ReadyError::ProcessExited(status));
            }
            if current_ticks()?.saturating_sub(started) >= ready_timeout(service) {
                return Err(ReadyError::TimedOut);
            }
            platform::thread::yield_now();
        }
    }

    /// Interface failure does not invalidate a live loopback/control endpoint.
    pub(crate) fn take_network_endpoint(
        &mut self,
        target: impl Into<ProcessWatchTarget>,
    ) -> Result<Option<platform::handle::Handle>, ReadyError> {
        let Some(endpoint) = self.network_endpoint.take() else {
            return Ok(None);
        };
        let owner = self.network_endpoint_process.take();
        let expected = ProcessWatch::open(target).and_then(|process| process.process_id());
        match expected {
            Ok(expected) if owner == Some(expected) => Ok(Some(endpoint)),
            result => {
                let _ = platform::handle::close(endpoint);
                Err(result
                    .err()
                    .map(ReadyError::ProcessStatus)
                    .unwrap_or(ReadyError::InvalidMessage))
            }
        }
    }

    /// Match the transferred public account endpoint to the retained process.
    pub(crate) fn take_user_endpoint(
        &mut self,
        target: impl Into<ProcessWatchTarget>,
    ) -> Result<Option<platform::handle::Handle>, ReadyError> {
        let Some(endpoint) = self.user_endpoint.take() else {
            return Ok(None);
        };
        let owner = self.user_endpoint_process.take();
        let expected = ProcessWatch::open(target).and_then(|process| process.process_id());
        match expected {
            Ok(expected) if owner == Some(expected) => Ok(Some(endpoint)),
            result => {
                let _ = platform::handle::close(endpoint);
                Err(result
                    .err()
                    .map(ReadyError::ProcessStatus)
                    .unwrap_or(ReadyError::InvalidMessage))
            }
        }
    }

    fn token_for(&self, service: ReadyService) -> u64 {
        match service {
            ReadyService::Filesystem => self.filesystem_token,
            ReadyService::Posix => self.posix_token,
            _ => 0,
        }
    }

    fn endpoint_for(&self, service: ReadyService) -> Option<platform::handle::Handle> {
        match service {
            ReadyService::Filesystem => self.filesystem_endpoint,
            ReadyService::Posix => self.posix_endpoint,
            _ => None,
        }
    }

    fn set_endpoint(
        &mut self,
        service: ReadyService,
        endpoint: platform::handle::Handle,
    ) -> Result<(), ReadyError> {
        match service {
            ReadyService::Filesystem => self.filesystem_endpoint = Some(endpoint),
            ReadyService::Posix => self.posix_endpoint = Some(endpoint),
            _ => return Err(ReadyError::InvalidMessage),
        }
        Ok(())
    }

    /// User and Network publish asynchronously on this shared handshake.
    /// Preserve their authenticated endpoint ownership even while login is the
    /// awaited event. Health failure is retained separately from endpoint use.
    /// Unknown tokens leave ownership with the caller; invalid known deliveries
    /// are closed here exactly once.
    fn record_background_endpoint(
        &mut self,
        token: u64,
        status: i32,
        endpoint: platform::handle::Handle,
        source_process: u64,
    ) -> Result<bool, ReadyError> {
        let (slot, owner, previous, valid_status) = if token == self.user_token {
            (
                &mut self.user_endpoint,
                &mut self.user_endpoint_process,
                &self.user_status,
                status == 0,
            )
        } else if token == self.network_token {
            (
                &mut self.network_endpoint,
                &mut self.network_endpoint_process,
                &self.network_status,
                status <= 0,
            )
        } else {
            return Ok(false);
        };
        if slot.is_some() || previous.get().is_some() || !valid_status {
            let _ = platform::handle::close(endpoint);
            return Err(ReadyError::InvalidMessage);
        }
        *slot = Some(endpoint);
        *owner = Some(source_process);
        self.record(token, status)?;
        Ok(true)
    }

    pub(crate) fn wait_for_login_complete(
        &mut self,
        process_target: impl Into<ProcessWatchTarget>,
    ) -> Result<platform::service_ready::SessionIdentity, ReadyError> {
        let process = ProcessWatch::open(process_target).map_err(ReadyError::ProcessStatus)?;
        loop {
            let notification = receive_login_notification(receive_notification, || {
                process.exit_status().map_err(ReadyError::ProcessStatus)
            })?;
            if let Some(notification) = notification {
                match notification {
                    ReceivedNotification::Ready { token, status } => {
                        self.record(token, status)?;
                    }
                    ReceivedNotification::Session {
                        token,
                        status,
                        identity,
                    } => {
                        if token != self.secure_ui_token {
                            return Err(ReadyError::InvalidMessage);
                        }
                        ready_result(status)?;
                        return Ok(identity);
                    }
                    ReceivedNotification::Endpoint {
                        token,
                        status,
                        endpoint,
                        source_process,
                    } => {
                        if !self.record_background_endpoint(
                            token,
                            status,
                            endpoint,
                            source_process,
                        )? {
                            let _ = platform::handle::close(endpoint);
                            return Err(ReadyError::InvalidMessage);
                        }
                    }
                    ReceivedNotification::Deferred(message) => {
                        self.deferred.push_back(message);
                    }
                }
            }
            platform::thread::yield_now();
        }
    }

    fn wait(
        &mut self,
        service: ReadyService,
        process_target: ProcessWatchTarget,
        has_timeout: bool,
    ) -> Result<(), ReadyError> {
        let process = ProcessWatch::open(process_target).map_err(ReadyError::ProcessStatus)?;
        let started = has_timeout.then(current_ticks).transpose()?;
        let timeout = ready_timeout(service);
        loop {
            if let Some(status) = self.status(service) {
                return ready_result(status);
            }
            if let Some(notification) = receive_notification()? {
                self.record_non_session_notification(notification)?;
            }
            if let Some(status) = self.status(service) {
                return ready_result(status);
            }
            if let Some(status) = process.exit_status().map_err(ReadyError::ProcessStatus)? {
                return Err(ReadyError::ProcessExited(status));
            }
            if let Some(started) = started {
                let now = current_ticks()?;
                if now.saturating_sub(started) >= timeout {
                    return Err(ReadyError::TimedOut);
                }
            }
            platform::thread::yield_now();
        }
    }
}

fn receive_login_notification(
    mut receive: impl FnMut() -> Result<Option<ReceivedNotification>, ReadyError>,
    mut process_exit: impl FnMut() -> Result<Option<i32>, ReadyError>,
) -> Result<Option<ReceivedNotification>, ReadyError> {
    if let Some(notification) = receive()? {
        return Ok(Some(notification));
    }
    let Some(status) = process_exit()? else {
        return Ok(None);
    };
    // Secure UI exits after enqueueing the session. The final message can
    // arrive between the first poll and the observation of process exit.
    receive()?.map(Some).ok_or(ReadyError::ProcessExited(status))
}

const fn ready_timeout(service: ReadyService) -> u64 {
    match service {
        ReadyService::Input => INPUT_READY_TIMEOUT_TICKS,
        ReadyService::Network => NETWORK_READY_TIMEOUT_TICKS,
        ReadyService::Binder => BINDER_READY_TIMEOUT_TICKS,
        _ => SERVICE_READY_TIMEOUT_TICKS,
    }
}

fn ready_result(status: i32) -> Result<(), ReadyError> {
    if status == 0 {
        Ok(())
    } else {
        Err(ReadyError::Failed(status))
    }
}

/// Wait for a one-shot child to publish its own endpoint. Other resident
/// requests must remain queued; consuming them here would strand IPC callers.
pub(crate) fn wait_for_published_endpoint(
    token: u64,
    target: ProcessWatchTarget,
    deferred: &mut VecDeque<DeferredMessage>,
) -> Result<platform::handle::Handle, ReadyError> {
    wait_for_endpoint(token, target, Some(deferred))
}

pub(crate) fn wait_for_private_endpoint(
    token: u64,
    target: ProcessWatchTarget,
) -> Result<platform::handle::Handle, ReadyError> {
    wait_for_endpoint(token, target, None)
}

fn wait_for_endpoint(
    token: u64,
    target: ProcessWatchTarget,
    mut deferred: Option<&mut VecDeque<DeferredMessage>>,
) -> Result<platform::handle::Handle, ReadyError> {
    let process = ProcessWatch::open(target).map_err(ReadyError::ProcessStatus)?;
    let expected = process.process_id().map_err(ReadyError::ProcessStatus)?;
    let started = current_ticks()?;
    loop {
        if let Some(notification) = receive_notification()? {
            match notification {
                ReceivedNotification::Endpoint {
                    token: received,
                    status,
                    endpoint,
                    source_process,
                } => {
                    if received == token && status == 0 && source_process == expected {
                        return Ok(endpoint);
                    }
                    let _ = platform::handle::close(endpoint);
                    return Err(if received == token && status != 0 {
                        ReadyError::Failed(status)
                    } else {
                        ReadyError::InvalidMessage
                    });
                }
                ReceivedNotification::Deferred(message) => match deferred.as_mut() {
                    Some(deferred) => deferred.push_back(message),
                    None => return Err(ReadyError::InvalidMessage),
                },
                _ => return Err(ReadyError::InvalidMessage),
            }
        }
        if let Some(status) = process.exit_status().map_err(ReadyError::ProcessStatus)? {
            return Err(ReadyError::ProcessExited(status));
        }
        if current_ticks()?.saturating_sub(started) >= SERVICE_READY_TIMEOUT_TICKS {
            return Err(ReadyError::TimedOut);
        }
        platform::thread::yield_now();
    }
}

fn take_process_message(
    messages: &mut VecDeque<DeferredMessage>,
    expected_process: u64,
) -> Option<DeferredMessage> {
    // The expected identity is read from a retained ProcessHandle above.
    // Message payloads never identify their sender or grant receive authority.
    let index = messages.iter().position(|message| {
        platform::ipc::endpoint_owner_process(message.sender) == Ok(expected_process)
    })?;
    messages.remove(index)
}

enum ReceivedNotification {
    Ready {
        token: u64,
        status: i32,
    },
    Session {
        token: u64,
        status: i32,
        identity: platform::service_ready::SessionIdentity,
    },
    Endpoint {
        token: u64,
        status: i32,
        endpoint: platform::handle::Handle,
        source_process: u64,
    },
    Deferred(DeferredMessage),
}

#[inline(never)]
fn receive_notification() -> Result<Option<ReceivedNotification>, ReadyError> {
    let mut message = [0u8; BOOTSTRAP_MESSAGE_LEN];
    let mut handles = platform::ipc::IpcObjectHandles::default();
    let received = match platform::ipc::try_wait_object_handles(&mut message, &mut handles) {
        Ok(received) => received,
        Err(error) if error.native_error() == Some(mochi_user_syscall::NativeError::NotReady) => {
            return Ok(None);
        }
        Err(error) => return Err(ReadyError::Ipc(error.raw().unsigned_abs())),
    };
    let length = (received & 0xffff_ffff) as usize;
    let sender = received >> 32;
    let Some(message) = message.get(..length) else {
        close_received_handles(&handles);
        return Err(ReadyError::InvalidMessage);
    };
    let decoded = decode_received_notification(
        message,
        sender,
        &handles,
        platform::ipc::endpoint_owner_process,
    );
    if decoded.is_err() {
        close_received_handles(&handles);
    }
    decoded.map(Some)
}

fn decode_received_notification(
    message: &[u8],
    sender: u64,
    handles: &platform::ipc::IpcObjectHandles,
    owner: impl FnOnce(u64) -> platform::syscall::SysResult<u64>,
) -> Result<ReceivedNotification, ReadyError> {
    if let Ok((token, status)) = platform::service_ready::decode_handle_notification(message) {
        if handles.count != 1 {
            return Err(ReadyError::InvalidMessage);
        }
        let attached = handles.handles[0];
        let required =
            platform::handle::HANDLE_RIGHT_SEND | platform::handle::HANDLE_RIGHT_TRANSFER;
        let allowed = required | platform::handle::HANDLE_RIGHT_DUPLICATE;
        if attached.handle == 0
            || attached.reserved != 0
            || attached.rights & required != required
            || attached.rights & !allowed != 0
        {
            return Err(ReadyError::InvalidMessage);
        }
        return Ok(ReceivedNotification::Endpoint {
            token,
            status,
            endpoint: attached.handle,
            source_process: owner(sender)
                .map_err(|error| ReadyError::Ipc(error.raw().unsigned_abs()))?,
        });
    }
    if handles.count != 0 {
        return Err(ReadyError::InvalidMessage);
    }
    if let Ok((token, status)) = platform::service_ready::decode_notification(message) {
        return Ok(ReceivedNotification::Ready { token, status });
    }
    if let Ok((token, status, identity)) =
        platform::service_ready::decode_session_notification(message)
    {
        return Ok(ReceivedNotification::Session {
            token,
            status,
            identity,
        });
    }
    Ok(deferred_message(sender, message))
}

fn close_received_handles(handles: &platform::ipc::IpcObjectHandles) {
    let count = core::cmp::min(handles.count as usize, handles.handles.len());
    for attached in &handles.handles[..count] {
        if attached.handle != 0 {
            let _ = platform::handle::close(attached.handle);
        }
    }
}

fn deferred_message(sender: u64, message: &[u8]) -> ReceivedNotification {
    ReceivedNotification::Deferred(DeferredMessage {
        sender,
        bytes: message.to_vec(),
    })
}

#[inline(never)]
fn current_ticks() -> Result<u64, ReadyError> {
    platform::time::ticks().map_err(|error| ReadyError::Clock(error.raw().unsigned_abs()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_notification_enqueued_before_secure_ui_exits_is_delivered() {
        let sent = core::cell::Cell::new(false);
        let result = receive_login_notification(
            || {
                Ok(sent.get().then_some(ReceivedNotification::Session {
                    token: 7,
                    status: 0,
                    identity: platform::service_ready::SessionIdentity { uid: 501, gid: 20 },
                }))
            },
            || {
                sent.set(true);
                Ok(Some(0))
            },
        );
        assert!(matches!(result, Ok(Some(ReceivedNotification::Session {
            token: 7, status: 0,
            identity: platform::service_ready::SessionIdentity { uid: 501, gid: 20 },
        }))));
        assert!(matches!(
            receive_login_notification(|| Ok(None), || Ok(Some(1))),
            Err(ReadyError::ProcessExited(1))
        ));
    }

    #[test]
    fn renewed_binder_readiness_rejects_stale_and_duplicate_notifications() {
        let mut binder = BinderReady::new(17);
        assert!(binder.record(17, -1));
        assert_eq!(binder.status.get(), Some(-1));
        assert_eq!(binder.rotate(17), Err(ReadyError::InvalidMessage));
        assert_eq!(binder.rotate(23), Ok(()));
        assert_eq!(binder.status.get(), None);
        assert!(binder.record(17, 0));
        assert!(!binder.record(18, 0));
        assert_eq!(binder.status.get(), None);
        assert!(binder.record(23, 0));
        assert!(binder.record(23, -1));
        assert_eq!(binder.status.get(), Some(0));
        assert_eq!(binder.rotate(24), Err(ReadyError::InvalidMessage));
    }

    #[test]
    fn cold_desktop_input_and_dhcp_have_bounded_budgets_without_extending_other_services() {
        assert_eq!(ready_timeout(ReadyService::Network), 30_000);
        assert_eq!(ready_timeout(ReadyService::Input), 30_000);
        assert_eq!(ready_timeout(ReadyService::Filesystem), 5_000);
        assert_eq!(ready_timeout(ReadyService::Posix), 5_000);
        assert_eq!(ready_timeout(ReadyService::Display), 5_000);
        assert_eq!(ready_timeout(ReadyService::User), 5_000);
        assert_eq!(ready_timeout(ReadyService::SecureUi), 5_000);
        assert_eq!(ready_timeout(ReadyService::Workspace), 5_000);
        assert_eq!(ready_timeout(ReadyService::Binder), 15_000);
    }

    #[test]
    fn endpoint_ready_uses_one_restricted_attached_handle() {
        let message = platform::service_ready::handle_notification(7, 0);
        let mut handles = platform::ipc::IpcObjectHandles::default();
        handles.count = 1;
        handles.handles[0] = platform::ipc::IpcObjectHandle {
            handle: 41,
            reserved: 0,
            rights: platform::handle::HANDLE_RIGHT_SEND
                | platform::handle::HANDLE_RIGHT_DUPLICATE
                | platform::handle::HANDLE_RIGHT_TRANSFER,
        };
        assert!(matches!(
            decode_received_notification(&message, 99, &handles, |sender| {
                assert_eq!(sender, 99);
                Ok(23)
            }),
            Ok(ReceivedNotification::Endpoint {
                token: 7,
                status: 0,
                endpoint: 41,
                source_process: 23,
            })
        ));
    }

    #[test]
    fn endpoint_ready_rejects_missing_or_receive_capable_handles() {
        let message = platform::service_ready::handle_notification(7, 0);
        let mut handles = platform::ipc::IpcObjectHandles::default();
        assert!(matches!(
            decode_received_notification(&message, 99, &handles, |_| panic!(
                "invalid handles must not resolve peers"
            )),
            Err(ReadyError::InvalidMessage)
        ));

        handles.count = 1;
        handles.handles[0] = platform::ipc::IpcObjectHandle {
            handle: 41,
            reserved: 0,
            rights: platform::handle::HANDLE_RIGHT_SEND
                | platform::handle::HANDLE_RIGHT_RECEIVE
                | platform::handle::HANDLE_RIGHT_TRANSFER,
        };
        assert!(matches!(
            decode_received_notification(&message, 99, &handles, |_| panic!(
                "invalid handles must not resolve peers"
            )),
            Err(ReadyError::InvalidMessage)
        ));
    }

    #[test]
    fn endpoint_ready_rejects_an_unauthenticated_owner() {
        let message = platform::service_ready::handle_notification(7, 0);
        let mut handles = platform::ipc::IpcObjectHandles::default();
        handles.count = 1;
        handles.handles[0] = platform::ipc::IpcObjectHandle {
            handle: 41,
            reserved: 0,
            rights: platform::handle::HANDLE_RIGHT_SEND | platform::handle::HANDLE_RIGHT_TRANSFER,
        };
        let denied = mochi_user_syscall::NativeError::AccessDenied.into_raw();
        assert!(matches!(
            decode_received_notification(&message, 99, &handles, |_| Err(denied.into())),
            Err(ReadyError::Ipc(error)) if error == (denied as i64).unsigned_abs()
        ));
    }
}
