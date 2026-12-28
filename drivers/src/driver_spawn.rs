use crate::spawn_support::{resolve_capabilities, sys_error};
use alloc::{string::ToString, vec::Vec};
use mochi_user_platform as platform;
use mochios_posix_client::{Client, ClientError, ObjectHandleAttachment, SyscallEndpointTransport};

pub(crate) struct DriverProcess {
    handle: platform::handle::Handle,
}

impl DriverProcess {
    pub(crate) fn exited(&self) -> bool {
        platform::process::handle_status(self.handle)
            .is_ok_and(|status| status.state == mnu_abi::PROCESS_STATE_EXITED)
    }

    pub(crate) fn retry_rollback(
        &self,
        endpoint: platform::handle::Handle,
    ) -> Result<(), platform::syscall::SysError> {
        if platform::process::handle_status(self.handle)?.state != mnu_abi::PROCESS_STATE_EXITED {
            platform::process::terminate_handle(self.handle, 127)?;
            if platform::process::handle_status(self.handle)?.state != mnu_abi::PROCESS_STATE_EXITED
            {
                return Err(sys_error(mochi_user_syscall::EAGAIN));
            }
        }
        let client = Client::new(SyscallEndpointTransport::new(endpoint));
        match client.abort_launched_child(ObjectHandleAttachment {
            handle: self.handle,
            rights: mnu_abi::HANDLE_RIGHT_WAIT,
        }) {
            Ok(()) => Ok(()),
            Err(ClientError::Remote(mochios_posix_protocol::STATUS_ESRCH)) => Ok(()),
            Err(error) => Err(client_error(error)),
        }
    }
}
impl Drop for DriverProcess {
    fn drop(&mut self) {
        let _ = platform::handle::close(self.handle);
    }
}
fn client_error(error: ClientError<platform::syscall::SysError>) -> platform::syscall::SysError {
    match error {
        ClientError::Transport(error) => error,
        ClientError::Remote(status) => sys_error(status.unsigned_abs() as u64),
        _ => sys_error(mochi_user_syscall::EIO),
    }
}
pub(crate) fn spawn(
    entry_path: &str,
    hello: Option<(u32, [u64; 2])>,
    logger_endpoint: u64,
    posix_endpoint: platform::handle::Handle,
    raw_input: platform::handle::Handle,
    rollback: impl FnOnce(DriverProcess),
) -> Result<DriverProcess, platform::syscall::SysError> {
    let mut arguments = Vec::new();
    if let Some((handle, challenge)) = hello {
        for (key, value) in platform::plugkit::CHALLENGE.into_iter().zip(challenge) {
            arguments.push(alloc::format!(
                "{}{key}:{value}",
                mochios_posix_client::launch_arguments::INHERITED_VALUE_PREFIX,
            ));
        }
        arguments.push(alloc::format!(
            "{}{}:{handle}:{}",
            mochios_posix_client::launch_arguments::INHERITED_HANDLE_PREFIX,
            platform::plugkit::HELLO,
            mnu_abi::HANDLE_RIGHT_SEND,
        ));
    } else {
        if logger_endpoint != 0 {
            arguments.push(logger_endpoint.to_string());
        }
        let rights = mnu_abi::HANDLE_RIGHT_SEND
            | mnu_abi::HANDLE_RIGHT_DUPLICATE
            | mnu_abi::HANDLE_RIGHT_TRANSFER;
        arguments.push(alloc::format!(
            "{}{}:{posix_endpoint}:{rights}",
            mochios_posix_client::launch_arguments::INHERITED_HANDLE_PREFIX,
            mochios_posix_protocol::CONTROL_HANDLE_KEY
        ));
    }
    let label = entry_path
        .rsplit('/')
        .find(|part| part.ends_with(".driver"))
        .or_else(|| entry_path.rsplit('/').next())
        .ok_or_else(|| sys_error(mochi_user_syscall::EINVAL))?;
    let client = Client::new(SyscallEndpointTransport::new(posix_endpoint));
    client.register_session().map_err(client_error)?;
    let result = (|| {
        // Keep the driver's unprivileged execution class. Authorization binds
        // the actual image digest; legacy identity strings never become argv.
        let capabilities = resolve_capabilities(entry_path)?;
        if hello.is_none()
            && capabilities
                .split(|byte| *byte == 0)
                .any(|name| matches!(name, b"device.input" | b"input.keyboard" | b"input.pointer"))
        {
            // Input authority follows the verified launch capabilities, never
            // an argv flag or a driver basename. Children cannot redelegate it.
            arguments.push(alloc::format!(
                "{}{}:{raw_input}:{}",
                mochios_posix_client::launch_arguments::INHERITED_HANDLE_PREFIX,
                platform::input::RAW_INPUT_HANDLE_KEY,
                mnu_abi::HANDLE_RIGHT_SEND,
            ));
        }
        let endpoint = platform::process::find_by_name("capability.service")?;
        let endpoint =
            u32::try_from(endpoint).map_err(|_| sys_error(mochi_user_syscall::EINVAL))?;
        if endpoint == 0 {
            return Err(sys_error(mochi_user_syscall::ENOENT));
        }
        let (handle, process_id) = mochios_posix_client::process_creation::create_with_rollback(
            || {
                mochios_posix_client::native_launch::create_stopped(
                    endpoint,
                    entry_path,
                    label,
                    platform::service::ExecutionClass::Unprivileged,
                    &arguments,
                )
            },
            |handle| {
                client
                    .register_spawned_child(
                        ObjectHandleAttachment {
                            handle,
                            rights: mnu_abi::HANDLE_RIGHT_WAIT | mnu_abi::HANDLE_RIGHT_SIGNAL,
                        },
                        0,
                        0,
                        &[],
                    )
                    .map(|_| ())
                    .map_err(client_error)
            },
            |handle| platform::process::handle_status(handle).map(|status| status.process_id),
            platform::process::resume_handle,
            |handle| {
                let _ = platform::process::terminate_handle(handle, 127);
            },
            |handle| rollback(DriverProcess { handle }),
        )?;
        statusln!("drivers.service: native driver created path={entry_path} pid={process_id}");
        Ok(DriverProcess { handle })
    })();
    result
}
