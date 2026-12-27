//! Power transitions have two barriers: before mutating the active session
//! and again once its last retained process has exited.
use mochi_user_platform::{handle, ipc, session_control::Action};
use mochi_user_syscall::{SyscallNumber, call3};
use mochios_filesystem_protocol as fs;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Transition {
    ShutDown,
    Restart,
}

impl Transition {
    pub(crate) fn requested(action: Action) -> Option<Self> {
        match action {
            Action::CanShutDown | Action::ShutDown => Some(Self::ShutDown),
            Action::CanRestart | Action::Restart => Some(Self::Restart),
            Action::Lock | Action::LogOut => None,
        }
    }

    fn invoke(self, deadline: Option<u64>) -> Result<(), ()> {
        let code = match self {
            Self::ShutDown => 1,
            Self::Restart => 2,
        };
        match call3(
            SyscallNumber::PlatformPower,
            code,
            u64::from(deadline.is_some()),
            deadline.unwrap_or_default(),
        ) {
            Ok(0) => Ok(()),
            _ => Err(()),
        }
    }

    pub(crate) fn supported(self) -> bool {
        self.invoke(None).is_ok()
    }

    pub(crate) fn finish(self, endpoint: Option<handle::Handle>) {
        let Ok(deadline) = flush(endpoint, fs::SYNC_QUIESCE) else {
            statusln!(
                "service-manager.service: final volume sync failed; cancelling {:?}",
                self
            );
            return;
        };
        let _ = self.invoke(Some(deadline));
        // A firmware transition may be asynchronous. Keep the session down
        // while hardware completes it instead of immediately starting login.
        let _ = mochi_user_platform::thread::sleep_milliseconds(1000);
        statusln!(
            "service-manager.service: {:?} returned; resuming interactive login",
            self
        );
    }
}

fn acknowledged(reply: &[u8], id: u64) -> bool {
    matches!(fs::decode(reply), Ok((header, [])) if header.opcode == fs::OP_STATUS
        && header.request_id == id && header.status == 0)
}

pub(crate) fn sync(endpoint: Option<handle::Handle>) -> Result<(), ()> {
    flush(endpoint, 0).map(|_| ())
}

fn flush(endpoint: Option<handle::Handle>, flags: u32) -> Result<u64, ()> {
    let mut request = [0; fs::HEADER_LEN];
    let mut reply = [0; fs::HEADER_LEN];
    // A single synchronous call owns its entire reply buffer.
    let header = fs::Header {
        opcode: fs::OP_SYNC,
        flags,
        request_id: 1,
        ..Default::default()
    };
    let len = fs::encode(header, &[], &mut request).map_err(|_| ())?;
    let mut attachments = ipc::IpcObjectHandles::default();
    let result = ipc::call_object_handles(
        endpoint.ok_or(())?,
        &request[..len],
        &mut reply,
        &mut attachments,
    );
    for item in attachments.handles.iter().take(attachments.count as usize) {
        if item.handle != 0 {
            let _ = handle::close(item.handle);
        }
    }
    if result.map_err(|_| ())? as u32 as usize != reply.len()
        || attachments.count != 0
        || attachments.delivery_flags != 0
        || !acknowledged(&reply, header.request_id)
    {
        return Err(());
    }
    let (ack, _) = fs::decode(&reply).map_err(|_| ())?;
    if flags == fs::SYNC_QUIESCE && ack.offset == 0 {
        return Err(());
    }
    Ok(ack.offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_confirmed_volume_sync_can_continue() {
        let mut reply = [0; fs::HEADER_LEN];
        for (opcode, status, accepted) in [
            (fs::OP_STATUS, 0, true),
            (fs::OP_STATUS, -5, false),
            (fs::OP_SYNC, 0, false),
        ] {
            fs::encode(
                fs::Header {
                    opcode,
                    request_id: 7,
                    status,
                    ..Default::default()
                },
                &[],
                &mut reply,
            )
            .unwrap();
            assert_eq!(acknowledged(&reply, 7), accepted);
            assert!(!acknowledged(&reply, 8));
            assert!(!acknowledged(&reply[1..], 7));
        }
    }
}
