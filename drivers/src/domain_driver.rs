//! A platform-provisioned endpoint identifies one device and an approved
//! package. An unsolicited driver can never request an endpoint by name.
use crate::{driver_manifest, driver_registry::StartedDrivers, driver_spawn};
use mochi_user_platform::{self as platform, domain::Connection, handle, ipc, plugkit};
use std::time::{Duration, Instant};

struct Offer<'a> {
    instance: u64,
    major: u32,
    package: &'a str,
    class: &'a str,
    protocol: &'a str,
    root: &'a str,
}

impl<'a> Offer<'a> {
    fn read(instance: u64, bytes: &'a [u8]) -> Option<Self> {
        let major = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
        let mut names = core::str::from_utf8(bytes.get(4..)?).ok()?.split('\0');
        let offer = Self {
            instance,
            major,
            package: names.next()?,
            class: names.next()?,
            protocol: names.next()?,
            root: names.next()?,
        };
        if instance == 0
            || major == 0
            || names.any(|s| !s.is_empty())
            || offer.root.is_empty()
            || matches!(offer.root, "." | "..")
            || !offer
                .root
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return None;
        }
        Some(offer)
    }

    fn select(&self) -> Option<(String, Vec<u8>)> {
        let mut selected = None;
        let root = alloc::format!("/system/bin/drivers/{}", self.root);
        for item in std::fs::read_dir(root).ok()? {
            let path = item.ok()?.path();
            let path = path.to_str()?;
            if !path.ends_with(".driver") {
                continue;
            }
            let Some(bundle) = driver_manifest::load(path) else {
                continue;
            };
            if bundle.manifest.package_id != self.package {
                continue;
            }
            let binary = bundle.manifest.binary(&bundle.entry_path)?;
            if binary.api_version != Some(2)
                || binary.match_bus.as_deref() != Some("domain")
                || binary.match_protocol.as_deref() != Some(self.protocol)
                || binary.match_protocol_major != Some(self.major)
                || binary.match_class.as_deref() != Some(self.class)
                || binary.driver_class.as_deref() != Some(self.class)
            {
                continue;
            }
            if selected.is_some() {
                return None;
            }
            let expected = plugkit::declaration(self.protocol, self.major, &binary.provides)?;
            selected = Some((bundle.entry_path, expected));
        }
        selected
    }
}

fn handshake(expected: &[u8], endpoint: u32, instance: u64, generation: u64) -> Option<u32> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut message = [0; plugkit::MAX_HELLO + plugkit::PROOF_BYTES];
    while Instant::now() < deadline {
        let mut handles = ipc::IpcObjectHandles::default();
        let Ok(received) = ipc::try_wait_object_handles(&mut message, &mut handles) else {
            let _ = platform::thread::sleep_milliseconds(2);
            continue;
        };
        let sender = received >> 32;
        let valid_sender = handles.delivery_flags == ipc::IPC_DELIVERY_ENDPOINT_HANDLE
            && message.get(..received as u32 as usize) == Some(expected);
        let service = handles.handles[0];
        if !valid_sender || handles.count != 1 || service.rights != handle::HANDLE_RIGHT_SEND {
            for grant in handles.handles.iter().take(handles.count as usize) {
                let _ = handle::close(grant.handle);
            }
            if !valid_sender {
                continue;
            }
            let _ = ipc::reply(sender, &[]);
            return None;
        }
        let mut grant = ipc::IpcObjectHandles::default();
        grant.count = 1;
        grant.handles[0] = ipc::IpcObjectHandle {
            handle: endpoint,
            reserved: 0,
            rights: handle::HANDLE_RIGHT_SEND,
        };
        let mut reply = [0; 16];
        reply[..8].copy_from_slice(&instance.to_le_bytes());
        reply[8..].copy_from_slice(&generation.to_le_bytes());
        if ipc::reply_object_handles(sender, &reply, &grant).is_ok() {
            while Instant::now() < deadline {
                let mut attached = ipc::IpcObjectHandles::default();
                let Ok(ready) = ipc::try_wait_object_handles(&mut message, &mut attached) else {
                    let _ = platform::thread::sleep_milliseconds(2);
                    continue;
                };
                for grant in attached.handles.iter().take(attached.count as usize) {
                    let _ = handle::close(grant.handle);
                }
                if ready >> 32 != sender {
                    continue;
                }
                if attached.count == 0
                    && attached.delivery_flags == ipc::IPC_DELIVERY_ENDPOINT_HANDLE
                    && ready as u32 == 16
                    && message[..16] == reply
                    && ipc::reply(sender, &[1]).is_ok()
                {
                    return Some(service.handle);
                }
                break;
            }
        }
        let _ = handle::close(service.handle);
        return None;
    }
    None
}

fn launch(endpoint: u32, posix: u32, started: &mut StartedDrivers) -> Option<()> {
    let link = Connection::connect(endpoint).ok()?;
    let mut bytes = [0; 256];
    let instance = link.exchange(plugkit::IDENTIFY, 0, &mut bytes).ok()?;
    let offer = Offer::read(instance, &bytes)?;
    let generation = link.generation();
    if started.owns_instance(offer.instance, driver_spawn::DriverProcess::exited) {
        return None;
    }
    let (entry, mut expected) = offer.select()?;
    // The child alone inherits this non-transferable mailbox and the two
    // launch values. Authenticate HELLO before releasing the connection.
    let mut challenge = [0; 2];
    for word in &mut challenge {
        let mut bytes = [0; 8];
        platform::random::fill(&mut bytes).ok()?;
        // Inherited values are returned through the native status register.
        *word = u64::from_le_bytes(bytes) & i64::MAX as u64;
        expected.extend_from_slice(&word.to_le_bytes());
    }
    let hello = ipc::create_handle().ok()?;
    let result = driver_spawn::spawn(&entry, Some((hello, challenge)), 0, posix, 0, |process| {
        started.retain_failed(process)
    });
    let child = match result {
        Ok(child) => child,
        Err(_) => {
            let _ = handle::close(hello);
            return None;
        }
    };
    let accepted = handshake(&expected, endpoint, instance, generation);
    let _ = handle::close(hello);
    let Some(service) = accepted else {
        if child.retry_rollback(posix).is_err() {
            started.retain_failed(child);
        }
        return None;
    };
    started.record_instance(instance, generation, offer.package.into(), service, child);
    Some(())
}

pub(crate) fn discover(posix: u32, started: &mut StartedDrivers) {
    for (_, endpoint) in plugkit::inherited() {
        if started.has_failed_cleanup() {
            break;
        }
        // Each handshake owns its mailbox. It cannot consume the manager's
        // control traffic or replies addressed to another child.
        std::thread::scope(|scope| {
            let worker = std::thread::Builder::new()
                .name("driver-hello".into())
                .spawn_scoped(scope, || launch(endpoint, posix, started));
            if let Ok(worker) = worker {
                let _ = worker.join();
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_catalog_roots_and_live_instances_are_accepted() {
        let offer = b"\x01\0\0\0example\0sample\0example.test\0misc\0";
        assert_eq!(Offer::read(1, offer).unwrap().protocol, "example.test");
        assert!(Offer::read(0, offer).is_none());
        assert!(Offer::read(1, &offer[..6]).is_none());
        assert!(Offer::read(1, b"\x01\0\0\0example\0sample\0test\0../misc\0").is_none());
    }
}
