//! 最初の実行ファイルを読む前に起動し、マウント後も同じ端点で処理を続ける。
#[cfg(feature = "cext-acceptance")]
mod acceptance;
mod media;
mod provider;

use mochi_user_platform::{self as platform, block, domain::Failure};
use provider::{Backend, Role};

/// Send handles in the order defined by the boot handoff ABI.
pub struct BootStorage {
    ports: [u32; block::BOOT_KEYS.len()],
}

impl BootStorage {
    pub fn start() -> Result<Self, Failure> {
        let backend = Backend::open()?;
        let data = backend.data()?;
        let ports = [
            backend.worker(backend.system())?,
            backend.worker(data)?,
            backend.worker(Role::Registration)?,
            backend.worker(Role::Catalog)?,
            backend.worker(Role::Update)?,
        ];
        Ok(Self { ports })
    }

    pub fn system(&self) -> u32 {
        self.ports[0]
    }

    pub fn append(&self, arguments: &mut Vec<String>) {
        append_grants(arguments, &self.ports);
    }
}

/// A System-only boot has no Data or management rights to forward.
pub fn start_system_only() -> Result<u32, Failure> {
    let backend = Backend::open()?;
    backend.worker(backend.system())
}

fn append_grants(arguments: &mut Vec<String>, ports: &[u32; block::BOOT_KEYS.len()]) {
    use mochios_posix_client::launch_arguments::INHERITED_HANDLE_PREFIX;
    let rights = platform::handle::HANDLE_RIGHT_SEND | platform::handle::HANDLE_RIGHT_TRANSFER;
    for (key, handle) in block::BOOT_KEYS.into_iter().zip(ports) {
        arguments.push(format!("{INHERITED_HANDLE_PREFIX}{key}:{handle}:{rights}"));
    }
}
