use crate::driver_spawn::DriverProcess;
use alloc::string::String;
use alloc::vec::Vec;

struct Instance {
    device: u64,
    generation: u64,
    package: String,
    service: u32,
    process: DriverProcess,
}

impl Drop for Instance {
    fn drop(&mut self) {
        let _ = mochi_user_platform::handle::close(self.service);
    }
}

pub(crate) struct StartedDrivers {
    package_ids: Vec<(String, DriverProcess)>,
    instances: Vec<Instance>,
    failed: Vec<DriverProcess>,
    boot: Option<mochi_user_platform::domain::Connection>,
}

impl StartedDrivers {
    pub(crate) const fn new() -> Self {
        Self {
            package_ids: Vec::new(),
            instances: Vec::new(),
            failed: Vec::new(),
            boot: None,
        }
    }

    pub(crate) fn adopt_boot(&mut self) -> Result<(), mochi_user_platform::domain::Failure> {
        use mochi_user_platform::{
            block,
            domain::{Connection, Failure},
            handle,
        };
        let endpoint = handle::inherited(block::REGISTRATION).map_err(|_| Failure::Invalid)?;
        let connection = Connection::connect(endpoint)?;
        let owner = connection.generation();
        match connection.exchange(block::RESERVE, owner, &mut [])? {
            1 => match connection.exchange(block::COMMIT, owner, &mut []) {
                Ok(2) => {}
                Err(Failure::Unknown)
                    if connection.exchange(block::QUERY, owner, &mut [])? == 2 => {}
                _ => return Err(Failure::Invalid),
            },
            2 => {}
            _ => return Err(Failure::Invalid),
        }
        self.boot = Some(connection);
        Ok(())
    }

    pub(crate) fn contains(&self, package_id: &str) -> bool {
        self.package_ids
            .iter()
            .any(|(started, _)| started == package_id)
    }

    pub(crate) fn record(&mut self, package_id: String, process: DriverProcess) {
        self.package_ids.push((package_id, process));
    }

    pub(crate) fn owns_instance(
        &mut self,
        id: u64,
        exited: impl Fn(&DriverProcess) -> bool,
    ) -> bool {
        self.instances.retain(|entry| !exited(&entry.process));
        self.instances.iter().any(|entry| entry.device == id)
    }

    pub(crate) fn record_instance(
        &mut self,
        id: u64,
        generation: u64,
        package: String,
        service: u32,
        process: DriverProcess,
    ) {
        self.instances.push(Instance {
            device: id,
            generation,
            package,
            service,
            process,
        });
    }

    pub(crate) fn retain_failed(&mut self, process: DriverProcess) {
        self.failed.push(process);
    }
    pub(crate) fn has_failed_cleanup(&self) -> bool {
        !self.failed.is_empty()
    }
    pub(crate) fn retry_failed(&mut self, endpoint: mochi_user_platform::handle::Handle) {
        let mut index = 0;
        while index < self.failed.len() {
            if self.failed[index].retry_rollback(endpoint).is_ok() {
                self.failed.swap_remove(index);
            } else {
                index += 1;
            }
        }
    }
}
