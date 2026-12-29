use crate::media::Media;
use mnu_abi::{DeviceControlRequest, boot_media as wire, domain::BOOT_CONNECTION};
use mochi_user_platform::{
    self as platform, block,
    domain::{Connection, Failure},
};
use std::sync::{Arc, Mutex, OnceLock, mpsc};

/// Workers and their registration and update locks live for the process
/// lifetime. A partial start is terminal: only a fresh process may retry.
fn claim_start() -> Result<(), Failure> {
    static STARTED: OnceLock<()> = OnceLock::new();
    STARTED.set(()).map_err(|_| Failure::Invalid)
}

pub(super) struct Backend {
    link: Media,
    order: Mutex<platform::storage::UpdateReservation>,
    registration: block::Registration,
}

#[derive(Clone, Copy)]
pub(super) enum Role {
    Volume(block::Region),
    Registration,
    Catalog,
    Update,
}

impl Backend {
    pub(super) fn open() -> Result<Arc<Self>, Failure> {
        claim_start()?;
        let endpoint =
            platform::handle::inherited(BOOT_CONNECTION).map_err(|_| Failure::Invalid)?;
        let link = Media::open(Connection::connect(endpoint)?)?;
        if link.maximum() < block::SECTOR {
            return Err(Failure::Invalid);
        }
        Ok(Arc::new(Self {
            link,
            order: Mutex::default(),
            registration: block::Registration::default(),
        }))
    }

    pub(super) fn system(&self) -> Role {
        Role::Volume(block::Region {
            sectors: self.link.system_sectors,
            read_only: true,
        })
    }

    pub(super) fn data(&self) -> Result<Role, Failure> {
        Ok(Role::Volume(block::Region {
            sectors: self.link.data_sectors()?,
            read_only: false,
        }))
    }

    fn serve(
        &self,
        role: Role,
        sender: u64,
        op: u64,
        argument: u64,
        data: &mut [u8],
    ) -> Result<u64, Failure> {
        if op == 0 && argument == 0 && data.is_empty() {
            return Ok(self.link.maximum() as u64);
        }
        // Roles are fixed when the endpoint is created. A request cannot
        // select another volume or reinterpret a catalogue ID as a grant.
        let command = match role {
            Role::Volume(region) => {
                match volume(region, op, argument, data.len(), self.link.maximum())? {
                    VolumeRequest::Info(info) => return Ok(info),
                    VolumeRequest::Transfer(op) => op,
                }
            }
            Role::Catalog if catalogue_permits(op, argument, data) => {
                if op == wire::CONTROL && boot_capacity(data, self.link.generation(), self.link.disk_sectors())? {
                    return Ok(0);
                }
                op
            }
            Role::Catalog => return Err(Failure::Invalid),
            Role::Registration if data.is_empty() => {
                return self.claim(sender, op, argument);
            }
            Role::Registration => {
                if !management_permits(op, argument, data)
                    || self.registration.claim(
                        block::QUERY,
                        sender,
                        platform::ipc::endpoint_alive,
                    )? != 2
                {
                    return Err(Failure::Invalid);
                }
                op
            }
            Role::Update => {
                return self.order.lock().map_err(|_| Failure::Unknown)?.dispatch(
                    sender,
                    op,
                    argument,
                    data,
                    platform::ipc::endpoint_alive,
                    |op, argument, bytes| self.link.exchange(op, argument, bytes),
                );
            }
        };
        let _order = self.order.lock().map_err(|_| Failure::Unknown)?;
        self.link.exchange(command, argument, data)
    }

    fn claim(&self, sender: u64, op: u64, generation: u64) -> Result<u64, Failure> {
        if generation != self.link.generation() {
            return Err(Failure::Invalid);
        }
        let result = self
            .registration
            .claim(op, sender, platform::ipc::endpoint_alive);
        #[cfg(feature = "cext-acceptance")]
        if op == block::COMMIT && result == Ok(2) {
            // The first manager must recover a committed transition
            // whose outcome was not conveyed to its caller.
            static LOSE_FIRST: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(true);
            if LOSE_FIRST.swap(false, std::sync::atomic::Ordering::Relaxed) {
                return Err(Failure::Unknown);
            }
        }
        result
    }

    pub(super) fn worker(self: &Arc<Self>, role: Role) -> Result<u32, Failure> {
        let backend = Arc::clone(self);
        let (ready, started) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("boot-media".into())
            .spawn(move || {
                let Ok(endpoint) = platform::ipc::create_handle() else {
                    return;
                };
                if ready.send(endpoint).is_err() {
                    return;
                }
                platform::domain::serve(
                    endpoint,
                    backend.link.generation(),
                    |sender, op, argument, bytes| backend.serve(role, sender, op, argument, bytes),
                );
            })
            .map_err(|_| Failure::Invalid)?;
        started.recv().map_err(|_| Failure::Invalid)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum VolumeRequest {
    Info(u64),
    Transfer(u64),
}

fn volume(
    region: block::Region,
    op: u64,
    first: u64,
    bytes: usize,
    maximum: usize,
) -> Result<VolumeRequest, Failure> {
    if !region.permits(op, first, bytes) || bytes > maximum {
        return Err(Failure::Invalid);
    }
    let command = match op {
        block::INFO => {
            let flags = if region.read_only {
                block::READ_ONLY
            } else {
                0
            };
            return Ok(VolumeRequest::Info(region.sectors | flags));
        }
        block::ORIGIN if region.read_only => wire::SYSTEM_ORIGIN,
        block::ORIGIN => wire::DATA_ORIGIN,
        block::READ if region.read_only => wire::SYSTEM_READ,
        block::READ => wire::DATA_READ,
        block::WRITE => wire::DATA_WRITE,
        block::FLUSH => wire::DATA_FLUSH,
        // 専用の申請はセクター操作に変換しない。通常の媒体には対応する命令がない。
        block::DIRECTORY_EPOCH | block::DIRECTORY_SUBMIT => op,
        _ => return Err(Failure::Invalid),
    };
    Ok(VolumeRequest::Transfer(command))
}

fn boot_capacity(frame: &mut [u8], generation: u64, sectors: Option<u64>) -> Result<bool, Failure> {
    let request = DeviceControlRequest::decode(frame).ok_or(Failure::Invalid)?;
    if request.operation != mnu_abi::STORAGE_CONTROL_INSPECT
        || request.arguments[0] != mnu_abi::STORAGE_QUERY_BOOT_CAPACITY
    {
        return Ok(false);
    }
    if request.device_id != 0 || request.arguments[1..] != [0; 3] {
        return Err(Failure::Invalid);
    }
    let response = mnu_abi::DeviceControlResponse {
        status: if sectors.is_some() { mnu_abi::STORAGE_STATUS_OK } else { mnu_abi::STORAGE_STATUS_END },
        device_id: 0,
        values: [generation, sectors.unwrap_or_default(), 0, 0],
    };
    frame.copy_from_slice(&response.encode());
    Ok(true)
}

fn catalogue_permits(op: u64, argument: u64, data: &[u8]) -> bool {
    if op == wire::CONTROL && argument == 0 {
        return DeviceControlRequest::decode(data).is_some_and(|request| {
            matches!(
                request.operation,
                mnu_abi::STORAGE_CONTROL_LIST_DEVICE
                    | mnu_abi::STORAGE_CONTROL_LIST_AUXILIARY
                    | mnu_abi::STORAGE_CONTROL_INSPECT
                    | mnu_abi::STORAGE_CONTROL_OPEN_REGION
                    | mnu_abi::STORAGE_CONTROL_CLOSE_REGION
            )
        });
    }
    let (command, id) = wire::split(op);
    wire::is_region(id)
        && match command {
            wire::REGION_READ | wire::REGION_WRITE => {
                !data.is_empty() && data.len() % block::SECTOR == 0
            }
            wire::REGION_FLUSH => argument == 0 && data.is_empty(),
            _ => false,
        }
}

fn management_permits(op: u64, argument: u64, data: &[u8]) -> bool {
    op == wire::CONTROL
        && argument == 0
        && DeviceControlRequest::decode(data).is_some_and(|request| {
            matches!(
                request.operation,
                mnu_abi::STORAGE_CONTROL_INSPECT
                    | mnu_abi::STORAGE_CONTROL_CREATE_PARTITION
                    | mnu_abi::STORAGE_CONTROL_DELETE_PARTITION
                    | mnu_abi::STORAGE_CONTROL_INSTALL_PARTITION
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_partial_start_consumes_the_single_boot_connection() {
        assert_eq!(claim_start(), Ok(()));
        assert_eq!(claim_start(), Err(Failure::Invalid));
    }

    #[test]
    fn boot_capacity_is_scoped_to_the_selected_medium() {
        let request = DeviceControlRequest {
            operation: mnu_abi::STORAGE_CONTROL_INSPECT,
            arguments: [mnu_abi::STORAGE_QUERY_BOOT_CAPACITY, 0, 0, 0],
            ..Default::default()
        };
        let mut frame = request.encode().unwrap();
        assert!(catalogue_permits(wire::CONTROL, 0, &frame));
        assert_eq!(boot_capacity(&mut frame, 7, Some(8192)), Ok(true));
        let response = mnu_abi::DeviceControlResponse::decode(&frame).unwrap();
        assert_eq!(response.status, mnu_abi::STORAGE_STATUS_OK);
        assert_eq!(response.values, [7, 8192, 0, 0]);
        let mut frame = request.encode().unwrap();
        assert_eq!(boot_capacity(&mut frame, 7, None), Ok(true));
        assert_eq!(mnu_abi::DeviceControlResponse::decode(&frame).unwrap().status, mnu_abi::STORAGE_STATUS_END);
        let mut other = DeviceControlRequest { device_id: 1, ..request }.encode().unwrap();
        assert_eq!(boot_capacity(&mut other, 7, Some(8192)), Err(Failure::Invalid));
    }

    #[test]
    fn volumes_translate_only_authorized_requests() {
        use VolumeRequest::{Info, Transfer};
        let system = block::Region {
            sectors: 8,
            read_only: true,
        };
        let data = block::Region {
            sectors: 16,
            read_only: false,
        };
        let request = |region, op, first, length| volume(region, op, first, length, 512);
        assert_eq!(
            request(system, block::INFO, 0, 0),
            Ok(Info(block::READ_ONLY | 8))
        );
        assert_eq!(request(data, block::INFO, 0, 0), Ok(Info(16)));
        assert_eq!(
            request(system, block::READ, 7, 512),
            Ok(Transfer(wire::SYSTEM_READ))
        );
        assert_eq!(
            request(data, block::READ, 15, 512),
            Ok(Transfer(wire::DATA_READ))
        );
        assert_eq!(
            request(data, block::WRITE, 15, 512),
            Ok(Transfer(wire::DATA_WRITE))
        );
        assert_eq!(
            request(data, block::FLUSH, 0, 0),
            Ok(Transfer(wire::DATA_FLUSH))
        );
        assert_eq!(
            request(system, block::ORIGIN, 0, 0),
            Ok(Transfer(wire::SYSTEM_ORIGIN))
        );
        assert_eq!(
            request(data, block::ORIGIN, 0, 0),
            Ok(Transfer(wire::DATA_ORIGIN))
        );
        assert!(request(system, block::WRITE, 0, 512).is_err());
        assert!(request(system, block::FLUSH, 0, 0).is_err());
        assert!(request(system, block::READ, 8, 512).is_err());
        assert!(request(data, block::WRITE, 0, 1024).is_err());
        assert!(request(data, wire::STATE_WRITE, 0, 512).is_err());
    }

    #[test]
    fn directory_requests_stay_on_the_data_endpoint() {
        let data = block::Region { sectors: 16, read_only: false };
        let system = block::Region { read_only: true, ..data };
        let epoch = u64::MAX;
        for (op, argument, size) in [
            (block::DIRECTORY_EPOCH, 0, 8),
            (block::DIRECTORY_SUBMIT, epoch, 512),
        ] {
            assert_eq!(volume(data, op, argument, size, 512), Ok(VolumeRequest::Transfer(op)));
            assert!(volume(system, op, argument, size, 512).is_err());
            assert!(!catalogue_permits(op, argument, &vec![0; size]));
            assert!(volume(data, op, argument, size, size - 1).is_err());
        }
        assert!(volume(data, block::DIRECTORY_EPOCH, 1, 8, 512).is_err());
        assert!(volume(data, block::DIRECTORY_SUBMIT, 0, 512, 512).is_err());
        assert!(volume(data, block::DIRECTORY_SUBMIT, epoch, 59, 512).is_err());
        assert!(volume(data, block::DIRECTORY_SUBMIT, epoch, 513, 1024).is_err());
    }

    #[test]
    fn catalogue_and_controller_have_distinct_authority() {
        let permits = |operation| {
            let frame = DeviceControlRequest {
                operation,
                ..Default::default()
            }
            .encode()
            .unwrap();
            (
                catalogue_permits(wire::CONTROL, 0, &frame),
                management_permits(wire::CONTROL, 0, &frame),
            )
        };
        assert_eq!(permits(mnu_abi::STORAGE_CONTROL_INSPECT), (true, true));
        assert_eq!(permits(mnu_abi::STORAGE_CONTROL_LIST_DEVICE), (true, false));
        assert_eq!(
            permits(mnu_abi::STORAGE_CONTROL_DELETE_PARTITION),
            (false, true)
        );
        assert_eq!(permits(u16::MAX), (false, false));
        let region = |op| wire::tagged(op, 0x8000_0001);
        assert!(catalogue_permits(region(wire::REGION_WRITE), 1, &[0; 512]));
        assert!(!catalogue_permits(wire::REGION_WRITE, 1, &[0; 512]));
        assert!(!catalogue_permits(region(wire::STATE_WRITE), 1, &[0; 512]));
        assert!(!catalogue_permits(region(wire::REGION_FLUSH), 1, &[]));
        assert!(!catalogue_permits(region(wire::REGION_READ), 0, &[0; 511]));
    }
}
