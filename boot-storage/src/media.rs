//! Negotiate the inherited connection once, before exposing any volume.
use mnu_abi::boot_media::{self as wire, SECTOR_BYTES};
use mochi_user_platform::domain::{Connection, Failure};

mod native;
#[path = "../../../drivers/virtio-common/native.rs"]
mod virtio;
use native::{BootDisk, Native};

/// One serialized channel. Implementations cannot choose a different peer.
trait Link {
    fn exchange(&self, op: u64, argument: u64, bytes: &mut [u8]) -> Result<u64, Failure>;
}

impl Link for Connection {
    fn exchange(&self, op: u64, argument: u64, bytes: &mut [u8]) -> Result<u64, Failure> {
        Connection::exchange(self, op, argument, bytes)
    }
}

trait Backend: Send + Sync {
    // Delegated partition handles alone cannot establish the medium's size.
    fn disk_sectors(&self) -> Option<u64> {
        None
    }

    fn exchange(
        &self,
        link: &dyn Link,
        op: u64,
        lba: u64,
        bytes: &mut [u8],
    ) -> Result<u64, Failure>;
}

pub(super) struct Media {
    connection: Connection,
    backend: Box<dyn Backend>,
    pub(super) system_sectors: u64,
    has_data: bool,
}

impl Media {
    pub(super) fn open(connection: Connection) -> Result<Self, Failure> {
        let reply = connection.exchange(wire::IDENTIFY, 0, &mut [])?;
        let (backend, system_sectors, has_data): (Box<dyn Backend>, _, _) = match reply {
            wire::NATIVE_QUEUE => {
                let native = Native::<virtio::Disk>::discover(&connection)?;
                let sectors = native.system_sectors();
                if sectors == 0 || sectors > u32::MAX as u64 {
                    return Err(Failure::Invalid);
                }
                (Box::new(native), sectors, true)
            }
            _ => {
                let (sectors, data) = wire::decode_volumes(reply).ok_or(Failure::Invalid)?;
                (Box::new(Delegated), sectors, data)
            }
        };
        Ok(Self {
            connection,
            backend,
            system_sectors,
            has_data,
        })
    }

    pub(super) fn data_sectors(&self) -> Result<u64, Failure> {
        if !self.has_data {
            return Err(Failure::Invalid);
        }
        let count = self.exchange(wire::DATA_SECTORS, 0, &mut [])?;
        if count == 0 || count > u64::MAX / SECTOR_BYTES as u64 {
            return Err(Failure::Invalid);
        }
        Ok(count)
    }

    pub(super) fn disk_sectors(&self) -> Option<u64> {
        self.backend.disk_sectors()
    }

    pub(super) fn maximum(&self) -> usize {
        self.connection.maximum()
    }

    pub(super) fn generation(&self) -> u64 {
        self.connection.generation()
    }

    pub(super) fn exchange(&self, op: u64, lba: u64, bytes: &mut [u8]) -> Result<u64, Failure> {
        self.backend.exchange(&self.connection, op, lba, bytes)
    }
}

/// Partition boundaries are enforced by the platform providing this link.
struct Delegated;

impl Backend for Delegated {
    fn exchange(
        &self,
        link: &dyn Link,
        op: u64,
        lba: u64,
        bytes: &mut [u8],
    ) -> Result<u64, Failure> {
        // A peer without an auxiliary catalogue yields an empty enumeration.
        if op == wire::CONTROL {
            let request = mnu_abi::DeviceControlRequest::decode(bytes).ok_or(Failure::Invalid)?;
            if request.operation == mnu_abi::STORAGE_CONTROL_LIST_AUXILIARY {
                if request.device_id != 0 || request.arguments[1..] != [0; 3] {
                    return Err(Failure::Invalid);
                }
                let reply = mnu_abi::DeviceControlResponse {
                    status: mnu_abi::STORAGE_STATUS_END,
                    ..Default::default()
                };
                bytes.copy_from_slice(&reply.encode());
                return Ok(0);
            }
        }
        link.exchange(op, lba, bytes)
    }
}
