use std::error::Error;
use std::fmt;

use crate::storage::SectorDevice;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MochiStorageError(i64);

impl fmt::Display for MochiStorageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "mochiOS storage error {}", self.0)
    }
}

impl MochiStorageError {
    pub const fn is_not_found(self) -> bool {
        self.0 == -2
    }
}

impl Error for MochiStorageError {}

pub struct MountedRegion(mochi_user_platform::block::Device);

impl MountedRegion {
    pub fn open(endpoint: u32, immutable: bool) -> Result<Self, MochiStorageError> {
        mochi_user_platform::block::Device::open(endpoint, immutable)
            .map(Self)
            .map_err(|_| MochiStorageError(-5))
    }

    #[cfg(feature = "directory-acceptance")]
    pub fn check_directory(&self) -> bool {
        crate::protected_directory::acceptance::check(&self.0)
    }

    pub fn origin(&self) -> u64 {
        self.0.origin()
    }
    pub fn sectors(&self) -> u64 {
        self.0.sectors()
    }
    pub fn generation(&self) -> u64 {
        self.0.generation()
    }
}

impl SectorDevice for MountedRegion {
    type Error = MochiStorageError;

    fn read_sectors(&mut self, lba: u64, output: &mut [u8]) -> Result<(), Self::Error> {
        self.0.read(lba, output).map_err(|_| MochiStorageError(-5))
    }

    fn write_sectors(&mut self, lba: u64, input: &[u8]) -> Result<(), Self::Error> {
        self.0.write(lba, input).map_err(|_| MochiStorageError(-5))
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        self.0.flush().map_err(|_| MochiStorageError(-5))
    }
}
