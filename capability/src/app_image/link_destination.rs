use super::{p, status};
use mochios_posix_client::newlib_errno as errno;
type Error = p::syscall::SysError;

pub(super) fn attenuate(
    image: p::memory_object::MemoryObject,
) -> Result<p::memory_object::MemoryObject, Error> {
    let read = p::handle::duplicate(
        image.handle(),
        mochios_posix_protocol::CHECK_EXECUTABLE_RIGHTS,
    )?;
    // Only the attenuated reference survives. Native creation captures it again
    // and verifies the approved output digest before installing any mappings.
    drop(image);
    Ok(unsafe { p::memory_object::MemoryObject::from_owned_handle(read) })
}

/// Private, writable storage during linking. No handle or mapping escapes
/// until the complete output has been hashed and the mapping has been removed.
#[derive(Default)]
pub(crate) struct LinkDestination {
    mapped: Option<(
        p::memory_object::MemoryMapping,
        p::memory_object::MemoryObject,
    )>,
}

impl mochios_posix_client::image_preparation::LinkTarget for LinkDestination {
    fn allocate(&mut self, length: usize) -> Result<Option<&mut [u8]>, i32> {
        // Small images cost less to copy than to map. Keep the ordinary
        // allocation path available if the process has no spare mapping.
        if length < mnu_abi::provider::MAX_SHARED_READ_LEN {
            return Ok(None);
        }
        let Ok(image) = p::memory_object::MemoryObject::create_resizable(length as u64) else {
            return Ok(None);
        };
        let access = p::syscall::MEMORY_ACCESS_READ | p::syscall::MEMORY_ACCESS_WRITE;
        let Ok(mapping) = image.map(0, length as u64, access) else {
            return Ok(None);
        };
        let address = mapping.address() as *mut u8;
        if address.is_null() || mapping.capacity() < length as u64 || length > isize::MAX as usize {
            return Err(errno::EIO);
        }
        self.mapped = Some((mapping, image));
        // SAFETY: this fresh zero-backed object has a single mapping and no
        // delegated handles. Its unique borrow is bounded by the owner above.
        Ok(Some(unsafe {
            core::slice::from_raw_parts_mut(address, length)
        }))
    }
}

impl LinkDestination {
    pub(crate) fn finish(self) -> Result<p::memory_object::MemoryObject, Error> {
        let (mapping, image) = self.mapped.ok_or_else(|| status(errno::EIO))?;
        mapping.unmap().map_err(|(_, error)| error)?;
        attenuate(image)
    }
}
