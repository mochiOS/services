use super::{native, p, status};
use mochios_posix_client::newlib_errno as errno;
type Error = p::syscall::SysError;

pub(crate) fn attenuate(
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
        // Never fall back to a large, lazily committed heap buffer on ENOMEM.
        if length < mnu_abi::provider::MAX_SHARED_READ_LEN {
            return Ok(None);
        }
        let image = p::memory_object::MemoryObject::create_resizable(length as u64)
            .map_err(native)?;
        let access = p::syscall::MEMORY_ACCESS_READ | p::syscall::MEMORY_ACCESS_WRITE;
        let mapping = image.map(0, length as u64, access).map_err(native)?;
        let address = mapping.address() as *mut u8;
        if address.is_null() || mapping.capacity() < length as u64 || length > isize::MAX as usize {
            return Err(errno::EIO);
        }
        // SAFETY: this fresh zero-backed object has a single mapping and no
        // delegated handles. Its unique borrow is bounded by the owner above.
        let output = unsafe { core::slice::from_raw_parts_mut(address, length) };
        // Populate through fallible kernel copyout before the linker stores
        // into demand-paged memory. A direct memcpy cannot recover from a
        // page fault on an exhausted guest. The source is a separate, private zero object.
        let zero = p::memory_object::MemoryObject::create(64 * 1024).map_err(native)?;
        for chunk in output.chunks_mut(64 * 1024) {
            let written = p::handle::read_at(zero.handle(), chunk, 0).map_err(native)?;
            if written != chunk.len() {
                return Err(errno::ENOMEM);
            }
        }
        self.mapped = Some((mapping, image));
        Ok(Some(output))
    }
}

impl LinkDestination {
    pub(crate) fn finish(self) -> Result<p::memory_object::MemoryObject, Error> {
        let (mapping, image) = self.mapped.ok_or_else(|| status(errno::EIO))?;
        mapping.unmap().map_err(|(_, error)| error)?;
        attenuate(image)
    }
}
