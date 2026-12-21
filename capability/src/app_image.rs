//! Native resource mechanisms for package-checked, scoped application loading.
use alloc::vec::Vec;
use core::ffi::c_void;
use mochi_user_platform as p;
use mochios_posix_client::image_preparation::{Backend, Source};
use mochios_posix_client::newlib_errno as errno;
use mochios_posix_client::{ClientError, ObjectHandleAttachment};

use crate::image_catalog::Catalog;
type Error = p::syscall::SysError;

pub(crate) fn native(error: Error) -> i32 {
    errno::from_status(error.raw())
}
pub(crate) fn status(error: i32) -> Error {
    Error::from_raw(errno::to_status(error) as i64)
}
pub(crate) fn remote(error: ClientError<Error>) -> i32 {
    match error {
        ClientError::Transport(error) => native(error),
        ClientError::Remote(error) => errno::from_status(error as i64),
        _ => errno::EIO,
    }
}

/// Capture once without moving the shared open-file cursor. No path is reopened.
pub(crate) fn capture(handle: u32) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    let mut chunk = Vec::new();
    chunk
        .try_reserve_exact(mnu_abi::provider::MAX_SHARED_READ_LEN)
        .map_err(|_| status(errno::ENOMEM))?;
    chunk.resize(mnu_abi::provider::MAX_SHARED_READ_LEN, 0);
    loop {
        let count = p::handle::read_at(handle, &mut chunk, bytes.len() as u64)?;
        if count > chunk.len() {
            return Err(status(errno::EIO));
        }
        if count == 0 {
            return Ok(bytes);
        }
        if bytes
            .len()
            .checked_add(count)
            .is_none_or(|n| n > mnu_abi::exec::MAX_CAPTURED_IMAGE_BYTES)
        {
            return Err(status(errno::EFBIG));
        }
        bytes
            .try_reserve(count)
            .map_err(|_| status(errno::ENOMEM))?;
        bytes.extend_from_slice(&chunk[..count]);
    }
}

pub(crate) fn readonly(bytes: &[u8]) -> Result<p::memory_object::MemoryObject, Error> {
    let image = p::memory_object::MemoryObject::create_resizable(bytes.len() as u64)?;
    let mut written = 0;
    while written < bytes.len() {
        let count = p::handle::write_at(image.handle(), &bytes[written..], written as u64)?;
        if count == 0 || count > bytes.len() - written {
            return Err(status(errno::EIO));
        }
        written += count;
    }
    link_destination::attenuate(image)
}

#[path = "app_image/link_destination.rs"]
mod link_destination;
pub(crate) use link_destination::attenuate;
pub(crate) use link_destination::LinkDestination;

pub(crate) struct Mechanisms<'a>(
    pub(crate) &'a Catalog,
    pub(crate) Option<&'a crate::captured_libraries::Libraries>,
);
unsafe extern "C" {
    fn malloc(length: usize) -> *mut c_void;
    fn free(pointer: *mut c_void);
}
// Large transient linker buffers must release their pages before a child
// starts. Store the owner inline so deallocation needs no global registry.
#[repr(align(16))]
struct Scratch(Option<LinkDestination>);

// This Rust broker installs no callbacks that abandon Rust frames. Its C
// allocator supplies max_align_t storage; owned references are always fresh.
unsafe impl Backend for Mechanisms<'_> {
    fn critical<T>(operation: impl FnOnce() -> T) -> T {
        operation()
    }
    fn allocate(length: usize) -> *mut u8 {
        use mochios_posix_client::image_preparation::LinkTarget;
        let null = core::ptr::null_mut();
        let Some(size) = length.checked_add(core::mem::size_of::<Scratch>()) else {
            return null;
        };
        let mut storage = LinkDestination::default();
        let (base, owner) = match storage.allocate(size) {
            Ok(Some(bytes)) => (bytes.as_mut_ptr().cast::<Scratch>(), Some(storage)),
            Ok(None) => (unsafe { malloc(size) }.cast::<Scratch>(), None),
            Err(_) => return null,
        };
        if base.is_null() {
            return null;
        }
        // Both allocators provide at least 16-byte alignment.
        unsafe {
            base.write(Scratch(owner));
            base.add(1).cast()
        }
    }
    unsafe fn deallocate(pointer: *mut u8) {
        if pointer.is_null() {
            return;
        }
        // Move the owner off the mapping before its destructor unmaps it.
        let base = unsafe { pointer.cast::<Scratch>().sub(1) };
        let Scratch(owner) = unsafe { base.read() };
        if owner.is_none() {
            unsafe { free(base.cast()) };
        }
    }
    fn close(handle: u32) {
        let _ = p::handle::close(handle);
    }
    fn read_at(&self, image: u32, output: &mut [u8], offset: usize) -> Result<usize, i32> {
        p::handle::read_at(image, output, offset as u64).map_err(native)
    }
    fn replay_dependency(&self, path: &[u8]) -> Result<Option<&[u8]>, i32> {
        self.1
            .map(|pool| pool.get(path).ok_or(errno::ENOENT))
            .transpose()
    }
    fn open_library(&self, path: &[u8]) -> Result<ObjectHandleAttachment<u32>, i32> {
        // PT_INTERP uses the handle-based reader. Resolve only in the same
        // sealed pool, never by opening a file under the broker's authority.
        let pool = self.1.ok_or(errno::EACCES)?;
        let bytes = pool.get(path).ok_or(errno::ENOENT)?;
        Ok(ObjectHandleAttachment {
            handle: readonly(bytes).map_err(native)?.into_handle(),
            rights: mochios_posix_protocol::CHECK_EXECUTABLE_RIGHTS,
        })
    }
    fn validate_library(&self, file: ObjectHandleAttachment<u32>) -> Result<(), i32> {
        if self.1.is_none()
            || file.handle == 0
            || file.rights != mochios_posix_protocol::CHECK_EXECUTABLE_RIGHTS
        {
            return Err(errno::EACCES);
        }
        Ok(())
    }
    fn validate_captured(&self, source: Source<'_>, bytes: &[u8]) -> Result<(), i32> {
        self.0
            .validate_captured(source, bytes, self.1)
            .map_err(native)
    }
    fn entropy(&self, output: &mut [u8]) -> Result<(), i32> {
        let count = p::syscall::call2(
            p::syscall::SyscallNumber::RandomFill,
            output.as_mut_ptr() as u64,
            output.len() as u64,
        )
        .map_err(native)?;
        if count != output.len() as u64 {
            return Err(errno::EIO);
        }
        Ok(())
    }
    fn create_image(&self, length: usize) -> Result<u32, i32> {
        p::memory_object::MemoryObject::create_resizable(length as u64)
            .map(|image| image.into_handle())
            .map_err(native)
    }
    fn write_at(&self, image: u32, bytes: &[u8], offset: usize) -> Result<usize, i32> {
        p::handle::write_at(image, bytes, offset as u64).map_err(native)
    }
    fn readonly_image(&self, image: u32) -> Result<u32, i32> {
        p::handle::duplicate(image, mochios_posix_protocol::CHECK_EXECUTABLE_RIGHTS).map_err(native)
    }
    fn readonly_metadata(&self, image: u32) -> Result<u32, i32> {
        p::handle::duplicate(image, mochios_posix_client::startup_metadata::READER_RIGHTS)
            .map_err(native)
    }
}
