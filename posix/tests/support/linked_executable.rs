//! Exercise the actual code-token runtime with a mock broker. The regular
//! fexecve harness supplies fork-safe input capture and short object reads.
use super::implementation as exec_handle;
use super::*;
use mochios_capability_protocol::executables as wire;
use mochios_posix_client::{image_preparation::Backend, linked_image};

#[path = "../../../../user/crates/newlib-runtime/src/executable/linked.rs"]
mod linked;

#[derive(Default)]
struct Reference(u32);
impl Drop for Reference {
    fn drop(&mut self) {
        if self.0 != 0 {
            let _delivery = defer_native_delivery();
            close_object_handle(self.0);
        }
    }
}

mod syscall {
    use super::*;
    pub use crate::syscall::{HANDLE_RIGHT_TRANSFER, SyscallNumber, raw_syscall2};

    pub fn raw_syscall1(n: SyscallNumber, handle: u64) -> Result<u64, i32> {
        assert_eq!(n, SyscallNumber::MemoryObjectLength);
        assert_eq!(handle, 200);
        STATE.with_borrow(|s| {
            Ok(match s.failure {
                104 => linked_image::MAX_BYTES as u64 + 1,
                105 => 1,
                106 => linked_image::HEADER as u64 + 1,
                _ => linked_image::HEADER as u64,
            })
        })
    }

    pub fn raw_syscall6(
        n: SyscallNumber,
        endpoint: u64,
        data: u64,
        len: u64,
        reply: u64,
        capacity: u64,
        references: u64,
    ) -> Result<u64, i32> {
        assert_eq!(n, SyscallNumber::IpcCallObjectHandles);
        assert!(DEFER.get() > 0);
        assert_eq!((endpoint, capacity), (99, 8));
        let bytes = unsafe { core::slice::from_raw_parts(data as *const u8, len as usize) };
        assert_eq!(
            wire::decode_link(bytes).unwrap(),
            [Some(&b"/lib"[..]), None, None]
        );
        let objects = unsafe { &mut *(references as *mut mnu_abi::IpcObjectHandles) };
        assert_eq!(objects.count, 1);
        assert_eq!(objects.handles[0].handle, 41);
        assert_eq!(objects.handles[0].rights, HANDLE_RIGHT_TRANSFER);
        let failure = STATE.with_borrow_mut(|s| {
            s.checked += 1;
            s.failure
        });
        if failure == 100 {
            return Err(EIO);
        }
        if failure == 101 {
            objects.count = 0;
            unsafe { (reply as *mut [u8; 8]).write(13u64.to_le_bytes()) };
            return Ok(8);
        }
        let rights = mnu_abi::HANDLE_RIGHT_DUPLICATE | HANDLE_RIGHT_TRANSFER;
        objects.count = 4;
        for (i, (handle, rights)) in [
            (199, mnu_abi::HANDLE_RIGHT_READ),
            (200, mnu_abi::HANDLE_RIGHT_READ),
            (405, rights),
            (406, rights | mnu_abi::HANDLE_RIGHT_SEND),
        ]
        .into_iter()
        .enumerate()
        {
            objects.handles[i] = mnu_abi::IpcObjectHandle {
                handle,
                rights,
                reserved: 0,
            };
        }
        match failure {
            102 => objects.handles[1].handle = 199,
            103 => objects.handles[0].rights |= mnu_abi::HANDLE_RIGHT_WRITE,
            108 => return Ok(7),
            109 => objects.handles[1].handle = 41,
            _ => {}
        }
        Ok(8 | 0x1234_0000_0000)
    }

    pub mod image {
        use super::*;
        pub fn replace_bounded(
            handle: u32,
            key: &str,
            startup: &[u8],
            ceiling: u64,
        ) -> Result<core::convert::Infallible, mochi_user_syscall::SysError> {
            assert_eq!((handle, key, ceiling), (199, wire::LINK_KEY, 123456789));
            let image = mnu_abi::process_image::decode(startup).unwrap();
            let context: Vec<_> = image.context_updates().collect();
            use mnu_abi::process_image::ContextUpdate as U;
            use mochios_capability_protocol::resources::{CONTROL_KEY, ROOT_KEY};
            for (key, value) in [(ROOT_KEY, 405), (CONTROL_KEY, 406)] {
                assert!(context.contains(&U {
                    kind: U::SET_HANDLE,
                    key,
                    value
                }));
            }
            assert!(startup.windows(7).any(|b| b == b"private"));
            STATE.with_borrow_mut(|s| s.entered += 1);
            Err(mochi_user_syscall::SysError::from_raw(
                mnu_abi::status::Error::InvalidFormat.into_raw() as i64,
            ))
        }
    }
}

#[test]
fn one_link_call_preserves_local_arguments_and_drains_every_failure() {
    for failure in [0, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109] {
        reset(failure);
        let mut metadata = vec![0; linked_image::HEADER];
        linked_image::encode(Default::default(), &mut metadata).unwrap();
        if failure == 107 {
            metadata[0] ^= 1;
        }
        STATE.with_borrow_mut(|s| s.libraries.push((Vec::new(), metadata)));
        let mut inputs = exec_inputs::Inputs::new();
        inputs
            .capture_fd(
                [c"private".as_ptr(), ptr::null()].as_ptr(),
                [
                    c"LD_LIBRARY_PATH=/lib".as_ptr(),
                    c"SECRET=local".as_ptr(),
                    ptr::null(),
                ]
                .as_ptr(),
            )
            .unwrap();
        let result = linked::replace(41, &inputs, &table(), 123456789);
        assert_eq!(
            result,
            Err(match failure {
                0 => ENOEXEC,
                101 => EACCES,
                _ => EIO,
            }),
            "{failure}"
        );
        STATE.with_borrow(|s| {
            assert_eq!(s.checked, 1);
            assert_eq!(s.entered, usize::from(failure == 0));
            assert_eq!((s.source_reads, s.images_created, s.opened), (0, 0, 0));
            let mut closed = s.closed.clone();
            closed.sort();
            assert_eq!(
                closed,
                match failure {
                    100 | 101 => vec![],
                    102 | 109 => vec![199, 405, 406],
                    _ => vec![199, 200, 405, 406],
                }
            );
        });
    }
}
