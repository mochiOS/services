extern crate alloc;
extern crate self as mochi_user_platform;

use std::cell::RefCell;
pub mod syscall {
    pub use mochi_user_syscall::{EINVAL, EIO};
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SysError(i64);
    impl SysError {
        pub fn from_raw(value: i64) -> Self {
            Self(value)
        }
    }
}

#[derive(Default)]
struct State {
    events: Vec<&'static str>,
    source: Vec<u8>,
    image: Vec<u8>,
    fail_read: bool,
    fail_create: bool,
    fail_measurement: bool,
    fail_identify: bool,
    fail_resume: bool,
    fail_terminate_once: bool,
    status_calls: usize,
    exited: bool,
    partial: bool,
}
thread_local! { static STATE: RefCell<State> = RefCell::new(State::default()); }
fn event(name: &'static str) {
    STATE.with_borrow_mut(|s| s.events.push(name));
}
fn error() -> syscall::SysError {
    syscall::SysError::from_raw(-5)
}

// 単一の読み取り・実行セグメントを持つ固定アドレスの ELF。起動コードは実行しない。
fn image() -> [u8; 512] {
    let mut bytes = [0; 512];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (at, n) in [(16, 2u16), (18, 62), (52, 64), (54, 56), (56, 1)] {
        bytes[at..at + 2].copy_from_slice(&n.to_le_bytes());
    }
    for (at, n) in [(20, 1u32), (64, 1), (68, 5)] {
        bytes[at..at + 4].copy_from_slice(&n.to_le_bytes());
    }
    for (at, n) in [
        (24, 0x400100u64),
        (32, 64),
        (80, 0x400000),
        (96, 512),
        (104, 4096),
        (112, 4096),
    ] {
        bytes[at..at + 8].copy_from_slice(&n.to_le_bytes());
    }
    bytes
}

mod bootstrap_file {
    pub fn read_image(_: &str) -> Result<Vec<u8>, crate::syscall::SysError> {
        crate::event("read");
        if crate::STATE.with_borrow(|s| s.fail_read) {
            Err(crate::error())
        } else {
            Ok(crate::image().to_vec())
        }
    }
}
pub mod random {
    pub fn fill(bytes: &mut [u8]) -> Result<(), crate::syscall::SysError> {
        crate::event("random");
        bytes.fill(7);
        Ok(())
    }
}
pub mod logger {
    pub fn write_status_fmt(_: std::fmt::Arguments<'_>) -> Result<(), crate::syscall::SysError> {
        crate::event("failure");
        Ok(())
    }
}

mod image_catalog {
    pub struct Catalog;
    impl Catalog {
        pub fn identity(&self) -> &str {
            "signature.service"
        }
        pub fn manifest_digest(&self) -> [u8; 32] {
            [5; 32]
        }
    }
}

mod trusted_images {
    pub struct TrustedImages;
    impl TrustedImages {
        pub fn record_created(
            &self,
            identity: &str,
            manifest: [u8; 32],
            source: &[u8],
            prepared: &[u8],
            handle: u32,
        ) -> Result<(), crate::syscall::SysError> {
            assert_eq!(
                (identity, manifest, handle),
                ("signature.service", [5; 32], 9)
            );
            assert_eq!(source, crate::image());
            crate::STATE.with_borrow(|state| assert_eq!(prepared, state.image));
            crate::event("measure");
            if crate::STATE.with_borrow(|state| state.fail_measurement) {
                return Err(crate::error());
            }
            Ok(())
        }
    }
}

mod resource_tokens {
    pub struct Token;
    impl Token {
        pub fn handles(&self) -> [mnu_abi::process_create::HandleGrant; 2] {
            panic!("この起動では資源を継承しない")
        }
    }

    pub fn issue(
        catalog: &crate::image_catalog::Catalog,
        image: &[u8],
    ) -> Result<Option<Token>, crate::syscall::SysError> {
        assert_eq!(catalog.identity(), "signature.service");
        crate::STATE.with_borrow(|state| assert_eq!(image, state.image));
        Ok(None)
    }
}

// ローダーは実装を使い、メモリオブジェクトと参照の受け渡しだけを模擬する。
mod app_image {
    use crate::{event, image_catalog::Catalog, syscall::SysError};
    use mochios_posix_client::{
        ObjectHandleAttachment,
        image_preparation::{Backend, Source},
    };

    pub struct Input;
    impl Input {
        pub fn handle(&self) -> u32 {
            31
        }
    }
    impl Drop for Input {
        fn drop(&mut self) {
            event("source close");
        }
    }
    pub fn readonly(bytes: &[u8]) -> Result<Input, SysError> {
        assert_eq!(bytes, crate::image());
        crate::STATE.with_borrow_mut(|state| state.source.extend_from_slice(bytes));
        Ok(Input)
    }
    pub fn status(code: i32) -> SysError {
        SysError::from_raw(-i64::from(code))
    }

    pub struct Mechanisms<'a>(pub &'a Catalog, pub Option<()>);
    unsafe extern "C" {
        fn malloc(size: usize) -> *mut u8;
        fn free(address: *mut u8);
    }

    // ホストの malloc は 16 バイト境界を保証する。参照の取得と解放は同じスレッドで完結する。
    unsafe impl Backend for Mechanisms<'_> {
        fn critical<T>(operation: impl FnOnce() -> T) -> T {
            operation()
        }
        fn allocate(length: usize) -> *mut u8 {
            unsafe { malloc(length) }
        }
        unsafe fn deallocate(pointer: *mut u8) {
            unsafe { free(pointer) }
        }
        fn close(handle: u32) {
            match handle {
                32 => event("writer close"),
                33 => event("image close"),
                _ => panic!("不明な参照 {handle}"),
            }
        }
        fn read_at(&self, handle: u32, out: &mut [u8], offset: usize) -> Result<usize, i32> {
            assert_eq!(handle, 31);
            crate::STATE.with_borrow(|state| {
                let remaining = &state.source[offset..];
                let n = remaining.len().min(out.len());
                out[..n].copy_from_slice(&remaining[..n]);
                Ok(n)
            })
        }
        fn open_library(&self, _: &[u8]) -> Result<ObjectHandleAttachment<u32>, i32> {
            panic!("起動イメージ以外のパスを開いてはいけない")
        }
        fn validate_library(&self, _: ObjectHandleAttachment<u32>) -> Result<(), i32> {
            panic!("このイメージは外部ライブラリに依存しない")
        }
        fn validate_captured(&self, source: Source<'_>, bytes: &[u8]) -> Result<(), i32> {
            assert_eq!(source, Source::Root);
            assert_eq!(bytes, crate::image());
            assert_eq!(self.0.identity(), "signature.service");
            assert!(self.1.is_none());
            event("validate");
            Ok(())
        }
        fn entropy(&self, out: &mut [u8]) -> Result<(), i32> {
            out.fill(7);
            Ok(())
        }
        fn create_image(&self, length: usize) -> Result<u32, i32> {
            assert_eq!(length, crate::image().len());
            event("allocate");
            Ok(32)
        }
        fn write_at(&self, handle: u32, bytes: &[u8], offset: usize) -> Result<usize, i32> {
            crate::handle::write_at(handle, bytes, offset as u64).map_err(|_| 5)
        }
        fn readonly_image(&self, handle: u32) -> Result<u32, i32> {
            assert_eq!(handle, 32);
            crate::STATE.with_borrow(|state| assert_eq!(state.image, crate::image()));
            Ok(33)
        }
    }
}
pub mod handle {
    pub fn write_at(
        handle: u32,
        bytes: &[u8],
        offset: u64,
    ) -> Result<usize, crate::syscall::SysError> {
        assert_eq!(handle, 32);
        crate::STATE.with_borrow_mut(|s| {
            assert_eq!(offset as usize, s.image.len());
            s.events.push("write");
            let count = bytes.len().min(if s.partial { 2 } else { bytes.len() });
            s.image.extend_from_slice(&bytes[..count]);
            Ok(count)
        })
    }
    pub fn close(handle: u32) -> Result<(), crate::syscall::SysError> {
        assert_eq!(handle, 9);
        crate::STATE.with_borrow_mut(|s| {
            if s.fail_identify || s.fail_resume || s.fail_measurement {
                assert!(s.exited);
            }
            assert!(!s.events.contains(&"process close"));
            s.events.push("process close");
        });
        Ok(())
    }
}
pub mod process {
    pub struct Status {
        pub process_id: u64,
        pub state: u32,
    }
    pub fn create_stopped(image: u32, metadata: &[u8]) -> Result<u32, crate::syscall::SysError> {
        assert_eq!(image, 33);
        let request = mnu_abi::process_create::decode(metadata).unwrap();
        assert_eq!(request.identity, "/system/services/signature.service");
        assert_eq!(request.label, "signature.service");
        assert_eq!(request.handles().count(), 0);
        crate::event("create");
        if crate::STATE.with_borrow(|s| s.fail_create) {
            Err(crate::error())
        } else {
            Ok(9)
        }
    }
    pub fn handle_status(handle: u32) -> Result<Status, crate::syscall::SysError> {
        assert_eq!(handle, 9);
        crate::STATE.with_borrow_mut(|s| {
            s.events.push("status");
            s.status_calls += 1;
            if s.fail_identify && s.status_calls == 1 {
                return Err(crate::error());
            }
            Ok(Status {
                process_id: 99,
                state: if s.exited {
                    mnu_abi::PROCESS_STATE_EXITED
                } else {
                    mnu_abi::PROCESS_STATE_RUNNING
                },
            })
        })
    }
    pub fn resume_handle(handle: u32) -> Result<(), crate::syscall::SysError> {
        assert_eq!(handle, 9);
        crate::event("resume");
        if crate::STATE.with_borrow(|s| s.fail_resume) {
            Err(crate::error())
        } else {
            Ok(())
        }
    }
    pub fn terminate_handle(handle: u32, _: u64) -> Result<(), crate::syscall::SysError> {
        assert_eq!(handle, 9);
        crate::STATE.with_borrow_mut(|s| {
            s.events.push("terminate");
            if std::mem::take(&mut s.fail_terminate_once) {
                return Err(crate::error());
            }
            s.exited = true;
            Ok(())
        })
    }
}
pub mod thread {
    pub fn sleep_milliseconds(_: u64) -> Result<(), crate::syscall::SysError> {
        crate::event("sleep");
        Ok(())
    }
}
pub mod io {
    pub const STDERR: u64 = 2;
}
pub fn write_fmt(_: u64, _: std::fmt::Arguments<'_>) -> Result<(), syscall::SysError> {
    event("diagnostic");
    Ok(())
}

#[path = "../../capability/src/native_bootstrap.rs"]
mod production;

fn launch(denied: bool) -> Result<u64, syscall::SysError> {
    production::spawn(
        "/system/services/signature.service",
        &["42".into()],
        &image_catalog::Catalog,
        &trusted_images::TrustedImages,
        |bytes| {
            event("authorize");
            STATE.with_borrow(|s| assert_eq!(bytes, &s.image));
            if denied { Err(error()) } else { Ok(()) }
        },
    )
}

#[test]
fn exact_owned_image_is_authorized_before_create_and_resume() {
    STATE.set(State {
        partial: true,
        ..Default::default()
    });
    assert_eq!(launch(false), Ok(99));
    STATE.with_borrow(|s| {
        assert_eq!(s.image, crate::image());
        let authorized = s.events.iter().position(|e| *e == "authorize").unwrap();
        assert!(s.events[..authorized].contains(&"writer close"));
        assert_eq!(
            &s.events[authorized..],
            [
                "authorize",
                "create",
                "measure",
                "image close",
                "source close",
                "status",
                "resume",
                "process close"
            ]
        );
        assert!(s.events.iter().filter(|e| **e == "write").count() > 1);
    });
}

#[test]
fn read_or_authorization_failure_never_creates_a_process_or_uses_a_path_fallback() {
    STATE.set(State {
        fail_read: true,
        ..Default::default()
    });
    assert_eq!(launch(false), Err(error()));
    STATE.with_borrow(|s| assert_eq!(s.events, ["read"]));
    STATE.set(State::default());
    assert_eq!(launch(true), Err(error()));
    STATE.with_borrow(|s| {
        assert!(!s.events.contains(&"create"));
        assert!(!s.events.contains(&"measure"));
        assert!(!s.events.contains(&"resume"));
        assert!(s.events.ends_with(&["image close", "source close"]));
    });
}

#[test]
fn failed_creation_closes_only_the_image_and_post_creation_failure_waits_for_exit() {
    STATE.set(State {
        fail_create: true,
        ..Default::default()
    });
    assert_eq!(launch(false), Err(error()));
    STATE.with_borrow(|s| assert!(!s.events.contains(&"process close")));
    for fail_identify in [false, true] {
        STATE.set(State {
            fail_identify,
            fail_resume: !fail_identify,
            fail_terminate_once: true,
            ..Default::default()
        });
        assert_eq!(launch(false), Err(error()));
        STATE.with_borrow(|s| {
            assert!(s.exited);
            assert_eq!(s.events.last(), Some(&"process close"));
            assert!(
                s.events
                    .windows(3)
                    .any(|events| events == ["measure", "image close", "source close"])
            );
            assert!(s.events.iter().filter(|e| **e == "terminate").count() >= 2);
        });
    }
}

#[test]
fn measurement_failure_reaps_the_stopped_process_before_releasing_the_image() {
    STATE.set(State {
        fail_measurement: true,
        ..Default::default()
    });
    assert_eq!(launch(false), Err(error()));
    STATE.with_borrow(|s| {
        assert!(s.exited);
        assert!(!s.events.contains(&"resume"));
        assert!(s.events.ends_with(&[
            "measure",
            "failure",
            "terminate",
            "diagnostic",
            "status",
            "process close",
            "image close",
            "source close"
        ]));
    });
}

#[test]
fn bootstrap_service_policy_no_longer_calls_legacy_path_creation() {
    let source = include_str!("../../capability/src/service_bootstrap.rs");
    assert!(!source.contains("spawn_manifest("));
    assert!(!source.contains("encode_identity_args("));
    assert!(source.contains("authorize_spawn_image("));
    assert!(source.contains("native_bootstrap::spawn("));
}
