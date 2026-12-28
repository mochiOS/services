//! First child of core.service. No storage authority should cross this boundary.
#[allow(dead_code)]
#[path = "support/native_error_probe.rs"]
mod probe;

#[test]
fn logger_requires_a_successful_launch_and_complete_reply() {
    let core = include_str!("../../core/src/main.rs");
    let mut program = probe::program();
    probe::constants(
        &mut program,
        core,
        &["LOGGER_PACKAGE_MANIFEST_PATH", "LOGGER_SERVICE_PATH"],
    );
    program.push_str(&probe::definition(core, "fn spawn_logger_service("));
    program.push_str(
        r#"
use crate as platform;
use std::cell::Cell;
use mochi_user_syscall::SysError;
thread_local! {
    static FAULT: Cell<u8> = Cell::new(0);
    static PUBLISHED: Cell<u64> = Cell::new(0);
    static ATTEMPTS: Cell<u8> = Cell::new(0);
}
#[macro_export] macro_rules! logln { ($($args:tt)*) => {} }
fn stderr_line(_: &str) {}
fn step(n: u8) -> Result<(), SysError> {
    if FAULT.get() == n { return Err(SysError::from_raw(-5)); }
    Ok(())
}
fn load_builtin_execution_security(manifest: &str, path: &str) -> Result<((), Vec<u8>), SysError> {
    assert_eq!((manifest, path), (LOGGER_PACKAGE_MANIFEST_PATH, LOGGER_SERVICE_PATH));
    step(2)?;
    Ok(((), vec![]))
}
mod ipc {
    use super::*;
    pub fn create() -> Result<u32, SysError> { step(1)?; Ok(42) }
    pub fn wait(handle: u32, bytes: &mut [u8]) -> Result<u64, SysError> {
        assert_eq!(handle, 42);
        step(4)?;
        bytes[..8].copy_from_slice(&137u64.to_le_bytes());
        Ok(if FAULT.get() == 5 { 7 } else { 8 })
    }
}
mod native_bootstrap {
    use super::*;
    pub fn spawn(path: &str, _: &(), _: &[u8], args: &[String]) -> Result<u64, SysError> {
        ATTEMPTS.set(ATTEMPTS.get() + 1);
        assert_eq!(path, LOGGER_SERVICE_PATH);
        assert_eq!(args, ["42"]);
        step(3)?;
        Ok(99)
    }
}
mod logger {
    pub fn init(endpoint: u64) { assert_eq!(super::PUBLISHED.replace(endpoint), 0); }
}
fn main() {
    for fault in 1..=5 {
        FAULT.set(fault);
        ATTEMPTS.set(0);
        assert!(spawn_logger_service().is_err());
        assert_eq!(ATTEMPTS.get(), u8::from(fault >= 3));
        assert_eq!(PUBLISHED.get(), 0);
    }
    FAULT.set(0);
    ATTEMPTS.set(0);
    assert_eq!(spawn_logger_service().unwrap(), 99);
    assert_eq!(ATTEMPTS.get(), 1);
    assert_eq!(PUBLISHED.get(), 137);
}
"#,
    );
    probe::run(&program);
}
