#[allow(dead_code)]
#[path = "support/native_error_probe.rs"]
mod probe;
// Compile the actual fault classification and interrupt resolution branch.
// Mock only scheduling, backing resolution and exception delivery.
use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn native_retry_probe_uses_the_authoritative_native_abi() {
    let probe = include_str!("native_vm_fault_retry.c");
    for (name, number) in [
        ("MEMORY_MAP", mnu_abi::SyscallNumber::MemoryMap),
        ("MEMORY_UNMAP", mnu_abi::SyscallNumber::MemoryUnmap),
        ("MEMORY_PROTECT", mnu_abi::SyscallNumber::MemoryProtect),
        ("HANDLE_CLOSE", mnu_abi::SyscallNumber::HandleClose),
        ("ENDPOINT_CREATE", mnu_abi::SyscallNumber::IpcCreateHandle),
        ("IPC_RECV", mnu_abi::SyscallNumber::IpcRecvObjectHandles),
        ("IPC_REPLY", mnu_abi::SyscallNumber::IpcReplyObjectHandles),
        (
            "PROVIDER_CREATE",
            mnu_abi::SyscallNumber::ProviderObjectCreate,
        ),
    ] {
        assert!(probe.contains(&format!("{name} = {}", number as u64)));
    }
    assert_eq!(mnu_abi::provider::REQUEST_HEADER_LEN, 48);
    assert_eq!(mnu_abi::provider::RESPONSE_HEADER_LEN, 40);
    assert_eq!(mnu_abi::provider::OP_MEMORY_OBJECT, 9);
    assert_eq!(mnu_abi::provider::OP_READ_AT, 6);
    assert_eq!(mnu_abi::provider::OP_RELEASE, 4);
    let initial = include_str!("native_fault_initial.c");
    for (name, number) in [
        ("THREAD_CREATE", mnu_abi::SyscallNumber::ThreadCreate),
        ("MEMORY_MAP", mnu_abi::SyscallNumber::MemoryMap),
        ("MEMORY_UNMAP", mnu_abi::SyscallNumber::MemoryUnmap),
        ("MEMORY_PROTECT", mnu_abi::SyscallNumber::MemoryProtect),
        ("RECEIVE", mnu_abi::SyscallNumber::IpcRecvObjectHandles),
        ("REPLY", mnu_abi::SyscallNumber::IpcReplyObjectHandles),
    ] {
        assert!(initial.contains(&format!("{name} = {}", number as u64)));
    }
    let native_ready = format!(
        "INT64_C({})",
        mnu_abi::status::Error::NotReady.into_raw() as i64
    );
    assert!(initial.contains(&native_ready));
    assert!(probe.contains(&native_ready));
}

#[test]
fn transient_vm_faults_yield_without_exception_or_register_changes() {
    let process = include_str!("../../../core/src/syscall/process/fault.rs");
    let start = process.find("pub(crate) enum MemoryFault {").unwrap();
    let end = process.find("/// ページ例外を一件解決する。").unwrap();
    let faults = &process[start..end];
    let idt = include_str!("../../../core/src/interrupt/idt.rs");
    let start = idt
        .find("    let mut fault_cause = mnu_abi::MemoryFaultCause::Unresolved;")
        .unwrap();
    let end = start + idt[start..].find("    error!(").unwrap();
    let handler = &idt[start..end];
    let mut program = String::from(
        r#"
use std::cell::Cell;
mod mnu_abi {
    pub mod status { @STATUS@ }
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    pub enum MemoryFaultCause {Unmapped,AccessDenied,OutsideBacking,ResourceUnavailable,BackingFailure,Unresolved}
}
mod mem {pub mod vm_object {
    #[derive(Clone,Copy,Debug,PartialEq,Eq)] pub enum VmPageError {OutsideBacking,Operation(crate::result::OperationError)}
}}
mod syscall {
    pub mod process {
        use crate::mnu_abi;
        #[derive(Clone,Copy,Debug,PartialEq,Eq)]
"#,
    );
    program.push_str(faults);
    program.push_str(r#"
        pub(crate) fn handle_user_memory_fault(address:u64, write:bool, execute:bool, was_not_present:bool)->Result<(),MemoryFault> {
            assert_eq!(address,0x5000); assert!(write); assert!(!execute); assert!(!was_not_present);
            crate::RESOLVES.with(|count|count.set(count.get()+1));
            crate::OUTCOME.with(Cell::get)
        }
        use std::cell::Cell;
    }
    pub fn prepare_user_exception(registers:&mut crate::cpu::context::PageFaultFrame, address:u64, cause:crate::mnu_abi::MemoryFaultCause)->bool {
        assert_eq!(address,0x5000); registers.gprs.r15=0xdead;
        crate::DELIVERED.with(|slot|slot.set(Some(cause))); true
    }
}
mod task {pub fn yield_now() {crate::YIELDS.with(|count|count.set(count.get()+1));}}
#[derive(Clone,Copy)] struct Address(u64);
impl Address {fn as_u64(self)->u64 {self.0}}
mod x86_64 {pub mod structures {pub mod idt {
    #[derive(Clone,Copy)] pub struct PageFaultErrorCode(pub u64);
    impl PageFaultErrorCode {
        pub const PROTECTION_VIOLATION:Self=Self(1);
        pub const CAUSED_BY_WRITE:Self=Self(2);
        pub const INSTRUCTION_FETCH:Self=Self(4);
        pub fn contains(self, other:Self)->bool {self.0&other.0!=0}
    }
}}}
use syscall::process::MemoryFault as Fault;
use mem::vm_object::VmPageError as Backing;
use mnu_abi::MemoryFaultCause as Cause;
thread_local! {
    static OUTCOME:Cell<Result<(),Fault>>=const {Cell::new(Ok(()))};
    static YIELDS:Cell<usize>=const {Cell::new(0)};
    static LEAVES:Cell<usize>=const {Cell::new(0)};
    static FATAL:Cell<usize>=const {Cell::new(0)};
    static RESOLVES:Cell<usize>=const {Cell::new(0)};
    static GROWS:Cell<usize>=const {Cell::new(0)};
    static DELIVERED:Cell<Option<Cause>>=const {Cell::new(None)};
}
fn leave_to_user(entered:bool) {assert!(entered); LEAVES.with(|count|count.set(count.get()+1));}
fn try_grow_user_stack(address:u64)->bool {assert_eq!(address,0x5000); GROWS.with(|count|count.set(count.get()+1)); false}
fn actual_handler(registers:&mut [u64;21], is_user_mode:bool, copy_on_write_failed:bool) {
    let registers=unsafe{&mut *(registers.as_mut_ptr().cast::<crate::cpu::context::PageFaultFrame>())};
    let faulting_addr=Address(0x5000);
    let error_code=x86_64::structures::idt::PageFaultErrorCode(3);
    let entered_from_user=is_user_mode;
"#);
    program.push_str(handler);
    program.push_str(r#"
    FATAL.with(|count|count.set(count.get()+1));
}
fn run(outcome:Result<(),Fault>, expected_yields:usize, expected_cause:Option<Cause>) {
    OUTCOME.with(|slot|slot.set(outcome));
    YIELDS.with(|slot|slot.set(0)); LEAVES.with(|slot|slot.set(0));
    FATAL.with(|slot|slot.set(0)); RESOLVES.with(|slot|slot.set(0));
    GROWS.with(|slot|slot.set(0)); DELIVERED.with(|slot|slot.set(None));
    let mut registers=core::array::from_fn::<_,21,_>(|index|0x100+index as u64);
    let original=registers;
    actual_handler(&mut registers,true,false);
    assert_eq!(YIELDS.with(Cell::get),expected_yields);
    assert_eq!(DELIVERED.with(Cell::get),expected_cause);
    assert_eq!(LEAVES.with(Cell::get),1); assert_eq!(FATAL.with(Cell::get),0);
    assert_eq!(RESOLVES.with(Cell::get),1); assert_eq!(GROWS.with(Cell::get),0);
    if expected_cause.is_none() {assert_eq!(registers,original);}
}
fn main() {
    run(Ok(()),0,None);
    let busy=mnu_abi::status::Error::NotReady.into_raw();
    for fault in [Fault::Operation(crate::result::OperationError::from_wire(busy)),Fault::Backing(Backing::Operation(crate::result::OperationError::from_wire(busy)))] {
        assert!(fault.is_retryable());run(Err(fault),1,None);
    }
    for (error,cause) in [(mnu_abi::status::Error::ResourceUnavailable,Cause::ResourceUnavailable),
        (mnu_abi::status::Error::BackingFailure,Cause::BackingFailure),
        (mnu_abi::status::Error::AccessDenied,Cause::AccessDenied)] {
        for fault in [Fault::Operation(crate::result::OperationError::from_wire(error.into_raw())),Fault::Backing(Backing::Operation(crate::result::OperationError::from_wire(error.into_raw())))] {
            assert!(!fault.is_retryable());run(Err(fault),0,Some(cause));
        }
    }
    for (fault,cause) in [
        (Fault::Unmapped,Cause::Unmapped), (Fault::AccessDenied,Cause::AccessDenied),
        (Fault::Backing(Backing::OutsideBacking),Cause::OutsideBacking),
        (Fault::Backing(Backing::Operation(crate::result::OperationError::from_wire((-5i64) as u64))),Cause::BackingFailure),
        (Fault::Operation(crate::result::OperationError::from_wire((-22i64) as u64)),Cause::Unresolved),
    ] {assert!(!fault.is_retryable());run(Err(fault),0,Some(cause));}
    // Opaque provider values are not native readiness or allocation signals.
    for raw in [-11i64,-12,-5,-22,-38] {
        for (fault,cause) in [(Fault::Operation(crate::result::OperationError::from_wire(raw as u64)),Cause::Unresolved),
            (Fault::Backing(Backing::Operation(crate::result::OperationError::from_wire(raw as u64))),Cause::BackingFailure)] {
            assert!(!fault.is_retryable());run(Err(fault),0,Some(cause));
        }
    }
    OUTCOME.with(|slot|slot.set(Err(Fault::Operation(crate::result::OperationError::from_wire(busy)))));
    YIELDS.with(|slot|slot.set(0)); LEAVES.with(|slot|slot.set(0));
    FATAL.with(|slot|slot.set(0)); RESOLVES.with(|slot|slot.set(0));
    let mut registers=[0x77;21];
    actual_handler(&mut registers,false,false);
    assert_eq!(FATAL.with(Cell::get),1); assert_eq!(YIELDS.with(Cell::get),0);
    assert_eq!(RESOLVES.with(Cell::get),0); assert_eq!(LEAVES.with(Cell::get),0);
    assert_eq!(registers,[0x77;21]);
}
"#);
    program = program.replace(
        "@STATUS@",
        include_str!("../../../core/crates/abi/src/status.rs"),
    );
    let directory = std::env::temp_dir().join(format!(
        "mochios-vm-retry-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let binary = directory.join("probe");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    program.push_str(&format!(
        "mod cpu {{#[path={:?}]pub mod context;}}",
        root.join("core/src/arch/x86_64/exception.rs")
    ));
    program.push_str(&probe::operation_error());
    let mut compiler = Command::new("rustc")
        .args(["--edition=2024", "-Awarnings", "-"])
        .arg("-o")
        .arg(&binary)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    compiler
        .stdin
        .take()
        .unwrap()
        .write_all(program.as_bytes())
        .unwrap();
    let result = compiler.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let result = Command::new(&binary).output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn nested_fault_preserves_the_first_context_without_nested_table_locks() {
    let idt = include_str!("../../../core/src/interrupt/idt.rs");
    let mut program = String::from(r#"
use std::cell::Cell;
thread_local! {
    static LOCKED: Cell<bool> = const { Cell::new(false) };
    static NESTED: Cell<bool> = const { Cell::new(false) };
    static LOG: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}
macro_rules! error {
    ($($arg:tt)*) => {{
        assert!(!LOCKED.get());
        LOG.with_borrow_mut(|log| log.push(format!($($arg)*)));
    }}
}
struct Address(u64);
impl Address { fn as_u64(&self) -> u64 { self.0 } }
struct InterruptStackFrame { instruction_pointer: Address, stack_pointer: Address }
mod task {
    use super::*;
    pub struct Thread;
    pub struct Process;
    pub struct Fault {pub vector:u32,pub cause:u32,pub address:u64,pub instruction:u64,pub stack_pointer:u64}
    impl Thread {
        pub fn process_id(&self) -> u64 { 3 }
        pub fn pending_exception(&self) -> Option<Fault> {
            NESTED.get().then_some(Fault {vector:14,cause:4,address:0x1234,instruction:0xaa,stack_pointer:0xbb})
        }
    }
    impl Process { pub fn name_snapshot(&self) -> ([u8; 32],usize) { ([b'x';32],3) } }
    pub fn current_thread_id() -> Option<u64> { Some(7) }
    pub fn with_thread<T>(_:u64, f:impl FnOnce(&Thread)->T) -> Option<T> {
        LOCKED.set(true);
        let result = f(&Thread);
        LOCKED.set(false);
        Some(result)
    }
    pub fn with_process<T>(_:u64, f:impl FnOnce(&Process)->T) -> Option<T> {
        assert!(!LOCKED.get());
        Some(f(&Process))
    }
}
fn main() {
    let frame = InterruptStackFrame{instruction_pointer:Address(0xcc),stack_pointer:Address(0xdd)};
    log_faulting_user(&frame);
    NESTED.set(true);
    log_faulting_user(&frame);
    LOG.with_borrow(|log| {
        assert_eq!(log.len(),3);
        assert!(log[0].contains("process='xxx', rip=0xcc, rsp=0xdd"));
        assert!(log[1].contains("vector=14, cause=4, address=0x1234, rip=0xaa, rsp=0xbb"));
        assert_eq!(log[0],log[2]);
    });
}
"#);
    program.push_str(&probe::definition(idt, "fn log_faulting_user"));
    probe::run(&program);
}
