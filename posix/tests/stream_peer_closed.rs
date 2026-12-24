#[allow(dead_code)]
#[path = "support/native_error_probe.rs"]
mod probe;

#[test]
fn actual_stream_writer_handles_peer_closure_and_allocation_failure_without_mutation() {
    let source = include_str!("../../../core/src/syscall/fs.rs");
    let mut program = probe::program();
    probe::constants(
        &mut program,
        include_str!("../../../core/crates/abi/src/lib.rs"),
        &[
            "HANDLE_OPTION_NONBLOCKING",
            "HANDLE_SIGNAL_READABLE",
            "HANDLE_SIGNAL_WRITABLE",
            "HANDLE_SIGNAL_PEER_CLOSED",
        ],
    );
    program.push_str(probe::between(
        source,
        "const MAX_IO_BYTES:",
        "#[derive(Clone, Copy, Debug",
    ));
    program.push_str("use alloc::vec::Vec;\n");
    program.push_str(&probe::definition(
        include_str!("../../../core/src/task/stream.rs"),
        "struct PipeState",
    ));
    program.push_str(
        &&probe::definition(
            include_str!("../../../core/src/task/stream.rs"),
            "impl PipeState {",
        )
        .replace("mnu_abi::HANDLE_", "HANDLE_"),
    );
    program.push_str(
        r#"
use std::sync::Mutex;
use std::cell::Cell;
use mnu_abi::status::Error;
thread_local!{
    static FAIL_AFTER:Cell<Option<usize>>=const{Cell::new(None)};
    static COPY_FAILURE:Cell<Option<Error>>=const{Cell::new(None)};
    static CURRENT:Cell<Option<u64>>=const{Cell::new(Some(7))};
    static UPCALL:Cell<bool>=const{Cell::new(false)};
}
static OUTPUT:Mutex<Vec<u8>>=Mutex::new(Vec::new());
struct FaultAllocator;
unsafe impl std::alloc::GlobalAlloc for FaultAllocator {
    unsafe fn alloc(&self,layout:std::alloc::Layout)->*mut u8 {
        let fail=FAIL_AFTER.with(|state|match state.get(){
            Some(0)=>{state.set(None);true}
            Some(count)=>{state.set(Some(count-1));false}
            None=>false,
        });
        if fail{std::ptr::null_mut()}else{unsafe{std::alloc::System.alloc(layout)}}
    }
    unsafe fn dealloc(&self,pointer:*mut u8,layout:std::alloc::Layout){
        unsafe{std::alloc::System.dealloc(pointer,layout)}
    }
}
#[global_allocator] static ALLOCATOR:FaultAllocator=FaultAllocator;
static WOKEN:Mutex<Vec<u64>>=Mutex::new(Vec::new());
struct FileHandle{stream:usize}
impl FileHandle{fn stream_endpoint(&self)->Option<(usize,bool)>{Some((self.stream,self.stream==1))}}
mod interrupt {pub mod spinlock {
    pub struct SpinLock<T>(std::sync::Mutex<T>);
    impl<T> SpinLock<T>{
        pub const fn new(value:T)->Self{Self(std::sync::Mutex::new(value))}
        pub fn lock(&self)->std::sync::MutexGuard<'_,T>{self.0.lock().unwrap()}
    }
}}
mod task {pub(crate) use crate::modeled_task::operation;pub(crate) mod stream {pub(crate) use crate::{read_ready,consume,write_ready};}
    pub type ThreadId=u64;
    pub fn current_thread_id()->Option<u64>{crate::CURRENT.get()}
    pub fn wake_registered_waiter(tid:u64){crate::WOKEN.lock().unwrap().push(tid);}
    pub fn sleep_thread_unless_woken(_:u64)->bool{panic!("closed peer must not wait")}
    pub fn yield_now(){panic!("closed peer must not yield")}
}
mod performance {pub fn record_vfs_temporary_buffer(_:usize){}}
mod syscall {
    pub fn copy_to_user_native(pointer:u64,bytes:&[u8])->Result<(),crate::Error>{
        if let Some(error)=crate::COPY_FAILURE.get(){return Err(error);}
        assert_eq!(pointer,1);*crate::OUTPUT.lock().unwrap()=bytes.to_vec();Ok(())
    }
    pub fn copy_from_user_native(pointer:u64,bytes:&mut [u8])->Result<(),crate::Error>{
        if let Some(error)=crate::COPY_FAILURE.get(){return Err(error);}
        assert_ne!(pointer,0);
        unsafe{std::ptr::copy_nonoverlapping(pointer as *const u8,bytes.as_mut_ptr(),bytes.len());}
        Ok(())
    }
}
// This fixture controls usercopy failures; actual residency/lock ordering is
// exercised with the production helper in stream_read_resident.rs.
fn with_user_output_native<T>(
    pointer:u64,maximum:usize,
    operation:impl FnOnce(&mut dyn FnMut(&[u8])->Result<(),Error>)->Result<T,Error>,
)->Result<T,Error>{
    if let Some(error)=COPY_FAILURE.get(){return Err(error);}
    operation(&mut |bytes| {
        if bytes.len()>maximum{return Err(Error::InvalidArgument);}
        syscall::copy_to_user_native(pointer,bytes)
    })
}
mod upcall {pub fn current_has_deliverable_upcall()->bool{crate::UPCALL.get()}}
"#,
    );
    program.push_str(probe::between(
        include_str!("../../../core/src/task/stream.rs"),
        "static PIPE_TABLE:",
        "pub(crate) fn alloc_stream_state(",
    ));
    program.push_str(
        &[
            probe::definition(
                include_str!("../../../core/src/task/stream.rs"),
                "fn close_pipe_endpoint_from_kernel(",
            ),
            probe::definition(
                include_str!("../../../core/src/task/stream.rs"),
                "fn wake_stream_waiters(",
            ),
        ]
        .join("\n"),
    );
    program.push_str(
        &[
            probe::definition(
                include_str!("../../../core/src/task/stream.rs"),
                "fn stream_signals(",
            ),
            probe::definition(
                include_str!("../../../core/src/task/stream.rs"),
                "fn stream_signals_for_capacity(",
            ),
        ]
        .join("\n"),
    );
    program.push_str(&probe::definition(
        include_str!("../../../core/src/task/stream.rs"),
        "fn register_stream_waiter(",
    ));
    program.push_str(&probe::definition(
        include_str!("../../../core/src/task/stream.rs"),
        "fn remove_stream_waiter(",
    ));
    program.push_str("use crate::task::ThreadId;\n");
    for declaration in [
        "struct Completed",
        "impl Completed {",
        "fn read_ready(",
        "fn consume(",
        "fn write_ready(",
        "fn register(",
    ] {
        program.push_str(&probe::definition(
            include_str!("../../../core/src/task/stream.rs"),
            declaration,
        ));
    }
    program.push_str("mod io {use crate::*;\n");
    program.push_str(
        &probe::between(source, "fn read_pipe(", "pub(crate) fn write_file_handle(")
            .replace("fn read_pipe(", "pub fn read_pipe(")
            .replace(
                "mnu_abi::HANDLE_OPTION_NONBLOCKING",
                "HANDLE_OPTION_NONBLOCKING",
            ),
    );
    program.push_str(&probe::definition(
        include_str!("../../../core/src/syscall/fs.rs"),
        "fn wait_for_stream(",
    ));
    program.push_str(
        &probe::definition(
            include_str!("../../../core/src/syscall/fs.rs"),
            "fn write_pipe(",
        )
        .replace("fn write_pipe(", "pub fn write_pipe(")
        .replace(
            "mnu_abi::HANDLE_OPTION_NONBLOCKING",
            "HANDLE_OPTION_NONBLOCKING",
        ),
    );
    program.push_str(
        r#"
}
fn main(){
    PIPE_TABLE.lock()[0]=Some(PipeState{data:b"old".to_vec(),readers:1,writers:1,waiters:vec![9]});
    close_pipe_endpoint_from_kernel(0,false);
    assert_eq!(*WOKEN.lock().unwrap(),vec![9]);
    let input=b"new";
    for options in [0,HANDLE_OPTION_NONBLOCKING] {
        for complete in [false,true] {
            assert_eq!(io::write_pipe(0,options,input.as_ptr() as u64,3,complete),
                mnu_abi::status::Error::PeerClosed.into_raw());
            let table=PIPE_TABLE.lock();let pipe=table[0].as_ref().unwrap();
            assert_eq!(pipe.data,b"old");assert_eq!((pipe.readers,pipe.writers),(0,1));
            assert!(pipe.waiters.is_empty());assert_eq!(*WOKEN.lock().unwrap(),vec![9]);
        }
    }
    assert_eq!(io::write_pipe(0,0,0,0,true),0);
    close_pipe_endpoint_from_kernel(0,true);
    assert!(PIPE_TABLE.lock()[0].is_none());
    PIPE_TABLE.lock()[1]=Some(PipeState{data:Vec::new(),readers:1,writers:1,waiters:vec![8]});
    assert_eq!(io::write_pipe(1,0,input.as_ptr() as u64,3,true),3);
    assert_eq!(PIPE_TABLE.lock()[1].as_ref().unwrap().data,b"new");
    assert_eq!(*WOKEN.lock().unwrap(),vec![9,8]);
    // Fail the temporary buffer and then backing growth independently.
    for allocation in 0..3 {
        PIPE_TABLE.lock()[2]=Some(PipeState{data:Vec::new(),readers:1,writers:1,waiters:vec![9]});
        FAIL_AFTER.set(Some(allocation));
        let result=io::write_pipe(2,0,input.as_ptr() as u64,3,true);
        assert_eq!(FAIL_AFTER.get(),None);
        assert_eq!(result,mnu_abi::status::Error::ResourceUnavailable.into_raw());
        let table=PIPE_TABLE.lock();let pipe=table[2].as_ref().unwrap();
        assert!(pipe.data.is_empty());assert_eq!(pipe.waiters,vec![9]);
        assert_eq!((pipe.readers,pipe.writers),(1,1));
        assert_eq!(*WOKEN.lock().unwrap(),vec![9,8]);
    }
    // Writer admission cannot register a partial waiter on allocation failure.
    PIPE_TABLE.lock()[2]=Some(PipeState{data:vec![1;PIPE_BUFFER_CAP],readers:1,writers:1,waiters:Vec::new()});
    FAIL_AFTER.set(Some(1));
    let result=io::write_pipe(2,0,input.as_ptr() as u64,3,true);
    assert_eq!(FAIL_AFTER.get(),None);
    assert_eq!(result,mnu_abi::status::Error::ResourceUnavailable.into_raw());
    assert!(PIPE_TABLE.lock()[2].as_ref().unwrap().waiters.is_empty());
    assert_eq!(PIPE_TABLE.lock()[2].as_ref().unwrap().data,vec![1;PIPE_BUFFER_CAP]);
    // The empty-reader path and external readiness registration use the same
    // fallible waiter admission, without consuming data or sleeping on failure.
    PIPE_TABLE.lock()[2]=Some(PipeState{data:Vec::new(),readers:1,writers:1,waiters:Vec::new()});
    FAIL_AFTER.set(Some(0));
    let result=io::read_pipe(2,0,1,3);
    assert_eq!(FAIL_AFTER.get(),None);
    assert_eq!(result,mnu_abi::status::Error::ResourceUnavailable.into_raw());
    assert!(PIPE_TABLE.lock()[2].as_ref().unwrap().waiters.is_empty());
    FAIL_AFTER.set(Some(0));
    let result=register_stream_waiter(&FileHandle{stream:2},7);
    assert_eq!(FAIL_AFTER.get(),None);
    assert_eq!(result,Err(mnu_abi::status::Error::ResourceUnavailable.into_raw()));
    assert!(PIPE_TABLE.lock()[2].as_ref().unwrap().waiters.is_empty());
    assert_eq!(register_stream_waiter(&FileHandle{stream:2},7),Ok(2));
    // Re-registering an existing waiter needs no additional storage.
    FAIL_AFTER.set(Some(0));
    let result=register_stream_waiter(&FileHandle{stream:2},7);
    let pending=FAIL_AFTER.replace(None);
    assert_eq!(pending,Some(0));assert_eq!(result,Ok(2));
    assert_eq!(PIPE_TABLE.lock()[2].as_ref().unwrap().waiters,vec![7]);
    // Native copy failures preserve queued bytes and existing waiters.
    PIPE_TABLE.lock()[2]=Some(PipeState{data:b"old".to_vec(),readers:1,writers:1,waiters:vec![9]});
    for error in [Error::InvalidAddress,Error::ResourceUnavailable,Error::BackingFailure] {
        COPY_FAILURE.set(Some(error));
        assert_eq!(io::read_pipe(2,0,1,3),error.into_raw());
        assert_eq!(io::write_pipe(2,0,input.as_ptr() as u64,3,true),error.into_raw());
        let table=PIPE_TABLE.lock();let pipe=table[2].as_ref().unwrap();
        assert_eq!(pipe.data,b"old");assert_eq!(pipe.waiters,vec![9]);
        assert!(OUTPUT.lock().unwrap().is_empty());
    }
    COPY_FAILURE.set(None);
    assert_eq!(io::read_pipe(2,0,1,2),2);assert_eq!(*OUTPUT.lock().unwrap(),b"ol");
    assert_eq!(PIPE_TABLE.lock()[2].as_ref().unwrap().data,b"d");
    // A missing context is not a POSIX bad descriptor.
    CURRENT.set(None);
    assert_eq!(io::read_pipe(2,0,1,1),Error::NotReady.into_raw());
    assert_eq!(io::write_pipe(2,0,input.as_ptr() as u64,3,true),Error::NotReady.into_raw());
    CURRENT.set(Some(7));
    assert_eq!(io::read_pipe(MAX_PIPES,0,1,1),Error::InvalidArgument.into_raw());
    assert_eq!(io::write_pipe(MAX_PIPES,0,input.as_ptr() as u64,3,true),Error::InvalidArgument.into_raw());
    PIPE_TABLE.lock()[2]=Some(PipeState{data:Vec::new(),readers:1,writers:1,waiters:Vec::new()});
    assert_eq!(io::read_pipe(2,HANDLE_OPTION_NONBLOCKING,1,1),Error::NotReady.into_raw());
    UPCALL.set(true);
    assert_eq!(io::read_pipe(2,0,1,1),Error::NotReady.into_raw());
    assert!(PIPE_TABLE.lock()[2].as_ref().unwrap().waiters.is_empty());
    PIPE_TABLE.lock()[2].as_mut().unwrap().writers=0;
    assert_eq!(io::read_pipe(2,0,1,1),0);
    PIPE_TABLE.lock()[2]=Some(PipeState{data:vec![1;PIPE_BUFFER_CAP],readers:1,writers:1,waiters:Vec::new()});
    assert_eq!(io::write_pipe(2,HANDLE_OPTION_NONBLOCKING,input.as_ptr() as u64,3,true),Error::NotReady.into_raw());
    assert_eq!(io::write_pipe(2,0,input.as_ptr() as u64,3,true),Error::NotReady.into_raw());
    assert!(PIPE_TABLE.lock()[2].as_ref().unwrap().waiters.is_empty());
    UPCALL.set(false);
    assert_eq!(stream_signals_for_capacity(&FileHandle{stream:1},512),Ok(HANDLE_SIGNAL_WRITABLE));
    assert_eq!(stream_signals_for_capacity(&FileHandle{stream:1},u32::MAX),Err(Error::InvalidArgument.into_raw()));
    assert_eq!(stream_signals_for_capacity(&FileHandle{stream:2},1),Err(Error::InvalidArgument.into_raw()));
    assert_eq!(stream_signals_for_capacity(&FileHandle{stream:MAX_PIPES},0),Err(Error::InvalidArgument.into_raw()));
}
"#,
    );
    probe::constants(
        &mut program,
        include_str!("../../../core/src/task/stream.rs"),
        &["MAX_PIPES", "PIPE_BUFFER_CAP"],
    );
    program.push_str(&probe::operation_scope().replace("mod task {", "mod modeled_task {"));
    probe::run(&program);
}

#[test]
fn posix_conversion_generates_sigpipe_before_partial_progress_hides_peer_closure() {
    let mut program = probe::program();
    program.push_str("const STATUS_EIO:i32=-5;const STATUS_EAGAIN:i32=-11;\nmod wire_status{use crate::mnu_abi;\n");
    program.push_str(
        &include_str!("../../../user/crates/posix-protocol/src/status.rs").replace("//!", "//"),
    );
    program.push_str("}\nmod newlib_errno{use crate::wire_status as mochios_posix_protocol;\n");
    program.push_str(
        &include_str!("../../../user/crates/posix-client/src/newlib_errno.rs")
            .replace("//!", "//")
            .replace(
                "mochios_posix_protocol::status::",
                "mochios_posix_protocol::",
            ),
    );
    program.push_str(&format!(
        "}}\nmod stream{{mod mochios_posix_protocol{{pub const PIPE_BUF:usize={};}}\n",
        mochios_posix_protocol::PIPE_BUF,
    ));
    program.push_str(include_str!(
        "../../../user/crates/posix-client/src/stream.rs"
    ));
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    program.push_str(&format!(
        r#"
}}
extern crate self as mochios_posix_client;
#[path = "{root}/user/crates/posix-client/src/upcall_guard.rs"] pub mod upcall_guard;
#[path = "{root}/user/crates/newlib-runtime/src/callback_resources.rs"] mod callback_resources;
#[path = "{root}/user/crates/newlib-runtime/src/io_resources.rs"] mod io_resources;
use std::ffi::c_int;
use std::sync::atomic::{{AtomicU32, AtomicU64, Ordering}};
const EAGAIN:c_int=11;
struct ThreadControl {{ callback_resources:callback_resources::Chain, native:AtomicU32, active_signal_scope_id:AtomicU64 }}
static CONTROL:ThreadControl=ThreadControl {{callback_resources:callback_resources::Chain::new(), native:AtomicU32::new(0), active_signal_scope_id:AtomicU64::new(0)}};
fn register_current_thread()->Option<(u32,&'static ThreadControl)>{{Some((1,&CONTROL))}}
fn defer_native_delivery()->Option<upcall_guard::Guard<'static>>{{upcall_guard::Guard::enter(&CONTROL.native)}}
"#,
        root = root.display(),
    ));
    program.push_str(
        r#"
use newlib_errno::{EPIPE,EIO};
use std::cell::Cell;
thread_local!{static SIGNALS:Cell<usize>=const{Cell::new(0)};}
mod posix_protocol{pub const SIGNAL_PIPE:u32=13;}
fn generate_thread_signal(signal:u32)->Result<(),i32>{
    assert!(CONTROL.callback_resources.capture_for_fork().is_none());
    assert_eq!(signal,13);SIGNALS.set(SIGNALS.get()+1);Ok(())
}
fn observe(result:Result<u64,i32>)->Result<usize,i32>{
"#,
    );
    program.push_str(probe::between(
        include_str!("../../../user/crates/newlib-runtime/src/lib.rs"),
        "                    if matches!(result, Err(EPIPE))",
        "                },\n            )",
    ));
    program.push_str(
        r#"
}
fn main(){
    let mut scope=std::pin::pin!(callback_resources::Scope::new(&CONTROL.callback_resources,0,()));
    unsafe{scope.as_mut().activate();scope.as_mut().allow_fork_opaque();}
    drop(CONTROL.callback_resources.capture_for_fork().unwrap());
    let raw=mnu_abi::status::Error::PeerClosed.into_raw();
    assert_eq!(raw as i64,-262134);
    assert_eq!(wire_status::normalize_failure(raw as i64),-32);
    let error=newlib_errno::from_status(raw as i64);assert_eq!(error,EPIPE);
    assert_eq!(observe(Err(error)),Err(EPIPE));assert_eq!(SIGNALS.get(),1);
    SIGNALS.set(0);
    assert_eq!(stream::write(90000,false,|offset,_,_|{
        observe(if offset==0{Ok(65536)}else{Err(error)})
    }),Ok(65536));
    assert_eq!(SIGNALS.get(),1);
    SIGNALS.set(0);
    assert_eq!(observe(Err(newlib_errno::EAGAIN)),Err(newlib_errno::EAGAIN));
    assert_eq!(observe(Ok(3)),Ok(3));assert_eq!(SIGNALS.get(),0);
    drop(CONTROL.callback_resources.capture_for_fork().unwrap());
    unsafe{scope.as_mut().retire();}
    assert!(CONTROL.callback_resources.reset_empty());
}
"#,
    );
    probe::run(&program);
}
