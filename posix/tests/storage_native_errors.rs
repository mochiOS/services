//! Actual block/control entry points and buffer allocator. Device, usercopy,
//! platform transport and authority checks are controlled host backends.
#[allow(dead_code)]
#[path = "support/native_error_probe.rs"]
mod probe;

#[test]
fn device_control_uses_native_local_failures_and_preserves_backend_status() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let mut program = format!(
        "#![allow(dead_code)]\nextern crate alloc;\nextern crate self as mnu_abi;\n#[path={:?}]mod abi;\npub use abi::*;\nmod storage {{include!({:?});}}\nmod util {{#[path={:?}]pub mod object_snapshot;}}\n",
        root.join("core/crates/abi/src/lib.rs"),
        root.join("core/src/syscall/device.rs"),
        root.join("core/src/util/object_snapshot.rs"),
    );
    program.push_str(r#"
use std::{cell::Cell,alloc::{GlobalAlloc,Layout,System}};
use status::Error;
use storage::device_control;
thread_local! {
    static FAIL:Cell<bool>=const{Cell::new(false)};
    static ALLOCS:Cell<usize>=const{Cell::new(0)};
    static PERMITTED:Cell<bool>=const{Cell::new(true)};
    static EXPECTED_CAP:Cell<capability::Capability>=const{Cell::new(capability::Capability::Other)};
    static INPUTS:Cell<usize>=const{Cell::new(0)};
    static OUTPUTS:Cell<usize>=const{Cell::new(0)};
    static INPUT_ERROR:Cell<Option<Error>>=const{Cell::new(None)};
    static OUTPUT_ERROR:Cell<Option<Error>>=const{Cell::new(None)};
    static PLATFORM_FAIL:Cell<bool>=const{Cell::new(false)};
    static PLATFORM_CALLS:Cell<usize>=const{Cell::new(0)};
    static PLATFORM_STATUS:Cell<u32>=const{Cell::new(0)};
}
struct Allocator;
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self,l:Layout)->*mut u8{ALLOCS.set(ALLOCS.get()+1);if FAIL.replace(false){return std::ptr::null_mut()}unsafe{System.alloc(l)}}
    unsafe fn dealloc(&self,p:*mut u8,l:Layout){unsafe{System.dealloc(p,l)}}
}
#[global_allocator]static ALLOCATOR:Allocator=Allocator;
mod capability {
    #[derive(Clone,Copy,Debug,PartialEq)]pub enum Capability{Other}
    impl Capability{pub fn from_str(s:&str)->Option<Self>{match s{"device.other"=>Some(Self::Other),_=>None}}}
}
mod syscall {
    pub mod security {
        pub fn caller_has_any_capability(caps:&[crate::capability::Capability])->bool{assert_eq!(caps,[crate::EXPECTED_CAP.get()]);crate::PERMITTED.get()}
    }
    fn check(p:u64,n:usize)->Result<(),crate::Error>{if p==0||p.checked_add(n as u64-1).is_none(){Err(crate::Error::InvalidAddress)}else{Ok(())}}
    pub fn copy_from_user_native(p:u64,b:&mut[u8])->Result<(),crate::Error>{
        crate::INPUTS.set(crate::INPUTS.get()+1);if let Some(e)=crate::INPUT_ERROR.get(){return Err(e)}check(p,b.len())?;
        unsafe{std::ptr::copy_nonoverlapping(p as *const u8,b.as_mut_ptr(),b.len())};Ok(())
    }
    pub fn copy_to_user_native(p:u64,b:&[u8])->Result<(),crate::Error>{
        crate::OUTPUTS.set(crate::OUTPUTS.get()+1);if let Some(e)=crate::OUTPUT_ERROR.get(){return Err(e)}check(p,b.len())?;
        unsafe{std::ptr::copy_nonoverlapping(b.as_ptr(),p as *mut u8,b.len())};Ok(())
    }
}
mod platform {
    pub fn device_control(authority:&str,op:u16,id:u32,args:[u64;4])->Result<crate::DeviceControlResponse,()>{
        assert!(matches!(authority,"device.other"));assert_eq!((op,id,args),(42,9,[1,2,3,4]));crate::PLATFORM_CALLS.set(crate::PLATFORM_CALLS.get()+1);
        if crate::PLATFORM_FAIL.get(){Err(())}else{Ok(crate::DeviceControlResponse{status:crate::PLATFORM_STATUS.get(),device_id:91,values:[5,6,7,8]})}
    }
}
fn reset(){FAIL.set(false);ALLOCS.set(0);PERMITTED.set(true);EXPECTED_CAP.set(capability::Capability::Other);INPUTS.set(0);OUTPUTS.set(0);INPUT_ERROR.set(None);OUTPUT_ERROR.set(None);PLATFORM_FAIL.set(false);PLATFORM_CALLS.set(0);PLATFORM_STATUS.set(0);}
fn idle(){assert_eq!((INPUTS.get(),OUTPUTS.get(),ALLOCS.get()),(0,0,0));}
fn control(request:u64,response:u64)->u64{
    let name=b"device.other";
    device_control(request,response,name.as_ptr() as u64,name.len() as u64)
}
fn main(){
    assert_eq!(std::mem::size_of::<DeviceControlRequest>(),40);
    assert_eq!(std::mem::size_of::<DeviceControlResponse>(),40);
    let request=DeviceControlRequest{operation:42,reserved0:0,device_id:9,arguments:[1,2,3,4]};
    let r=&request as *const _ as u64;let mut out=[0xcc_u8;40];let o=out.as_mut_ptr() as u64;
    reset();PERMITTED.set(false);assert_eq!(control(r,o),Error::AccessDenied.into_raw());assert_eq!(PLATFORM_CALLS.get(),0);
    for error in [Error::InvalidAddress,Error::AccessDenied,Error::ResourceUnavailable,Error::BackingFailure,Error::NotReady] {
        reset();INPUT_ERROR.set(Some(error));assert_eq!(control(r,o),error.into_raw());assert_eq!(PLATFORM_CALLS.get(),0);assert_eq!(OUTPUTS.get(),0);
        reset();OUTPUT_ERROR.set(Some(error));assert_eq!(control(r,o),error.into_raw());assert_eq!(PLATFORM_CALLS.get(),1);assert_eq!(out,[0xcc;40]);
    }
    let bad=DeviceControlRequest{reserved0:1,..request};reset();assert_eq!(control(&bad as *const _ as u64,o),Error::InvalidArgument.into_raw());assert_eq!(PLATFORM_CALLS.get(),0);
    reset();PLATFORM_FAIL.set(true);assert_eq!(control(r,o),Error::BackingFailure.into_raw());assert_eq!(OUTPUTS.get(),0);
    for status in [0,7,u32::MAX] {reset();PLATFORM_STATUS.set(status);assert_eq!(control(r,o),0);let response=unsafe{std::ptr::read_unaligned(out.as_ptr().cast::<DeviceControlResponse>())};assert_eq!(response,DeviceControlResponse{status,device_id:91,values:[5,6,7,8]});}
    for (ptr,n,error) in [(1,0,Error::InvalidArgument),(1,129,Error::LimitExceeded),(0,9,Error::InvalidAddress),(u64::MAX-1,9,Error::InvalidAddress)] {
        reset();assert_eq!(device_control(r,o,ptr,n),error.into_raw());idle();assert_eq!(PLATFORM_CALLS.get(),0);
    }
    for authority in [b"unknown" as &[u8],b"device.storage",&[0xff]] {reset();assert_eq!(device_control(r,o,authority.as_ptr() as u64,authority.len() as u64),if authority==[0xff]{Error::InvalidArgument}else{Error::AccessDenied}.into_raw());assert_eq!(PLATFORM_CALLS.get(),0);}
    let authority=b"device.other";
    for error in [Error::InvalidAddress,Error::ResourceUnavailable,Error::BackingFailure,Error::NotReady] {
        reset();INPUT_ERROR.set(Some(error));assert_eq!(device_control(r,o,authority.as_ptr() as u64,authority.len() as u64),error.into_raw());assert_eq!(INPUTS.get(),1);assert_eq!(PLATFORM_CALLS.get(),0);
    }
    reset();EXPECTED_CAP.set(capability::Capability::Other);PERMITTED.set(false);assert_eq!(device_control(r,o,authority.as_ptr() as u64,authority.len() as u64),Error::AccessDenied.into_raw());assert_eq!(INPUTS.get(),1);assert_eq!(PLATFORM_CALLS.get(),0);
    reset();EXPECTED_CAP.set(capability::Capability::Other);assert_eq!(device_control(r,o,authority.as_ptr() as u64,authority.len() as u64),0);assert_eq!(INPUTS.get(),2);assert_eq!(PLATFORM_CALLS.get(),1);assert_eq!(ALLOCS.get(),0);
}
"#);
    probe::run(&program);
}
