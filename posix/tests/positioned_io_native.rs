#[allow(dead_code)]
#[path = "support/native_error_probe.rs"]
mod probe;

#[test]
fn native_positioned_io_preserves_progress_and_copies_outside_provider_guards() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let mut program = format!(
        r#"
#![allow(dead_code)]
extern crate alloc;
extern crate self as mnu_abi;
#[path={status:?}]pub mod status;
use status::Error;
use std::cell::{{Cell,RefCell}};
const SUCCESS:u64=0;
pub mod provider{{pub const MAX_DATA_LEN:usize={capacity};pub const MEMORY_FEATURE_READ_AT_SHARED:u64=1;}}
thread_local!{{
    static WRITE:Cell<bool>=const{{Cell::new(false)}};
    static LOCKED:Cell<bool>=const{{Cell::new(false)}};
    static FAIL_ALLOC:Cell<bool>=const{{Cell::new(false)}};
    static DIRECT:Cell<bool>=const{{Cell::new(false)}};
    static RANGES:Cell<usize>=const{{Cell::new(0)}};
    static READ_END:Cell<u64>=const{{Cell::new(u64::MAX)}};
    static ADMITTED:Cell<Option<(u64,u64)>>=const{{Cell::new(None)}};
    static MISS:Cell<Option<usize>>=const{{Cell::new(None)}};
    static PAGES:Cell<usize>=const{{Cell::new(0)}};
    static ADMISSION:Cell<Option<Error>>=const{{Cell::new(None)}};
    static CACHE_ERROR:Cell<u64>=const{{Cell::new(0)}};
    static LOCK_ERROR:Cell<Option<Error>>=const{{Cell::new(None)}};
    static BACKEND_ERROR:Cell<u64>=const{{Cell::new(0)}};
    static COPY_ERROR:Cell<Option<Error>>=const{{Cell::new(None)}};
    static FAIL_AFTER:Cell<usize>=const{{Cell::new(0)}};
    static SHORT:Cell<Option<usize>>=const{{Cell::new(None)}};
    static IDENTITY:Cell<bool>=const{{Cell::new(true)}};
    static FEATURES:Cell<bool>=const{{Cell::new(false)}};
    static SHARED_CALLS:Cell<usize>=const{{Cell::new(0)}};
    static SHARED_RESULT:Cell<Option<u64>>=const{{Cell::new(None)}};
    static COPIES:Cell<usize>=const{{Cell::new(0)}};
    static BACKENDS:Cell<usize>=const{{Cell::new(0)}};
    static OVERLAYS:Cell<usize>=const{{Cell::new(0)}};
    static UPDATES:Cell<usize>=const{{Cell::new(0)}};
    static POSITIONS:RefCell<Vec<u64>>=const{{RefCell::new(Vec::new())}};
}}
struct Allocator;
unsafe impl std::alloc::GlobalAlloc for Allocator{{
    unsafe fn alloc(&self,l:std::alloc::Layout)->*mut u8{{
        if FAIL_ALLOC.try_with(|flag|flag.replace(false)).unwrap_or(false){{core::ptr::null_mut()}}
        else{{unsafe{{std::alloc::System.alloc(l)}}}}
    }}
    unsafe fn dealloc(&self,p:*mut u8,l:std::alloc::Layout){{unsafe{{std::alloc::System.dealloc(p,l)}}}}
}}
#[global_allocator]static ALLOCATOR:Allocator=Allocator;
#[derive(Debug,PartialEq)]struct HandleRights(bool);
impl HandleRights{{const READ:Self=Self(false);const WRITE:Self=Self(true);}}
struct ProviderObject;struct Memory;struct Snapshot;
impl ProviderObject{{fn memory_features(&self)->u64{{u64::from(FEATURES.get())}}}}
fn provider_read_shared_at(_: &ProviderObject,identity:u64,_:u64,length:usize,_:u64)->Option<u64>{{
    assert!(!WRITE.get());assert_eq!(identity,99);assert!(length>provider::MAX_DATA_LEN);
    SHARED_CALLS.set(SHARED_CALLS.get()+1);SHARED_RESULT.get()
}}
enum KernelObject{{Provider(ProviderObject),VmObject(Memory),HandleSnapshot(Snapshot),Completion(Snapshot),Other}}
fn object_native(raw:u64,right:HandleRights)->Result<KernelObject,Error>{{
    assert_eq!(right,HandleRights(WRITE.get()));
    if let Some(error)=ADMISSION.get(){{return Err(error);}}
    match raw{{1=>Ok(KernelObject::VmObject(Memory)),2=>Ok(KernelObject::Provider(ProviderObject)),
        3=>Ok(KernelObject::HandleSnapshot(Snapshot)),5=>Ok(KernelObject::Completion(Snapshot)),_=>Ok(KernelObject::Other)}}
}}
fn backend(position:u64,length:usize)->Result<usize,u64>{{
    POSITIONS.with_borrow_mut(|p|p.push(position));
    let count=BACKENDS.get();BACKENDS.set(count+1);
    if count>=FAIL_AFTER.get()&&BACKEND_ERROR.get()!=0{{return Err(BACKEND_ERROR.get());}}
    Ok(SHORT.get().unwrap_or(length))
}}
impl Memory{{
    fn ram_backing(&self)->Option<&Self>{{Some(self)}}
    fn try_write_resident_page(&self,p:u64,table:u64,src:u64)->Result<bool,Error>{{
        let (start,end)=ADMITTED.get().unwrap();
        assert!(start<=src && src+4096<=end);
        if !DIRECT.get(){{return Ok(false);}}
        let count=PAGES.get();
        if MISS.get()==Some(count){{DIRECT.set(false);return Ok(false);}}
        assert_eq!((p,table,src),(4096*count as u64,7,4099+p));
        if count>=FAIL_AFTER.get(){{return Err(Error::ResourceUnavailable);}}
        PAGES.set(count+1);Ok(true)
    }}
    fn read_at(&self,p:u64,out:&mut[u8])->Result<usize,u64>{{out.fill(0x6b);backend(p,out.len())}}
    fn write_at(&self,p:u64,data:&[u8])->Result<usize,u64>{{assert!(data.iter().all(|b|*b==0x5a));backend(p,data.len())}}
}}
impl Snapshot{{fn read_at(&self,p:u64,out:&mut[u8])->usize{{out.fill(0x6b);backend(p,out.len()).unwrap()}}}}
fn provider_cache_identity(_: &ProviderObject)->Result<Option<u64>,u64>{{
    if CACHE_ERROR.get()!=0{{Err(CACHE_ERROR.get())}}else{{Ok(IDENTITY.get().then_some(99))}}
}}
fn provider_read_at_raw(_: &ProviderObject,p:u64,out:&mut[u8])->Result<usize,u64>{{
    assert_eq!(LOCKED.get(),IDENTITY.get());out.fill(0x6b);backend(p,out.len())
}}
fn provider_write_at_raw(_: &ProviderObject,p:u64,data:&[u8])->Result<usize,u64>{{
    assert_eq!(LOCKED.get(),IDENTITY.get());assert!(data.iter().all(|b|*b==0x5a));backend(p,data.len())
}}
mod mem{{pub mod shared_memory{{pub type SharedMemory=crate::Memory;}}
pub mod vm_object{{
    pub const PAGE_BYTES:usize=4096;
    pub struct Guard;
    impl Drop for Guard{{fn drop(&mut self){{assert!(crate::LOCKED.replace(false));}}}}
    pub fn lock_provider_io(_: &crate::ProviderObject,identity:u64)->Result<Guard,crate::Error>{{
        assert_eq!(identity,99);
        if let Some(error)=crate::LOCK_ERROR.get(){{return Err(error);}}
        assert!(!crate::LOCKED.replace(true));Ok(Guard)
    }}
    pub fn update_provider_range(_: &Guard,_:u64,_:&[u8]){{
        assert!(crate::LOCKED.get());crate::UPDATES.set(crate::UPDATES.get()+1);
    }}
    pub fn overlay_provider_range(_: &crate::ProviderObject,_:u64,_:u64,_:&mut[u8])->Result<(),u64>{{
        assert!(crate::LOCKED.get());crate::OVERLAYS.set(crate::OVERLAYS.get()+1);Ok(())
    }}
}}}}
mod syscall{{
    pub fn current_user_page_table()->Option<u64>{{Some(7)}}
    pub fn with_readable_root<T>(table:u64,address:u64,length:u64,f:impl FnOnce()->Result<T,()>)->Result<T,()>{{
        assert_eq!(table,7);
        assert!(length>0 && length%4096==0 && length<=16*4096);
        crate::RANGES.set(crate::RANGES.get()+1);
        let end=address.checked_add(length).ok_or(())?;
        if address==0 || end>crate::READ_END.get(){{return Err(());}}
        assert!(crate::ADMITTED.replace(Some((address,end))).is_none());
        let result=f();
        crate::ADMITTED.set(None);
        result
    }}
    fn copy(pointer:u64)->Result<(),crate::Error>{{
        use crate::*;
        assert!(ADMITTED.get().is_none(),"user copy under process lock");
        if pointer>=READ_END.get(){{return Err(Error::InvalidAddress);}}
        assert!(!LOCKED.get(),"user copy under provider I/O guard");
        let count=COPIES.get();COPIES.set(count+1);
        if count>=FAIL_AFTER.get(){{if let Some(error)=COPY_ERROR.get(){{return Err(error);}}}}
        if pointer==0{{Err(Error::InvalidAddress)}}else{{Ok(())}}
    }}
    pub fn copy_from_user_native(p:u64,out:&mut[u8])->Result<(),crate::Error>{{copy(p)?;out.fill(0x5a);Ok(())}}
    pub fn copy_to_user_native(p:u64,bytes:&[u8])->Result<(),crate::Error>{{
        copy(p)?;assert!(bytes.iter().all(|b|*b==0x6b));Ok(())
    }}
}}
"#,
        status = root.join("core/crates/abi/src/status.rs"),
        capacity = mnu_abi::provider::MAX_DATA_LEN,
    );
    program.push_str("mod memory {\n");
    program.push_str(probe::between(
        include_str!("../../../core/src/syscall/handle/memory.rs"),
        "pub(super) fn try_write_pages(",
        "/// 呼び出し元自身が所有する裏付けを作成する。",
    ));
    program.push_str("}\n");
    program.push_str(probe::between(
        include_str!("../../../core/src/syscall/handle.rs"),
        "pub fn read_at(",
        "/// ネイティブの更新所有者を制御するか、ユーザー側のオブジェクトへ長さを制限した制御要求を送る。",
    ));
    program.push_str(r#"
fn reset(write:bool){
    assert!(!LOCKED.get());WRITE.set(write);ADMISSION.set(None);CACHE_ERROR.set(0);LOCK_ERROR.set(None);
    BACKEND_ERROR.set(0);COPY_ERROR.set(None);FAIL_AFTER.set(0);SHORT.set(None);IDENTITY.set(true);
    COPIES.set(0);BACKENDS.set(0);OVERLAYS.set(0);UPDATES.set(0);POSITIONS.with_borrow_mut(Vec::clear);
    FEATURES.set(false);SHARED_CALLS.set(0);SHARED_RESULT.set(None);
    DIRECT.set(false);PAGES.set(0);RANGES.set(0);READ_END.set(u64::MAX);MISS.set(None);
}
fn invoke(raw:u64,pointer:u64,length:u64,offset:u64)->u64{
    if WRITE.get(){write_at(raw,pointer,length,offset)}else{read_at(raw,pointer,length,offset)}
}
fn main(){
    let chunk=provider::MAX_DATA_LEN as u64;
    reset(true);DIRECT.set(true);FAIL_AFTER.set(64);
    assert_eq!(invoke(1,4099,256*1024,0),256*1024);
    assert_eq!((PAGES.get(),RANGES.get(),COPIES.get()),(64,4,0));
    reset(true);DIRECT.set(true);FAIL_AFTER.set(21);
    assert_eq!(invoke(1,4099,256*1024,0),21*4096);
    assert_eq!((PAGES.get(),RANGES.get(),COPIES.get()),(21,2,0));
    reset(true);DIRECT.set(true);FAIL_AFTER.set(3);READ_END.set(4099+2*4096);
    assert_eq!(invoke(1,4099,3*4096,0),2*4096);
    assert_eq!((PAGES.get(),BACKENDS.get()),(2,0));
    reset(true);DIRECT.set(true);FAIL_AFTER.set(4);MISS.set(Some(2));
    assert_eq!(invoke(1,4099,4*4096,0),4*4096);
    assert_eq!((PAGES.get(),COPIES.get()),(2,2));
    POSITIONS.with_borrow(|p|assert_eq!(p.as_slice(),&[8192,12288]));
    reset(true);DIRECT.set(true);FAIL_AFTER.set(2);FAIL_ALLOC.set(true);
    let written=invoke(1,4099,8192,0);
    assert!(FAIL_ALLOC.replace(false),"unexpected scratch allocation");
    assert_eq!((written,PAGES.get(),COPIES.get(),BACKENDS.get()),(8192,2,0,0));
    reset(true);DIRECT.set(true);FAIL_AFTER.set(1);
    assert_eq!(invoke(1,4099,8192,0),4096);
    reset(true);DIRECT.set(true);FAIL_AFTER.set(1);FAIL_ALLOC.set(true);
    assert_eq!(invoke(1,4099,4096+37,0),4096);
    assert!(!FAIL_ALLOC.get());
    reset(true);DIRECT.set(true);FAIL_AFTER.set(1);
    assert_eq!(invoke(1,4099,4096+37,0),4096+37);
    assert_eq!((PAGES.get(),COPIES.get(),BACKENDS.get()),(1,1,1));
    reset(true);DIRECT.set(true);ADMISSION.set(Some(Error::AccessDenied));
    assert_eq!(invoke(1,4099,4096,0),Error::AccessDenied.into_raw());
    assert_eq!(PAGES.get(),0);
    reset(true);DIRECT.set(true);
    assert_eq!(invoke(1,0,4096,0),Error::InvalidAddress.into_raw());
    assert_eq!((PAGES.get(),COPIES.get()),(0,1));
    reset(true);DIRECT.set(true);
    assert_eq!(invoke(1,4099,4096,1),4096);
    assert_eq!((PAGES.get(),COPIES.get()),(0,1));
    for result in [chunk+1,Error::NotReady.into_raw(),(-5i64)as u64]{
        reset(false);FEATURES.set(true);SHARED_RESULT.set(Some(result));
        assert_eq!(invoke(2,4096,chunk+1,81),result);
        assert_eq!((SHARED_CALLS.get(),BACKENDS.get(),COPIES.get()),(1,0,0));
    }
    reset(false);FEATURES.set(true);assert_eq!(invoke(2,4096,chunk+1,81),chunk+1);
    assert_eq!((SHARED_CALLS.get(),BACKENDS.get()),(1,2));
    reset(false);FEATURES.set(true);IDENTITY.set(false);assert_eq!(invoke(2,4096,chunk+1,81),chunk+1);
    assert_eq!((SHARED_CALLS.get(),BACKENDS.get()),(0,2));
    for (write,length,offset) in [(false,chunk,0),(true,chunk+1,81),(false,1,u64::MAX)]{
        reset(write);FEATURES.set(true);let _=invoke(2,4096,length,offset);assert_eq!(SHARED_CALLS.get(),0);
    }
    for write in [false,true]{
        for raw in [1,2,3,5].into_iter().filter(|raw|!write||![3,5].contains(raw)){
            reset(write);assert_eq!(invoke(raw,4096,chunk+3,81),chunk+3);
            POSITIONS.with_borrow(|p|assert_eq!(p,&[81,81+chunk]));
            assert_eq!(COPIES.get(),2);assert!(!LOCKED.get());
            if raw==2{assert_eq!(if write{UPDATES.get()}else{OVERLAYS.get()},2);}
            reset(write);assert_eq!(invoke(raw,0,0,u64::MAX),0);assert_eq!(BACKENDS.get(),0);
            reset(write);FAIL_ALLOC.set(true);assert_eq!(invoke(raw,1,8,0),Error::ResourceUnavailable.into_raw());
            assert_eq!((BACKENDS.get(),COPIES.get()),(0,0));
            reset(write);SHORT.set(Some(3));assert_eq!(invoke(raw,1,8,0),3);assert_eq!(BACKENDS.get(),1);
            reset(write);SHORT.set(Some(0));assert_eq!(invoke(raw,1,8,0),0);
            reset(write);SHORT.set(Some(9));assert_eq!(invoke(raw,1,8,0),Error::BackingFailure.into_raw());
            reset(write);assert_eq!(invoke(raw,0,8,0),Error::InvalidAddress.into_raw());
            reset(write);assert_eq!(invoke(raw,u64::MAX-chunk+1,chunk+1,0),chunk);
            for error in [Error::InvalidAddress,Error::NotReady,Error::BackingFailure]{
                reset(write);COPY_ERROR.set(Some(error));assert_eq!(invoke(raw,1,chunk+1,0),error.into_raw());
                reset(write);COPY_ERROR.set(Some(error));FAIL_AFTER.set(1);assert_eq!(invoke(raw,1,chunk+1,0),chunk);
            }
            for (length,offset) in [(u64::MAX,0),(1,u64::MAX)]{
                reset(write);assert_eq!(invoke(raw,1,length,offset),Error::LimitExceeded.into_raw());
                assert_eq!((BACKENDS.get(),COPIES.get()),(0,0));
            }
        }
        for error in [Error::InvalidArgument,Error::AccessDenied,Error::NotReady]{
            reset(write);ADMISSION.set(Some(error));assert_eq!(invoke(1,1,8,0),error.into_raw());
            assert_eq!((BACKENDS.get(),COPIES.get()),(0,0));
        }
        reset(write);assert_eq!(invoke(4,1,8,0),Error::InvalidArgument.into_raw());
        for raw in [1,2]{
            for error in [Error::NotReady.into_raw(),Error::BackingFailure.into_raw(),(-28i64)as u64]{
                reset(write);BACKEND_ERROR.set(error);assert_eq!(invoke(raw,1,chunk+1,0),error);
                reset(write);BACKEND_ERROR.set(error);FAIL_AFTER.set(1);assert_eq!(invoke(raw,1,chunk+1,0),chunk);
                assert!(!LOCKED.get());
            }
        }
        reset(write);CACHE_ERROR.set(Error::BackingFailure.into_raw());
        assert_eq!(invoke(2,1,8,0),Error::BackingFailure.into_raw());assert_eq!(BACKENDS.get(),0);
        reset(write);LOCK_ERROR.set(Some(Error::ResourceUnavailable));
        assert_eq!(invoke(2,1,8,0),Error::ResourceUnavailable.into_raw());assert_eq!(BACKENDS.get(),0);
        reset(write);IDENTITY.set(false);assert_eq!(invoke(2,1,8,0),8);assert!(!LOCKED.get());
    }
    reset(true);assert_eq!(invoke(3,1,8,0),Error::InvalidArgument.into_raw());
    reset(true);assert_eq!(invoke(5,1,8,0),Error::InvalidArgument.into_raw());
}
"#);
    program.push_str(&probe::operation_error());
    program.push_str(
        r#"
fn provider_read_at(owner:&ProviderObject,offset:u64,bytes:&mut[u8])->Result<usize,OperationError>{
 provider_read_at_raw(owner,offset,bytes).map_err(OperationError::from_wire)
}
fn provider_write_at(owner:&ProviderObject,offset:u64,bytes:&[u8])->Result<usize,OperationError>{
 provider_write_at_raw(owner,offset,bytes).map_err(OperationError::from_wire)
}
"#,
    );
    probe::run(&program);
}
