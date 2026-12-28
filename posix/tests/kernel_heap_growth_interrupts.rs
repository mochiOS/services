//! Exercise the production growth scope and mapping loop. The host substitutes
//! interrupt state and physical mappings, not the allocator's lock ordering.
#[allow(dead_code)]
#[path = "support/native_error_probe.rs"]
mod probe;

#[test]
fn heap_operations_defer_local_timer_until_all_locks_are_released() {
    let source = include_str!("../../../core/src/mem/allocator.rs");
    let mut program = String::from(
        r#"
#![allow(dead_code)]
use std::{cell::{Cell,UnsafeCell},ops::{Deref,DerefMut},sync::atomic::{AtomicUsize,Ordering}};
thread_local! {
    static IRQ:Cell<bool>=const{Cell::new(true)};
    static LOCKS:Cell<usize>=const{Cell::new(0)};
    static MODE:Cell<u8>=const{Cell::new(0)};
    static EXTENDED:Cell<usize>=const{Cell::new(0)};
    static TAIL:Cell<usize>=const{Cell::new(0)};
    static ALLOCATED:Cell<usize>=const{Cell::new(0)};
    static FREED:Cell<usize>=const{Cell::new(0)};
}
mod arch {pub mod interrupts {
    pub fn without_interrupts<T>(body:impl FnOnce()->T)->T{
        let previous=crate::IRQ.replace(false);
        let result=body();
        assert_eq!(crate::LOCKS.get(),0,"do not restore IRQs while a mapping lock is live");
        crate::IRQ.set(previous);result
    }
}}
struct Lock<T>(UnsafeCell<T>);
unsafe impl<T> Sync for Lock<T>{}
impl<T> Lock<T>{
    const fn new(value:T)->Self{Self(UnsafeCell::new(value))}
    fn lock(&self)->Guard<'_,T>{
        assert!(!IRQ.get(),"local timer could enter ThreadQueue while this lock is held");
        LOCKS.set(LOCKS.get()+1);Guard(self)
    }
}
struct Guard<'a,T>(&'a Lock<T>);
impl<T> Deref for Guard<'_,T>{type Target=T;fn deref(&self)->&T{unsafe{&*self.0.0.get()}}}
impl<T> DerefMut for Guard<'_,T>{fn deref_mut(&mut self)->&mut T{unsafe{&mut*self.0.0.get()}}}
impl<T> Drop for Guard<'_,T>{fn drop(&mut self){assert!(!IRQ.get());LOCKS.set(LOCKS.get()-1);}}
const HEAP_START:usize=0x44440000;
const HEAP_SIZE:usize=64*4096;
const HEAP_GROWTH_SIZE:usize=2*4096;
struct Size4KiB;
struct VirtAddr(u64);
impl VirtAddr{fn new(value:u64)->Self{Self(value)}}
struct Page<T>(u64,std::marker::PhantomData<T>);
impl<T> Page<T>{fn containing_address(address:VirtAddr)->Self{Self(address.0,std::marker::PhantomData)}}
struct PageTableFlags;
impl PageTableFlags{const PRESENT:u8=1;const WRITABLE:u8=2;const NO_EXECUTE:u8=4;}
struct Frames;
impl Frames{
    fn allocate_frame(&mut self)->Option<usize>{
        assert!(!IRQ.get());
        if MODE.get()==4{return None}
        ALLOCATED.set(ALLOCATED.get()+1);Some(ALLOCATED.get())
    }
    fn deallocate_frame(&mut self,_:usize)->bool{assert!(!IRQ.get());FREED.set(FREED.get()+1);true}
}
struct Mapper;
impl Mapper{unsafe fn map_to(&mut self,page:Page<Size4KiB>,_:usize,flags:u8,_:&mut Frames)->Result<Flush,()>{
    assert!(!IRQ.get());assert_eq!(flags,7);assert!(page.0>=HEAP_START as u64);
    if MODE.get()==6{Err(())}else{Ok(Flush)}
}}
struct Flush;
impl Flush{fn flush(self){assert!(!IRQ.get());}}
struct Inner;
impl Inner{unsafe fn extend(&mut self,bytes:usize){assert!(!IRQ.get());EXTENDED.set(EXTENDED.get()+bytes);}}
mod mem{
    pub mod paging{pub static PAGE_TABLE:crate::Lock<Option<crate::Mapper>>=crate::Lock::new(Some(crate::Mapper));}
    pub mod frame{
        pub static FRAMES:crate::Lock<Option<crate::Frames>>=crate::Lock::new(Some(crate::Frames));
        pub fn lock_allocator()->crate::Guard<'static,Option<crate::Frames>>{FRAMES.lock()}
        pub fn zero_frame(_:usize)->Result<(),()>{
            assert!(!crate::IRQ.get());
            if crate::MODE.get()==5{Err(())}else{Ok(())}
        }
    }
}
enum CounterMetric{FrameFrees}
enum GaugeMetric{FramesInUse,FramesQuarantined,HeapReservedBytes}
mod performance{
    pub fn increment(_:crate::CounterMetric,_:u64){}
    pub fn gauge_subtract(_:crate::GaugeMetric,_:u64){}
    pub fn gauge_add(_:crate::GaugeMetric,_:u64){}
}
use std::{alloc::{GlobalAlloc, Layout},ptr};
use arch::interrupts::without_interrupts;
struct HardenedKernelHeap{
    growth:Lock<()>,committed_bytes:AtomicUsize,inner:Lock<Inner>,
    slabs:Lock<reuse::Slabs<16>>,
}
unsafe impl GlobalAlloc for Lock<Inner> {
    unsafe fn alloc(&self, layout:Layout)->*mut u8{
        assert_eq!(LOCKS.get(),0);
        let _guard=self.lock();
        // The competing CPU publishes the last free region immediately
        // after this allocation attempt observes no matching hole.
        if MODE.get()==9 {MODE.set(0);return ptr::null_mut()}
        if MODE.get()==1 || (MODE.get()==8 && TAIL.get()+EXTENDED.get()<layout.size()) {
            ptr::null_mut()
        } else {HEAP_START as *mut u8}
    }
    unsafe fn dealloc(&self,ptr:*mut u8,_:Layout){
        assert_eq!(LOCKS.get(),0);
        let _guard=self.lock();
        assert_eq!(ptr as usize,HEAP_START);
    }
}
"#,
    );
    program.push_str(probe::between(source, "const SLAB_LAYOUT:", "const _: ()"));
    program.push_str("mod reuse {\n");
    program.push_str(include_str!("../../../core/src/mem/allocator/reuse.rs"));
    program.push_str("}\n");
    program.push_str(r#"
impl HardenedKernelHeap{
"#,
    );
    program.push_str(probe::between(source, "    unsafe fn allocate_raw(", "    unsafe fn allocate_with_growth("));
    program.push_str(probe::between(source, "    unsafe fn allocate_with_growth(", "    unsafe fn reclaim_or_grow("));
    program.push_str("unsafe fn reclaim_or_grow(&self)->bool{self.grow()}\n");
    program.push_str(probe::between(source, "    unsafe fn allocate_slot(", "    fn release_block("));
    let growth = probe::between(
        source,
        "    fn grow(&self)",
        "\n}\n\nunsafe impl GlobalAlloc",
    );
    let growth = growth
        .replace("crate::arch::memory::paging::OffsetPageTable<'_>", "Mapper")
        .replace("crate::arch::memory::paging::PhysFrame<Size4KiB>", "usize")
        .replace("crate::mem::frame::MnuFrameAllocator", "Frames");
    program.push_str(&growth);
    program.push_str(
        r#"
}
fn main(){
    for enabled in [false,true]{for mode in 0..=7{
        IRQ.set(enabled);MODE.set(mode);EXTENDED.set(0);ALLOCATED.set(0);FREED.set(0);
        // Fixture setup is outside the production critical section.
        unsafe{*mem::paging::PAGE_TABLE.0.get()=if mode==2{None}else{Some(Mapper)};}
        unsafe{*mem::frame::FRAMES.0.get()=if mode==3{None}else{Some(Frames)};}
        let committed=if mode==1{HEAP_SIZE}else{0};
        let heap=HardenedKernelHeap{growth:Lock::new(()),committed_bytes:AtomicUsize::new(committed),inner:Lock::new(Inner),slabs:Lock::new(reuse::Slabs::new())};
        for size in [64,8192] {
            let layout=Layout::from_size_align(size,16).unwrap();
            let raw=unsafe{heap.allocate_raw(layout)};
            assert_eq!(IRQ.get(),enabled);
            assert_eq!(raw.is_null(),mode==1);
            if !raw.is_null() {
                if size==64 {
                    let next=unsafe{heap.allocate_raw(layout)};
                    assert_ne!(raw,next);
                    unsafe{heap.release_raw(next,layout)};
                }
                unsafe{heap.release_raw(raw,layout)};
            }
            assert_eq!(IRQ.get(),enabled);
            assert_eq!(LOCKS.get(),0);
        }
        assert_eq!(heap.grow(),mode==0||mode==7);
        if mode==7 {
            assert_eq!(EXTENDED.get(),HEAP_GROWTH_SIZE);
            assert_eq!(IRQ.get(),enabled);
            assert!(heap.grow());
        }
        assert_eq!(IRQ.get(),enabled,"restore the caller's original interrupt state");
        assert_eq!(LOCKS.get(),0);
        let expected=if mode==0{2*4096}else if mode==7{4*4096}else{0};
        assert_eq!(EXTENDED.get(),expected);
        assert_eq!(heap.committed_bytes.load(Ordering::Relaxed),committed+expected);
        assert_eq!(FREED.get(),if mode==5||mode==6{1}else{0});
    }}
    let full=HardenedKernelHeap{growth:Lock::new(()),committed_bytes:AtomicUsize::new(HEAP_SIZE),inner:Lock::new(Inner),slabs:Lock::new(reuse::Slabs::new())};
    let large=Layout::from_size_align(4*4096,16).unwrap();
    MODE.set(9);EXTENDED.set(0);
    assert!(!unsafe{full.allocate_with_growth(large)}.is_null());
    assert_eq!(EXTENDED.get(),0);
    MODE.set(1);
    assert!(unsafe{full.allocate_with_growth(large)}.is_null());
    assert_eq!(LOCKS.get(),0);
    // Simulate first-fit with a free tail. The request exceeds a single
    // quantum, but a previous allocation may already supply most of it.
    MODE.set(8);
    for tail in [0, 4096, 6*4096, 8*4096] {
        TAIL.set(tail);EXTENDED.set(0);IRQ.set(true);
        let heap=HardenedKernelHeap{growth:Lock::new(()),committed_bytes:AtomicUsize::new(tail),inner:Lock::new(Inner),slabs:Lock::new(reuse::Slabs::new())};
        let layout=Layout::from_size_align(7*4096+1,16).unwrap();
        assert!(!unsafe{heap.allocate_with_growth(layout)}.is_null());
        let missing=layout.size().saturating_sub(tail);
        assert_eq!(EXTENDED.get(),missing.next_multiple_of(HEAP_GROWTH_SIZE));
        assert!(IRQ.get());
        assert_eq!(LOCKS.get(),0);
    }
}
"#,
    );
    probe::run(&program);
}
