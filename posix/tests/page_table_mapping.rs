#[test]
fn segment_population_does_not_alias_a_shared_kernel_scratch_mapping() {
    // 構造を検査する。実機での並行配置は heap_mapping.c で確認する。
    let paging = include_str!("../../../core/src/mem/paging.rs");
    let start = paging
        .find("pub(crate) unsafe fn map_and_copy_segment_to(")
        .unwrap();
    let rest = &paging[start..];
    let end = rest.find("\n}").unwrap() + 2;
    let population = &rest[..end];
    assert!(population.contains("let l4_virt = table_phys\n        .checked_add(phys_off)"));
    assert!(population.contains("ensure_user_page_table_hierarchy(l4_virt, page_addr, phys_off)"));
    assert!(!population.contains("temp_kern_virt"));
    assert!(!population.contains("TempMapGuard"));
    assert!(!population.contains("PAGE_TABLE.lock()"));
}

#[allow(dead_code)]
#[path = "support/native_error_probe.rs"]
mod probe;

#[test]
fn user_placement_preserves_kernel_ranges_and_supervisor_references() {
    let program = paging_fixture();
    probe::run(&program.replace("@TEST@", r#"
fn main(){
 let mut l4=Box::new(PageTable::new());let mut l3=Box::new(PageTable::new());
 let mut l2=Box::new(PageTable::new());let mut l1=Box::new(PageTable::new());
 l4[0]=entry(pointer(&l3),7);l3[0]=entry(pointer(&l2),7);l2[0]=entry(pointer(&l1),7);
 let root=pointer(&l4);
 l1[3]=entry(0x9000,3);let before=l1[3];
 assert_eq!(check_user_mapping_range(root,0x3000,4096),Err(Kernel::Memory(Memory::PermissionDenied)));
 assert_eq!(l1[3],before);
 l1[3]=entry(0x9000,7);assert_eq!(check_user_mapping_range(root,0x3000,4096),Ok(()));
 assert_eq!(user_mapping_conflict(root,0x3000,4096,&mut mem::scan_budget::Budget::new()),Ok(Some(0x4000)));
 let mut exhausted=mem::scan_budget::Budget::new();assert!(exhausted.take(16_384));
 assert_eq!(user_mapping_conflict(root,0x3000,4096,&mut exhausted),Err(Kernel::Memory(Memory::OutOfMemory)));
 l4[0].flags=PageTableFlags(3);
 assert_eq!(check_user_mapping_range(root,0x3000,4096),Err(Kernel::Memory(Memory::PermissionDenied)));
 l4[0].flags=PageTableFlags(7);
 // Discardable bootstrap identity aliases remain usable by ordinary ELF loads.
 l1[3]=entry(0x3000,3);assert_eq!(check_user_mapping_range(root,0x3000,4096),Ok(()));
 // Explicit kernel ownership also protects identity addresses on other CPUs.
 l1[3].flags=PageTableFlags(3|(1<<52));
 assert_eq!(check_user_mapping_range(root,0x3000,4096),Err(Kernel::Memory(Memory::PermissionDenied)));
 l1[3]=entry(0x3000,3);
 // 未配置でもカーネルの予約は残る。
 assert_eq!(check_user_mapping_range(root,0x208000,4096),Err(Kernel::Memory(Memory::PermissionDenied)));
 assert_eq!(check_user_mapping_range(root,0x207fff,2),Err(Kernel::Memory(Memory::PermissionDenied)));
 assert_eq!(check_user_mapping_range(root,0x7fff00001000,4096),Err(Kernel::Memory(Memory::PermissionDenied)));
 assert_eq!(check_user_mapping_range(root,u64::MAX,2),Err(Kernel::Memory(Memory::InvalidAddress)));
 assert_eq!(check_user_mapping_range(root,(1<<47)-4096,8192),Err(Kernel::Memory(Memory::InvalidAddress)));
 // A supervisor huge alias is replaceable only when it is the inherited identity map.
 l2[1]=entry(0x600000,131);
 assert_eq!(check_user_mapping_range(root,0x203000,4096),Err(Kernel::Memory(Memory::PermissionDenied)));
 l2[1]=entry(0x201000,131); // huge-page PAT bit, physical base is 0x200000
 assert_eq!(check_user_mapping_range(root,0x203000,4096),Ok(()));
 assert_eq!(check_user_mapping_range(root,0x208000,4096),Err(Kernel::Memory(Memory::PermissionDenied)));
 // 分割後も隣接するカーネルページと PAT の値を保つ。
 mem::paging::ensure_user_page_table_hierarchy(root,0x203000,0).unwrap();
 let leaves=unsafe{&*(l2[1].addr().as_u64() as *const PageTable)};
 for index in 0..512{
  assert_eq!(leaves[index].addr().as_u64(),0x200000+index as u64*4096);
  assert_eq!(leaves[index].flags().0,131);
 }
 assert_eq!(check_user_mapping_range(root,0x208000,4096),Err(Kernel::Memory(Memory::PermissionDenied)));
}
"#));
}

#[test]
fn clone_enforces_each_leaf_policy_and_retires_failed_destinations() {
    let program = paging_fixture();
    probe::run(&program.replace("@TEST@", r#"
fn table(address: u64) -> &'static PageTable {
    unsafe { &*(address as *const PageTable) }
}

fn policy(address: u64) -> ForkPagePolicy {
    match address {
        0x3000 | 0x6000 => ForkPagePolicy::Private,
        0x4000 => ForkPagePolicy::Shared,
        0x5000 => ForkPagePolicy::PrivateReadOnly,
        0x200000 => ForkPagePolicy::PrivateWritable,
        _ => ForkPagePolicy::Exclude,
    }
}

fn main() {
    use mem::paging::fork::clone_user_page_table;
    let mut root = Box::new(PageTable::new());
    let mut l3 = Box::new(PageTable::new());
    let mut l2 = Box::new(PageTable::new());
    let mut l1 = Box::new(PageTable::new());
    let data = [0x5au8;4096];
    let writable = 7 | (1 << 63);

    root[0] = entry(pointer(&l3), 7);
    l3[0] = entry(pointer(&l2), 7);
    l2[0] = entry(&mut *l1 as *mut PageTable as u64, 7);
    l2[1] = entry(data.as_ptr() as u64, writable | 128);
    for index in 3..=7 {
        l1[index] = entry((index as u64 + 6) * 4096, writable);
    }
    let source = pointer(&root);
    let cloned = clone_user_page_table(source, policy).unwrap();
    let middle = table(table(table(cloned)[0].address)[0].address);
    let leaves = table(middle[0].address);

    assert_eq!(leaves[3], l1[3]);
    assert!(mem::cow_access::may_resolve(leaves[3].flags.0));
    assert_eq!(leaves[4], entry(0xa000, writable));
    assert_eq!(leaves[5], l1[5]);
    assert!(!mem::cow_access::may_resolve(leaves[5].flags.0));
    assert!(leaves[6].is_unused() && leaves[7].is_unused());

    let copied = table(middle[1].address)[0];
    assert_ne!(copied.address, data.as_ptr() as u64);
    assert_eq!(copied.flags.0, writable | RESIDENT_RAM.0);
    let bytes = unsafe { std::slice::from_raw_parts(copied.address as *const u8, 4096) };
    assert_eq!(bytes, data.as_slice());
    assert_eq!(DESTROYED.get(), 0);

    FLUSHED.set(0);
    FAIL_RETAIN.set(true);
    assert_eq!(clone_user_page_table(source, policy), Err(Kernel::Memory(Memory::OutOfMemory)));
    assert_eq!(DESTROYED.get(), 1);
}
"#));
}

fn paging_fixture() -> String {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let source = include_str!("../../../core/src/mem/paging.rs");
    let policy = probe::between(
        source,
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub enum ForkPagePolicy",
        "#[cfg(target_os = \"none\")]",
    );
    let mut program = r#"
mod arch {pub mod memory {pub mod paging {pub use crate::mem::paging::PageTableFlags;}}}
#[macro_export]macro_rules! debug{($($arg:tt)*)=>{{}}}
#[derive(Debug,PartialEq,Eq)]pub enum Memory{InvalidAddress,NotMapped,PermissionDenied,AlreadyMapped,OutOfMemory}
#[derive(Debug,PartialEq,Eq)]pub enum Kernel{Memory(Memory)}
mod cpu{pub struct SmapSmepGuard;impl SmapSmepGuard{pub fn new()->Self{Self}}}
mod result {
    pub use crate::{Memory, Kernel};
    pub type Result<T> = core::result::Result<T, Kernel>;
}
mod performance {
    pub fn process_fork_start() {}
    pub fn record_process_fork(_: (), copied: u64, shared: u64) {
        assert_eq!((copied, shared), (1, 3));
    }
}
mod mem{
 pub use paging::frame;
 #[path="@COW@"]pub mod cow_access;
 #[path="@BUDGET@"]pub mod scan_budget;
 #[path="@WALKER@"]pub mod sparse_page_walk;
 pub mod paging{
  pub use crate::{Kernel,Memory};
  pub type Result<T>=core::result::Result<T,Kernel>;
  pub const USER_SPACE_END:u64=(1<<47)-1;
  pub const KERNEL_MAPPING:PageTableFlags=PageTableFlags(1<<52);
  pub fn physical_memory_offset()->Option<u64>{Some(0)}
  pub fn required_kernel_ranges()->[(u64,u64);4]{[(0x208000,0x209000),(0x7fff00000000,0x7fff00080000),(0,0),(0,0)]}
  #[derive(Clone,Copy,Debug,PartialEq,Eq)]pub struct PageTableFlags(pub u64);
  impl PageTableFlags{
   pub const PRESENT:Self=Self(1);pub const WRITABLE:Self=Self(2);
   pub const USER_ACCESSIBLE:Self=Self(4);pub const HUGE_PAGE:Self=Self(128);pub const NO_EXECUTE:Self=Self(1<<63);
   pub fn contains(self,other:Self)->bool{self.0&other.0==other.0}
  }
  impl core::ops::BitOr for PageTableFlags{type Output=Self;fn bitor(self,rhs:Self)->Self{Self(self.0|rhs.0)}}
  impl PageTableFlags{pub fn remove(&mut self,flag:Self){self.0&=!flag.0;}pub fn insert(&mut self,flag:Self){self.0|=flag.0;}}
  #[derive(Clone,Copy,Debug,PartialEq,Eq)]pub struct PhysAddr(u64);
  impl PhysAddr{pub fn new(v:u64)->Self{Self(v)}pub fn as_u64(self)->u64{self.0}}
  #[derive(Clone,Copy,Debug,PartialEq,Eq)]pub struct Entry{pub address:u64,pub flags:PageTableFlags}
  impl Entry{
   pub fn flags(&self)->PageTableFlags{self.flags}pub fn addr(&self)->PhysAddr{PhysAddr(self.address)}
   pub fn is_unused(&self)->bool{self.address==0&&self.flags.0==0}
   pub fn set_addr(&mut self,address:PhysAddr,flags:PageTableFlags){self.address=address.0;self.flags=flags;}
  }
  #[repr(align(4096))]pub struct PageTable(pub [Entry;512]);
  impl PageTable{pub fn new()->Self{Self([Entry{address:0,flags:PageTableFlags(0)};512])}}
  impl core::ops::Index<usize> for PageTable{type Output=Entry;fn index(&self,i:usize)->&Entry{&self.0[i]}}
  impl core::ops::IndexMut<usize> for PageTable{fn index_mut(&mut self,i:usize)->&mut Entry{&mut self.0[i]}}
  use PageTableFlags as Flags;
  pub mod frame {
   pub use allocate_zeroed_frame as allocate_frame;
   thread_local!{static OWNED:std::cell::RefCell<Vec<Box<super::PageTable>>>=const{std::cell::RefCell::new(Vec::new())};}
   pub struct Frame(super::PhysAddr);impl Frame{pub fn start_address(&self)->super::PhysAddr{self.0}}
   pub fn allocate_zeroed_frame()->super::Result<Frame>{
    let mut table=Box::new(super::PageTable::new());let pointer=&mut *table as *mut _ as u64;
    OWNED.with_borrow_mut(|owned|owned.push(table));Ok(Frame(super::PhysAddr::new(pointer)))
   }
  }
  pub type PageTableEntry = Entry;
  pub const RESIDENT_RAM: PageTableFlags = PageTableFlags(1 << 53);

  impl PageTableFlags {
      fn bits(self) -> u64 { self.0 }
      fn from_bits_retain(bits: u64) -> Self { Self(bits) }
      fn empty() -> Self { Self(0) }
  }

  impl core::ops::BitOrAssign for PageTableFlags {
      fn bitor_assign(&mut self, other: Self) { self.0 |= other.0; }
  }

  struct VirtAddr(u64);
  impl VirtAddr {
      fn new(value: u64) -> Self { Self(value) }
      fn p4_index(&self) -> usize { (self.0 >> 39 & 511) as usize }
      fn p3_index(&self) -> usize { (self.0 >> 30 & 511) as usize }
      fn p2_index(&self) -> usize { (self.0 >> 21 & 511) as usize }
      fn p1_index(&self) -> usize { (self.0 >> 12 & 511) as usize }
  }

  use std::cell::Cell;
  thread_local! {
      pub static FAIL_RETAIN: Cell<bool> = const {Cell::new(false)};
      pub static DESTROYED: Cell<usize> = const {Cell::new(0)};
      pub static FLUSHED: Cell<u64> = const {Cell::new(0)};
  }
  fn create_user_page_table() -> Result<u64> {
      Ok(frame::allocate_zeroed_frame()?.start_address().as_u64())
  }
  fn destroy_user_page_table(_: u64) -> Result<()> {
      DESTROYED.set(DESTROYED.get()+1);
      Ok(())
  }
  fn is_preinstalled_user_mapping(address: u64) -> bool { address == 0x6000 }
  fn record_user_leaf_change(_: u64, _: Flags, _: Flags) {}
  fn flush_page_if_active(_: u64, address: u64) { FLUSHED.set(address); }
  fn retain_shared_user_frame(address: u64) -> Result<()> {
      if address == 0x9000 { assert_eq!(FLUSHED.get(), 0x3000); }
      if FAIL_RETAIN.get() { return Err(Kernel::Memory(Memory::OutOfMemory)); }
      Ok(())
  }
  @POLICY@
  #[path="@FORK@"]pub mod fork;
  @HIERARCHY@
  #[path="@RESERVED@"]mod reserved;
  pub(crate) use reserved::{check_user_mapping_range,user_mapping_conflict};
 }
}
use mem::paging::*;
fn pointer(table:&PageTable)->u64{table as *const _ as u64}
fn entry(address:u64,flags:u64)->Entry{Entry{address,flags:PageTableFlags(flags)}}
@TEST@
"#.replace("@POLICY@", policy)
.replace("@COW@",root.join("core/src/mem/cow_access.rs").to_str().unwrap())
.replace("@FORK@",root.join("core/src/mem/paging/fork.rs").to_str().unwrap())
.replace("@BUDGET@",root.join("core/src/mem/scan_budget.rs").to_str().unwrap())
.replace("@WALKER@",root.join("core/src/mem/sparse_page_walk.rs").to_str().unwrap())
.replace("@RESERVED@",root.join("core/src/mem/paging/reserved.rs").to_str().unwrap());
    program = program.replace(
        "@HIERARCHY@",
        &probe::definition(
            include_str!("../../../core/src/mem/paging.rs"),
            "fn ensure_user_page_table_hierarchy(",
        )
        .replace(
            "fn ensure_user_page_table_hierarchy(",
            "pub(crate) fn ensure_user_page_table_hierarchy(",
        ),
    );
    program
}
