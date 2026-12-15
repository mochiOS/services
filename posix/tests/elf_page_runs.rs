//! Run the real bounded ELF installer and owner table on aligned host frames.
extern crate alloc;

mod result {
    #[derive(Debug)]
    pub enum Kernel {
        Memory(Memory),
    }
    #[derive(Debug)]
    pub enum Memory {
        OutOfMemory,
    }
    pub type Result<T> = core::result::Result<T, Kernel>;
}

#[path = "../../../core/src/mem"]
mod mem {
    #[path = "frame_refs.rs"]
    mod frame_refs;
    #[path = "paging"]
    mod paging {
        use super::frame_refs::FrameReferenceTable;
        use crate::result::{Kernel, Memory, Result};
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        use std::sync::{Mutex, MutexGuard};

        #[path = "segment.rs"]
        mod segment;
        struct Owners(Mutex<FrameReferenceTable>);
        impl Owners {
            fn lock(&self) -> MutexGuard<'_, FrameReferenceTable> {
                self.0.lock().unwrap()
            }
        }
        static SHARED_USER_FRAMES: Owners = Owners(Mutex::new(FrameReferenceTable::new()));
        const COPY_ON_WRITE: u64 = 16;
        const COW_WRITE_DISABLED: u64 = 32;
        const RX: u64 = 5;
        type PageTableFlags = u64;
        type PageTable = [Leaf; 512];
        #[derive(Clone, Copy, Default)]
        struct Leaf(u64, u64);
        struct PhysAddr(u64);
        impl PhysAddr {
            fn new(address: u64) -> Self {
                Self(address)
            }
        }
        impl Leaf {
            fn is_unused(&self) -> bool {
                self.1 == 0
            }
            fn set_addr(&mut self, addr: PhysAddr, flags: u64) {
                assert!(self.is_unused());
                *self = Self(addr.0, flags);
            }
        }

        #[repr(align(4096))]
        struct Page([u8; 4096]);
        static LIVE: AtomicUsize = AtomicUsize::new(0);
        static BUDGET: AtomicUsize = AtomicUsize::new(0);
        mod frame {
            use super::*;
            pub(super) fn allocate_missing(slots: &mut [Option<u64>]) -> Result<()> {
                // No allocator lock may be taken under the ownership lock.
                drop(SHARED_USER_FRAMES.0.try_lock().unwrap());
                for slot in slots.iter_mut().filter(|s| s.is_none()) {
                    if BUDGET.load(SeqCst) == 0 {
                        return Err(Kernel::Memory(Memory::OutOfMemory));
                    }
                    BUDGET.fetch_sub(1, SeqCst);
                    LIVE.fetch_add(1, SeqCst);
                    *slot = Some(Box::into_raw(Box::new(Page([0xcc; 4096]))) as u64);
                }
                Ok(())
            }
        }
        fn release_user_frame(phys: u64) {
            if SHARED_USER_FRAMES.lock().release(phys) {
                LIVE.fetch_sub(1, SeqCst);
                // The host allocation was leaked into the table until its last owner.
                unsafe { drop(Box::from_raw(phys as *mut Page)) };
            }
        }
        fn release(table: &mut PageTable) {
            for leaf in table.iter_mut().filter(|l| !l.is_unused()) {
                release_user_frame(leaf.0);
                *leaf = Leaf::default();
            }
        }
        fn install(t: &mut PageTable, i: usize, bytes: &[u8], rx: bool) -> Result<usize> {
            assert!(t[i].is_unused() && bytes.len() >= 4096);
            // This fixture exclusively owns the leaves and uses real host pointers.
            unsafe {
                segment::install(
                    t,
                    i,
                    bytes,
                    0,
                    if rx { RX } else { 7 },
                    rx.then_some((&[4; 32], true)),
                )
            }
        }

        #[test]
        fn bounded_prefix_sharing_partial_failure_and_private_ownership() {
            let mut a = [Leaf::default(); 512];
            let mut b = a;
            let mut bytes = vec![0; 18 * 4096 + 31];
            for (i, byte) in bytes.iter_mut().enumerate() {
                *byte = (i / 4096) as u8;
            }
            BUDGET.store(16, SeqCst);
            assert_eq!(install(&mut a, 0, &bytes, true).unwrap(), 16);
            assert_eq!(LIVE.load(SeqCst), 16);
            assert!(a[16].is_unused());
            for i in 0..16 {
                assert_eq!(a[i].1, RX | COPY_ON_WRITE | COW_WRITE_DISABLED);
                assert_eq!(unsafe { &(*(a[i].0 as *const Page)).0 }, &[i as u8; 4096]);
            }
            // All hits work with the allocator exhausted, stopping at the table edge.
            assert_eq!(install(&mut b, 510, &bytes, true).unwrap(), 2);
            assert_eq!(b[511].0, a[1].0);
            // A full page followed by a fragment must not consume a second slot.
            assert_eq!(install(&mut b, 506, &bytes[..4097], true).unwrap(), 1);
            assert!(b[507].is_unused());
            assert_eq!(install(&mut b, 504, &bytes, true).unwrap(), 2);
            assert_eq!(b[506].0, a[0].0);
            release(&mut b);
            // Keep the sampled tags equal while changing two pages. One private
            // allocation succeeds, then all hits and that allocation must unwind.
            bytes[4096 + 301] ^= 1;
            bytes[3 * 4096 + 301] ^= 1;
            BUDGET.store(1, SeqCst);
            assert!(install(&mut b, 0, &bytes, true).is_err());
            assert!(b.iter().all(Leaf::is_unused));
            assert_eq!(LIVE.load(SeqCst), 16);
            assert!(!SHARED_USER_FRAMES.lock().has_multiple_owners(a[0].0));
            BUDGET.store(2, SeqCst);
            assert_eq!(install(&mut b, 0, &bytes, true).unwrap(), 16);
            assert_eq!(a[2].0, b[2].0);
            assert_ne!(a[1].0, b[1].0);
            release(&mut b);
            BUDGET.store(16, SeqCst);
            assert_eq!(install(&mut b, 0, &bytes, false).unwrap(), 16);
            for i in 0..16 {
                assert_ne!(a[i].0, b[i].0);
                assert_eq!(b[i].1, 7);
            }
            release(&mut a);
            release(&mut b);
            assert_eq!(LIVE.load(SeqCst), 0);
        }
    }
}
