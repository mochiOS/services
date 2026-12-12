//! Exercise the kernel's real frame ownership table without physical mappings.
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
    use frame_refs::{CodePage, FrameReferenceTable};

    const PAGE: [u8; 4096] = [42; 4096];
    const KEY: [u8; 32] = [3; 32];

    #[test]
    fn same_bytes_require_same_signer_and_provenance_and_full_comparison() {
        let mut table = FrameReferenceTable::new();
        let original = CodePage::new(&PAGE, &KEY, true);
        assert!(table.index_code(&original, 4096));
        for other in [
            CodePage::new(&PAGE, &[4; 32], true),
            CodePage::new(&PAGE, &KEY, false),
        ] {
            assert_eq!(
                table.reuse_code(&other, |_, _| panic!("wrong domain")),
                None
            );
        }
        let mut collision = PAGE;
        collision[317] ^= 1;
        let mut checked = false;
        assert_eq!(
            table.reuse_code(&CodePage::new(&collision, &KEY, true), |_, bytes| {
                checked = true;
                bytes == &PAGE
            }),
            None
        );
        assert!(checked);
        assert!(table.release(4096));
    }

    #[test]
    fn three_mappings_and_fork_retire_the_last_frame_before_reuse() {
        let mut table = FrameReferenceTable::new();
        let page = CodePage::new(&PAGE, &KEY, true);
        assert!(table.index_code(&page, 4096));
        assert!(!table.has_multiple_owners(4096));
        for _ in 0..2 {
            assert_eq!(
                table.reuse_code(&page, |phys, bytes| phys == 4096 && bytes == &PAGE),
                Some(4096)
            );
        }
        table.retain(4096).unwrap();
        for _ in 0..3 {
            assert!(table.has_multiple_owners(4096));
            assert!(!table.release(4096));
        }
        assert!(!table.has_multiple_owners(4096));
        assert!(table.release(4096));
        // The old physical address can now hold private writable data.
        assert_eq!(table.reuse_code(&page, |_, _| panic!("stale frame")), None);
        table.retain(4096).unwrap();
        assert!(!table.release(4096));
        assert!(table.release(4096));
    }

    #[test]
    fn overflow_falls_back_and_an_empty_slot_can_be_used_again() {
        let mut table = FrameReferenceTable::new();
        let page = CodePage::new(&PAGE, &KEY, true);
        assert!(!table.index_code(&page, 0));
        assert!(!table.index_code(&page, 7));
        for i in 1..=4 {
            assert!(table.index_code(&page, i << 12));
        }
        assert!(!table.index_code(&page, 5 << 12));
        assert!(table.release(5 << 12));
        assert!(table.release(2 << 12));
        assert!(table.index_code(&page, 6 << 12));
        for i in [1, 3, 4, 6] {
            assert!(table.release(i << 12));
        }
    }

    #[test]
    fn weak_entry_survives_rehash_and_regular_frame_churn() {
        let mut table = FrameReferenceTable::new();
        let page = CodePage::new(&PAGE, &KEY, true);
        assert!(table.index_code(&page, 4096));
        for i in 2..4096 {
            table.retain(i << 12).unwrap();
        }
        for i in 2..4096 {
            assert!(!table.release(i << 12));
            assert!(table.release(i << 12));
        }
        assert_eq!(
            table.reuse_code(&page, |_, bytes| bytes == &PAGE),
            Some(4096)
        );
        assert!(!table.release(4096));
        assert!(table.release(4096));
        assert_eq!(table.reuse_code(&page, |_, _| true), None);
    }
}
