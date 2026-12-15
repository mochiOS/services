//! Exercise the same x86 block code without privileged interrupt control.
#![cfg(target_arch = "x86_64")]

use sha2::{Digest, Sha256};
use std::cell::Cell;

thread_local! {
    static MASKED: Cell<bool> = const { Cell::new(false) };
    static SAVED: Cell<bool> = const { Cell::new(false) };
    static RESTORES: Cell<usize> = const { Cell::new(0) };
}

mod arch {
    pub mod interrupts {
        pub fn without_interrupts<R>(f: impl FnOnce() -> R) -> R {
            assert!(!crate::MASKED.replace(true));
            let result = f();
            assert!(!crate::SAVED.get());
            crate::MASKED.set(false);
            result
        }
    }
}

mod context {
    pub struct FxSaveArea;
    impl FxSaveArea {
        pub fn initial() -> Self {
            Self
        }
        pub fn save_current(&mut self) {
            assert!(crate::MASKED.get());
            assert!(!crate::SAVED.replace(true));
        }
        pub fn restore_current(&self) {
            assert!(crate::MASKED.get());
            assert!(crate::SAVED.replace(false));
            crate::RESTORES.set(crate::RESTORES.get() + 1);
        }
    }
}

#[path = "../../../core/src/arch/x86_64/sha256.rs"]
mod accelerated;

#[test]
fn sha_extensions_match_reference_for_unaligned_blocks_padding_and_chunk_edges() {
    let supported = is_x86_feature_detected!("sha") && is_x86_feature_detected!("ssse3");
    let data: Vec<_> = (0..263_000u64)
        .map(|n| (n.wrapping_mul(0xbf58_476d_1ce4_e5b9) >> 47) as u8)
        .collect();
    for len in (0..257).chain(65_470..65_605).chain([131_072, 262_199]) {
        let offset = (len + 11) % 33;
        let input = &data[offset..offset + len];
        RESTORES.set(0);
        let actual = accelerated::digest(input);
        if supported {
            let expected: [u8; 32] = Sha256::digest(input).into();
            assert_eq!(actual, Some(expected), "length {len}");
            assert_eq!(RESTORES.get(), (len / 64).div_ceil(1024) + 1);
        } else {
            assert_eq!(actual, None);
            assert_eq!(RESTORES.get(), 0);
        }
        assert!(!MASKED.get());
    }
}
