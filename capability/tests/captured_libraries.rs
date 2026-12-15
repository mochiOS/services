//! Test the actual signed library retention logic without a live broker.
#[path = "../src/captured_libraries.rs"]
mod libraries;
use libraries::{Binding, Libraries};
use mochi_user_syscall::SysError;
use mochios_filesystem_protocol::volume_status::{READ_ONLY, Status};
use mochios_posix_protocol::FileStatus;
use sha2::{Digest, Sha256};
use std::sync::Arc;

const A: &str = "/system/libraries/liba.so";
const B: &str = "/system/libraries/libb.so";

fn binding(path: &str, volume: u64, inode: u64, flags: u32) -> Option<Binding> {
    Binding::new(
        path,
        FileStatus {
            device: 1,
            inode,
            mode: 0o100444,
            size: 3,
            ..Default::default()
        },
        Status {
            block_bytes: 4096,
            flags,
            blocks: 100,
            free_blocks: 1,
            inodes: 22,
            free_inodes: 1,
            filesystem_id: volume,
            name_bytes_max: 255,
        },
    )
}

fn signed() -> Vec<(String, u64, [u8; 32])> {
    vec![
        (A.into(), 3, Sha256::digest(b"one").into()),
        (B.into(), 3, Sha256::digest(b"two").into()),
    ]
}

fn read(path: &str, size: usize, dst: Option<&mut Vec<u8>>) -> Result<Option<Binding>, SysError> {
    assert_eq!(size, 3);
    if let Some(bytes) = dst {
        bytes.extend_from_slice(if path == A { b"one" } else { b"two" });
    }
    Ok(binding(path, 2, if path == A { 11 } else { 12 }, READ_ONLY))
}

fn parent() -> Arc<Libraries> {
    Libraries::capture(signed(), 6, None, read).unwrap()
}

#[test]
fn digest_reuse_needs_the_exact_verified_slice_and_path() {
    let pool = parent();
    let bytes = pool.get(A.as_bytes()).unwrap();
    assert_eq!(
        pool.verified_digest(A.as_bytes(), bytes),
        Some(signed()[0].2)
    );
    assert_eq!(pool.verified_digest(B.as_bytes(), bytes), None);
    assert_eq!(pool.verified_digest(A.as_bytes(), &bytes[..2]), None);
    assert_eq!(pool.verified_digest(A.as_bytes(), &bytes.to_vec()), None);
    assert_eq!(parent().verified_digest(A.as_bytes(), bytes), None);
}

#[test]
fn two_children_share_the_original_slices_without_payload_reads() {
    let original = parent();
    let mut opens = 0;
    for _ in 0..2 {
        let child = Libraries::capture(signed(), 6, Some(original.clone()), |path, size, out| {
            opens += 1;
            assert!(out.is_none());
            read(path, size, out)
        })
        .unwrap();
        assert!(Arc::ptr_eq(&original, &child));
        assert_eq!(child.bytes(), b"onetwo");
        assert_eq!(child.get(B.as_bytes()), Some(&b"two"[..]));
        assert!(child.get(b"/other/libb.so").is_none());
    }
    assert_eq!(opens, 4);
}

#[test]
fn denied_open_never_uses_held_bytes() {
    let error = Libraries::capture(signed(), 6, Some(parent()), |path, size, out| {
        if path == B {
            return Err(SysError::from_raw(-13));
        }
        read(path, size, out)
    })
    .err()
    .unwrap();
    assert_eq!(error.raw(), -13);
}

#[test]
fn mount_or_inode_change_recaptures_and_authenticates_even_the_last_library() {
    for change in [
        binding(B, 3, 12, READ_ONLY),
        binding(B, 2, 77, READ_ONLY),
        None,
    ] {
        let mut reads = 0;
        let result = Libraries::capture(signed(), 6, Some(parent()), |path, size, out| {
            if let Some(bytes) = out {
                reads += 1;
                if path == B {
                    bytes.extend_from_slice(b"bad");
                    return Ok(change);
                }
                return read(path, size, Some(bytes));
            }
            if path == B {
                return Ok(change);
            }
            read(path, size, None)
        });
        assert_eq!(reads, 2);
        assert_eq!(result.err().unwrap().raw(), -13);
    }
}

#[test]
fn writable_or_unrelated_files_are_never_reused() {
    assert!(binding(A, 2, 11, 0).is_none());
    assert!(binding("/data/lib.so", 2, 11, READ_ONLY).is_none());
    assert!(binding("/system/libraries-other/lib.so", 2, 11, READ_ONLY).is_none());
    let pool = Libraries::capture(signed(), 6, None, |path, size, out| {
        read(path, size, out)?;
        Ok(None)
    })
    .unwrap();
    assert!(!pool.shareable());
    let fresh = Libraries::capture(signed(), 6, Some(pool), |path, size, out| {
        assert!(out.is_some());
        read(path, size, out)
    })
    .unwrap();
    assert!(fresh.shareable());
}

#[test]
fn exact_declarations_bind_names_digests_sizes_and_membership() {
    for variant in 0..5 {
        let mut entries = signed();
        match variant {
            0 => entries[1].0.push('x'),
            1 => entries[1].1 += 1,
            2 => entries[1].2[0] ^= 1,
            3 => {
                entries.pop();
            }
            _ => entries.reverse(),
        }
        let err = Libraries::capture(entries, 6, Some(parent()), |_, _, out| {
            assert!(out.is_some());
            Err(SysError::from_raw(-5))
        })
        .err()
        .unwrap();
        assert_eq!(err.raw(), -5);
    }
}

#[test]
fn budget_eviction_preserves_inflight_references_and_frees_on_last_release() {
    let pool = parent();
    let weak = Arc::downgrade(&pool);
    let mut holders = [Some(pool.clone()), None, Some(pool.clone())];
    libraries::fit(holders.iter_mut(), 6);
    assert!(holders[0].is_some() && holders[2].is_none());
    libraries::fit(holders.iter_mut(), 5);
    assert!(holders.iter().all(Option::is_none));
    assert_eq!(pool.bytes(), b"onetwo");
    drop(pool);
    assert!(weak.upgrade().is_none());
}

#[test]
fn a_later_read_cannot_change_a_previously_captured_library() {
    let result = Libraries::capture(signed(), 6, None, |path, size, mut out| {
        if path == B {
            out.as_mut().unwrap()[0] ^= 1;
        }
        read(path, size, out)
    });
    assert_eq!(result.err().unwrap().raw(), -13);
}
