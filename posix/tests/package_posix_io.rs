extern crate alloc;

#[allow(dead_code)]
#[path = "../../package/src/posix_io.rs"]
mod posix_io;

#[test]
fn package_reads_without_an_endpoint_fail_before_any_native_file_operation() {
    let expected = mochi_user_syscall::EAGAIN as i64;
    assert_eq!(
        posix_io::index_mpkg("/not-opened").unwrap_err().raw(),
        expected
    );
    assert_eq!(
        posix_io::read_mpkg_range("/not-opened", 0, 8)
            .unwrap_err()
            .raw(),
        expected
    );
}

#[test]
fn metadata_uses_the_open_handle_and_only_its_existing_transfer_authority() {
    let source = include_str!("../../package/src/posix_io.rs");
    assert!(source.contains("client.fstat(attachment(handle))"));
    assert!(source.contains("rights: platform::handle::HANDLE_RIGHT_TRANSFER"));
    assert!(!source.contains("handle::seek"));
    assert!(!source.contains("handle::duplicate"));
}

#[test]
fn update_and_rollback_require_both_expected_regular_files() {
    let file = |node_id| mochios_posix_client::FileRevision {
        node_id,
        size: 99,
        modified: (10, 1),
        changed: (11, 2),
    };
    for (from, to) in [(1, 2), (2, 1)] {
        let guard = posix_io::replacement_guard(file(from), from, file(to), to).unwrap();
        assert_eq!(guard.source, file(from));
        assert_eq!(guard.destination, Some(file(to)));
        assert!(posix_io::replacement_guard(file(3), from, file(to), to).is_err());
        assert!(posix_io::replacement_guard(file(from), from, file(3), to).is_err());
    }
    assert!(posix_io::replacement_guard(file(1), 1, file(1), 1).is_err());
}

#[test]
fn package_replacement_requires_the_posix_endpoint() {
    let expected = mochi_user_syscall::EAGAIN as i64;
    assert_eq!(
        posix_io::link_backup("/a", "/b").unwrap_err().raw(),
        expected
    );
    assert_eq!(
        posix_io::replace_regular("/a", 1, "/b", 2)
            .unwrap_err()
            .raw(),
        expected
    );
}

#[path = "../../package/src/transactions/recovery/journal.rs"]
mod journal;

fn update_entry() -> journal::Entry {
    let id = |node| journal::Identity {
        node,
        mode: 0o100755,
        group: 0,
        size: 10,
        digest: [node as u8; 32],
    };
    journal::Entry {
        target: "/bin/hello".into(),
        old: Some(id(42)),
        new: Some(id(43)),
    }
}

#[test]
fn reject_partial_records_collisions_and_out_of_scope_paths() {
    let bytes = journal::encode(&[update_entry()]).unwrap();
    assert_eq!(journal::decode(&bytes).unwrap(), [update_entry()]);
    for end in 0..bytes.len() {
        assert!(journal::decode(&bytes[..end]).is_none());
    }
    for index in 0..bytes.len() {
        let mut damaged = bytes.clone();
        damaged[index] ^= 1;
        assert!(journal::decode(&damaged).is_none());
    }
    for name in [
        "/bin/../etc/config",
        "/etc/config",
        "/bin//x",
        "/bin/.",
        "/bin/",
    ] {
        let mut e = update_entry();
        e.target = name.into();
        assert!(journal::decode(&journal::encode(&[e]).unwrap()).is_none());
    }
    assert!(
        journal::decode(&journal::encode(&[update_entry(), update_entry()]).unwrap()).is_none()
    );
}

#[test]
fn replay_all_swap_and_cleanup_boundaries_including_repeated_restarts() {
    use journal::Action::*;
    let e = update_entry();
    let old = e.old;
    let new = e.new;
    assert_eq!(e.action(false, old, None, new), Some(Keep));
    assert_eq!(e.action(false, old, old, new), Some(Keep));
    assert_eq!(e.action(false, new, old, None), Some(Restore));
    assert_eq!(e.action(false, None, old, None), Some(Relink));
    assert_eq!(e.action(false, old, None, None), Some(Keep));
    assert_eq!(e.action(true, new, old, None), Some(Keep));
    assert_eq!(e.action(true, new, None, None), Some(Keep));
    assert_eq!(e.action(true, old, old, None), None);
    assert_eq!(e.action(false, new, None, None), None);
    let other = Some(journal::Identity {
        digest: [0; 32],
        ..e.old.unwrap()
    });
    assert_eq!(e.action(false, other, old, None), None);
    assert_eq!(e.action(false, new, other, None), None);
    assert_eq!(e.action(false, old, None, other), None);
}

#[test]
fn journal_links_must_identify_one_draft_even_during_cleanup() {
    let id = Some(73);
    assert_eq!(journal::committed(id, id, None), Some(false));
    assert_eq!(journal::committed(id, id, id), Some(true));
    assert_eq!(journal::committed(id, None, id), Some(true));
    assert_eq!(journal::committed(id, None, None), None);
    assert_eq!(journal::committed(None, id, id), None);
    assert_eq!(journal::committed(id, Some(74), id), None);
    assert_eq!(journal::committed(id, id, Some(74)), None);
}

#[test]
fn rollback_keeps_the_marker_until_refresh_succeeds() {
    let mut pending = true;
    for response in [Err("offline"), Ok(())] {
        assert!(pending);
        let result = journal::finish_replay(
            false,
            false,
            || response,
            || {
                pending = false;
                Ok(())
            },
        );
        assert_eq!(result, response);
    }
    assert!(!pending);
    for (committed, boot) in [(true, false), (false, true)] {
        assert_eq!(
            journal::finish_replay(committed, boot, || panic!(), || Ok::<_, ()>(())),
            Ok(())
        );
    }
}

#[test]
fn cleanup_runs_on_prepare_failure_and_cannot_undo_a_durable_commit() {
    let mut cleaned = false;
    let result = journal::finish_update(
        Err("prepare"),
        || panic!(),
        || {
            cleaned = true;
            Ok(())
        },
        |_| panic!(),
    );
    assert!(cleaned);
    assert_eq!(result, Err("prepare"));
    let mut deferred = None;
    let result =
        journal::finish_update(Ok(()), || Ok(()), || Err("cleanup"), |e| deferred = Some(e));
    assert_eq!(result, Ok(()));
    assert_eq!(deferred, Some("cleanup"));
    let result = journal::finish_update(
        Err("publish"),
        || panic!(),
        || Err("rollback"),
        |_| panic!(),
    );
    assert_eq!(result, Err("rollback"));
}

#[test]
fn removal_restores_only_before_commit_and_rejects_mismatched_files() {
    use journal::Action::*;
    let mut e = update_entry();
    let other = e.new.take();
    let old = e.old;
    let bytes = journal::encode(core::slice::from_ref(&e)).unwrap();
    assert!(bytes.starts_with(b"MPKGRM01"));
    assert_eq!(
        journal::decode(&bytes).unwrap().as_slice(),
        core::slice::from_ref(&e)
    );
    for end in 0..bytes.len() {
        assert!(journal::decode(&bytes[..end]).is_none());
    }
    assert_eq!(e.action(false, old, None, None), Some(Keep));
    assert_eq!(e.action(false, old, old, None), Some(Keep));
    assert_eq!(e.action(false, None, old, None), Some(Relink));
    assert_eq!(e.action(false, None, None, None), None);
    assert_eq!(e.action(true, None, old, None), Some(Keep));
    assert_eq!(e.action(true, None, None, None), Some(Keep));
    assert_eq!(e.action(true, old, old, None), None);
    for committed in [false, true] {
        assert_eq!(e.action(committed, other, old, None), None);
        assert_eq!(e.action(committed, None, other, None), None);
        assert_eq!(e.action(committed, None, old, other), None);
    }
    assert!(journal::encode(&[update_entry(), e]).is_none());
}

#[test]
fn receipt_removal_requires_its_own_package_manifest() {
    let entry = |target: &str| journal::Entry {
        target: target.into(),
        new: None,
        ..update_entry()
    };
    let path = "/var/lib/package-transactions/store-app";
    let accepts =
        |entries: &[journal::Entry]| journal::decode(&journal::encode(entries).unwrap()).is_some();
    assert!(accepts(&[
        entry(path),
        entry("/var/lib/packages/app/manifest.toml")
    ]));
    assert!(!accepts(&[
        entry(path),
        entry("/var/lib/packages/other/manifest.toml")
    ]));
    assert!(!accepts(&[
        entry("/var/lib/package-transactions/store-app/child"),
        entry("/var/lib/packages/app/child/manifest.toml")
    ]));
    assert!(!accepts(&[journal::Entry {
        target: path.into(),
        ..update_entry()
    }]));
}

#[test]
fn install_replay_requires_the_exact_staged_link_before_unpublishing() {
    use journal::Action::*;
    let mut e = update_entry();
    let foreign = e.old.take();
    let new = e.new;
    let bytes = journal::encode(core::slice::from_ref(&e)).unwrap();
    assert!(bytes.starts_with(b"MPKGIN01"));
    assert_eq!(
        journal::decode(&bytes).unwrap().as_slice(),
        core::slice::from_ref(&e)
    );
    for end in 0..bytes.len() {
        assert!(journal::decode(&bytes[..end]).is_none());
    }
    assert_eq!(e.action(false, None, None, new), Some(Keep));
    assert_eq!(e.action(false, new, None, new), Some(Unpublish));
    assert_eq!(e.action(false, None, None, None), Some(Keep));
    assert_eq!(e.action(false, new, None, None), None);
    assert_eq!(e.action(true, None, None, new), None);
    assert_eq!(e.action(true, new, None, new), Some(Keep));
    assert_eq!(e.action(true, new, None, None), Some(Keep));
    for committed in [false, true] {
        assert_eq!(e.action(committed, foreign, None, new), None);
        assert_eq!(e.action(committed, new, foreign, new), None);
        assert_eq!(e.action(committed, new, None, foreign), None);
    }
    assert!(journal::encode(&[update_entry(), e]).is_none());
    let mut empty = update_entry();
    empty.old = None;
    empty.new = None;
    assert!(journal::encode(&[empty]).is_none());
}

#[test]
fn install_rejects_a_file_as_an_ancestor_even_when_not_adjacent() {
    let entry = |target: &str| journal::Entry {
        old: None,
        target: target.into(),
        ..update_entry()
    };
    for paths in [
        ["/bin/x", "/bin/x-", "/bin/x/y"],
        ["/bin/x/y/z", "/bin/x-", "/bin/x"],
        ["/bin/x", "/bin/x-", "/bin/x"],
    ] {
        assert!(!journal::disjoint_targets(paths.into_iter()));
        assert!(journal::decode(&journal::encode(&paths.map(entry)).unwrap()).is_none());
    }
    assert!(journal::disjoint_targets(
        ["/bin/x", "/bin/x-/y"].into_iter()
    ));
}

#[test]
fn commit_link_sync_failure_requires_successful_recovery() {
    for replay in [Ok(()), Err("sync failed again")] {
        assert_eq!(
            journal::finish_update(Ok(()), || Err("sync"), || replay, |_| panic!()),
            replay
        );
    }
}

#[test]
fn replay_checks_all_targets_then_resumes_reverse_cleanup_after_io_error() {
    use journal::Action::*;
    use std::cell::Cell;
    let entries = ["run", "verification", "manifest"].map(|name| journal::Entry {
        old: None,
        target: format!("/bin/{name}"),
        ..update_entry()
    });
    let live = [Cell::new(true), Cell::new(true), Cell::new(true)];
    let inspect = |e: &journal::Entry, i: usize| {
        e.action(false, if live[i].get() { e.new } else { None }, None, e.new)
            .ok_or("identity")
    };
    assert_eq!(
        journal::replay_files(
            &entries,
            |e, i| if i == 2 {
                Err("unexpected")
            } else {
                inspect(e, i)
            },
            |_, _, _| panic!()
        ),
        Err("unexpected")
    );
    let mut removed = Vec::new();
    for attempt in 0..2 {
        let result = journal::replay_files(&entries, inspect, |_, i, action| {
            if action == Unpublish {
                if attempt == 0 && i == 1 {
                    return Err("io");
                }
                assert!(live[i].replace(false));
                removed.push(i);
            } else {
                assert_eq!(action, Keep);
            }
            Ok(())
        });
        if attempt == 0 {
            assert_eq!(result, Err("io"));
            assert_eq!(removed, [2]);
        } else {
            assert!(result.is_ok());
            assert_eq!(removed, [2, 1, 0]);
        }
    }
}

#[test]
fn package_hash_bounds_provider_reads_and_probes_eof() {
    use sha2::{Digest, Sha256};

    let window = mnu_abi::provider::MAX_SHARED_READ_LEN;
    for size in [0, 1, window - 1, window, window + 1] {
        let data = vec![42u8; size];
        let mut position = 0;
        let mut probes = 0;
        let digest = posix_io::hash_exact(size as u64, |offset, buffer| {
            assert_eq!(offset as usize, position);
            if position == size {
                assert_eq!(buffer.len(), 1);
                probes += 1;
                return Ok(0);
            }
            assert_eq!(buffer.len(), (size - position).min(window));
            let count = buffer.len().min(8191);
            buffer[..count].copy_from_slice(&data[position..position + count]);
            position += count;
            Ok(count)
        }).unwrap();
        assert_eq!(digest[..], Sha256::digest(&data)[..]);
        assert_eq!(probes, 1);
    }
}

#[test]
fn package_hash_rejects_short_long_and_invalid_reads() {
    assert!(posix_io::hash_exact(1, |_, _| Ok(0)).is_err());
    assert!(posix_io::hash_exact(0, |_, _| Ok(1)).is_err());
    assert!(posix_io::hash_exact(1, |_, _| Ok(1)).is_err());
    assert!(posix_io::hash_exact(1, |_, _| Ok(2)).is_err());
}
