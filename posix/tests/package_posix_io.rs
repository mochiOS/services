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
    assert_eq!(posix_io::link_backup("/a", "/b").unwrap_err().raw(), expected);
    assert_eq!(posix_io::replace_regular("/a", 1, "/b", 2).unwrap_err().raw(), expected);
}
