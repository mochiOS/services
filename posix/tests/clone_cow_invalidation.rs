#[test]
fn source_write_access_is_invalidated_before_destination_can_fail() {
    let source = include_str!("../../../core/src/mem/paging/fork.rs");
    let clone = &source[source.find("fn share_leaf(").unwrap()..];
    let private = &clone[clone.find("let shared_flags =").unwrap()..];
    let update = private
        .find("pte.set_addr(pte.addr(), shared_flags)")
        .unwrap();
    let revoke = private
        .find("flush_page_if_active(self.source, vaddr)")
        .unwrap();
    let share = private.find("share_page(").unwrap();
    assert!(update < revoke && revoke < share);
    // 複製中は兄弟スレッドを停止し、他の CPU の変換を無効化してから公開する。
    // ここでは呼び出し順を確認する。実機の TLB は操作しない。
    let process = include_str!("../../../core/src/syscall/process.rs");
    let clone = process
        .split("pub fn clone_address_space() -> u64 {")
        .nth(1)
        .unwrap()
        .split("/// ハンドルの所有者が再開")
        .next()
        .unwrap();
    let quiesce = clone.find("quiesce_image_siblings(pid, owner)").unwrap();
    let capture = clone.find("CloneSource::capture(process)").unwrap();
    let copy = clone.find("source.clone_image()").unwrap();
    let synchronize = clone.find("tlb_shootdown::invalidate_all()").unwrap();
    let publish = clone.find(".object_handles_mut()").unwrap();
    assert!(quiesce < capture && capture < copy);
    assert!(copy < synchronize && synchronize < publish);
}
