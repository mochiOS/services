#[test]
fn system_read_probe_uses_only_the_mounted_namespace() {
    let source = include_str!("native_system_read.c");
    assert!(source.contains("/system/packages/binder/manifest.toml"));
    assert!(!source.contains("BLOCK_READ"));
    assert!(!include_str!("native-system-read-manifest.toml").contains("device.storage"));
}
