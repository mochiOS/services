extern crate alloc;

#[test]
fn boot_loader_has_no_device_dispatch() {
    let provider = include_str!("../../../core/src/cext/provider.rs");
    assert!(provider.contains("entries.validate()"));
    assert!(provider.contains("cext::ENTRY_SYMBOL"));
    for removed in ["ADAPTER_BLOCK", "CextKind", "mnu_module_init", "McxDiskOps"] {
        assert!(!provider.contains(removed));
    }
}

#[test]
fn filesystem_code_cannot_register_or_mount_inside_the_kernel() {
    let cext = include_str!("../../../core/src/cext/mod.rs");
    let init = include_str!("../../../core/src/init/mod.rs");
    assert!(
        !std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../core/src/cext/disk.rs")
            .exists()
    );
    for source in [cext, init] {
        for retired in [
            "McxFsOps",
            "McxPath",
            "McxBuffer",
            "FsInitFn",
            "register_filesystem_provider",
            "cext::fs::",
            "CextKind::Filesystem",
            "serialized_ops_ptr",
            "filesystem.ext2",
            "filesystem.ext4",
        ] {
            assert!(
                !source.contains(retired),
                "retired kernel filesystem ABI returned: {retired}"
            );
        }
    }
    assert!(!cext.contains("pub mod fs;"));
    assert!(
        !std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../core/src/cext/fs.rs")
            .exists()
    );
    let loader = cext.split("fn load_boot_modules()").nth(1).unwrap();
    assert!(
        loader
            .find("boot_extensions::decode(module.native_modules)")
            .unwrap()
            < loader.find("provider::activate(entries)").unwrap()
    );
    for removed in [
        "manifest.toml",
        "parse_bundle_manifest",
        "initfs_readdir_path",
        "read_initfs(",
        "block.device",
        "ends_with(\".cext\")",
    ] {
        assert!(
            !cext.contains(removed),
            "kernel retains userspace bundle policy: {removed}"
        );
    }
}

#[test]
fn userspace_filesystem_requires_a_real_backend_before_reporting_ready() {
    let source = include_str!("../../filesystem/src/main.rs");
    assert!(source.contains("MountedRegion::open"));
    assert!(source.contains("notify(ready_target, -1)"));
    assert!(!source.contains("retaining CExt root"));
    let mount = source.find("mount_data(data, sector_count)").unwrap();
    let ready = source.find("notify_handle(ready_target, 0").unwrap();
    assert!(mount < ready);
    let ext4 = include_str!("../../filesystem/src/ext4.rs");
    assert!(ext4.contains("Ext4::mount_exclusive"));
    assert!(ext4.contains("fs.is_read_only()"));
    assert!(source.contains("Ext4::load(Box::new(ImmutableExt4Storage"));
}

#[test]
fn retired_storage_numbers_are_not_reassigned() {
    let abi = include_str!("../../../core/crates/abi/src/lib.rs");
    let numbers = abi
        .split_once("enum SyscallNumber {")
        .unwrap()
        .1
        .split_once('}')
        .unwrap()
        .0;
    let mut control = false;
    for line in numbers.lines() {
        let Some((name, number)) = line.trim().split_once(" = ") else {
            continue;
        };
        let Ok(value) = number.trim_end_matches(',').parse::<u64>() else {
            continue;
        };
        assert!(
            !matches!(value, 555 | 556 | 611 | 619),
            "{name} reused {value}"
        );
        if value == 615 {
            assert_eq!(name, "DeviceControl");
            control = true;
        }
    }
    assert!(control);
}

#[test]
fn native_virtqueue_is_a_required_boot_package() {
    for source in [
        include_str!("../../../core/src/entry.rs"),
        include_str!("../../../core/build.rs"),
    ] {
        assert!(!source.contains("virtio-common/"));
        assert!(!source.contains("modules/virtqueue"));
    }
    let manifest: toml::Table = include_str!("../../../cexts/modules/virtqueue/manifest.toml")
        .parse()
        .unwrap();
    assert_eq!(manifest["cext"]["abi"].as_integer(), Some(1));
    assert_eq!(manifest["load"]["stage"].as_str(), Some("boot"));
    assert_eq!(manifest["load"]["required"].as_bool(), Some(true));
    assert_eq!(
        manifest["provides"]["interfaces"][0].as_str(),
        Some("org.mochios.transport.boot.v1"),
    );
}
