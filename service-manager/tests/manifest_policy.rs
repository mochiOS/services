#![allow(dead_code)]

extern crate alloc;

use mochi_user_platform::package;

const SERVICE_MANAGER_MANIFEST: &str = include_str!("../manifest.toml");
const CAPABILITY_MANIFEST: &str = include_str!("../../capability/manifest.toml");
const DRIVERS_MANIFEST: &str = include_str!("../../drivers/manifest.toml");
const FILESYSTEM_MANIFEST: &str = include_str!("../../filesystem/manifest.toml");
const INPUT_MANIFEST: &str = include_str!("../../input/manifest.toml");
const DISPLAY_MANIFEST: &str = include_str!("../../display/manifest.toml");
const COMPOSITOR_MANIFEST: &str = include_str!("../../compositor/manifest.toml");
const TTY_MANIFEST: &str = include_str!("../../tty/manifest.toml");
const BINDER_MANIFEST: &str = include_str!("../../../applications/binder/manifest.toml");
const UPDATE_MANIFEST: &str = include_str!("../../update/manifest.toml");
const USER_MANIFEST: &str = include_str!("../../user/manifest.toml");
const SECURE_UI_MANIFEST: &str = include_str!("../../secure-ui/manifest.toml");
const LINUX_MANIFEST: &str = include_str!("../../linux/manifest.toml");
const MBOOT_AGENT_MANIFEST: &str = include_str!("../../mboot-agent/manifest.toml");
const WORKSPACE_MANIFEST: &str = include_str!("../../workspace/manifest.toml");
const SERVICE_INDEX: &str = include_str!("../../index.toml");

fn assert_capabilities(manifest: &str, path: &str, expected: &[&str]) {
    let manifest = match package::parse_manifest(manifest) {
        Some(manifest) => manifest,
        None => panic!("manifest was rejected for {path}"),
    };
    let binary = match manifest.binary(path) {
        Some(binary) => binary,
        None => panic!("binary is missing for {path}"),
    };
    let mut actual = binary
        .requires
        .iter()
        .map(alloc::string::String::as_str)
        .collect::<alloc::vec::Vec<_>>();
    // Declaration order is not part of the policy. Keep duplicates visible.
    let mut expected = expected.to_vec();
    actual.sort_unstable();
    expected.sort_unstable();
    assert_eq!(actual, expected, "capability policy mismatch for {path}");
}

#[test]
fn service_manifests_match_policy() {
    let manager = match package::parse_manifest(SERVICE_MANAGER_MANIFEST) {
        Some(manifest) => manifest,
        None => panic!("service-manager manifest was rejected"),
    };
    assert_eq!(manager.package_id, "org.mochios.service-manager");
    let manager_binary = match manager.binary("/system/services/service-manager.service") {
        Some(binary) => binary,
        None => panic!("service-manager binary is missing"),
    };
    assert_eq!(manager_binary.kind.as_deref(), Some("service"));

    // The session manager activates and locks the Keychain. Neither it nor
    // the capability broker should have outbound network authority.
    assert_capabilities(
        SERVICE_MANAGER_MANIFEST,
        "/system/services/service-manager.service",
        &[
            "system.random.read",
            "keychain.session",
            "power.shutdown",
            "power.reboot",
            "fs.read.all",
            "process.inspect",
            "process.kill",
            "process.spawn",
            "service.register",
            "capabilities.manage",
            "ipc.client",
            "ipc.server",
        ],
    );
    assert_capabilities(
        CAPABILITY_MANIFEST,
        "/system/services/capability.service",
        &[
            "fs.read.all",
            "fs.write.all",
            "process.spawn",
            "process.inspect",
            "system.random.read",
            "system.time.read",
            "service.register",
            "capabilities.manage",
            "account.authenticate",
            "account.other.modify",
            "io.port@0xcf8:8",
            "device.input",
            "display.read",
            "input.keyboard",
            "input.pointer",
            "ipc.client",
            "ipc.server",
        ],
    );
    assert_capabilities(
        FILESYSTEM_MANIFEST,
        "/system/services/filesystem.service",
        &[
            "device.storage",
            "ipc.client",
            "ipc.server",
            "system.time.read",
        ],
    );
    assert_capabilities(
        INPUT_MANIFEST,
        "/system/services/input.service",
        &[
            "device.input",
            "fs.read.all",
            "ipc.client",
            "ipc.server",
            "process.inspect",
        ],
    );
    assert_capabilities(
        DISPLAY_MANIFEST,
        "/system/services/display.driver",
        &[
            "device.gpu",
            "display.read",
            "display.present",
            "dma.allocate",
            "ipc.client",
            "ipc.server",
        ],
    );
    assert_capabilities(
        COMPOSITOR_MANIFEST,
        "/system/services/compositor.service",
        &[
            "display.read",
            "fs.read.all",
            "input.keyboard",
            "input.keyboard.global",
            "input.pointer",
            "input.pointer.global",
            "ipc.client",
            "ipc.server",
            "process.inspect",
            "process.spawn",
            "system.random.read",
            "window.create",
            "window.overlay",
        ],
    );
    assert_capabilities(
        TTY_MANIFEST,
        "/system/services/tty.service",
        &[
            "fs.read.all",
            "process.spawn",
            "process.inspect",
            "ipc.client",
            "ipc.server",
            "input.keyboard.global",
            "net.connect",
            "net.tls.connect",
            "net.http.request",
        ],
    );
    assert_capabilities(
        BINDER_MANIFEST,
        "/system/applications/Binder.app/entry.elf",
        &[
            "fs.read.all",
            "fs.write.user",
            "ipc.client",
            "ipc.server",
            "process.inspect",
            "process.spawn",
            "system.time.read",
            "window.create",
            "window.overlay",
            "notification.manage",
            "file-association.read",
            "control-center.read",
        ],
    );
    assert_capabilities(
        UPDATE_MANIFEST,
        "/system/services/update.service",
        &[
            "fs.read.all",
            "fs.write.all",
            "device.storage",
            "ipc.client",
            "ipc.server",
            "net.http.request",
            "signature.db.write",
            "system.random.read",
            "system.time.read",
        ],
    );
    assert_capabilities(
        USER_MANIFEST,
        "/system/services/user.service",
        &[
            "fs.read.all",
            "fs.write.all",
            "ipc.client",
            "ipc.server",
            "system.random.read",
            "process.inspect",
            "keychain.authentication",
        ],
    );
    assert_capabilities(
        SECURE_UI_MANIFEST,
        "/system/services/secure-ui.service",
        &[
            "account.authenticate",
            "account.other.modify",
            "account.other.read",
            "fs.read.all",
            "fs.write.all",
            "ipc.client",
            "ipc.server",
            "process.inspect",
            "settings.write",
            "system.time.read",
            "window.secure-overlay",
        ],
    );
    assert_capabilities(
        LINUX_MANIFEST,
        "/system/services/linux.service",
        &[
            "ipc.client",
            "ipc.server",
            "process.inspect",
            "window.create",
        ],
    );
    assert_capabilities(
        MBOOT_AGENT_MANIFEST,
        "/system/services/mboot-agent.service",
        &[
            "dma.allocate",
            "ipc.client",
            "ipc.server",
            "process.inspect",
            "serial.access",
            "system.random.read",
            "system.time.read",
        ],
    );
    assert_capabilities(
        WORKSPACE_MANIFEST,
        "/system/services/workspace.service",
        &[
            "fs.read.all",
            "fs.write.all",
            "ipc.client",
            "ipc.server",
            "process.inspect",
            "process.kill",
            "process.spawn",
            "system.random.read",
            "window.modal.control",
        ],
    );

    let manager_index = match SERVICE_INDEX.split("[service-manager.service]").nth(1) {
        Some(section) => section,
        None => panic!("service-manager index entry is missing"),
    };
    let manager_index = manager_index
        .split('\n')
        .take(6)
        .collect::<alloc::string::String>();
    assert!(manager_index.contains("dir = \"service-manager\""));
    assert!(manager_index.contains("fs = \"rootfs\""));
    assert!(manager_index.contains("autostart = false"));
}
