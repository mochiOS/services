extern crate alloc;

#[path = "../src/driver_matcher.rs"]
mod driver_matcher;
mod driver_spawn {
    pub(crate) struct DriverProcess;

    impl DriverProcess {
        pub(crate) fn retry_rollback(
            &self, _: mochi_user_platform::handle::Handle,
        ) -> Result<(), mochi_user_platform::syscall::SysError> {
            panic!("this test fixture never owns a native process");
        }
    }
}

#[path = "../src/driver_registry.rs"]
mod driver_registry;

use alloc::string::ToString;

use driver_matcher::{DriverSearchRoot, MatchResult};

fn usb_match(package_id: &str) -> MatchResult {
    driver_matcher::matches(
        DriverSearchRoot::Usb,
        package_id,
        Some("usb"),
        Some("pci"),
        Some("usb"),
    )
}

fn i8042_match(root: DriverSearchRoot, package_id: &str) -> MatchResult {
    driver_matcher::matches(
        root,
        package_id,
        Some("input"),
        Some("platform"),
        Some("i8042"),
    )
}

#[test]
fn i8042_package_id_matches_in_ps2_root() {
    assert_eq!(
        i8042_match(DriverSearchRoot::Ps2, "org.mochios.ps2.i8042"),
        MatchResult::Matched
    );
}

#[test]
fn wrong_package_id_is_rejected() {
    assert_eq!(
        i8042_match(DriverSearchRoot::Ps2, "org.mochios.ps2.other"),
        MatchResult::PackageIdMismatch
    );
}

#[test]
fn i8042_package_is_rejected_in_usb_root() {
    assert_eq!(
        i8042_match(DriverSearchRoot::Usb, "org.mochios.ps2.i8042"),
        MatchResult::PackageIdMismatch
    );
}

#[test]
fn valid_usb_bundle_matches_in_usb_root() {
    assert_eq!(usb_match("org.mochios.usb.qemu"), MatchResult::Matched);
}

#[test]
fn unknown_package_id_is_rejected() {
    assert_eq!(
        usb_match("org.mochios.usb.unknown"),
        MatchResult::PackageIdMismatch
    );
}

#[test]
fn required_match_fields_are_enforced_in_order() {
    assert_eq!(
        driver_matcher::matches(
            DriverSearchRoot::Ps2,
            "org.mochios.ps2.i8042",
            None,
            Some("platform"),
            Some("i8042")
        ),
        MatchResult::DriverClassMismatch
    );
    assert_eq!(
        driver_matcher::matches(
            DriverSearchRoot::Ps2,
            "org.mochios.ps2.i8042",
            Some("input"),
            None,
            Some("i8042")
        ),
        MatchResult::MatchBusMismatch
    );
    assert_eq!(
        driver_matcher::matches(
            DriverSearchRoot::Ps2,
            "org.mochios.ps2.i8042",
            Some("input"),
            Some("platform"),
            None
        ),
        MatchResult::MatchClassMismatch
    );
}

#[test]
fn duplicate_package_is_started_only_once() {
    let mut started = driver_registry::StartedDrivers::new();
    let mut spawn_count = 0;

    for _ in 0..2 {
        if !started.contains("org.mochios.ps2.i8042") {
            spawn_count += 1;
            started.record("org.mochios.ps2.i8042".to_string(), driver_spawn::DriverProcess);
        }
    }

    assert_eq!(spawn_count, 1);
}

#[test]
fn virtio_touch_requires_the_builtin_bundle_and_its_input_class() {
    let matcher = |package, class| driver_matcher::matches(
        DriverSearchRoot::VirtioTouch, package, Some("input"), Some("pci"), Some(class),
    );
    assert_eq!(matcher("org.mochios.input.virtio-touch", "virtio-touch"), MatchResult::Matched);
    assert_eq!(matcher("org.mochios.ps2.i8042", "virtio-touch"), MatchResult::PackageIdMismatch);
    assert_eq!(matcher("org.mochios.input.virtio-touch", "i8042"), MatchResult::MatchClassMismatch);
}

#[test]
fn network_requires_the_authorized_package_and_transport() {
    let check = |package, bus| driver_matcher::matches(
        DriverSearchRoot::Network, package, Some("network"), Some(bus), Some("network"),
    );
    assert_eq!(check("org.mochios.network.virtio-net", "pci"), MatchResult::Matched);
    assert_eq!(check("org.mochios.network.virtio-net", "usb"), MatchResult::MatchBusMismatch);
    assert_eq!(check("org.mochios.network.unknown", "pci"), MatchResult::PackageIdMismatch);
}
