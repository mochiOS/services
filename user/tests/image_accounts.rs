//! The two image profiles must agree with user.service's first-boot policy.
use mochios_user_database::{UserDatabase, groups::GroupDatabase};
use std::{fs, path::Path};

#[test]
fn image_groups_match_first_boot_provisioning() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for prefix in ["resources/system/users/", "scripts/mmake/development-"] {
        let read = |name: &str| fs::read(root.join(format!("{prefix}{name}.db"))).unwrap();
        let users = UserDatabase::parse(&read("users")).unwrap();
        let mut expected = GroupDatabase::provision(&users).unwrap();
        expected.provision_administrators(&users).unwrap();
        let bytes = read("groups");
        assert_eq!(GroupDatabase::parse(&bytes).unwrap(), expected, "{prefix}");
        assert_eq!(bytes, expected.encode().unwrap(), "{prefix}");
    }
}
