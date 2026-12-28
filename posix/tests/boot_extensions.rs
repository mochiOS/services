//! Native range validation and the real distribution-side TOML selector.
use mnu_abi::{boot_extensions as index, boot_module};
use std::path::{Path, PathBuf};
use std::process::Command;

fn table(payloads: &[(&[u8], bool)]) -> Vec<u8> {
    let mut bytes = vec![0; index::HEADER_LEN + index::ENTRY_LEN * payloads.len()];
    bytes[..8].copy_from_slice(&index::MAGIC);
    bytes[8..12].copy_from_slice(&index::VERSION.to_le_bytes());
    bytes[12..16].copy_from_slice(&(index::ENTRY_LEN as u32).to_le_bytes());
    bytes[16..24].copy_from_slice(&(payloads.len() as u64).to_le_bytes());
    for (number, (payload, required)) in payloads.iter().enumerate() {
        let at = index::HEADER_LEN + index::ENTRY_LEN * number;
        let offset = bytes.len() as u64;
        bytes[at..at + 8].copy_from_slice(&offset.to_le_bytes());
        bytes[at + 8..at + 16].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        bytes[at + 16..at + 20].copy_from_slice(&index::ABI.to_le_bytes());
        bytes[at + 20..at + 24].copy_from_slice(&u32::from(*required).to_le_bytes());
        bytes.extend_from_slice(payload);
    }
    bytes
}

#[test]
fn index_ranges_are_complete_disjoint_bounded_and_validated_before_iteration() {
    assert_eq!(index::decode(&[]).unwrap().len(), 0);
    let valid = table(&[(b"one", true), (b"two", false)]);
    let decoded = index::decode(&valid).unwrap();
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded.get(0).unwrap().bytes, b"one");
    assert!(decoded.get(0).unwrap().required);
    assert!(!decoded.get(1).unwrap().required);
    assert_eq!(decoded.get(2), None);
    for end in 1..valid.len() {
        assert!(index::decode(&valid[..end]).is_err(), "truncation {end}");
    }
    for (at, value) in [
        (24, 0),
        (24, u64::MAX),
        (32, 0),
        (32, u64::MAX),
        (48, 72),
        (56, 99),
    ] {
        let mut invalid = valid.clone();
        invalid[at..at + 8].copy_from_slice(&value.to_le_bytes());
        assert!(index::decode(&invalid).is_err(), "invalid range at {at}");
    }
    for (at, value) in [(8, 1u32), (12, 23), (40, 0), (40, 2), (44, 2)] {
        let mut invalid = valid.clone();
        invalid[at..at + 4].copy_from_slice(&value.to_le_bytes());
        assert!(index::decode(&invalid).is_err());
    }
    let mut invalid = valid.clone();
    invalid[16..24].copy_from_slice(&(index::MAX_ENTRIES as u64 + 1).to_le_bytes());
    assert_eq!(
        index::decode(&invalid).err(),
        Some(index::Error::LimitExceeded)
    );
    let mut trailing = valid.clone();
    trailing.push(0);
    assert_eq!(
        index::decode(&trailing).err(),
        Some(index::Error::InvalidRange)
    );
}

fn module(extensions: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; boot_module::HEADER_LEN];
    bytes[..8].copy_from_slice(&boot_module::MAGIC);
    bytes[8..12].copy_from_slice(&boot_module::VERSION.to_le_bytes());
    bytes[12..16].copy_from_slice(&(boot_module::HEADER_LEN as u32).to_le_bytes());
    for (at, value) in [
        (16, 64),
        (24, 64 + 3 + extensions.len() as u64),
        (32, 5),
        (40, 3),
        (48, extensions.len() as u64),
    ] {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    bytes.extend_from_slice(b"cfg");
    bytes.extend_from_slice(extensions);
    bytes.extend_from_slice(b"image");
    bytes
}

#[test]
fn boot_module_separates_config_modules_and_image_and_rejects_legacy_descriptors() {
    let selected = table(&[(b"module", true)]);
    let bytes = module(&selected);
    let decoded = boot_module::decode(&bytes).unwrap();
    assert_eq!(decoded.kernel_configuration, b"cfg");
    assert_eq!(decoded.native_modules, selected);
    assert_eq!(decoded.initial_image, b"image");
    for version in [1u32, 2, 3, 4, 6] {
        let mut bad = bytes.clone();
        bad[8..12].copy_from_slice(&version.to_le_bytes());
        assert_eq!(
            boot_module::decode(&bad),
            Err(boot_module::Error::UnsupportedVersion)
        );
    }
    for length in [0, u64::MAX, boot_module::MAX_NATIVE_MODULE_BYTES + 1] {
        let mut bad = bytes.clone();
        bad[48..56].copy_from_slice(&length.to_le_bytes());
        assert!(boot_module::decode(&bad).is_err());
    }
}

struct Temporary(PathBuf);
impl Temporary {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "mochios-boot-extensions-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn cext() -> Command {
    let mut command = Command::new("bash");
    command.arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../cexts/cext"));
    command
}

fn script(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/mmake")
        .join(name)
}

fn package(name: &str, provides: u64, requires: &[u64]) -> Vec<u8> {
    let mut bytes = vec![0; 32];
    bytes[..4].copy_from_slice(&mnu_abi::cext::PACKAGE_MAGIC);
    bytes[4..6].copy_from_slice(&mnu_abi::cext::ABI.to_le_bytes());
    bytes[6..8].copy_from_slice(&1u16.to_le_bytes());
    bytes[8..10].copy_from_slice(&(name.len() as u16).to_le_bytes());
    bytes[10..12].copy_from_slice(&1u16.to_le_bytes());
    bytes[12..14].copy_from_slice(&(requires.len() as u16).to_le_bytes());
    bytes[16..24].copy_from_slice(&72u64.to_le_bytes());
    bytes.extend_from_slice(name.as_bytes());
    bytes.extend_from_slice(&provides.to_le_bytes());
    for interface in requires {
        bytes.extend_from_slice(&interface.to_le_bytes());
    }
    let mut elf = vec![0; 72];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[64..].copy_from_slice(b"selected");
    bytes.extend_from_slice(&elf);
    bytes
}

#[test]
fn v1_builder_packs_only_the_new_format() {
    let temporary = Temporary::new();
    let stage = temporary.0.join("arbitrary resources");
    std::fs::create_dir(&stage).unwrap();
    let bundle = stage.join("renamed.cext");
    std::fs::create_dir(&bundle).unwrap();
    let (manifest, code, interface) = {
        let manifest = "[cext]\nid='custom.bundle'\nname='opaque # name'\nversion=1\nabi=1\nentry='code with spaces'\n[load]\nstage='boot'\nrequired=true\n[provides]\ninterfaces=['org.example.timer.v1']\n[requires]\ninterfaces=[]\n";

        let code = package("opaque # name", 0xf3e5f58e411a8da5, &[]);

        (manifest, code, "org.example.timer.v1")
    };
    std::fs::write(bundle.join("manifest.toml"), manifest).unwrap();
    std::fs::write(bundle.join("code with spaces"), &code).unwrap();
    let select = || {
        cext().arg("index")
            .arg(&stage)
            .output()
            .unwrap()
    };
    let selected = select();
    assert!(
        selected.status.success(),
        "{}",
        String::from_utf8_lossy(&selected.stderr)
    );
    assert_eq!(
        index::decode(&selected.stdout)
            .unwrap()
            .get(0)
            .unwrap()
            .bytes,
        code
    );
    let image = temporary.0.join("module.img");
    std::fs::File::create(&image)
        .unwrap()
        .set_len(4 * 1024 * 1024)
        .unwrap();
    assert!(
        Command::new("mke2fs")
            .args(["-q", "-t", "ext2", "-F"])
            .arg(&image)
            .output()
            .unwrap()
            .status
            .success()
    );
    let initial = temporary.0.join("first.elf");
    std::fs::write(&initial, &code[code.len() - 72..]).unwrap();
    let pack = || {
        Command::new("perl")
            .arg(script("pack-boot-module.pl"))
            .arg("pack")
            .arg(&image)
            .arg((4 * 1024 * 1024).to_string())
            .arg(&initial)
            .arg("-")
            .arg(&stage)
            .output()
            .unwrap()
    };
    let result = pack();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let complete = std::fs::read(&image).unwrap();
    assert_eq!(
        boot_module::decode(&complete).unwrap().native_modules,
        selected.stdout
    );
    for invalid in [
        manifest.replace("abi=1", "abi=4"),
        manifest.replace(interface, "filesystem.ext4"),
        manifest.replace("required=true", "required=1"),
        manifest.replace("version=1", "version=2"),
        manifest.replace("code with spaces", "../../outside"),
        manifest.replace("interfaces=[]", "interfaces=['missing']"),
    ] {
        std::fs::write(bundle.join("manifest.toml"), invalid).unwrap();
        assert!(!pack().status.success());
        assert_eq!(std::fs::read(&image).unwrap(), complete);
    }
}

#[test]
fn dependencies_are_checked_before_loading_any_image() {
    let first = package("clock", 11, &[]);
    let second = package("timer", 22, &[11]);
    let third = package("other", 11, &[]);
    let cyclic = package("clock", 11, &[22]);
    let validate = |a: &[u8], b: &[u8]| {
        let data = table(&[(a, true), (b, false)]);
        index::decode(&data).unwrap().validate()
    };
    assert_eq!(validate(&first, &second), Ok(()));
    assert_eq!(
        validate(&second, &first),
        Err(index::Error::MissingDependency)
    );
    assert_eq!(
        validate(&cyclic, &second),
        Err(index::Error::MissingDependency)
    );
    assert_eq!(
        validate(&first, &third),
        Err(index::Error::DuplicateProvider)
    );
    for end in 1..second.len() {
        assert_eq!(
            validate(&first, &second[..end]),
            Err(index::Error::InvalidPackage)
        );
    }
    let mut old = first.clone();
    old[..4].copy_from_slice(b"MCEX");
    assert_eq!(validate(&old, &second), Err(index::Error::InvalidPackage));
    old[4..6].copy_from_slice(&4u16.to_le_bytes());
    assert_eq!(validate(&old, &second), Err(index::Error::InvalidPackage));
}

#[test]
fn builder_orders_dependencies_and_rejects_cycles() {
    let stage = Temporary::new();
    let build = || {
        cext().arg("index").arg(&stage.0)
            .output()
            .unwrap()
    };
    let bundle = |name: &str, requires: &str| {
        let path = stage.0.join(format!("{name}.cext"));
        std::fs::create_dir_all(&path).unwrap();
        let manifest = format!(
            r#"
[cext]
name = "{name}"
version = 1
abi = 1
entry = "entry"
[load]
stage = "boot"
required = true
[provides]
interfaces = ["{name}.v1"]
[requires]
interfaces = [{requires}]
"#
        );
        std::fs::write(path.join("manifest.toml"), manifest).unwrap();
        let mut elf = [0; 64];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        std::fs::write(path.join("module.elf"), elf).unwrap();
        let result = cext()
            .args(["package", "manifest.toml", "module.elf", "entry"])
            .current_dir(&path)
            .output()
            .unwrap();
        assert!(result.status.success(), "{:?}", result.stderr);
    };
    bundle("consumer", "'provider.v1'");
    assert!(!build().status.success());
    bundle("provider", "");
    let data = build();
    assert!(data.status.success(), "{:?}", data.stderr);
    let parsed = index::decode(&data.stdout).unwrap();
    parsed.validate().unwrap();
    assert_eq!(parsed.package(0).unwrap().name, "provider");
    assert_eq!(parsed.package(1).unwrap().name, "consumer");
    bundle("provider", "'consumer.v1'");
    assert!(!build().status.success());
}
