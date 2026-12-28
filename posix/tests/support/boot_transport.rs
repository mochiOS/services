use std::path::{Path, PathBuf};
use std::process::Command;

/// Generate the same manifest-bound MCX package consumed by the image builder.
pub fn stage(root: &Path, elf: &[u8]) -> PathBuf {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let bundle = root.join("mdp-initfs/extensions/virtqueue.cext");
    std::fs::create_dir_all(&bundle).unwrap();
    let manifest = bundle.join("manifest.toml");
    std::fs::copy(
        workspace.join("cexts/modules/virtqueue/manifest.toml"),
        &manifest,
    )
    .unwrap();
    let transport = root.join("transport.elf");
    let entry = bundle.join("entry.mcx");
    std::fs::write(&transport, elf).unwrap();
    let status = Command::new("python3")
        .arg(workspace.join("scripts/mmake/pack-cext-v1.py"))
        .arg("package")
        .arg(manifest)
        .arg(transport)
        .arg(&entry)
        .status()
        .unwrap();
    assert!(status.success());
    entry
}
