//! Resolve presentation artwork from immutable system applications only.
//! Never open a caller-supplied pathname or use artwork for authorization.
use std::{
    fs,
    path::{Path, PathBuf},
};
use viewkit::prelude::*;

pub(super) struct Requester {
    pub name: String,
    pub image: ImageData,
}

fn candidate(path: &Path, chain: &[u8]) -> Option<(usize, String, PathBuf)> {
    use mochi_user_platform::package::parse_manifest;
    let manifest = parse_manifest(&fs::read_to_string(path.join("manifest.toml")).ok()?)?;
    let app = manifest.application?;
    let entry = manifest.binaries.iter().find(|b| {
        b.kind.as_deref() == Some("application")
            && Path::new(&b.path).file_name().and_then(|v| v.to_str()) == Some(app.entry.as_str())
    })?;
    let file = manifest.files.iter().find(|f| f.path == entry.path)?;
    let hex = file.digest.strip_prefix("sha256:")?;
    let position = chain.chunks_exact(32).position(|digest| {
        hex.len() == 64
            && hex
                .as_bytes()
                .chunks_exact(2)
                .zip(digest)
                .all(|(pair, byte)| {
                    std::str::from_utf8(pair)
                        .ok()
                        .and_then(|s| u8::from_str_radix(s, 16).ok())
                        == Some(*byte)
                })
    })?;
    let directory = Path::new(&entry.path).parent()?;
    if directory.parent() != Some(Path::new("/system/applications"))
        || Path::new(&app.icon).file_name()?.to_str()? != app.icon
    {
        return None;
    }
    let icon = directory.join(app.icon);
    if !manifest.files.iter().any(|f| Path::new(&f.path) == icon) {
        return None;
    }
    Some((position, manifest.package_name, icon))
}

pub(super) fn resolve(chain: &[u8]) -> Option<Requester> {
    if chain.is_empty() {
        return None;
    }
    let (_, name, icon) = fs::read_dir("/system/packages")
        .ok()?
        .flatten()
        .filter_map(|dir| candidate(&dir.path(), chain))
        .min_by_key(|v| v.0)?;
    let image = ImageData::thumbnail_from_path(&icon, 128, 128).ok()?;
    Some(Requester { name, image })
}
