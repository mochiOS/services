//! Use a real ext4 image so the read-only downgrade and object lifetimes
//! follow the same path as filesystem.service before it publishes READY.
use filesystem_service::ext4::mount_data;
use filesystem_service::storage::{SECTOR_BYTES, SectorDevice};
use std::{fs, io, process::Command, sync::Arc};

struct Volume {
    image: Arc<Vec<u8>>,
    fail_sync: bool,
}

impl SectorDevice for Volume {
    type Error = io::Error;

    fn read_sectors(&mut self, lba: u64, bytes: &mut [u8]) -> io::Result<()> {
        let start = lba as usize * SECTOR_BYTES;
        bytes.copy_from_slice(&self.image[start..start + bytes.len()]);
        Ok(())
    }

    fn write_sectors(&mut self, _: u64, _: &[u8]) -> io::Result<()> {
        panic!("mount must not change the disk")
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.fail_sync {
            return Err(io::Error::other("injected initial flush failure"));
        }
        Ok(())
    }
}

#[test]
fn data_mount_rejects_failed_sync_but_retains_protected_access_for_offline_repair() {
    let path = std::env::temp_dir().join(format!("mochi-data-{}.img", std::process::id()));
    let file = fs::File::create_new(&path).unwrap();
    file.set_len(8 * 1024 * 1024).unwrap();
    drop(file);
    let status = Command::new("mke2fs")
        .args(["-q", "-t", "ext4", "-F"])
        .arg(&path)
        .status()
        .unwrap();
    let image = Arc::new(fs::read(&path).unwrap());
    assert!(status.success());
    for (state, expected) in [
        ("0", ext4plus::ReadOnlyReason::Unclean),
        ("2", ext4plus::ReadOnlyReason::Errors),
        ("4", ext4plus::ReadOnlyReason::Recovery),
    ] {
        let status = Command::new("debugfs")
            .args(["-w", "-R", &format!("set_super_value state {state}")])
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());
        let damaged = Arc::new(fs::read(&path).unwrap());
        let sectors = damaged.len() / SECTOR_BYTES;
        let device = Volume { image: damaged.clone(), fail_sync: false };
        let protected = mount_data(device, sectors as u64).unwrap();
        assert!(protected.is_read_only());
        assert_eq!(protected.read_only_reason(), Some(expected));
        drop(protected);
        assert_eq!(Arc::strong_count(&damaged), 1);
    }
    fs::remove_file(&path).unwrap();
    let sectors = (image.len() / SECTOR_BYTES) as u64;
    let device = |fail_sync| Volume {
        image: image.clone(),
        fail_sync,
    };

    let reason = mount_data(device(true), sectors).err().unwrap();
    assert!(reason.contains("SyncUnavailable"), "{reason}");
    assert_eq!(Arc::strong_count(&image), 1);
    assert!(mount_data(device(false), 1).is_err());
    assert_eq!(Arc::strong_count(&image), 1);

    let mounted = mount_data(device(false), sectors).unwrap();
    assert!(!mounted.is_read_only());
    assert_eq!(Arc::strong_count(&image), 2);
    drop(mounted);
    assert_eq!(Arc::strong_count(&image), 1);
}
