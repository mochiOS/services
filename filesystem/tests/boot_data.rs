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
fn data_mount_rejects_a_read_only_fallback_and_releases_the_device() {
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
    fs::remove_file(&path).unwrap();
    assert!(status.success());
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
