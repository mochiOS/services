//! Preflight the immutable tree before allocating its private backing.
use mochios_filesystem_protocol::readonly_tree as wire;

pub(super) struct Layout {
    pub count: u64,
    pub len: usize,
}

impl Default for Layout {
    fn default() -> Self {
        Self { count: 0, len: wire::REQUEST_LEN }
    }
}

impl Layout {
    pub fn add(&mut self, name: &str, size: u64) -> Result<(), ()> {
        if !wire::valid_name(name) || size > 128 * 1024 * 1024 || self.count >= wire::MAX_FILES as u64 {
            return Err(());
        }
        let len = self.len + wire::ENTRY_LEN + name.len() + size as usize;
        if len > wire::MAX_BYTES {
            return Err(());
        }
        self.len = len;
        self.count += 1;
        Ok(())
    }

    pub fn header(&self) -> [u8; wire::REQUEST_LEN] {
        let mut bytes = [0; wire::REQUEST_LEN];
        bytes[..8].copy_from_slice(&wire::MAGIC);
        bytes[8..].copy_from_slice(&self.count.to_le_bytes());
        bytes
    }
}

pub(super) fn entry(name: &str, size: u64) -> [u8; wire::ENTRY_LEN] {
    let mut bytes = [0; wire::ENTRY_LEN];
    bytes[..4].copy_from_slice(&(name.len() as u32).to_le_bytes());
    bytes[8..].copy_from_slice(&size.to_le_bytes());
    bytes
}

#[test]
fn matches_existing_tree_encoder() {
    let mut layout = Layout::default();
    let mut expected = wire::begin();
    let mut entries = Vec::new();
    for (name, bytes) in [("config", &b""[..]), ("data/item", &b"abc"[..])] {
        layout.add(name, bytes.len() as u64).unwrap();
        entries.extend(entry(name, bytes.len() as u64));
        entries.extend(name.as_bytes());
        entries.extend(bytes);
        wire::append(&mut expected, name, bytes).unwrap();
    }
    assert_eq!(layout.len, expected.len());
    assert_eq!([&layout.header()[..], &entries].concat(), expected);
    assert!(layout.add("../outside", 1).is_err());
    assert!(layout.add("large", u64::MAX).is_err());
}
