//! Bounded GPT discovery owned by the user-space filesystem service.

use crate::storage::{SECTOR_BYTES, SectorDevice};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionRange {
    pub first_lba: u64,
    pub sector_count: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DiscoveryError<E> {
    Device(E),
    InvalidTable,
    AmbiguousType,
}

/// Finds one partition of the caller-selected type. Names and filesystem
/// policy are intentionally outside this parser. Empty slots are not EOF.
pub fn find_by_type<D: SectorDevice>(
    disk: &mut D,
    partition_type: [u8; 16],
) -> Result<Option<PartitionRange>, DiscoveryError<D::Error>> {
    find_by_type_ordinal(disk, partition_type, 1, 0)
}

/// Selects from an exact-size set of partitions, ordered by starting LBA.
/// The caller owns the meaning of the ordinal (for example a boot slot).
/// A partial or overlapping set is not safe to select from.
pub fn find_by_type_ordinal<D: SectorDevice>(
    disk: &mut D,
    partition_type: [u8; 16],
    expected_count: usize,
    ordinal: usize,
) -> Result<Option<PartitionRange>, DiscoveryError<D::Error>> {
    let invalid = || DiscoveryError::InvalidTable;
    if partition_type == [0; 16]
        || expected_count == 0
        || expected_count > 128
        || ordinal >= expected_count
    {
        return Err(invalid());
    }
    let entries = read_table(disk, SECTOR_BYTES, None, false)?;
    let found: Vec<_> = entries
        .partitions
        .into_iter()
        .filter(|(kind, _)| *kind == partition_type)
        .map(|(_, part)| part.range)
        .collect();
    if found.is_empty() {
        return Ok(None);
    }
    if found.len() != expected_count {
        return Err(DiscoveryError::AmbiguousType);
    }
    Ok(Some(found[ordinal]))
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

/// Observed GPT contents. Capacity is the table's declared size, not hardware
/// capacity; consumers must preserve that distinction when inquiry is unavailable.
pub struct Table {
    pub guid: [u8; 16],
    pub sectors: u64,
    pub partitions: Vec<PartitionInfo>,
}
pub struct PartitionInfo {
    pub guid: [u8; 16],
    pub range: PartitionRange,
    pub name: String,
}
/// Reads only bounded GPT metadata. Validates CRCs, all extents and unique IDs.
/// Does not repair a damaged table or open an unmounted filesystem.
pub fn inspect<D: SectorDevice>(disk: &mut D) -> Result<Table, DiscoveryError<D::Error>> {
    inspect_inner(disk, SECTOR_BYTES, None)
}

/// GPT addresses use the device's logical block size. SectorDevice offsets
/// always count 512-byte units, even when logical sectors are larger.
pub fn inspect_geometry<D: SectorDevice>(
    disk: &mut D,
    sector_bytes: u32,
    capacity_bytes: u64,
) -> Result<Table, DiscoveryError<D::Error>> {
    if !(512..=4096).contains(&sector_bytes)
        || !sector_bytes.is_power_of_two()
        || capacity_bytes % u64::from(sector_bytes) != 0
        || capacity_bytes / u64::from(sector_bytes) < 6
    {
        return Err(DiscoveryError::InvalidTable);
    }
    inspect_inner(disk, sector_bytes as usize, Some(capacity_bytes))
}

struct Entries {
    guid: [u8; 16],
    sectors: u64,
    partitions: Vec<([u8; 16], PartitionInfo)>,
}

fn inspect_inner<D: SectorDevice>(
    disk: &mut D,
    logical: usize,
    capacity: Option<u64>,
) -> Result<Table, DiscoveryError<D::Error>> {
    let table = read_table(disk, logical, capacity, true)?;
    Ok(Table {
        guid: table.guid,
        sectors: table.sectors,
        partitions: table.partitions.into_iter().map(|(_, part)| part).collect(),
    })
}

// Boot selection historically accepts tables without identity metadata.
// Only inventory publishes names and IDs; both callers validate every extent.
fn read_table<D: SectorDevice>(
    disk: &mut D,
    logical: usize,
    capacity: Option<u64>,
    inventory: bool,
) -> Result<Entries, DiscoveryError<D::Error>> {
    let stride = (logical / SECTOR_BYTES) as u64;
    let invalid = || DiscoveryError::InvalidTable;
    let mut header = vec![0; logical];
    disk.read_sectors(stride, &mut header)
        .map_err(DiscoveryError::Device)?;
    let size = u32_at(&header, 12) as usize;
    if &header[..8] != b"EFI PART"
        || u32_at(&header, 8) != 0x10000
        || !(92..=logical).contains(&size)
        || u32_at(&header, 20) != 0
        || u64_at(&header, 24) != 1
    {
        return Err(invalid());
    }
    let checksum = u32_at(&header, 16);
    header[16..20].fill(0);
    if crc32(&header[..size]) != checksum {
        return Err(invalid());
    }
    let sectors = u64_at(&header, 32).checked_add(1).ok_or_else(invalid)?;
    let declared = sectors.checked_mul(logical as u64).ok_or_else(invalid)?;
    if capacity.is_some_and(|actual| actual != declared) {
        return Err(invalid());
    }
    let first = u64_at(&header, 40);
    let last = u64_at(&header, 48);
    let start = u64_at(&header, 72);
    let count = u32_at(&header, 80) as usize;
    let entry_size = u32_at(&header, 84) as usize;
    if count == 0
        || count > 128
        || !matches!(entry_size, 128 | 256 | 512)
        || first > last
        || last >= sectors - 1
        || start < 2
    {
        return Err(invalid());
    }
    let length = count * entry_size;
    let rounded = length.div_ceil(logical) * logical;
    // An observed disk must have room for the backup array and header.
    if capacity.is_some()
        && last
            .checked_add((rounded / logical) as u64)
            .is_none_or(|end| end >= sectors - 1)
    {
        return Err(invalid());
    }
    if start
        .checked_add((rounded / logical) as u64)
        .is_none_or(|end| end > first)
    {
        return Err(invalid());
    }
    let guid: [u8; 16] = header[56..72].try_into().unwrap();
    if inventory && guid == [0; 16] {
        return Err(invalid());
    }
    let mut bytes = vec![0; rounded];
    disk.read_sectors(start.checked_mul(stride).ok_or_else(invalid)?, &mut bytes)
        .map_err(DiscoveryError::Device)?;
    if crc32(&bytes[..length]) != u32_at(&header, 88) {
        return Err(invalid());
    }
    let mut partitions = Vec::new();
    let mut identities = std::collections::BTreeSet::new();
    for entry in bytes[..length].chunks_exact(entry_size) {
        if entry[..16] == [0; 16] {
            continue;
        }
        let start = u64_at(entry, 32);
        let end = u64_at(entry, 40);
        let part_guid: [u8; 16] = entry[16..32].try_into().unwrap();
        if start < first
            || end > last
            || start > end
            || (inventory && (part_guid == [0; 16] || !identities.insert(part_guid)))
        {
            return Err(invalid());
        }
        let name = if inventory {
            let units = entry[56..128]
                .chunks_exact(2)
                .map(|v| u16::from_le_bytes([v[0], v[1]]))
                .take_while(|v| *v != 0)
                .collect::<Vec<_>>();
            String::from_utf16_lossy(&units)
        } else {
            String::new()
        };
        partitions.push((
            entry[..16].try_into().unwrap(),
            PartitionInfo {
                guid: part_guid,
                range: PartitionRange {
                    first_lba: start,
                    sector_count: end - start + 1,
                },
                name,
            },
        ));
    }
    partitions.sort_by_key(|(_, part)| part.range.first_lba);
    if partitions.windows(2).any(|pair| {
        pair[0].1.range.first_lba + pair[0].1.range.sector_count > pair[1].1.range.first_lba
    }) {
        return Err(invalid());
    }
    Ok(Entries {
        guid,
        sectors,
        partitions,
    })
}
