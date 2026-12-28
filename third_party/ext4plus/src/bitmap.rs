use crate::block_index::FsBlockIndex;
use crate::checksum::Checksum;
use crate::transaction::Transaction;
use crate::{Ext4, Ext4Error};

use crate::util::usize_from_u32;
use alloc::vec;
use core::ops::RangeBounds;

fn calc_index(byte_index: u32, bit_index: u32) -> u32 {
    byte_index
        .checked_mul(8)
        .unwrap()
        .checked_add(bit_index)
        .unwrap()
}

pub(crate) struct BitmapHandle {
    block: FsBlockIndex,
    is_inode_bitmap: bool,
}

#[expect(unused)]
impl BitmapHandle {
    pub(crate) fn new(block: FsBlockIndex, is_inode_bitmap: bool) -> Self {
        Self {
            block,
            is_inode_bitmap,
        }
    }

    /// Query the bitmap for the value of bit `n`.
    #[maybe_async::maybe_async]
    pub(crate) async fn query(
        &self,
        n: u32,
        ext4: &Ext4,
    ) -> Result<bool, Ext4Error> {
        let mut dst = [0; 1];
        let byte_index = n / 8;
        let bit_index = n % 8;
        ext4.read_from_block(self.block, byte_index, &mut dst)
            .await?;
        // Get the value of the bit at `bit_index` in `dst[0]`.
        Ok((dst[0] & (1 << bit_index)) != 0)
    }

    /// Set the value of bit `n` in the bitmap to `value`.
    #[maybe_async::maybe_async]
    pub(crate) async fn set(
        &self,
        n: u32,
        value: bool,
        ext4: &Ext4,
    ) -> Result<(), Ext4Error> {
        let mut dst = [0; 1];
        let byte_index = n / 8;
        let bit_index = n % 8;
        ext4.read_from_block(self.block, byte_index, &mut dst)
            .await?;
        if value {
            dst[0] |= 1 << bit_index;
        } else {
            dst[0] &= !(1 << bit_index);
        }
        ext4.write_to_block(self.block, byte_index, &dst).await?;
        Ok(())
    }

    /// Set the value of bit `n` in the bitmap to `value` in a transaction.
    #[maybe_async::maybe_async]
    pub(crate) async fn set_in_transaction(
        &self,
        n: u32,
        value: bool,
        tx: &mut Transaction,
    ) -> Result<(), Ext4Error> {
        let mut dst = [0; 1];
        let byte_index = n / 8;
        let bit_index = n % 8;
        tx.read_from_block(self.block, byte_index, &mut dst).await?;
        if value {
            dst[0] |= 1 << bit_index;
        } else {
            dst[0] &= !(1 << bit_index);
        }
        tx.write_to_block(self.block, byte_index, &dst).await?;
        Ok(())
    }

    /// Find the first bit in the bitmap with value `value`, and return its index.
    /// Returns `Ok(None)` if no such bit is found.
    #[maybe_async::maybe_async]
    pub(crate) async fn find_first(
        &self,
        value: bool,
        range: impl RangeBounds<u32>,
        ext4: &Ext4,
    ) -> Result<Option<u32>, Ext4Error> {
        let mut dst = [0; 1];
        for byte_index in 0..ext4.0.superblock.block_size().to_u32() {
            ext4.read_from_block(self.block, byte_index, &mut dst)
                .await?;
            if value {
                // Look for a bit with value 1.
                if dst[0] != 0 {
                    for bit_index in 0..8 {
                        if (dst[0] & (1 << bit_index)) != 0 {
                            let index = calc_index(byte_index, bit_index);
                            if !range.contains(&(index)) {
                                continue;
                            }
                            return Ok(Some(index));
                        }
                    }
                }
            } else {
                // Look for a bit with value 0.
                if dst[0] != 0xFF {
                    for bit_index in 0..8 {
                        if (dst[0] & (1 << bit_index)) == 0 {
                            let index = calc_index(byte_index, bit_index);
                            if !range.contains(&(index)) {
                                continue;
                            }
                            return Ok(Some(index));
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    /// Find the first `n` bits in the bitmap with value `value`, and return the initial index.
    /// Returns `Ok(None)` if no such sequence of bits is found.
    #[maybe_async::maybe_async]
    pub(crate) async fn find_first_n(
        &self,
        n: u32,
        value: bool,
        range: impl RangeBounds<u32>,
        ext4: &Ext4,
    ) -> Result<Option<u32>, Ext4Error> {
        let mut dst = [0; 1];
        let mut count: u32 = 0;
        for byte_index in 0..ext4.0.superblock.block_size().to_u32() {
            ext4.read_from_block(self.block, byte_index, &mut dst)
                .await?;
            for bit_index in 0..8 {
                if ((dst[0] & (1 << bit_index)) != 0) == value {
                    let index = calc_index(byte_index, bit_index);

                    if !range.contains(&(index)) {
                        count = 0;
                        continue;
                    }
                    count = count.checked_add(1).unwrap();
                    if count == n {
                        return Ok(Some(
                            index
                                .checked_add(1)
                                .unwrap()
                                .checked_sub(n)
                                .unwrap(),
                        ));
                    }
                } else {
                    count = 0;
                }
            }
        }
        Ok(None)
    }

    #[maybe_async::maybe_async]
    pub(crate) async fn calc_checksum(
        &self,
        ext4: &Ext4,
        block_group_index: u32,
    ) -> Result<u32, Ext4Error> {
        let mut dst = vec![0; ext4.0.superblock.block_size().to_usize()];
        ext4.read_from_block(self.block, 0, &mut dst).await?;
        self.calc_checksum_from_block(ext4, block_group_index, &dst)
    }

    #[maybe_async::maybe_async]
    pub(crate) async fn calc_checksum_in_transaction(
        &self,
        ext4: &Ext4,
        block_group_index: u32,
        tx: &Transaction,
    ) -> Result<u32, Ext4Error> {
        let mut dst = vec![0; ext4.0.superblock.block_size().to_usize()];
        tx.read_from_block(self.block, 0, &mut dst).await?;
        self.calc_checksum_from_block(ext4, block_group_index, &dst)
    }

    /// Check only initialized bitmaps. With lazy initialization the bytes on
    /// disk have no meaning until the corresponding descriptor flag is cleared.
    #[cfg(feature = "sync")]
    fn consistent(&self, fs: &Ext4, group: u32, slots: u32) -> Result<bool, Ext4Error> {
        use crate::block_group::TruncatedChecksum;
        let desc = fs.get_block_group_descriptor(group);
        let (free, expected) = if self.is_inode_bitmap {
            (desc.free_inodes_count(), desc.inode_bitmap_checksum())
        } else {
            (desc.free_blocks_count(), desc.block_bitmap_checksum())
        };
        if free > slots || (self.is_inode_bitmap && desc.unused_inodes_count() > slots) {
            return Ok(false);
        }
        let checksums = fs.has_metadata_checksums();
        if checksums && !desc.bitmap_initialized(self.is_inode_bitmap) {
            return Ok(group != 0 && (!self.is_inode_bitmap || free == slots));
        }
        let mut data = vec![0; fs.0.superblock.block_size().to_usize()];
        fs.read_from_block(self.block, 0, &mut data)?;
        if checksums {
            let actual = self.calc_checksum_from_block(fs, group, &data)?;
            let matches = match expected {
                TruncatedChecksum::Truncated(value) => actual & 0xffff == u32::from(value),
                TruncatedChecksum::Full(value) => actual == value,
            };
            if !matches {
                return Ok(false);
            }
        }
        // Do not count padding in the final (possibly partial) group.
        let bytes = usize_from_u32(slots / 8);
        let mut used: u32 = data[..bytes].iter().map(|b| b.count_ones()).sum();
        if slots % 8 != 0 {
            used += (data[bytes] & ((1 << (slots % 8)) - 1)).count_ones();
        }
        Ok(slots - used == free)
    }

    fn calc_checksum_from_block(
        &self,
        ext4: &Ext4,
        _block_group_index: u32,
        block: &[u8],
    ) -> Result<u32, Ext4Error> {
        let mut checksum =
            Checksum::with_seed(ext4.0.superblock.checksum_seed());

        let bytes_to_hash = if self.is_inode_bitmap {
            usize_from_u32(ext4.0.superblock.inodes_per_block_group().get().div_ceil(8))
        } else {
            usize_from_u32(ext4.0.superblock.blocks_per_group().get().div_ceil(8))
        };

        checksum.update(&block[..bytes_to_hash]);
        Ok(checksum.finalize())
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "std")]
    #[maybe_async::test(
        feature = "sync",
        async(not(feature = "sync"), tokio::test)
    )]
    async fn test_bitmap_handle() {
        let fs = crate::test_util::load_test_disk1().await;

        let bitmap = fs.get_block_bitmap_handle(0);
        let first = bitmap.find_first(false, .., &fs).await.unwrap();
        // Ensure false
        let query = bitmap.query(first.unwrap(), &fs).await.unwrap();
        assert!(!query);
        let first = bitmap.find_first(true, .., &fs).await.unwrap();
        // Ensure true
        let query = bitmap.query(first.unwrap(), &fs).await;
        assert!(query.unwrap());
    }
}

#[cfg(feature = "sync")]
impl Ext4 {
    pub(crate) fn allocation_consistent(&self) -> Result<bool, Ext4Error> {
        let sb = &self.0.superblock;
        let inodes = sb.inodes_per_block_group().get();
        if u64::from(inodes) * u64::from(sb.num_block_groups()) != u64::from(sb.inodes_count()) {
            return Ok(false);
        }
        let mut free_blocks = 0u64;
        let mut free_inodes = 0u64;
        for group in 0..sb.num_block_groups() {
            let blocks = self.blocks_in_group(group);
            if !self.get_block_bitmap_handle(group).consistent(self, group, blocks)?
                || !self.get_inode_bitmap_handle(group).consistent(self, group, inodes)?
            {
                return Ok(false);
            }
            let desc = self.get_block_group_descriptor(group);
            free_blocks += u64::from(desc.free_blocks_count());
            free_inodes += u64::from(desc.free_inodes_count());
        }
        Ok(free_blocks == sb.free_blocks_count() && free_inodes == u64::from(sb.free_inodes_count()))
    }
}

impl Ext4 {
    /// A lazy group's on-disk bytes may contain arbitrary old data. Recreate
    /// the allocation map from geometry, including metadata of other FLEX_BG
    /// groups located here, before allowing the first allocation.
    fn initial_bitmap(&self, group: u32, inode: bool) -> Result<alloc::vec::Vec<u8>, Ext4Error> {
        use crate::error::CorruptKind;
        let sb = &self.0.superblock;
        let desc = self.get_block_group_descriptor(group);
        let mut data = vec![0u8; sb.block_size().to_usize()];
        let (slots, free) = if inode {
            (sb.inodes_per_block_group().get(), desc.free_inodes_count())
        } else {
            let slots = self.blocks_in_group(group);
            let start = u64::from(sb.first_data_block())
                + u64::from(group) * u64::from(sb.blocks_per_group().get());
            let end = start + u64::from(slots);
            let mut reserve = |first: u64, len: u64| {
                for block in first.max(start)..first.saturating_add(len).min(end) {
                    let bit = (block - start) as usize;
                    data[bit / 8] |= 1 << (bit % 8);
                }
            };
            reserve(start, sb.group_header_blocks(group));
            let table = (u64::from(sb.inodes_per_block_group().get()) * u64::from(sb.inode_size()))
                .div_ceil(sb.block_size().to_u64());
            for bg in &self.0.block_group_descriptors {
                reserve(bg.block_bitmap_block(), 1);
                reserve(bg.inode_bitmap_block(), 1);
                reserve(bg.inode_table_first_block(), table);
            }
            (slots, desc.free_blocks_count())
        };
        for bit in usize_from_u32(slots)..data.len() * 8 {
            data[bit / 8] |= 1 << (bit % 8);
        }
        if group == 0 || data.iter().map(|b| b.count_zeros()).sum::<u32>() != free {
            return Err(CorruptKind::BlockGroupDescriptor(group).into());
        }
        Ok(data)
    }

    #[maybe_async::maybe_async]
    pub(crate) async fn initialize_bitmap(&self, group: u32, inode: bool) -> Result<(), Ext4Error> {
        let desc = self.get_block_group_descriptor(group);
        if !self.has_metadata_checksums() || desc.bitmap_initialized(inode) {
            return Ok(());
        }
        let data = self.initial_bitmap(group, inode)?;
        let handle = if inode {
            self.get_inode_bitmap_handle(group)
        } else {
            self.get_block_bitmap_handle(group)
        };
        let checksum = handle.calc_checksum_from_block(self, group, &data)?;
        let mut tx = self.begin_transaction()?;
        tx.write_to_block(handle.block, 0, &data).await?;
        let previous = if inode {
            let old = desc.inode_bitmap_checksum();
            desc.set_inode_bitmap_checksum(checksum);
            old
        } else {
            let old = desc.block_bitmap_checksum();
            desc.set_block_bitmap_checksum(checksum);
            old
        };
        desc.set_bitmap_initialized(inode, true);
        let result = match desc.write_in_transaction(self, &mut tx).await {
            Ok(()) => tx.commit().await,
            Err(err) => Err(err),
        };
        if result.is_err() {
            desc.set_bitmap_initialized(inode, false);
            if inode {
                Self::restore_inode_bitmap_checksum(desc, previous);
            } else {
                Self::restore_block_bitmap_checksum(desc, previous);
            }
        }
        result
    }
}
