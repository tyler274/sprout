//! Pure-safe FDT header validation wrapping [`eficore_abi::devicetree::InstalledDeviceTree`].

use anyhow::{Result, bail};
use eficore_abi::devicetree::InstalledDeviceTree;

/// The magic number at the start of a flattened devicetree.
const FDT_MAGIC: u32 = 0xd00d_feed;

/// The size of the fixed header of a flattened devicetree.
const FDT_HEADER_SIZE: usize = 7 * 4;

/// The largest devicetree that is accepted. The Linux stub copies it into a smaller buffer.
const MAX_DTB_SIZE: usize = 32 * 1024 * 1024;

/// A devicetree that is installed for the image that is about to start.
///
/// When dropped (after the image returned or failed to start), the firmware's previous
/// devicetree table is restored and the backing pages are freed.
pub struct DeviceTree {
    _installed: InstalledDeviceTree,
}

impl DeviceTree {
    /// Checks that `dtb` looks like a flattened devicetree that can be installed.
    fn validate(dtb: &[u8]) -> Result<()> {
        if dtb.len() < FDT_HEADER_SIZE || dtb.len() > MAX_DTB_SIZE {
            bail!("the devicetree is {} bytes, which is not valid", dtb.len());
        }
        let magic = u32::from_be_bytes([dtb[0], dtb[1], dtb[2], dtb[3]]);
        let total = u32::from_be_bytes([dtb[4], dtb[5], dtb[6], dtb[7]]) as usize;
        if magic != FDT_MAGIC {
            bail!("the file is not a flattened devicetree");
        }
        if total < FDT_HEADER_SIZE || total > dtb.len() {
            bail!("the devicetree has an invalid size");
        }
        Ok(())
    }

    /// Validates and installs `dtb` as the devicetree of the machine until dropped.
    pub fn install(dtb: &[u8]) -> Result<Self> {
        Self::validate(dtb)?;
        Ok(Self {
            _installed: InstalledDeviceTree::install(dtb)?,
        })
    }
}
