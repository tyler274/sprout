//! Safe ACPI `IVRS`/`DMAR` probing and PhiLia093 binary EFI Configuration Table installation.

use alloc::vec;
use anyhow::{Context, Result};
use core::ptr;
use log::{error, info};
use philia093::{
    ACPI_FLAG_DMAR_PRESENT, ACPI_FLAG_IVRS_PRESENT, ACPI_FLAG_RSDP_FOUND, ACPI_MAX_SDT_ENTRIES,
    AcpiRootTable, BootHandoffContract, PHILIA_HANDOFF_BINARY_LEN, PHILIA_HANDOFF_GUID_BYTES,
    PHILIA_HANDOFF_GUID_STR, acpi_checksum_valid, classify_acpi_dma_signature, crc32_ieee,
    parse_acpi_rsdp_v1, parse_acpi_rsdp_v2, parse_acpi_rsdp_v2_length, parse_acpi_sdt_header,
    read_acpi_sdt_entry,
};
use uefi_raw::{Guid, guid};

/// UEFI configuration table GUID for the PhiLia093 binary handoff contract.
pub const PHILIA_HANDOFF_GUID: Guid = Guid::from_bytes(PHILIA_HANDOFF_GUID_BYTES);

/// UEFI configuration table GUID for ACPI 2.0+ RSDP.
const ACPI_20_TABLE_GUID: Guid = guid!("8868e871-e4f1-11d3-bc22-0080c73c8881");

/// UEFI configuration table GUID for ACPI 1.0 RSDP.
const ACPI_TABLE_GUID: Guid = guid!("eb9d2d30-2d88-11d3-9a16-0090273fc14d");

/// Firmware ACPI IOMMU table presence (`IVRS`/`DMAR` presence does not prove active DMA lock).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AcpiDmaProbe {
    pub rsdp_found: bool,
    pub ivrs_present: bool,
    pub dmar_present: bool,
}

impl AcpiDmaProbe {
    #[must_use]
    pub const fn to_acpi_flags(self) -> u32 {
        (if self.ivrs_present {
            ACPI_FLAG_IVRS_PRESENT
        } else {
            0
        }) | (if self.dmar_present {
            ACPI_FLAG_DMAR_PRESENT
        } else {
            0
        }) | (if self.rsdp_found {
            ACPI_FLAG_RSDP_FOUND
        } else {
            0
        })
    }
}

/// Probes ACPI `RSDP` -> `XSDT`/`RSDT` from the EFI Configuration Table for `IVRS` and `DMAR`.
#[must_use]
pub fn probe_acpi_dma_tables() -> AcpiDmaProbe {
    let (rsdp_ptr, is_v2) = uefi::system::with_config_table(|tables| {
        tables
            .iter()
            .find(|e| e.guid == ACPI_20_TABLE_GUID)
            .map(|e| (e.address, true))
            .or_else(|| {
                tables
                    .iter()
                    .find(|e| e.guid == ACPI_TABLE_GUID)
                    .map(|e| (e.address, false))
            })
            .unwrap_or((ptr::null(), false))
    });
    if rsdp_ptr.is_null() {
        return AcpiDmaProbe::default();
    }
    let rsdp_addr = rsdp_ptr as usize;
    let mut rsdp_v1 = [0u8; 20];
    eficore_abi::philia::copy_phys_bytes(rsdp_addr, &mut rsdp_v1);
    let Some((revision, rsdt_phys)) = parse_acpi_rsdp_v1(&rsdp_v1) else {
        return AcpiDmaProbe::default();
    };
    let mut probe = AcpiDmaProbe {
        rsdp_found: true,
        ivrs_present: false,
        dmar_present: false,
    };
    let root = if is_v2 || revision >= 2 {
        let mut hdr = [0u8; 36];
        eficore_abi::philia::copy_phys_bytes(rsdp_addr, &mut hdr);
        let Some(len) = parse_acpi_rsdp_v2_length(&hdr) else {
            return probe;
        };
        let mut full = vec![0u8; len];
        eficore_abi::philia::copy_phys_bytes(rsdp_addr, &mut full);
        parse_acpi_rsdp_v2(&full, rsdt_phys)
    } else {
        (rsdt_phys != 0).then_some(AcpiRootTable {
            table_phys: rsdt_phys as u64,
            is_xsdt: false,
        })
    };
    let Some(root) = root else {
        return probe;
    };
    let Ok(sdt_addr) = usize::try_from(root.table_phys) else {
        return probe;
    };
    let mut sdt_hdr = [0u8; 36];
    eficore_abi::philia::copy_phys_bytes(sdt_addr, &mut sdt_hdr);
    let Some(sdt_len) = parse_acpi_sdt_header(&sdt_hdr, root.is_xsdt) else {
        return probe;
    };
    let mut sdt_bytes = vec![0u8; sdt_len];
    eficore_abi::philia::copy_phys_bytes(sdt_addr, &mut sdt_bytes);
    if !acpi_checksum_valid(&sdt_bytes) {
        return probe;
    }
    let entries = &sdt_bytes[36..];
    for idx in 0..ACPI_MAX_SDT_ENTRIES {
        let Some(addr_u64) = read_acpi_sdt_entry(entries, root.is_xsdt, idx) else {
            if idx * if root.is_xsdt { 8 } else { 4 } >= entries.len() {
                break;
            }
            continue;
        };
        let Ok(addr) = usize::try_from(addr_u64) else {
            continue;
        };
        let mut tbl_hdr = [0u8; 36];
        eficore_abi::philia::copy_phys_bytes(addr, &mut tbl_hdr);
        let flag = classify_acpi_dma_signature(&tbl_hdr);
        probe.ivrs_present |= flag & ACPI_FLAG_IVRS_PRESENT != 0;
        probe.dmar_present |= flag & ACPI_FLAG_DMAR_PRESENT != 0;
    }
    probe
}

/// Reads the raw 64-byte PhiLia093 handoff table from the EFI Configuration Table, if present.
#[must_use]
pub fn read_installed_handoff() -> Option<[u8; PHILIA_HANDOFF_BINARY_LEN]> {
    let ptr = uefi::system::with_config_table(|tables| {
        tables
            .iter()
            .find(|e| e.guid == PHILIA_HANDOFF_GUID)
            .map(|e| e.address)
    })?;
    if ptr.is_null() {
        return None;
    }
    let mut out = [0u8; PHILIA_HANDOFF_BINARY_LEN];
    eficore_abi::philia::copy_phys_bytes(ptr as usize, &mut out);
    Some(out)
}

/// Reads, validates, and logs the installed PhiLia093 handoff table for test payloads.
pub fn log_installed_handoff_report() {
    let Some(bytes) = read_installed_handoff() else {
        info!("PHILIA_TABLE_FOUND=0");
        return;
    };
    info!("PHILIA_TABLE_FOUND=1");
    let crc = crc32_ieee(&bytes[0..60]);
    match BootHandoffContract::from_bytes(&bytes) {
        Ok(c) => info!(
            "PHILIA_TABLE_OK version={}.{}.{} stage={} boot_pool={:?} secure_boot={:?} \
             dma_locked={} drtm_active={} acpi_flags=0x{:08x} vdb_loaded={} vdb_epoch={} \
             crc32=0x{:08x}",
            c.version.major,
            c.version.minor,
            c.version.patch,
            c.stage,
            c.boot_pool,
            c.secure_boot,
            u8::from(c.dma_locked),
            u8::from(c.drtm_active),
            c.acpi_table_flags,
            u8::from(c.driver_blocklist_loaded),
            c.driver_blocklist_epoch,
            crc
        ),
        Err(err) => error!("PHILIA_TABLE_ERR={:?}", err),
    }
}

/// Installed PhiLia093 `ACPI_RECLAIM` EFI Configuration Table entry (restored on `Drop`).
pub struct InstalledPhiliaHandoff {
    page: eficore_abi::philia::HandoffPage,
    crc32: u32,
}

impl InstalledPhiliaHandoff {
    pub fn install(bytes: &[u8; PHILIA_HANDOFF_BINARY_LEN]) -> Result<Self> {
        let page = eficore_abi::philia::HandoffPage::install(&PHILIA_HANDOFF_GUID, bytes)
            .context("unable to install philia093 handoff configuration table")?;
        let crc32 = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]);
        info!(
            "philia093 handoff table installed: guid={} addr=0x{:x} len={} crc32=0x{:08x}",
            PHILIA_HANDOFF_GUID_STR,
            page.addr(),
            bytes.len(),
            crc32
        );
        Ok(Self { page, crc32 })
    }

    #[must_use]
    pub fn addr(&self) -> usize {
        self.page.addr()
    }

    #[must_use]
    pub const fn crc32(&self) -> u32 {
        self.crc32
    }
}
