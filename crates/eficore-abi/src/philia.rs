//! Minimal audited `unsafe` UEFI memory and configuration-table primitives for PhiLia093.

use core::ffi::c_void;
use core::ptr::{self, NonNull};
use uefi::boot::{AllocateType, MemoryType, PAGE_SIZE};
use uefi_raw::Guid;

/// Copies `dst.len()` bytes from a non-zero firmware/configuration table address into `dst`.
pub fn copy_phys_bytes(addr: usize, dst: &mut [u8]) {
    assert!(addr != 0);
    // SAFETY: Caller supplies a validated firmware/table address readable for `dst.len()` bytes.
    unsafe { ptr::copy_nonoverlapping(addr as *const u8, dst.as_mut_ptr(), dst.len()) };
}

/// Owned `ACPI_RECLAIM` configuration-table entry that restores the prior entry on `Drop`.
pub struct HandoffPage {
    guid: &'static Guid,
    pages: NonNull<u8>,
    original: *const c_void,
    installed: bool,
}

impl HandoffPage {
    /// Allocates a zero-filled `ACPI_RECLAIM` page, copies `bytes` at offset `0`, and installs
    /// it under `guid`.
    pub fn install(guid: &'static Guid, bytes: &[u8]) -> uefi::Result<Self> {
        assert!(bytes.len() <= PAGE_SIZE);
        let original = uefi::system::with_config_table(|tables| {
            tables
                .iter()
                .find(|e| e.guid == *guid)
                .map(|e| e.address)
                .unwrap_or(ptr::null())
        });
        let pages =
            uefi::boot::allocate_pages(AllocateType::AnyPages, MemoryType::ACPI_RECLAIM, 1)?;
        // SAFETY: `pages` is a freshly allocated writable page of `PAGE_SIZE` bytes.
        unsafe {
            ptr::write_bytes(pages.as_ptr(), 0, PAGE_SIZE);
            ptr::copy_nonoverlapping(bytes.as_ptr(), pages.as_ptr(), bytes.len());
        }
        let mut guard = Self {
            guid,
            pages,
            original,
            installed: false,
        };
        // SAFETY: `pages` stays allocated until `Drop` restores `original` and frees it.
        unsafe { uefi::boot::install_configuration_table(guid, guard.pages.as_ptr().cast()) }?;
        guard.installed = true;
        Ok(guard)
    }

    /// Physical/identity-mapped address of the installed table page.
    #[must_use]
    pub fn addr(&self) -> usize {
        self.pages.as_ptr() as usize
    }
}

impl Drop for HandoffPage {
    fn drop(&mut self) {
        if self.installed {
            // SAFETY: Restores the saved prior entry (or removes it if null) before freeing `pages`.
            let _ = unsafe { uefi::boot::install_configuration_table(self.guid, self.original) };
        }
        // SAFETY: `pages` was allocated as 1 page and is no longer referenced by the config table.
        let _ = unsafe { uefi::boot::free_pages(self.pages, 1) };
    }
}
