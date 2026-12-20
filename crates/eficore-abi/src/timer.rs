//! Architecture-specific hardware counter register reads.

/// Reads the `x86_64` timestamp counter (`rdtsc`).
#[cfg(target_arch = "x86_64")]
pub fn rdtsc() -> u64 {
    // SAFETY: Reads the platform timestamp counter, which is safe in any context.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// Reads the `aarch64` virtual counter (`cntvct_el0`).
#[cfg(target_arch = "aarch64")]
pub fn cntvct_el0() -> u64 {
    let counter: u64;
    // SAFETY: Reading `cntvct_el0` is a read-only EL0 system-register read with no memory
    // side effects; `options` omits `nomem`/`nostack` conservatively.
    unsafe {
        core::arch::asm!("mrs x0, cntvct_el0", out("x0") counter);
    }
    counter
}

/// Reads the `aarch64` counter frequency register (`cntfrq_el0`).
#[cfg(target_arch = "aarch64")]
pub fn cntfrq_el0() -> u64 {
    let frequency: u64;
    // SAFETY: Reading `cntfrq_el0` is a read-only EL0 system-register read with no memory
    // side effects.
    unsafe {
        core::arch::asm!("mrs x0, cntfrq_el0", out("x0") frequency);
    }
    frequency
}
