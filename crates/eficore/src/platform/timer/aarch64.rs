use crate::platform::timer::TickFrequency;
use core::arch::asm;

/// Reads the cntvct_el0 counter and returns the value.
pub fn ticks() -> u64 {
    let counter: u64;
    // SAFETY: Reading `cntvct_el0` is a read-only EL0 system-register read with no memory
    // side effects; `options` omits `nomem`/`nostack` conservatively.
    unsafe {
        asm!("mrs x0, cntvct_el0", out("x0") counter);
    }
    counter
}

/// Our frequency is provided by cntfrq_el0 on the platform.
pub fn frequency() -> TickFrequency {
    let frequency: u64;
    // SAFETY: Reading `cntfrq_el0` is a read-only EL0 system-register read with no memory
    // side effects.
    unsafe {
        asm!(
            "mrs x0, cntfrq_el0",
            out("x0") frequency
        );
    }
    TickFrequency::Hardware(frequency)
}
