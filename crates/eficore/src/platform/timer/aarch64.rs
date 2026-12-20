use crate::platform::timer::TickFrequency;

/// Reads the `cntvct_el0` counter and returns the value.
pub fn ticks() -> u64 {
    eficore_abi::timer::cntvct_el0()
}

/// Our frequency is provided by `cntfrq_el0` on the platform.
pub fn frequency() -> TickFrequency {
    TickFrequency::Hardware(eficore_abi::timer::cntfrq_el0())
}
