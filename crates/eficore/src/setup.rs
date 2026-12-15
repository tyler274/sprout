use crate::{allocator, logger};
use core::fmt::Write;

/// Initializes the UEFI environment.
///
/// Returns a static error message on failure so pre-allocator failures never touch the heap.
pub fn init() -> core::result::Result<(), &'static str> {
    // Initialize the ElyMalloc UEFI global allocator before anything can allocate.
    if let Err(error) = allocator::init() {
        uefi::system::with_stdout(|stdout| {
            let _ = stdout.write_str("[ERROR] ");
            let _ = stdout.write_str(error);
            let _ = stdout.write_str("\r\n");
        });
        return Err(error);
    }

    // Initialize the logger for Sprout.
    // NOTE: This cannot use a result type as errors need to be printed
    // using the logger, which is not initialized until this returns.
    logger::init();

    // Initialize further UEFI internals.
    uefi::helpers::init().map_err(|_| "unable to initialize uefi environment")?;
    Ok(())
}
