//! Minimal `no_std` RAII `DropGuard` compatible with Rust 1.100's `core::mem::DropGuard`.
//!
//! Once `rust-toolchain.toml` advances to Rust 1.100+, callers can import `core::mem::DropGuard`
//! directly with identical `new` and `dismiss` ergonomics.

use core::mem::ManuallyDrop;
use core::ops::{Deref, DerefMut};

/// Wraps a value `T` and runs cleanup closure `F` on drop unless explicitly dismissed.
pub struct DropGuard<T, F: FnOnce(T)> {
    value: ManuallyDrop<T>,
    cleanup: ManuallyDrop<F>,
}

impl<T, F: FnOnce(T)> DropGuard<T, F> {
    /// Creates a new guard that will pass `value` to `cleanup` when dropped.
    pub const fn new(value: T, cleanup: F) -> Self {
        Self {
            value: ManuallyDrop::new(value),
            cleanup: ManuallyDrop::new(cleanup),
        }
    }

    /// Cancels the cleanup closure and returns the wrapped value.
    pub fn dismiss(mut self) -> T {
        // SAFETY: `self` is immediately forgotten below, so `Drop::drop` will never run.
        let value = unsafe { ManuallyDrop::take(&mut self.value) };
        // SAFETY: `cleanup` is taken once to drop it cleanly without invoking it.
        unsafe { ManuallyDrop::drop(&mut self.cleanup) };
        core::mem::forget(self);
        value
    }
}

impl<T, F: FnOnce(T)> Deref for DropGuard<T, F> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl<T, F: FnOnce(T)> DerefMut for DropGuard<T, F> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.value
    }
}

impl<T, F: FnOnce(T)> Drop for DropGuard<T, F> {
    fn drop(&mut self) {
        // SAFETY: `Drop::drop` runs at most once and neither field is accessed afterwards.
        let value = unsafe { ManuallyDrop::take(&mut self.value) };
        // SAFETY: `cleanup` has not been taken or dropped yet.
        let cleanup = unsafe { ManuallyDrop::take(&mut self.cleanup) };
        cleanup(value);
    }
}
