//! Minimal pure-safe `no_std` RAII `DropGuard` compatible with Rust 1.100's `core::mem::DropGuard`.
//!
//! Once `rust-toolchain.toml` advances to Rust 1.100+, callers can import `core::mem::DropGuard`
//! directly with identical `new` and `dismiss` ergonomics.

use core::ops::{Deref, DerefMut};

/// Wraps a value `T` and runs cleanup closure `F` on drop unless explicitly dismissed.
pub struct DropGuard<T, F: FnOnce(T)> {
    value: Option<T>,
    cleanup: Option<F>,
}

impl<T, F: FnOnce(T)> DropGuard<T, F> {
    /// Creates a new guard that will pass `value` to `cleanup` when dropped.
    pub const fn new(value: T, cleanup: F) -> Self {
        Self {
            value: Some(value),
            cleanup: Some(cleanup),
        }
    }

    /// Cancels the cleanup closure and returns the wrapped value.
    pub fn dismiss(mut self) -> T {
        let value = self.value.take().expect("DropGuard already consumed");
        let _ = self.cleanup.take();
        value
    }
}

impl<T, F: FnOnce(T)> Deref for DropGuard<T, F> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        self.value.as_ref().expect("DropGuard already consumed")
    }
}

impl<T, F: FnOnce(T)> DerefMut for DropGuard<T, F> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.value.as_mut().expect("DropGuard already consumed")
    }
}

impl<T, F: FnOnce(T)> Drop for DropGuard<T, F> {
    fn drop(&mut self) {
        if let (Some(value), Some(cleanup)) = (self.value.take(), self.cleanup.take()) {
            cleanup(value);
        }
    }
}
