//! Safe RAII wrappers for UEFI timer events and bounded event waiting.

use alloc::vec::Vec;
use anyhow::{Context, Result};
use core::time::Duration;
use log::warn;
use uefi::boot::TimerTrigger;
use uefi::{Event, ResultExt};
use uefi_raw::table::boot::{EventType, Tpl};

/// The longest duration a single relative UEFI timer is armed for.
/// Well within the range of 100ns firmware timer ticks, and over a century long.
pub const MAX_TIMER_DURATION: Duration = Duration::from_secs(u32::MAX as u64);

/// Exclusively owned non-callback UEFI timer event (`EventType::TIMER`).
///
/// The event is closed when [`Self::close`] is called or automatically on drop.
pub struct OwnedTimerEvent {
    event: Option<Event>,
}

impl OwnedTimerEvent {
    /// Creates a new unarmed UEFI timer event with no notify callback or event group.
    pub fn new() -> uefi::Result<Self> {
        // SAFETY: Creating a pure `TIMER` event with no notify callback, context pointer,
        // or event group allocates an event owned exclusively by this wrapper. `Drop`
        // (or `close`) releases it via `close_event` before it can outlive Boot Services.
        let event = unsafe {
            uefi::boot::create_event_ex(EventType::TIMER, Tpl::CALLBACK, None, None, None)
        }?;
        Ok(Self { event: Some(event) })
    }

    /// Arms this timer for a relative trigger after `timeout` (clamped to [`MAX_TIMER_DURATION`]).
    pub fn set_relative(&self, timeout: Duration) -> uefi::Result<()> {
        uefi::boot::set_timer(
            self.as_event(),
            TimerTrigger::Relative(timeout.min(MAX_TIMER_DURATION)),
        )
    }

    /// Returns a shared reference to the underlying timer [`Event`].
    pub fn as_event(&self) -> &Event {
        // `event` is only taken in `close` (by value) and `Drop`.
        self.event
            .as_ref()
            .expect("owned timer event already closed")
    }

    /// Waits until one of `events` or this timer is signaled.
    ///
    /// Returns `Ok(Some(index))` when `events[index]` is signaled, or `Ok(None)` when this
    /// timer fires. Caller-supplied events are only borrowed for the duration of the wait
    /// and are never closed.
    pub fn wait_any(&self, events: &[Event]) -> uefi::Result<Option<usize>> {
        let mut all = Vec::with_capacity(events.len() + 1);
        for event in events {
            // SAFETY: `all` is local to this synchronous `wait_for_event` call; `uefi::Event`
            // has no `Drop` impl, and none of these clones are passed to `close_event`.
            all.push(unsafe { event.unsafe_clone() });
        }
        // SAFETY: Same as above; `self` stays borrowed and open throughout the wait.
        all.push(unsafe { self.as_event().unsafe_clone() });

        let index = uefi::boot::wait_for_event(&all).discard_errdata()?;
        Ok((index != events.len()).then_some(index))
    }

    /// Closes this timer event explicitly and surfaces any firmware close error.
    pub fn close(mut self) -> uefi::Result<()> {
        match self.event.take() {
            Some(event) => uefi::boot::close_event(event),
            None => Ok(()),
        }
    }
}

impl Drop for OwnedTimerEvent {
    fn drop(&mut self) {
        if let Some(event) = self.event.take()
            && let Err(error) = uefi::boot::close_event(event)
        {
            warn!("unable to close timer event: {}", error);
        }
    }
}

/// Waits until one of `events` is signaled, giving up once `timeout` passes.
///
/// If `timeout` is `None`, waits indefinitely. Returns `Ok(Some(index))` for the signaled
/// event in `events`, or `Ok(None)` if `timeout` elapsed.
pub fn wait_for_events(events: &[Event], timeout: Option<Duration>) -> Result<Option<usize>> {
    let timer = OwnedTimerEvent::new().context("unable to create timer event")?;
    let result = (|| {
        if let Some(timeout) = timeout {
            timer
                .set_relative(timeout)
                .context("unable to set timeout timer")?;
        }
        timer.wait_any(events).context("unable to wait for event")
    })();

    // Close the timer event explicitly without masking an error from waiting.
    let close_result = timer.close().context("unable to close timer event");
    if result.is_err()
        && let Err(ref close_error) = close_result
    {
        warn!("unable to close timer event: {}", close_error);
    } else {
        close_result?;
    }

    result
}
