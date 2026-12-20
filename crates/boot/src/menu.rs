use crate::entries::BootableEntry;
use crate::menu::basic::BasicMenu;
use crate::menu::graphical::GraphicalMenu;
use crate::menu::simple::SimpleMenu;
use anyhow::{Context, Result};
use core::time::Duration;
use edera_sprout_config::{GraphicalMenuConfiguration, MenuStyle};
use eficore::bootloader_interface::BootloaderInterface;
use eficore::events::OwnedTimerEvent;
pub use eficore::events::wait_for_events;
use eficore::platform::timer::PlatformTimer;
use log::warn;
use uefi::proto::console::text::{Input, Key};

/// basic: A menu that prints the entries and selects them by number.
pub mod basic;

/// font: The bitmap font that the graphical menu draws text with.
mod font;

/// graphical: A menu drawn on the graphics output that is used with the keyboard, or the mouse if enabled.
pub mod graphical;

/// logo: The Love Elf mark that the graphical menu draws beside the Sprout name.
mod logo;

/// simple: A full-screen menu that selects entries with the arrow keys.
pub mod simple;

/// How long a hidden menu waits for a key press before the default entry is booted.
const HIDDEN_MENU_KEY_WAIT: Duration = Duration::from_millis(100);

/// A boot menu that can be shown to select an entry to boot.
pub trait BootMenu {
    /// Select an entry from `entries` to boot. If no entry is chosen before `timeout` passes,
    /// the default entry is selected. If `timeout` is zero, the default entry is selected
    /// without showing the menu. If `timeout` is [None], the menu waits for the user.
    fn select<'a>(
        &self,
        timeout: Option<Duration>,
        entries: &'a [BootableEntry],
    ) -> Result<&'a BootableEntry>;
}

/// Read a key from `input`, giving up once `timeout` passes.
/// If `timeout` is [None], this waits for a key indefinitely.
/// Returns the key that was pressed, or [None] if the timeout passed.
pub fn read_key(input: &mut Input, timeout: Option<Duration>) -> Result<Option<Key>> {
    // The event to wait for a key press.
    let key_event = input
        .wait_for_key_event()
        .context("unable to acquire key event")?;

    // Timer event for timeout, owned and closed by `OwnedTimerEvent`.
    let timer = OwnedTimerEvent::new().context("unable to create timer event")?;
    let events = [key_event];

    // Wait for a key until the timer triggers.
    // Store the result so that we can close the timer event without masking a read error.
    let result = (|| {
        // Without a timeout, the timer is never set, so it never triggers.
        if let Some(timeout) = timeout {
            timer
                .set_relative(timeout)
                .context("unable to set timeout timer")?;
        }

        loop {
            // Wait for either the key event or the timer event to trigger.
            if timer
                .wait_any(&events)
                .context("unable to wait for event")?
                .is_none()
            {
                return Ok(None);
            }

            // Some firmware signals the key event without a key being available.
            // In that case, keep waiting on the same timer so the timeout is not extended.
            if let Some(key) = input.read_key().context("unable to read key")? {
                return Ok(Some(key));
            }
        }
    })();

    // Close the timer event that we acquired without masking an error from reading the key.
    let close_event_result = timer.close().context("unable to close timer event");
    if result.is_err()
        && let Err(ref close_event_error) = close_event_result
    {
        warn!("unable to close timer event: {}", close_event_error);
    } else {
        close_event_result?;
    }

    result
}

/// Shows a boot menu of the specified `style` to select a bootable entry to boot.
/// See [BootMenu::select] for how `timeout` is handled. A zero `timeout` hides the menu, but
/// the menu is still shown if a key is pressed right away, unless `menu_disabled` is set.
pub fn select<'live>(
    timer: &'live PlatformTimer,
    timeout: Option<Duration>,
    menu_disabled: bool,
    style: MenuStyle,
    graphical: &GraphicalMenuConfiguration,
    entries: &'live [BootableEntry],
) -> Result<&'live BootableEntry> {
    // A hidden menu gives the user a moment to ask for the menu with a key press.
    let timeout = if timeout.is_some_and(|timeout| timeout.is_zero()) && !menu_disabled {
        match uefi::system::with_stdin(|input| read_key(input, Some(HIDDEN_MENU_KEY_WAIT))) {
            Ok(Some(_)) => None,
            Ok(None) => timeout,
            Err(error) => {
                warn!("unable to check for a key press: {:#}", error);
                timeout
            }
        }
    } else {
        timeout
    };

    // Notify the bootloader interface that we are about to display the menu.
    // This is only informational, so it should not prevent booting.
    if let Err(error) = BootloaderInterface::mark_menu(timer) {
        warn!(
            "unable to mark menu display in bootloader interface: {:#}",
            error
        );
    }

    // Pick the menu that implements the requested style.
    match style {
        MenuStyle::Basic => BasicMenu.select(timeout, entries),

        // The graphical menu needs a graphics output, which not every machine has.
        // If it fails, the simple menu is used instead, which falls back to the basic menu.
        MenuStyle::Graphical => GraphicalMenu {
            enable_mouse: graphical.enable_mouse,
            enable_logo: graphical.enable_logo,
            enable_animation: graphical.enable_animation,
        }
        .select(timeout, entries)
        .or_else(|error| {
            warn!(
                "unable to show the graphical boot menu, using the simple menu: {:#}",
                error
            );
            select_simple(timeout, entries)
        }),

        // The simple menu needs a console that can move the cursor and set colors, which
        // not every console supports. If it fails, the basic menu is used instead.
        MenuStyle::Simple => select_simple(timeout, entries),
    }
}

/// Shows the simple boot menu, or the basic boot menu if the console does not support it.
/// See [BootMenu::select] for how `timeout` is handled.
fn select_simple(timeout: Option<Duration>, entries: &[BootableEntry]) -> Result<&BootableEntry> {
    SimpleMenu.select(timeout, entries).or_else(|error| {
        warn!(
            "unable to show the simple boot menu, using the basic menu: {:#}",
            error
        );
        BasicMenu.select(timeout, entries)
    })
}
