use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// The menu timeout of a `loader.conf` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoaderTimeout {
    /// Show the menu for this many seconds. Zero hides the menu.
    Seconds(u64),
    /// Hide the menu unless a key is held.
    Hidden,
    /// Never show the menu.
    Disabled,
    /// Always show the menu and wait for the user.
    Force,
}

impl LoaderTimeout {
    /// Parses a `timeout` value, which is a number of seconds or one of the menu words.
    fn parse(value: &str) -> Option<Self> {
        match value {
            "menu-hidden" => Some(Self::Hidden),
            "menu-disabled" => Some(Self::Disabled),
            "menu-force" => Some(Self::Force),
            _ if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
                value.parse().ok().map(Self::Seconds)
            }
            _ => None,
        }
    }
}

/// Parses a systemd-boot boolean value (`1`/`yes`/`y`/`true`/`t`/`on` or `0`/`no`/`n`/`false`/`f`/`off`),
/// case-sensitively as in systemd-boot.
fn parse_loader_bool(value: &str) -> Option<bool> {
    match value {
        "1" | "yes" | "y" | "true" | "t" | "on" => Some(true),
        "0" | "no" | "n" | "false" | "f" | "off" => Some(false),
        _ => None,
    }
}

/// Text console mode selected by the `console-mode` setting in `loader.conf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleMode {
    /// Specific UEFI text mode index (`0`, `1`, `2`, ...).
    Mode(usize),
    /// Let the bootloader keep/choose a suitable mode automatically (`auto`).
    Auto,
    /// Pick the UEFI text mode with the largest columns * rows (`max`).
    Max,
    /// Preserve whatever mode the firmware initialized (`keep`).
    Keep,
}

impl ConsoleMode {
    /// Parses a `console-mode` value (`auto`, `max`, `keep`, or a decimal mode index).
    fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "max" => Some(Self::Max),
            "keep" => Some(Self::Keep),
            _ if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
                value.parse().ok().map(Self::Mode)
            }
            _ => None,
        }
    }
}

/// What to do when the selected entry fails to start, from the `reboot-on-error` setting.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum RebootOnError {
    /// Never reboot.
    No,
    /// Always reboot, which can loop forever if the entry never starts.
    Yes,
    /// Reboot only if a boot counter try was just used up and tries were left, so that the
    /// entry eventually runs out of tries and is not booted any more.
    #[default]
    Auto,
}

impl RebootOnError {
    /// Parses a `reboot-on-error` value, which is `auto` or a boolean. The words are case
    /// sensitive, as in systemd-boot.
    fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            _ => parse_loader_bool(value).map(|b| if b { Self::Yes } else { Self::No }),
        }
    }

    /// Whether to reboot after the entry failed to start. `consumed_tries_left` is the number of
    /// tries that were left before this boot used one up, or None if the entry has no boot
    /// counter or the try could not be used up, as then a reboot would not make progress.
    pub fn should_reboot(self, consumed_tries_left: Option<u32>) -> bool {
        match self {
            Self::Yes => true,
            Self::No => false,
            Self::Auto => consumed_tries_left.is_some_and(|left| left > 0),
        }
    }
}

/// The settings Sprout understands from a `loader.conf` file.
/// Reference: <https://www.freedesktop.org/software/systemd/man/latest/loader.conf.html>
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LoaderConf {
    /// A glob pattern that selects the default entry, or `@saved`.
    pub default: Option<String>,
    /// A glob pattern that selects the preferred entry, or `@saved`. Unlike `default`, an entry
    /// with no boot counter tries left is not used.
    pub preferred: Option<String>,
    /// How long to show the boot menu.
    pub timeout: Option<LoaderTimeout>,
    /// What to do when the selected entry fails to start.
    pub reboot_on_error: RebootOnError,
    /// Text console resolution mode (`0..=N`, `auto`, `max`, `keep`).
    pub console_mode: Option<ConsoleMode>,
    /// Whether interactive kernel command-line editing is permitted in the menu.
    pub editor: Option<bool>,
    /// Problems found while parsing, such as keys that are not supported.
    pub warnings: Vec<String>,
}

/// Removes one pair of matching single or double quotes around `value`.
fn unquote(value: &str) -> &str {
    for quote in ['"', '\''] {
        if let Some(inner) = value
            .strip_prefix(quote)
            .and_then(|rest| rest.strip_suffix(quote))
        {
            return inner;
        }
    }
    value
}

impl LoaderConf {
    /// Parses the `input` as a `loader.conf` file. Parsing never fails, as a bad setting
    /// should not prevent booting. Anything that is ignored is described in `warnings`.
    /// When a key appears more than once, the last value is used.
    pub fn parse(input: &str) -> Self {
        let mut conf = Self::default();

        // Some editors write a UTF-8 byte order mark at the start of the file.
        let input = input.strip_prefix('\u{feff}').unwrap_or(input);

        for line in input.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            let (key, value) = match line.split_once(char::is_whitespace) {
                Some((key, value)) => (key, unquote(value.trim())),
                None => (line, ""),
            };

            match key {
                "default" if !value.is_empty() => conf.default = Some(value.to_string()),
                "preferred" if !value.is_empty() => conf.preferred = Some(value.to_string()),
                "timeout" => match LoaderTimeout::parse(value) {
                    Some(timeout) => conf.timeout = Some(timeout),
                    None => conf
                        .warnings
                        .push(format!("ignoring invalid loader.conf timeout '{}'", value)),
                },
                "reboot-on-error" => match RebootOnError::parse(value) {
                    Some(reboot_on_error) => conf.reboot_on_error = reboot_on_error,
                    None => conf.warnings.push(format!(
                        "ignoring invalid loader.conf reboot-on-error '{}'",
                        value
                    )),
                },
                "console-mode" => match ConsoleMode::parse(value) {
                    Some(console_mode) => conf.console_mode = Some(console_mode),
                    None => conf.warnings.push(format!(
                        "ignoring invalid loader.conf console-mode '{}'",
                        value
                    )),
                },
                "editor" => match parse_loader_bool(value) {
                    Some(editor) => conf.editor = Some(editor),
                    None => conf
                        .warnings
                        .push(format!("ignoring invalid loader.conf editor '{}'", value)),
                },
                "default" | "preferred" => conf
                    .warnings
                    .push(format!("ignoring loader.conf {} without a value", key)),
                _ => conf
                    .warnings
                    .push(format!("ignoring unsupported loader.conf key '{}'", key)),
            }
        }

        conf
    }
}
