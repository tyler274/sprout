/// The width of the boot logo in pixels.
pub const LOGO_WIDTH: usize = {width};

/// The height of the boot logo in pixels.
pub const LOGO_HEIGHT: usize = {height};

/// The pixels of the boot logo as rows of RGBA bytes with premultiplied alpha.
pub static LOGO: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/logo.rgba"));
