use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use anyhow::{Result, bail};

/// The largest section that will be read. UKI metadata sections are small, and a limit
/// keeps a corrupt image from causing a large allocation.
pub const MAX_SECTION_SIZE: u64 = 64 * 1024;

/// The machine type of an x86_64 PE image.
pub const PE_MACHINE_X86_64: u16 = 0x8664;

/// The machine type of an aarch64 PE image.
pub const PE_MACHINE_AARCH64: u16 = 0xaa64;

/// The most sections that are read from a PE image. A unified kernel image with many profiles
/// has many more sections than the 96 that Windows allows, and the table is still small.
const MAX_SECTIONS: usize = 1024;

/// The size of a section table entry.
const SECTION_ENTRY_SIZE: usize = 40;

/// A source of bytes that can be read at an offset, such as a file.
pub trait ReadAt {
    /// Fills `buf` with the bytes at `offset`, failing if they can't all be read.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()>;
}

/// Reads from a slice of bytes, which is useful for images that are already in memory.
impl ReadAt for &[u8] {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let start = usize::try_from(offset)?;
        let end = start.checked_add(buf.len());
        match end.and_then(|end| self.get(start..end)) {
            Some(bytes) => {
                buf.copy_from_slice(bytes);
                Ok(())
            }
            None => bail!("read past the end of the image"),
        }
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

/// The parts of a PE image that were read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeImage {
    /// The machine type from the COFF header, such as [PE_MACHINE_X86_64].
    pub machine: u16,
    /// The wanted sections, in the order of the section table, including repeated names.
    pub sections: Vec<PeSection>,
}

/// A wanted section of a PE image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeSection {
    /// The name of the section, such as `.osrel`.
    pub name: String,
    /// The contents of the section, or None if it is larger than [MAX_SECTION_SIZE]. A section
    /// without contents is still there, as it takes the place of a section with the same name.
    pub data: Option<Vec<u8>>,
}

/// Reads the sections named in `wanted` from the PE image in `reader`, keeping the first
/// section of each name. See [read_pe] for the details.
pub fn read_sections<R: ReadAt>(
    reader: &mut R,
    wanted: &[&str],
) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut sections = BTreeMap::new();
    for section in read_pe(reader, wanted)?.sections {
        sections.entry(section.name).or_insert(section.data);
    }
    // A section that was too large is not available.
    Ok(sections
        .into_iter()
        .filter_map(|(name, data)| data.map(|data| (name, data)))
        .collect())
}

/// Reads the machine type and the sections named in `wanted` from the PE image in `reader`.
/// Only the headers and the wanted sections are read, so this is cheap on large images.
/// A wanted section that is larger than [MAX_SECTION_SIZE] is listed without its contents.
/// An image that isn't a valid PE file is an error.
pub fn read_pe<R: ReadAt>(reader: &mut R, wanted: &[&str]) -> Result<PeImage> {
    read_pe_with_limit(reader, wanted, MAX_SECTION_SIZE)
}

/// Like [read_pe], allowing callers that explicitly bound large payload sections (such as verified
/// addon `.initrd` payloads) to specify `max_section_size`.
pub fn read_pe_with_limit<R: ReadAt>(
    reader: &mut R,
    wanted: &[&str],
    max_section_size: u64,
) -> Result<PeImage> {
    // The DOS header starts with "MZ" and holds the offset of the PE header at 0x3c.
    let mut dos = [0u8; 0x40];
    reader.read_at(0, &mut dos)?;
    if &dos[..2] != b"MZ" {
        bail!("not a PE image: missing the MZ signature");
    }
    let pe_offset = u64::from(u32_at(&dos, 0x3c));
    if pe_offset < 0x40 {
        bail!("not a PE image: invalid PE header offset {}", pe_offset);
    }

    // The PE header is the "PE\0\0" signature followed by the COFF header.
    let mut coff = [0u8; 24];
    reader.read_at(pe_offset, &mut coff)?;
    if &coff[..4] != b"PE\0\0" {
        bail!("not a PE image: missing the PE signature");
    }
    let machine = u16_at(&coff, 4);
    let section_count = usize::from(u16_at(&coff, 6));
    let optional_header_size = u64::from(u16_at(&coff, 20));
    if section_count > MAX_SECTIONS {
        bail!("PE image has too many sections: {}", section_count);
    }

    // The section table follows the optional header.
    let section_table_len = section_count
        .checked_mul(SECTION_ENTRY_SIZE)
        .ok_or_else(|| anyhow::anyhow!("PE section table size overflow"))?;
    let section_table_offset = pe_offset
        .checked_add(24)
        .and_then(|offset| offset.checked_add(optional_header_size))
        .ok_or_else(|| anyhow::anyhow!("PE section table offset overflow"))?;
    let mut table = vec![0u8; section_table_len];
    reader.read_at(section_table_offset, &mut table)?;

    let mut sections = Vec::new();
    for entry in table.as_chunks::<SECTION_ENTRY_SIZE>().0 {
        // The name is up to eight bytes, padded with NUL.
        let name_len = entry[..8].iter().position(|b| *b == 0).unwrap_or(8);
        let Ok(name) = core::str::from_utf8(&entry[..name_len]) else {
            continue;
        };
        if !wanted.contains(&name) {
            continue;
        }

        // The real size is the virtual size, as the raw size is padded to the file alignment.
        let virtual_size = u64::from(u32_at(entry, 8));
        let raw_size = u64::from(u32_at(entry, 16));
        let raw_offset = u64::from(u32_at(entry, 20));
        // A virtual size of zero makes the section empty, which is how a profile removes a section
        // of the base image.
        let size = virtual_size.min(raw_size);
        if size > max_section_size {
            sections.push(PeSection {
                name: name.to_string(),
                data: None,
            });
            continue;
        }

        if raw_offset.checked_add(size).is_none() {
            bail!("PE section '{}' range overflow", name);
        }
        let size_len = usize::try_from(size)
            .map_err(|_| anyhow::anyhow!("PE section '{}' exceeds addressable size", name))?;
        let mut data = vec![0u8; size_len];
        reader.read_at(raw_offset, &mut data)?;
        sections.push(PeSection {
            name: name.to_string(),
            data: Some(data),
        });
    }

    Ok(PeImage { machine, sections })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pe_rejects_dos_header_overlap_offset() {
        let mut dos = vec![0u8; 0x100];
        dos[0..2].copy_from_slice(b"MZ");
        dos[0x3c..0x40].copy_from_slice(&0x10u32.to_le_bytes());
        assert!(read_pe(&mut dos.as_slice(), &[".sbat"]).is_err());
    }

    #[test]
    fn pe_rejects_section_range_overflow() {
        let mut img = vec![0u8; 0x200];
        img[0..2].copy_from_slice(b"MZ");
        img[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        img[0x80..0x84].copy_from_slice(b"PE\0\0");
        img[0x84..0x86].copy_from_slice(&PE_MACHINE_X86_64.to_le_bytes());
        img[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        img[0x94..0x96].copy_from_slice(&0u16.to_le_bytes());
        let sec = 0x80 + 24;
        img[sec..sec + 5].copy_from_slice(b".sbat");
        img[sec + 8..sec + 12].copy_from_slice(&16u32.to_le_bytes());
        img[sec + 16..sec + 20].copy_from_slice(&16u32.to_le_bytes());
        img[sec + 20..sec + 24].copy_from_slice(&(u32::MAX - 4).to_le_bytes());
        assert!(read_pe(&mut img.as_slice(), &[".sbat"]).is_err());
    }
}
