pub mod elf;
pub mod host;
pub mod macho;
pub mod pe;
pub mod references;

use crate::error::{PatcherError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    Pe,
    MachO,
    Elf,
}

impl std::fmt::Display for ImageFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ImageFormat::Pe => write!(f, "PE"),
            ImageFormat::MachO => write!(f, "Mach-O"),
            ImageFormat::Elf => write!(f, "ELF"),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct MappedSection<'a> {
    pub address: u64,
    pub file_offset: usize,
    pub bytes: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeRange {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reference {
    pub start: u64,
    pub end: u64,
    pub target: u64,
}

pub enum NativeImage<'a> {
    Pe(pe::PeImage<'a>),
    MachO(macho::MachOImage<'a>),
    Elf(elf::ElfImage<'a>),
}

impl<'a> NativeImage<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() >= 2 && bytes[0] == 0x4d && bytes[1] == 0x5a {
            return Ok(Self::Pe(pe::PeImage::parse(bytes)?));
        }
        if bytes.len() >= 4 && read_u32_le(bytes, 0)? == 0xfeed_facf {
            return Ok(Self::MachO(macho::MachOImage::parse(bytes)?));
        }
        if bytes.len() >= 4 && &bytes[0..4] == b"\x7fELF" {
            return Ok(Self::Elf(elf::ElfImage::parse(bytes)?));
        }
        Err(PatcherError::Binary(
            "Unrecognized executable format (expected 64-bit PE, Mach-O, or ELF).".into(),
        ))
    }

    pub fn format(&self) -> ImageFormat {
        match self {
            Self::Pe(_) => ImageFormat::Pe,
            Self::MachO(_) => ImageFormat::MachO,
            Self::Elf(_) => ImageFormat::Elf,
        }
    }

    pub fn machine(&self) -> u32 {
        match self {
            Self::Pe(img) => img.machine as u32,
            Self::MachO(img) => img.machine,
            Self::Elf(img) => img.machine as u32,
        }
    }

    pub fn is_64_bit(&self) -> bool {
        match self {
            Self::Pe(_) | Self::MachO(_) => true,
            Self::Elf(img) => img.is_64_bit,
        }
    }

    pub fn text_section_name(&self) -> &'static str {
        match self {
            Self::Pe(_) | Self::Elf(_) => ".text",
            Self::MachO(_) => "__TEXT,__text",
        }
    }

    pub fn constants_section_name(&self) -> &'static str {
        match self {
            Self::Pe(_) => ".rdata",
            Self::MachO(_) => "__TEXT,__const",
            Self::Elf(_) => ".rodata",
        }
    }

    pub fn section(&self, name: &str, executable: bool) -> Result<MappedSection<'a>> {
        match self {
            Self::Pe(img) => img.section(name, executable),
            Self::MachO(img) => img.section(name, executable),
            Self::Elf(img) => img.section(name, executable),
        }
    }

    pub fn data_segments(&self) -> Vec<MappedSection<'a>> {
        match self {
            Self::Pe(img) => img.data_segments(),
            Self::MachO(img) => img.data_segments(),
            Self::Elf(img) => img.data_segments(),
        }
    }

    pub fn decode_pointer(&self, value: u64) -> Option<u64> {
        match self {
            Self::MachO(img) => img.decode_pointer(value),
            Self::Pe(_) | Self::Elf(_) => Some(value),
        }
    }

    pub fn function_lookup(&self, code: &MappedSection<'a>) -> Result<FunctionLookup<'a>> {
        match self {
            Self::Pe(img) => Ok(FunctionLookup::Pe(img.function_lookup(code)?)),
            Self::MachO(img) => Ok(FunctionLookup::MachO(img.function_lookup(code)?)),
            Self::Elf(img) => Ok(FunctionLookup::Elf(img.unwind_function_lookup(code)?)),
        }
    }
}

pub enum FunctionLookup<'a> {
    Pe(pe::PeFunctionLookup<'a>),
    MachO(macho::MachOFunctionLookup),
    Elf(elf::ElfFunctionLookup<'a>),
}

impl<'a> FunctionLookup<'a> {
    pub fn find(&self, reference: CodeRange, patch_size: usize) -> Result<CodeRange> {
        match self {
            Self::Pe(lookup) => lookup.find(reference, patch_size),
            Self::MachO(lookup) => lookup.find(reference, patch_size),
            Self::Elf(lookup) => lookup.find(reference, patch_size),
        }
    }
}

pub fn byte_sequence_offsets<'a>(
    haystack: &'a [u8],
    needle: &'a [u8],
) -> impl Iterator<Item = usize> + 'a {
    memchr::memmem::find_iter(haystack, needle)
}

pub fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| PatcherError::Binary("Unexpected end of binary reading u16.".into()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

pub fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| PatcherError::Binary("Unexpected end of binary reading u32.".into()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

pub fn read_i32_le(bytes: &[u8], offset: usize) -> Result<i32> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| PatcherError::Binary("Unexpected end of binary reading i32.".into()))?;
    Ok(i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

pub fn read_u32_be(bytes: &[u8], offset: usize) -> Result<u32> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| PatcherError::Binary("Unexpected end of binary reading u32 BE.".into()))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

pub fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| PatcherError::Binary("Unexpected end of binary reading u64.".into()))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

pub fn read_i64_le(bytes: &[u8], offset: usize) -> Result<i64> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| PatcherError::Binary("Unexpected end of binary reading i64.".into()))?;
    Ok(i64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}
