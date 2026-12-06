use std::collections::HashSet;

use crate::error::{PatcherError, Result};
use crate::native::elf::relative_relocations;
use crate::native::references::{arm64_references, x64_references};
use crate::native::{
    CodeRange, ImageFormat, MappedSection, NativeImage, byte_sequence_offsets, read_u32_le,
    read_u64_le,
};

pub const ACCESS_EXPERIMENT: &str = "2026-11-phoenix-app-access";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X64,
    Arm64,
}

impl Arch {
    pub fn as_str(&self) -> &'static str {
        match self {
            Arch::X64 => "x64",
            Arch::Arm64 => "arm64",
        }
    }

    pub fn from_machine(format: ImageFormat, machine: u32) -> Option<Self> {
        match (format, machine) {
            (ImageFormat::Pe, 0x8664)
            | (ImageFormat::MachO, 0x0100_0007)
            | (ImageFormat::Elf, 0x3e) => Some(Arch::X64),
            (ImageFormat::Pe, 0xaa64)
            | (ImageFormat::MachO, 0x0100_000c)
            | (ImageFormat::Elf, 0xb7) => Some(Arch::Arm64),
            _ => None,
        }
    }

    fn expected_machine(&self, format: ImageFormat) -> u32 {
        match (self, format) {
            (Arch::X64, ImageFormat::Pe) => 0x8664,
            (Arch::X64, ImageFormat::MachO) => 0x0100_0007,
            (Arch::X64, ImageFormat::Elf) => 0x3e,
            (Arch::Arm64, ImageFormat::Pe) => 0xaa64,
            (Arch::Arm64, ImageFormat::MachO) => 0x0100_000c,
            (Arch::Arm64, ImageFormat::Elf) => 0xb7,
        }
    }

    fn elf_relative_type(&self) -> u64 {
        match self {
            Arch::X64 => 8,
            Arch::Arm64 => 1027,
        }
    }

    /// Machine code sequence that returns `Some(true)` (`1` in the low byte of the return register).
    pub fn return_true_bytes(&self) -> &'static [u8] {
        match self {
            // mov al, 1; ret
            Arch::X64 => &[0xb0, 0x01, 0xc3],
            // mov w0, #1; ret
            Arch::Arm64 => &[0x20, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchReport {
    pub format: ImageFormat,
    pub arch: Arch,
    pub file_offset: usize,
    pub length: usize,
    pub already_patched: bool,
}

fn has_experiment_length(bytes: &[u8], offset: usize, name_len: usize) -> bool {
    if offset + 16 > bytes.len() {
        return false;
    }
    let lo = read_u32_le(bytes, offset + 8).unwrap_or(0);
    let hi = read_u32_le(bytes, offset + 12).unwrap_or(1);
    lo == name_len as u32 && hi == 0
}

fn find_experiment_slots(
    image: &NativeImage<'_>,
    rodata: &MappedSection<'_>,
    arch: Arch,
    binary_len: usize,
) -> Result<HashSet<u64>> {
    let needle = ACCESS_EXPERIMENT.as_bytes();
    let strings: HashSet<u64> = byte_sequence_offsets(rodata.bytes, needle)
        .map(|off| rodata.address + off as u64)
        .collect();
    if strings.is_empty() {
        return Err(PatcherError::MissingExperiment(ACCESS_EXPERIMENT.into()));
    }

    let width = 8usize;
    let segments = image.data_segments();
    let mut slots = HashSet::new();

    for seg in &segments {
        let alignment = (width - (seg.address as usize % width)) % width;
        if seg.bytes.len() < alignment + 2 * width {
            continue;
        }
        let mut offset = alignment;
        while offset + 2 * width <= seg.bytes.len() {
            if has_experiment_length(seg.bytes, offset, needle.len()) {
                let raw_ptr = read_u64_le(seg.bytes, offset)?;
                if let Some(ptr) = image.decode_pointer(raw_ptr)
                    && strings.contains(&ptr)
                {
                    slots.insert(seg.address + offset as u64);
                }
            }
            offset += width;
        }
    }

    if let NativeImage::Elf(elf) = image {
        let reloc_sections = elf.relocation_sections()?;
        let relocs = relative_relocations(
            &reloc_sections,
            arch.elf_relative_type(),
            binary_len / 4,
        )?;
        for (address, addend) in relocs {
            if !strings.contains(&addend) || (address % width as u64) != 0 {
                continue;
            }
            let mapped = segments.iter().any(|seg| {
                if address < seg.address {
                    return false;
                }
                let off = (address - seg.address) as usize;
                off + 2 * width <= seg.bytes.len()
                    && has_experiment_length(seg.bytes, off, needle.len())
            });
            if mapped {
                slots.insert(address);
            }
        }
    }

    if slots.is_empty() {
        return Err(PatcherError::HostPatch(format!(
            "Missing Phoenix host table for experiment {ACCESS_EXPERIMENT}."
        )));
    }
    Ok(slots)
}

/// Patches the `2026-11-phoenix-app-access` evaluator in a desktop executable buffer.
/// If `expected_arch` is `Some`, validates that the binary matches that architecture.
pub fn patch_phoenix_host(bytes: &mut [u8], expected_arch: Option<Arch>) -> Result<PatchReport> {
    let (format, arch, patch_offset, patch_bytes, already_patched) = {
        let image = NativeImage::parse(bytes)?;
        let format = image.format();
        if !image.is_64_bit() {
            return Err(PatcherError::HostPatch(format!(
                "Phoenix desktop host {format} image must be 64-bit."
            )));
        }

        let arch = match expected_arch {
            Some(a) => {
                if image.machine() != a.expected_machine(format) {
                    return Err(PatcherError::HostPatch(format!(
                        "Phoenix host {format} architecture does not match {}.",
                        a.as_str()
                    )));
                }
                a
            }
            None => Arch::from_machine(format, image.machine()).ok_or_else(|| {
                PatcherError::HostPatch(format!(
                    "Unsupported Phoenix host {format} machine type 0x{:x}.",
                    image.machine()
                ))
            })?,
        };

        let code = image.section(image.text_section_name(), true)?;
        let rodata = image.section(image.constants_section_name(), false)?;
        let slots = find_experiment_slots(&image, &rodata, arch, bytes.len())?;
        let lookup = image.function_lookup(&code)?;
        let patch_bytes = arch.return_true_bytes();

        let refs = match arch {
            Arch::X64 => x64_references(&code, &slots),
            Arch::Arm64 => arm64_references(&code, &slots),
        };

        let mut evaluator: Option<usize> = None;
        for reference in refs {
            let range = lookup.find(
                CodeRange {
                    start: reference.start,
                    end: reference.end,
                },
                patch_bytes.len(),
            )?;
            let rel_offset = (range.start - code.address) as usize;
            if let Some(prev) = evaluator
                && prev != rel_offset
            {
                return Err(PatcherError::HostPatch(format!(
                    "Multiple Phoenix host functions reference {ACCESS_EXPERIMENT} for {}.",
                    arch.as_str()
                )));
            }
            evaluator = Some(rel_offset);
        }

        let rel_offset = evaluator.ok_or_else(|| {
            PatcherError::HostPatch(format!(
                "No Phoenix host function references {ACCESS_EXPERIMENT} for {}.",
                arch.as_str()
            ))
        })?;

        let file_offset = code.file_offset + rel_offset;
        let already_patched = &bytes[file_offset..file_offset + patch_bytes.len()] == patch_bytes;
        (format, arch, file_offset, patch_bytes, already_patched)
    };

    if !already_patched {
        bytes[patch_offset..patch_offset + patch_bytes.len()].copy_from_slice(patch_bytes);
    }

    Ok(PatchReport {
        format,
        arch,
        file_offset: patch_offset,
        length: patch_bytes.len(),
        already_patched,
    })
}
