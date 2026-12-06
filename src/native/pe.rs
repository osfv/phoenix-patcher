use std::collections::HashSet;

use crate::error::{PatcherError, Result};
use crate::native::{CodeRange, MappedSection, read_u16_le, read_u32_le, read_u64_le};

#[derive(Debug, Clone)]
struct PeSection<'a> {
    name: String,
    rva: u32,
    address: u64,
    file_offset: usize,
    executable: bool,
    bytes: &'a [u8],
}

pub struct PeImage<'a> {
    pub machine: u16,
    image_base: u64,
    sections: Vec<PeSection<'a>>,
    exception_rva: u32,
    exception_size: u32,
}

pub struct PeFunctionLookup<'a> {
    machine: u16,
    image_base: u64,
    sections: Vec<PeSection<'a>>,
    table: &'a [u8],
    entry_size: usize,
    count: usize,
    code_start: u64,
    code_end: u64,
}

fn arm64_unwind_opcode_size(opcode: u8) -> Result<usize> {
    match opcode {
        0xe0 => Ok(4),
        0xe7 => Ok(3),
        0xc0..=0xdf | 0xe2 => Ok(2),
        0x00..=0xec | 0xfc => Ok(1),
        _ => Err(PatcherError::Binary(format!(
            "Unsupported ARM64 unwind opcode: 0x{opcode:02x}."
        ))),
    }
}

impl<'a> PeImage<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() < 64 || read_u16_le(bytes, 0)? != 0x5a4d {
            return Err(PatcherError::Binary("Expected a PE image.".into()));
        }
        let header = read_u32_le(bytes, 0x3c)? as usize;
        let optional = header + 24;
        if optional + 112 + 16 * 8 > bytes.len()
            || read_u32_le(bytes, header)? != 0x4550
            || read_u16_le(bytes, optional)? != 0x20b
        {
            return Err(PatcherError::Binary("Expected a 64-bit PE image.".into()));
        }

        let machine = read_u16_le(bytes, header + 4)?;
        let image_base = read_u64_le(bytes, optional + 24)?;
        let section_count = read_u16_le(bytes, header + 6)? as usize;
        let section_table = optional + read_u16_le(bytes, header + 20)? as usize;
        if section_table + section_count * 40 > bytes.len() {
            return Err(PatcherError::Binary("Invalid PE section table.".into()));
        }

        let mut sections = Vec::with_capacity(section_count);
        for index in 0..section_count {
            let entry = section_table + index * 40;
            let raw_name = &bytes[entry..entry + 8];
            let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();
            let virtual_size = read_u32_le(bytes, entry + 8)? as usize;
            let rva = read_u32_le(bytes, entry + 12)?;
            let raw_size = read_u32_le(bytes, entry + 16)? as usize;
            let file_offset = read_u32_le(bytes, entry + 20)? as usize;
            let characteristics = read_u32_le(bytes, entry + 36)?;
            let size = virtual_size.min(raw_size);
            if file_offset.checked_add(size).is_none_or(|end| end > bytes.len()) {
                return Err(PatcherError::Binary(
                    "PE section is outside the file.".into(),
                ));
            }
            sections.push(PeSection {
                name,
                rva,
                address: image_base.wrapping_add(rva as u64),
                file_offset,
                executable: (characteristics & 0x2000_0000) != 0,
                bytes: &bytes[file_offset..file_offset + size],
            });
        }

        let exception_rva = read_u32_le(bytes, optional + 112 + 3 * 8)?;
        let exception_size = read_u32_le(bytes, optional + 112 + 3 * 8 + 4)?;

        Ok(Self {
            machine,
            image_base,
            sections,
            exception_rva,
            exception_size,
        })
    }

    pub fn section(&self, name: &str, executable: bool) -> Result<MappedSection<'a>> {
        let entry = self
            .sections
            .iter()
            .find(|s| s.name == name)
            .filter(|s| !s.bytes.is_empty() && (!executable || s.executable))
            .ok_or_else(|| PatcherError::Binary(format!("Missing PE section {name}.")))?;
        Ok(MappedSection {
            address: entry.address,
            file_offset: entry.file_offset,
            bytes: entry.bytes,
        })
    }

    pub fn data_segments(&self) -> Vec<MappedSection<'a>> {
        self.sections
            .iter()
            .filter(|s| !s.executable && !s.bytes.is_empty())
            .map(|s| MappedSection {
                address: s.address,
                file_offset: s.file_offset,
                bytes: s.bytes,
            })
            .collect()
    }

    pub fn function_lookup(&self, code: &MappedSection<'a>) -> Result<PeFunctionLookup<'a>> {
        let entry_size = if self.machine == 0xaa64 { 8 } else { 12 };
        let table = mapped_rva(&self.sections, self.exception_rva, self.exception_size as usize)?;
        let count = (self.exception_size as usize) / entry_size;
        Ok(PeFunctionLookup {
            machine: self.machine,
            image_base: self.image_base,
            sections: self.sections.clone(),
            table,
            entry_size,
            count,
            code_start: code.address,
            code_end: code.address + code.bytes.len() as u64,
        })
    }
}

fn mapped_rva<'a>(sections: &[PeSection<'a>], rva: u32, size: usize) -> Result<&'a [u8]> {
    for section in sections {
        let start = rva as u64;
        let sec_start = section.rva as u64;
        let sec_end = sec_start + section.bytes.len() as u64;
        if start >= sec_start && start + size as u64 <= sec_end {
            let off = (start - sec_start) as usize;
            return Ok(&section.bytes[off..off + size]);
        }
    }
    Err(PatcherError::Binary("PE data is outside its section.".into()))
}

impl<'a> PeFunctionLookup<'a> {
    fn begin_at(&self, index: usize) -> Result<u32> {
        read_u32_le(self.table, index * self.entry_size)
    }

    fn arm64_function_length(&self, unwind: u32) -> Result<u32> {
        let flag = unwind & 3;
        if flag == 1 {
            return Ok(((unwind >> 2) & 0x7ff) * 4);
        }
        if flag != 0 {
            return Err(PatcherError::Binary(
                "Cannot patch an ARM64 function fragment or jump island.".into(),
            ));
        }

        let header = read_u32_le(mapped_rva(&self.sections, unwind, 4)?, 0)?;
        if ((header >> 18) & 3) != 0 {
            return Err(PatcherError::Binary(
                "Unsupported ARM64 unwind version.".into(),
            ));
        }
        let mut epilogs = (header >> 22) & 31;
        let mut code_words = header >> 27;
        let mut codes_rva = unwind + 4;
        if epilogs == 0 && code_words == 0 {
            let extended = read_u32_le(mapped_rva(&self.sections, codes_rva, 4)?, 0)?;
            epilogs = extended & 0xffff;
            code_words = (extended >> 16) & 0xff;
            codes_rva += 4;
        }
        if (header & (1 << 21)) == 0 {
            codes_rva += epilogs * 4;
        }

        let codes = mapped_rva(&self.sections, codes_rva, (code_words as usize) * 4)?;
        let mut offset = 0;
        while offset < codes.len() {
            let opcode = codes[offset];
            if opcode == 0xe4 {
                return Ok((header & 0x3ffff) * 4);
            }
            if opcode == 0xe5 {
                return Err(PatcherError::Binary(
                    "Cannot patch an ARM64 function fragment.".into(),
                ));
            }
            offset += arm64_unwind_opcode_size(opcode)?;
        }
        Err(PatcherError::Binary(
            "Unterminated ARM64 unwind prologue.".into(),
        ))
    }

    fn primary_x64(&self, mut begin: u32, mut end: u32, mut unwind: u32) -> Result<(u32, u32)> {
        let mut visited = HashSet::new();
        while visited.insert(unwind) {
            let info = mapped_rva(&self.sections, unwind, 4)?;
            if (info[0] >> 3) != 4 {
                return Ok((begin, end));
            }
            let code_count = info[2] as u32;
            let chained_rva = unwind + 4 + ((code_count + 1) & !1) * 2;
            let chained = mapped_rva(&self.sections, chained_rva, 12)?;
            begin = read_u32_le(chained, 0)?;
            end = read_u32_le(chained, 4)?;
            unwind = read_u32_le(chained, 8)?;
        }
        Err(PatcherError::Binary("Cyclic x64 unwind chain.".into()))
    }

    pub fn find(&self, reference: CodeRange, patch_size: usize) -> Result<CodeRange> {
        if reference.start < self.image_base || reference.end < self.image_base {
            return Err(PatcherError::Binary(
                "Phoenix host experiment reference has no function boundary.".into(),
            ));
        }
        let rva = (reference.start - self.image_base) as u32;
        let mut low = 0usize;
        let mut high = self.count;
        while low < high {
            let mid = (low + high) / 2;
            if self.begin_at(mid)? <= rva {
                low = mid + 1;
            } else {
                high = mid;
            }
        }

        if low == 0 {
            return Err(PatcherError::Binary(
                "Phoenix host experiment reference has no function boundary.".into(),
            ));
        }
        let index = low - 1;
        let mut begin = self.begin_at(index)?;
        let unwind_or_end = read_u32_le(self.table, index * self.entry_size + 4)?;
        let mut end = if self.machine == 0xaa64 {
            begin + self.arm64_function_length(unwind_or_end)?
        } else {
            unwind_or_end
        };
        if reference.end - self.image_base > end as u64 {
            return Err(PatcherError::Binary(
                "Phoenix host experiment reference has no function boundary.".into(),
            ));
        }
        if self.machine == 0x8664 {
            let unwind = read_u32_le(self.table, index * self.entry_size + 8)?;
            (begin, end) = self.primary_x64(begin, end, unwind)?;
        }

        let start = self.image_base + begin as u64;
        let end_addr = self.image_base + end as u64;
        if start < self.code_start
            || end_addr > self.code_end
            || (begin as usize) + patch_size > end as usize
        {
            return Err(PatcherError::Binary(
                "Phoenix host experiment reference is outside a patchable function.".into(),
            ));
        }
        Ok(CodeRange {
            start,
            end: end_addr,
        })
    }
}
