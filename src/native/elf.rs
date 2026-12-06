use crate::error::{PatcherError, Result};
use crate::native::{
    CodeRange, MappedSection, read_i32_le, read_i64_le, read_u16_le, read_u32_be, read_u32_le,
    read_u64_le,
};

struct LoadSegment {
    offset: usize,
    address: u64,
    size: usize,
    executable: bool,
}

struct ElfSection {
    name: String,
    sh_type: u32,
    flags: u64,
    address: u64,
    offset: usize,
    size: usize,
}

pub struct RelocationSection<'a> {
    pub packed: bool,
    pub bytes: &'a [u8],
}

pub struct ElfImage<'a> {
    pub machine: u16,
    pub is_64_bit: bool,
    bytes: &'a [u8],
    loads: Vec<LoadSegment>,
    sections: Vec<ElfSection>,
}

pub struct ElfFunctionLookup<'a> {
    hdr_address: u64,
    hdr_bytes: &'a [u8],
    frame_address: u64,
    frame_bytes: &'a [u8],
    count: usize,
    code_start: u64,
    code_end: u64,
}

impl<'a> ElfImage<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() < 52 || &bytes[0..4] != b"\x7fELF" {
            return Err(PatcherError::Binary("Expected an ELF image.".into()));
        }
        let is_64_bit = bytes[4] == 2;
        let header_size = if is_64_bit { 64 } else { 52 };
        let elf_type = read_u16_le(bytes, 16)?;
        if bytes.len() < header_size
            || (bytes[4] != 1 && !is_64_bit)
            || bytes[5] != 1
            || bytes[6] != 1
            || (elf_type != 2 && elf_type != 3)
        {
            return Err(PatcherError::Binary(
                "Expected a little-endian ELF executable or shared library.".into(),
            ));
        }

        let read_word = |offset: usize| -> Result<u64> {
            if is_64_bit {
                read_u64_le(bytes, offset)
            } else {
                Ok(read_u32_le(bytes, offset)? as u64)
            }
        };

        let table_offsets = |table: usize, stride: usize, count: usize, min_size: usize| -> Result<Vec<usize>> {
            if table < header_size
                || stride < min_size
                || stride
                    .checked_mul(count)
                    .and_then(|s| table.checked_add(s))
                    .is_none_or(|e| e > bytes.len())
            {
                return Err(PatcherError::Binary("Invalid ELF header table.".into()));
            }
            Ok((0..count).map(|i| table + i * stride).collect())
        };

        let ph_table = read_word(if is_64_bit { 32 } else { 28 })? as usize;
        let ph_stride = read_u16_le(bytes, if is_64_bit { 54 } else { 42 })? as usize;
        let ph_count = read_u16_le(bytes, if is_64_bit { 56 } else { 44 })? as usize;
        let mut loads = Vec::new();
        for header in table_offsets(ph_table, ph_stride, ph_count, if is_64_bit { 56 } else { 32 })? {
            if read_u32_le(bytes, header)? != 1 {
                continue;
            }
            let flags = read_u32_le(bytes, header + if is_64_bit { 4 } else { 24 })?;
            let offset = read_word(header + if is_64_bit { 8 } else { 4 })? as usize;
            let address = read_word(header + if is_64_bit { 16 } else { 8 })?;
            let size = read_word(header + if is_64_bit { 32 } else { 16 })? as usize;
            let mem_size = read_word(header + if is_64_bit { 40 } else { 20 })? as usize;
            if size > mem_size
                || offset.checked_add(size).is_none_or(|e| e > bytes.len())
                || address.checked_add(mem_size as u64).is_none()
            {
                return Err(PatcherError::Binary("Invalid ELF load segment.".into()));
            }
            if size > 0 {
                loads.push(LoadSegment {
                    offset,
                    address,
                    size,
                    executable: (flags & 1) != 0,
                });
            }
        }

        let sh_table = read_word(if is_64_bit { 40 } else { 32 })? as usize;
        let sh_stride = read_u16_le(bytes, if is_64_bit { 58 } else { 46 })? as usize;
        let sh_count = read_u16_le(bytes, if is_64_bit { 60 } else { 48 })? as usize;
        let shstrndx = read_u16_le(bytes, if is_64_bit { 62 } else { 50 })? as usize;
        if sh_table == 0 || shstrndx == 0 || shstrndx >= sh_count {
            return Err(PatcherError::Binary(
                "Phoenix host patching requires named ELF sections.".into(),
            ));
        }

        let sh_headers = table_offsets(sh_table, sh_stride, sh_count, if is_64_bit { 64 } else { 40 })?;
        let read_raw_sec = |header: usize| -> Result<(u32, u64, u64, usize, usize)> {
            let sh_type = read_u32_le(bytes, header + 4)?;
            let flags = read_word(header + 8)?;
            let address = read_word(header + if is_64_bit { 16 } else { 12 })?;
            let offset = read_word(header + if is_64_bit { 24 } else { 16 })? as usize;
            let size = read_word(header + if is_64_bit { 32 } else { 20 })? as usize;
            Ok((sh_type, flags, address, offset, size))
        };

        let (names_type, _, _, names_off, names_size) = read_raw_sec(sh_headers[shstrndx])?;
        if names_type != 3
            || names_off
                .checked_add(names_size)
                .is_none_or(|e| e > bytes.len())
        {
            return Err(PatcherError::Binary("Invalid ELF section names.".into()));
        }
        let names = &bytes[names_off..names_off + names_size];

        let mut sections = Vec::with_capacity(sh_count);
        for &header in &sh_headers {
            let name_start = read_u32_le(bytes, header)? as usize;
            let name_slice = names
                .get(name_start..)
                .ok_or_else(|| PatcherError::Binary("Invalid ELF section name offset.".into()))?;
            let name_end = name_slice
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| PatcherError::Binary("Unterminated ELF section name.".into()))?;
            let name = String::from_utf8_lossy(&name_slice[..name_end]).into_owned();
            let (sh_type, flags, address, offset, size) = read_raw_sec(header)?;
            sections.push(ElfSection {
                name,
                sh_type,
                flags,
                address,
                offset,
                size,
            });
        }

        Ok(Self {
            machine: read_u16_le(bytes, 18)?,
            is_64_bit,
            bytes,
            loads,
            sections,
        })
    }

    fn map_section(&self, sec: &ElfSection, executable: bool) -> Result<MappedSection<'a>> {
        let mapped = self.loads.iter().any(|load| {
            if executable && !load.executable {
                return false;
            }
            if sec.offset < load.offset || sec.address < load.address {
                return false;
            }
            let delta = sec.offset - load.offset;
            delta + sec.size <= load.size && (delta as u64) == (sec.address - load.address)
        });
        if !mapped || sec.size == 0 {
            return Err(PatcherError::Binary(format!(
                "ELF section {} is outside its load mapping.",
                sec.name
            )));
        }
        Ok(MappedSection {
            address: sec.address,
            file_offset: sec.offset,
            bytes: &self.bytes[sec.offset..sec.offset + sec.size],
        })
    }

    pub fn section(&self, name: &str, executable: bool) -> Result<MappedSection<'a>> {
        let entry = self
            .sections
            .iter()
            .find(|s| s.name == name)
            .filter(|s| (s.flags & 2) != 0 && s.sh_type != 8)
            .ok_or_else(|| PatcherError::Binary(format!("Missing mapped ELF section {name}.")))?;
        if executable && (entry.sh_type != 1 || (entry.flags & 4) == 0) {
            return Err(PatcherError::Binary(format!(
                "ELF section {name} is not executable code."
            )));
        }
        self.map_section(entry, executable)
    }

    pub fn data_segments(&self) -> Vec<MappedSection<'a>> {
        self.loads
            .iter()
            .filter(|l| !l.executable)
            .map(|l| MappedSection {
                address: l.address,
                file_offset: l.offset,
                bytes: &self.bytes[l.offset..l.offset + l.size],
            })
            .collect()
    }

    pub fn relocation_sections(&self) -> Result<Vec<RelocationSection<'a>>> {
        let mut out = Vec::new();
        for sec in &self.sections {
            if (sec.sh_type == 4 || sec.sh_type == 0x6000_0002)
                && (sec.flags & 2) != 0
                && sec.size > 0
            {
                let mapped = self.map_section(sec, false)?;
                out.push(RelocationSection {
                    packed: sec.sh_type == 0x6000_0002,
                    bytes: mapped.bytes,
                });
            }
        }
        Ok(out)
    }

    pub fn unwind_function_lookup(&self, code: &MappedSection<'a>) -> Result<ElfFunctionLookup<'a>> {
        let table = self.section(".eh_frame_hdr", false)?;
        if table.bytes.len() < 12 || read_u32_be(table.bytes, 0)? != 0x011b_033b {
            return Err(PatcherError::Binary(
                "Unsupported Phoenix host .eh_frame_hdr encoding.".into(),
            ));
        }
        let count = read_u32_le(table.bytes, 8)? as usize;
        if count > (table.bytes.len() - 12) / 8 {
            return Err(PatcherError::Binary(
                "Truncated Phoenix host .eh_frame_hdr.".into(),
            ));
        }
        let frame = self.section(".eh_frame", false)?;
        Ok(ElfFunctionLookup {
            hdr_address: table.address,
            hdr_bytes: table.bytes,
            frame_address: frame.address,
            frame_bytes: frame.bytes,
            count,
            code_start: code.address,
            code_end: code.address + code.bytes.len() as u64,
        })
    }
}

impl<'a> ElfFunctionLookup<'a> {
    fn start_at(&self, index: usize) -> Result<u64> {
        let rel = read_i32_le(self.hdr_bytes, 12 + index * 8)? as i64;
        Ok((self.hdr_address as i64).wrapping_add(rel) as u64)
    }

    fn end_at(&self, index: usize, start: u64) -> Result<u64> {
        let rel = read_i32_le(self.hdr_bytes, 16 + index * 8)? as i64;
        let address = (self.hdr_address as i64).wrapping_add(rel) as u64;
        if address < self.frame_address {
            return Err(PatcherError::Binary(
                "Phoenix host function has no .eh_frame record.".into(),
            ));
        }
        let offset = (address - self.frame_address) as usize;
        if offset + 16 > self.frame_bytes.len() {
            return Err(PatcherError::Binary(
                "Phoenix host function has no .eh_frame record.".into(),
            ));
        }
        let size = read_u32_le(self.frame_bytes, offset)? as usize;
        let init_rel = read_i32_le(self.frame_bytes, offset + 8)? as i64;
        let initial_location = (address as i64).wrapping_add(8).wrapping_add(init_rel) as u64;
        let length = read_i32_le(self.frame_bytes, offset + 12)?;
        if size < 12
            || size > self.frame_bytes.len() - offset - 4
            || initial_location != start
            || length <= 0
        {
            return Err(PatcherError::Binary(
                "Unsupported Phoenix host .eh_frame function record.".into(),
            ));
        }
        Ok(start + length as u64)
    }

    pub fn find(&self, reference: CodeRange, patch_size: usize) -> Result<CodeRange> {
        let mut low = 0usize;
        let mut high = self.count;
        while low < high {
            let mid = (low + high) / 2;
            if self.start_at(mid)? <= reference.start {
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
        let start = self.start_at(index)?;
        let end = self.end_at(index, start)?;
        if start < self.code_start
            || end > self.code_end
            || reference.end > end
            || start + patch_size as u64 > end
        {
            return Err(PatcherError::Binary(
                "Phoenix host experiment reference is outside a patchable function.".into(),
            ));
        }
        Ok(CodeRange { start, end })
    }
}

pub fn relative_relocations(
    sections: &[RelocationSection<'_>],
    relative_type: u64,
    expansion_limit: usize,
) -> Result<Vec<(u64, u64)>> {
    let mut results = Vec::new();
    let mut budget = expansion_limit;
    for sec in sections {
        if sec.packed {
            decode_packed_relocations(sec.bytes, relative_type, &mut budget, &mut results)?;
        } else {
            if sec.bytes.len() % 24 != 0 {
                return Err(PatcherError::Binary(
                    "Invalid ELF64 RELA section size.".into(),
                ));
            }
            for offset in (0..sec.bytes.len()).step_by(24) {
                if read_u64_le(sec.bytes, offset + 8)? == relative_type {
                    let address = read_u64_le(sec.bytes, offset)?;
                    let addend = read_i64_le(sec.bytes, offset + 16)?;
                    if addend >= 0 {
                        results.push((address, addend as u64));
                    }
                }
            }
        }
    }
    Ok(results)
}

fn read_sleb128(data: &[u8], cursor: &mut usize) -> Result<i64> {
    let mut value: i64 = 0;
    let mut shift = 0u32;
    while *cursor < data.len() && shift <= 56 {
        let byte = data[*cursor];
        *cursor += 1;
        let payload = (byte & 0x7f) as i64;
        if (byte & 0x80) == 0 {
            let signed = if payload >= 0x40 {
                payload - 0x80
            } else {
                payload
            };
            return value
                .checked_add(signed.wrapping_shl(shift))
                .ok_or_else(|| {
                    PatcherError::Binary("Signed LEB128 overflow in packed ELF relocations.".into())
                });
        }
        value |= payload << shift;
        shift += 7;
    }
    Err(PatcherError::Binary(
        "Invalid signed LEB128 in packed ELF relocations.".into(),
    ))
}

fn decode_packed_relocations(
    data: &[u8],
    relative_type: u64,
    budget: &mut usize,
    out: &mut Vec<(u64, u64)>,
) -> Result<()> {
    if data.len() < 4 || &data[0..4] != b"APS2" {
        return Err(PatcherError::Binary(
            "Invalid Android packed ELF relocations.".into(),
        ));
    }
    let mut cursor = 4usize;
    let mut remaining = read_sleb128(data, &mut cursor)?;
    let mut address = read_sleb128(data, &mut cursor)?;
    let mut addend: i64 = 0;
    if remaining < 0 || address < 0 {
        return Err(PatcherError::Binary(
            "Invalid Android packed ELF relocation header.".into(),
        ));
    }
    if remaining as usize > *budget {
        return Err(PatcherError::Binary(
            "Android packed ELF relocations exceed expansion limit.".into(),
        ));
    }
    *budget -= remaining as usize;

    while remaining > 0 {
        let count = read_sleb128(data, &mut cursor)?;
        let flags = read_sleb128(data, &mut cursor)?;
        let has_addend = (flags & 8) != 0;
        let grouped_addend = (flags & 4) != 0;
        if count <= 0 || count > remaining || !(0..=15).contains(&flags) || (grouped_addend && !has_addend) {
            return Err(PatcherError::Binary(
                "Invalid Android packed ELF relocation group.".into(),
            ));
        }
        remaining -= count;

        let offset_delta = if (flags & 2) != 0 {
            Some(read_sleb128(data, &mut cursor)?)
        } else {
            None
        };
        let info = if (flags & 1) != 0 {
            Some(read_sleb128(data, &mut cursor)?)
        } else {
            None
        };
        if grouped_addend {
            addend += read_sleb128(data, &mut cursor)?;
        } else if !has_addend {
            addend = 0;
        }

        for _ in 0..count {
            address += match offset_delta {
                Some(d) => d,
                None => read_sleb128(data, &mut cursor)?,
            };
            let rel_info = match info {
                Some(i) => i,
                None => read_sleb128(data, &mut cursor)?,
            };
            if has_addend && !grouped_addend {
                addend += read_sleb128(data, &mut cursor)?;
            }
            if address < 0 {
                return Err(PatcherError::Binary(
                    "Invalid Android packed ELF relocation address.".into(),
                ));
            }
            if rel_info >= 0 && rel_info as u64 == relative_type && addend >= 0 {
                out.push((address as u64, addend as u64));
            }
        }
    }
    Ok(())
}
