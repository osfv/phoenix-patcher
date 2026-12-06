use std::collections::HashMap;

use crate::error::{PatcherError, Result};
use crate::native::{CodeRange, MappedSection, read_u16_le, read_u32_le, read_u64_le};

struct MachOSegment<'a> {
    address: u64,
    file_offset: usize,
    executable: bool,
    bytes: &'a [u8],
}

struct MachOSection<'a> {
    address: u64,
    file_offset: usize,
    executable: bool,
    bytes: &'a [u8],
}

pub struct MachOImage<'a> {
    pub machine: u32,
    text_base: u64,
    pointer_format: Option<u16>,
    function_starts: Option<&'a [u8]>,
    segments: Vec<MachOSegment<'a>>,
    sections: HashMap<String, MachOSection<'a>>,
}

pub struct MachOFunctionLookup {
    starts: Vec<u64>,
    code_start: u64,
    code_end: u64,
}

fn read_name_16(bytes: &[u8], offset: usize) -> Result<String> {
    let field = bytes
        .get(offset..offset + 16)
        .ok_or_else(|| PatcherError::Binary("Truncated Mach-O name field.".into()))?;
    let end = field.iter().position(|&b| b == 0).unwrap_or(16);
    Ok(String::from_utf8_lossy(&field[..end]).into_owned())
}

impl<'a> MachOImage<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() < 32 || read_u32_le(bytes, 0)? != 0xfeed_facf {
            return Err(PatcherError::Binary(
                "Expected a 64-bit Mach-O executable.".into(),
            ));
        }

        let machine = read_u32_le(bytes, 4)?;
        let ncmds = read_u32_le(bytes, 16)?;
        let mut segments = Vec::new();
        let mut sections = HashMap::new();
        let mut function_starts = None;
        let mut pointer_format = None;
        let mut text_base = 0u64;

        let mut command = 32usize;
        for _ in 0..ncmds {
            let cmd_type = read_u32_le(bytes, command)?;
            let cmd_size = read_u32_le(bytes, command + 4)? as usize;
            if cmd_size < 8 || command + cmd_size > bytes.len() {
                return Err(PatcherError::Binary("Invalid Mach-O load command.".into()));
            }
            if cmd_type == 0x19 {
                let seg_name = read_name_16(bytes, command + 8)?;
                let address = read_u64_le(bytes, command + 24)?;
                let offset = read_u64_le(bytes, command + 40)? as usize;
                let file_size = read_u64_le(bytes, command + 48)? as usize;
                let initprot = read_u32_le(bytes, command + 60)?;
                let executable = (initprot & 4) != 0;
                if offset.checked_add(file_size).is_none_or(|e| e > bytes.len()) {
                    return Err(PatcherError::Binary(
                        "Mach-O segment is outside the file.".into(),
                    ));
                }
                if seg_name == "__TEXT" {
                    text_base = address;
                }
                if file_size > 0 && seg_name != "__LINKEDIT" {
                    segments.push(MachOSegment {
                        address,
                        file_offset: offset,
                        executable,
                        bytes: &bytes[offset..offset + file_size],
                    });
                }
                let nsects = read_u32_le(bytes, command + 64)? as usize;
                for idx in 0..nsects {
                    let header = command + 72 + idx * 80;
                    if header + 80 > command + cmd_size {
                        return Err(PatcherError::Binary(
                            "Mach-O section header exceeds load command.".into(),
                        ));
                    }
                    let flags = read_u32_le(bytes, header + 64)?;
                    let sec_type = flags & 0xff;
                    if matches!(sec_type, 0x01 | 0x0c | 0x12) {
                        continue;
                    }
                    let sec_offset = read_u32_le(bytes, header + 48)? as usize;
                    let sec_size = read_u64_le(bytes, header + 40)? as usize;
                    if sec_offset
                        .checked_add(sec_size)
                        .is_none_or(|e| e > bytes.len())
                    {
                        return Err(PatcherError::Binary(
                            "Mach-O section is outside the file.".into(),
                        ));
                    }
                    let key = format!(
                        "{},{}",
                        read_name_16(bytes, header + 16)?,
                        read_name_16(bytes, header)?
                    );
                    sections.insert(
                        key,
                        MachOSection {
                            address: read_u64_le(bytes, header + 32)?,
                            file_offset: sec_offset,
                            executable: (flags & 0x8000_0400) != 0,
                            bytes: &bytes[sec_offset..sec_offset + sec_size],
                        },
                    );
                }
            } else if cmd_type == 0x26 {
                let offset = read_u32_le(bytes, command + 8)? as usize;
                let size = read_u32_le(bytes, command + 12)? as usize;
                if offset.checked_add(size).is_none_or(|e| e > bytes.len()) {
                    return Err(PatcherError::Binary(
                        "Mach-O LC_FUNCTION_STARTS is outside the file.".into(),
                    ));
                }
                function_starts = Some(&bytes[offset..offset + size]);
            } else if cmd_type == 0x8000_0034 {
                let fixups = read_u32_le(bytes, command + 8)? as usize;
                let starts_rel = read_u32_le(bytes, fixups + 4)? as usize;
                let starts = fixups + starts_rel;
                let seg_count = read_u32_le(bytes, starts)? as usize;
                for seg in 0..seg_count {
                    let seg_off = read_u32_le(bytes, starts + 4 + seg * 4)? as usize;
                    if seg_off != 0 {
                        pointer_format = Some(read_u16_le(bytes, starts + seg_off + 6)?);
                    }
                }
            }
            command += cmd_size;
        }

        if let Some(fmt) = pointer_format
            && fmt != 2
            && fmt != 6
        {
            return Err(PatcherError::Binary(format!(
                "Unsupported Mach-O chained pointer format {fmt}."
            )));
        }

        Ok(Self {
            machine,
            text_base,
            pointer_format,
            function_starts,
            segments,
            sections,
        })
    }

    pub fn section(&self, name: &str, executable: bool) -> Result<MappedSection<'a>> {
        let entry = self
            .sections
            .get(name)
            .filter(|s| !s.bytes.is_empty() && (!executable || s.executable))
            .ok_or_else(|| PatcherError::Binary(format!("Missing Mach-O section {name}.")))?;
        Ok(MappedSection {
            address: entry.address,
            file_offset: entry.file_offset,
            bytes: entry.bytes,
        })
    }

    pub fn data_segments(&self) -> Vec<MappedSection<'a>> {
        self.segments
            .iter()
            .filter(|s| !s.executable)
            .map(|s| MappedSection {
                address: s.address,
                file_offset: s.file_offset,
                bytes: s.bytes,
            })
            .collect()
    }

    pub fn decode_pointer(&self, value: u64) -> Option<u64> {
        let Some(fmt) = self.pointer_format else {
            return Some(value);
        };
        if (value >> 63) != 0 {
            return None;
        }
        let target = (value & 0x000f_ffff_ffff) | (((value >> 36) & 0xff) << 56);
        if fmt == 6 {
            self.text_base.checked_add(target)
        } else {
            Some(target)
        }
    }

    pub fn function_lookup(&self, code: &MappedSection<'a>) -> Result<MachOFunctionLookup> {
        let data = self.function_starts.ok_or_else(|| {
            PatcherError::Binary("Phoenix host patching requires Mach-O function starts.".into())
        })?;
        let mut starts = Vec::new();
        let mut address = self.text_base;
        let mut offset = 0usize;
        while offset < data.len() && data[offset] != 0 {
            let mut delta = 0u64;
            let mut shift = 0u32;
            loop {
                if offset >= data.len() || shift >= 64 {
                    return Err(PatcherError::Binary(
                        "Invalid ULEB128 in Mach-O function starts.".into(),
                    ));
                }
                let byte = data[offset];
                offset += 1;
                delta |= ((byte & 0x7f) as u64) << shift;
                shift += 7;
                if (byte & 0x80) == 0 {
                    break;
                }
            }
            address = address.wrapping_add(delta);
            starts.push(address);
        }

        Ok(MachOFunctionLookup {
            starts,
            code_start: code.address,
            code_end: code.address + code.bytes.len() as u64,
        })
    }
}

impl MachOFunctionLookup {
    pub fn find(&self, reference: CodeRange, patch_size: usize) -> Result<CodeRange> {
        let idx = self.starts.partition_point(|&s| s <= reference.start);
        if idx == 0 {
            return Err(PatcherError::Binary(
                "Phoenix host experiment reference has no function boundary.".into(),
            ));
        }
        let index = idx - 1;
        let start = self.starts[index];
        let next = self.starts.get(index + 1).copied().unwrap_or(self.code_end);
        let end = next.min(self.code_end);
        if start < self.code_start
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
