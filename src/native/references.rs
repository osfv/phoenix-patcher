use std::collections::HashSet;

use crate::native::{MappedSection, Reference};

pub fn arm64_pc_relative_address(instruction: u32, pc: u64) -> u64 {
    let imm = (((instruction >> 5) & 0x7ffff) << 2) | ((instruction >> 29) & 3);
    let disp = (((imm as i32) << 11) >> 11) as i64;
    if (instruction >> 31) != 0 {
        ((pc & !0xfff) as i64).wrapping_add(disp * 4096) as u64
    } else {
        (pc as i64).wrapping_add(disp) as u64
    }
}

pub fn arm64_references(code: &MappedSection<'_>, slots: &HashSet<u64>) -> Vec<Reference> {
    let bytes = code.bytes;
    let mut refs = Vec::new();
    if bytes.len() < 8 {
        return refs;
    }

    let mut offset = 0usize;
    while offset + 8 <= bytes.len() {
        let instruction = u32::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]);
        if (instruction & 0x9f00_0000) == 0x9000_0000 {
            let pc = code.address + offset as u64;
            let page = arm64_pc_relative_address(instruction, pc);
            let register = instruction & 31;
            let end = (offset + 16).min(bytes.len() - 4);
            let mut next = offset + 4;
            while next <= end {
                let partner = u32::from_le_bytes([
                    bytes[next],
                    bytes[next + 1],
                    bytes[next + 2],
                    bytes[next + 3],
                ]);
                if ((partner >> 5) & 31) == register {
                    let displacement = ((partner >> 10) & 0xfff) as u64;
                    let opcode = partner & 0xffc0_0000;
                    if opcode == 0x9100_0000 || opcode == 0xf940_0000 {
                        let target = page.wrapping_add(if opcode == 0xf940_0000 {
                            displacement * 8
                        } else {
                            displacement
                        });
                        if slots.contains(&target) {
                            refs.push(Reference {
                                start: pc,
                                end: code.address + next as u64 + 4,
                                target,
                            });
                            break;
                        }
                    }
                }
                next += 4;
            }
        }
        offset += 4;
    }

    refs
}

pub fn x64_references(code: &MappedSection<'_>, slots: &HashSet<u64>) -> Vec<Reference> {
    let bytes = code.bytes;
    let mut refs = Vec::new();
    if bytes.len() < 7 {
        return refs;
    }

    let limit = bytes.len() - 5;
    for pos in memchr::memchr2_iter(0x8b, 0x8d, &bytes[1..limit]) {
        let index = pos + 1;
        let prefix = bytes[index - 1];
        if (prefix != 0x48 && prefix != 0x4c) || (bytes[index + 1] & 0xc7) != 5 {
            continue;
        }
        let disp = i32::from_le_bytes([
            bytes[index + 2],
            bytes[index + 3],
            bytes[index + 4],
            bytes[index + 5],
        ]) as i64;
        let pc = code.address + (index - 1) as u64;
        let target = (pc as i64).wrapping_add(7).wrapping_add(disp) as u64;
        if slots.contains(&target) {
            refs.push(Reference {
                start: pc,
                end: pc + 7,
                target,
            });
        }
    }

    refs
}
