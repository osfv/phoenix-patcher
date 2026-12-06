use crate::native::references::arm64_pc_relative_address;
use crate::native::{CodeRange, MappedSection};

#[derive(Debug, Clone)]
pub struct Arm64JumpTable {
    pub address: u64,
    pub branch_base: u64,
    pub entry_size: usize,
    pub scale: i64,
    pub end: usize,
    pub index: u32,
    pub written: Vec<u32>,
    pub known_one: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct Arm64VisibilityDispatch {
    pub table: Arm64JumpTable,
    pub start: usize,
    pub first_panel: i32,
    pub count: usize,
    pub written: Vec<u32>,
}

fn is_inst(instruction: u32, mask: u32, opcode: u32) -> bool {
    ((instruction ^ opcode) & mask) == 0
}

fn reg(instruction: u32, shift: u32) -> u32 {
    (instruction >> shift) & 31
}

fn imm12(instruction: u32) -> u32 {
    (instruction >> 10) & 0xfff
}

fn move_one(instruction: u32) -> Option<u32> {
    if is_inst(instruction, 0xffff_ffe0, 0x5280_0020) {
        Some(reg(instruction, 0))
    } else {
        None
    }
}

fn read_inst(bytes: &[u8], offset: usize) -> Option<u32> {
    let s = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub fn read_arm64_jump_table(code: &MappedSection<'_>, offset: usize) -> Option<Arm64JumpTable> {
    let bytes = code.bytes;
    if offset + 32 > bytes.len() {
        return None;
    }
    let page = read_inst(bytes, offset)?;
    if !is_inst(page, 0x9f00_0000, 0x9000_0000) {
        return None;
    }

    let add = read_inst(bytes, offset + 4)?;
    let table = reg(page, 0);
    if !is_inst(add, 0xffc0_03ff, 0x9100_0000 | (table << 5) | table) {
        return None;
    }

    let extra = read_inst(bytes, offset + 8)?;
    let bit_extract = is_inst(extra, 0xffc0_0000, 0xd340_0000);
    let base_offset = offset + if bit_extract { 12 } else { 8 };
    let base = read_inst(bytes, base_offset)?;
    let load = read_inst(bytes, base_offset + 4)?;
    let add_offset = read_inst(bytes, base_offset + 8)?;
    let target = reg(base, 0);
    let index = reg(load, 16);
    let entry_size = if is_inst(load, 0xffe0_fc00, 0x3860_6800) {
        1
    } else if is_inst(load, 0xffe0_fc00, 0x7860_7800) {
        2
    } else {
        0
    };

    if entry_size == 0
        || !is_inst(base, 0x9f00_0000, 0x1000_0000)
        || reg(load, 5) != table
        || table == index
        || target == table
        || target == index
        || reg(load, 0) == target
        || (bit_extract && (reg(extra, 0) == table || reg(extra, 0) == index))
        || add_offset != (0x8b00_0800 | (reg(load, 0) << 16) | (target << 5) | target)
    {
        return None;
    }

    let known_one = move_one(read_inst(bytes, base_offset + 12)?);
    let branch_offset = base_offset + if known_one.is_none() { 12 } else { 16 };
    let branch = read_inst(bytes, branch_offset)?;
    if branch != (0xd61f_0000 | (target << 5)) || known_one == Some(target) {
        return None;
    }

    let mut written = vec![table, target, reg(load, 0)];
    if bit_extract {
        written.push(reg(extra, 0));
    }

    Some(Arm64JumpTable {
        address: arm64_pc_relative_address(page, code.address + offset as u64)
            .wrapping_add(imm12(add) as u64),
        branch_base: arm64_pc_relative_address(base, code.address + base_offset as u64),
        entry_size,
        scale: 4,
        end: branch_offset + 4,
        index,
        written,
        known_one,
    })
}

pub fn read_arm64_visibility_dispatch(
    code: &MappedSection<'_>,
    offset: usize,
) -> Option<Arm64VisibilityDispatch> {
    if offset < 20 {
        return None;
    }
    let table = read_arm64_jump_table(code, offset)?;
    let bytes = code.bytes;

    let pre = read_inst(bytes, offset - 4)?;
    let bit_extract = is_inst(pre, 0xffc0_0000, 0xd340_0000);
    let bounds = offset - if bit_extract { 8 } else { 4 };
    let compare = read_inst(bytes, bounds.checked_sub(4)?)?;
    let maybe_cset = read_inst(bytes, bounds.checked_sub(8)?)?;
    let cset = is_inst(maybe_cset, 0xffff_0fe0, 0x1a9f_07e0);
    let start = bounds.checked_sub(if cset { 12 } else { 8 })?;
    let sub = read_inst(bytes, start)?;

    if !is_inst(read_inst(bytes, bounds)?, 0xff00_001f, 0x5400_0008)
        || !is_inst(compare, 0xffc0_03ff, 0x7100_001f | (table.index << 5))
        || !is_inst(sub, 0xffc0_001f, 0x5100_0000 | table.index)
        || (cset && reg(maybe_cset, 0) == table.index)
        || (bit_extract && reg(pre, 0) == table.index)
    {
        return None;
    }

    let mut written = Vec::with_capacity(table.written.len() + 3);
    written.push(table.index);
    written.extend_from_slice(&table.written);
    if cset {
        written.push(reg(maybe_cset, 0));
    }
    if bit_extract {
        written.push(reg(pre, 0));
    }

    Some(Arm64VisibilityDispatch {
        first_panel: imm12(sub) as i32,
        count: imm12(compare) as usize + 1,
        table,
        start,
        written,
    })
}

pub fn arm64_visible_target(
    code: &MappedSection<'_>,
    dispatch: &Arm64VisibilityDispatch,
    range: CodeRange,
    target_address: u64,
) -> bool {
    let bytes = code.bytes;
    let first = (range.start - code.address) as usize;
    let end = (range.end - code.address) as usize;
    let mut known_one = dispatch.table.known_one;

    for offset in [first, first + 4] {
        if known_one.is_some() || offset + 8 > dispatch.start {
            break;
        }
        let Some(inst0) = read_inst(bytes, offset) else {
            break;
        };
        let Some(branch) = read_inst(bytes, offset + 4) else {
            break;
        };
        if let Some(initialized) = move_one(inst0) {
            let disp = (((branch << 13) as i32) >> 18) * 4;
            let target = (offset as i64 + 4 + disp as i64) as usize;
            if is_inst(branch, 0x7f00_0000, 0x3600_0000)
                && target == dispatch.start
                && !dispatch.written.contains(&initialized)
            {
                known_one = Some(initialized);
            }
        }
    }

    if target_address < code.address {
        return false;
    }
    let mut offset = (target_address - code.address) as usize;
    if offset < first || offset + 4 > end {
        return false;
    }
    let Some(first_inst) = read_inst(bytes, offset) else {
        return false;
    };
    let initialized = move_one(first_inst);
    let result = initialized.or(known_one);
    if initialized.is_some() {
        offset += 4;
    }
    let Some(result_reg) = result else {
        return false;
    };
    if result_reg == 31 || offset + 4 > end {
        return false;
    }

    let Some(branch) = read_inst(bytes, offset) else {
        return false;
    };
    let outlined = is_inst(branch, 0xfc00_0000, 0x1400_0000);
    if outlined {
        let disp = (((branch << 6) as i32) >> 6) * 4;
        let next = offset as i64 + disp as i64;
        if next < 0 {
            return false;
        }
        offset = next as usize;
    }

    let limit = if outlined { bytes.len() } else { end };
    if offset + 8 > limit {
        return false;
    }
    let Some(and_inst) = read_inst(bytes, offset) else {
        return false;
    };
    let Some(ret_inst) = read_inst(bytes, offset + 4) else {
        return false;
    };
    and_inst == (0x1200_0000 | (result_reg << 5)) && ret_inst == 0xd65f_03c0
}
