use crate::native::MappedSection;

#[derive(Debug, Clone, Copy)]
pub struct X64JumpTable {
    pub address: u64,
    pub branch_base: u64,
    pub entry_size: usize,
    pub scale: i64,
    pub end: usize,
    pub index: u8,
    pub table: u8,
    pub target: u8,
}

#[derive(Debug, Clone, Copy)]
pub struct X64VisibilityDispatch {
    pub table: X64JumpTable,
    pub start: usize,
    pub first_panel: i32,
    pub count: usize,
}

fn matches_bytes(bytes: &[u8], offset: usize, expected: &[u8]) -> bool {
    bytes
        .get(offset..offset + expected.len())
        .is_some_and(|slice| slice == expected)
}

pub fn read_x64_jump_table(code: &MappedSection<'_>, offset: usize) -> Option<X64JumpTable> {
    let bytes = code.bytes;
    if offset + 16 > bytes.len()
        || (bytes[offset] & 0xfb) != 0x48
        || bytes[offset + 1] != 0x8d
    {
        return None;
    }

    let lea = bytes[offset + 2];
    let table = ((bytes[offset] & 4) << 1) | ((lea >> 3) & 7);
    let rex = bytes[offset + 7];
    let operand = bytes[offset + 9];
    let sib = bytes[offset + 10];
    let target = ((rex & 4) << 1) | ((operand >> 3) & 7);
    let index = ((rex & 2) << 2) | ((sib >> 3) & 7);

    let move_rex = 0x48 | ((target >> 3) << 2) | ((index >> 3) << 1) | (table >> 3);
    let move_operand = 4 | ((target & 7) << 3);
    let move_sib = 0x80 | ((index & 7) << 3) | (table & 7);

    if (lea & 0xc7) != 5
        || !matches_bytes(bytes, offset + 7, &[move_rex, 0x63, move_operand, move_sib])
        || (table & 7) == 5
        || table == 4
        || index == 4
        || target == 4
        || table == index
        || target == table
    {
        return None;
    }

    let add = offset + 11;
    let opcode = *bytes.get(add + 1)?;
    if opcode != 0x01 && opcode != 0x03 {
        return None;
    }
    let (reg, rm) = if opcode == 0x01 {
        (table, target)
    } else {
        (target, table)
    };
    let add_rex = 0x48 | ((reg >> 3) << 2) | (rm >> 3);
    let add_operand = 0xc0 | ((reg & 7) << 3) | (rm & 7);
    if !matches_bytes(bytes, add, &[add_rex, opcode, add_operand]) {
        return None;
    }

    let jump_len = if target < 8 {
        if !matches_bytes(bytes, add + 3, &[0xff, 0xe0 | target]) {
            return None;
        }
        2
    } else {
        if !matches_bytes(bytes, add + 3, &[0x41, 0xff, 0xe0 | (target & 7)]) {
            return None;
        }
        3
    };

    let disp = i32::from_le_bytes([
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
    ]) as i64;
    let table_address = (code.address as i64)
        .wrapping_add(offset as i64)
        .wrapping_add(7)
        .wrapping_add(disp) as u64;

    Some(X64JumpTable {
        address: table_address,
        branch_base: table_address,
        entry_size: 4,
        scale: 1,
        end: add + 3 + jump_len,
        index,
        table,
        target,
    })
}

pub fn read_x64_visibility_dispatch(
    code: &MappedSection<'_>,
    offset: usize,
) -> Option<X64VisibilityDispatch> {
    let table = read_x64_jump_table(code, offset)?;
    if table.index == 0 || table.table == 0 || table.target == 0 {
        return None;
    }

    let bytes = code.bytes;
    let compare = offset.checked_sub(5)?;
    let index = table.index & 7;
    let extended_index = usize::from(table.index >= 8);
    let lea = compare.checked_sub(3 + extended_index * 2)?;
    let start = lea.checked_sub(2)?;

    let operand = *bytes.get(lea + extended_index + 1)?;
    let displacement = *bytes.get(lea + extended_index + 2)?;
    let first_panel = -(displacement as i8 as i32);
    let limit = *bytes.get(compare + 2)?;

    if !matches_bytes(bytes, start, &[0xb0, 0x01])
        || (extended_index != 0
            && (bytes[lea] != 0x44 || *bytes.get(compare.checked_sub(1)?)? != 0x41))
        || bytes[lea + extended_index] != 0x8d
        || (operand & 0xf8) != (0x40 | (index << 3))
        || (operand & 7) == 4
        || first_panel < 0
        || limit > 0x7f
        || !matches_bytes(bytes, compare, &[0x83, 0xf8 | index, limit, 0x77])
    {
        return None;
    }

    Some(X64VisibilityDispatch {
        table,
        start,
        first_panel,
        count: limit as usize + 1,
    })
}

pub fn x64_returns_true(code: &MappedSection<'_>, target: u64, function_start: u64) -> bool {
    if target < code.address || function_start < code.address {
        return false;
    }
    let offset = (target - code.address) as usize;
    let fn_offset = (function_start - code.address) as usize;
    code.bytes.get(offset).copied() == Some(0xc3)
        || (matches_bytes(code.bytes, fn_offset, &[0x55, 0x48, 0x89, 0xe5])
            && matches_bytes(code.bytes, offset, &[0x5d, 0xc3]))
}
