pub mod arm64;
pub mod x64;

use std::collections::HashSet;

use crate::error::{PatcherError, Result};
use crate::native::host::Arch;
use crate::native::references::{arm64_references, x64_references};
use crate::native::{
    CodeRange, FunctionLookup, ImageFormat, MappedSection, NativeImage, Reference,
    byte_sequence_offsets, read_i32_le, read_u16_le,
};

const TITLES: [&str; 3] = [
    "DESKTOP_EXPERIMENTS",
    "Build Overrides",
    "Developer Options",
];
const MAX_PANELS: usize = 256;

#[derive(Debug, Clone, Copy)]
struct GenericJumpTable {
    address: u64,
    branch_base: u64,
    entry_size: usize,
    scale: i64,
    end: usize,
}

struct TargetsResult {
    file_offset: usize,
    targets: Vec<u64>,
}

#[derive(Debug, Clone, Copy)]
pub struct ExperimentsPatchReport {
    pub file_offset: usize,
    pub entry_size: usize,
    pub already_patched: bool,
}

fn string_addresses(sections: &[MappedSection<'_>], needle: &str) -> Vec<u64> {
    let bytes = needle.as_bytes();
    let mut out = Vec::new();
    for sec in sections {
        for off in byte_sequence_offsets(sec.bytes, bytes) {
            out.push(sec.address + off as u64);
        }
    }
    out
}

fn read_targets(
    sections: &[MappedSection<'_>],
    table: GenericJumpTable,
    start: u64,
    end: u64,
    count: usize,
) -> Option<TargetsResult> {
    let section = sections.iter().find(|s| {
        table.address >= s.address && table.address < s.address + s.bytes.len() as u64
    })?;
    let offset = (table.address - section.address) as usize;
    let limit = (offset + count * table.entry_size).min(section.bytes.len());
    let mut targets = Vec::new();
    let mut entry = offset;
    while entry + table.entry_size <= limit {
        let disp: i64 = match table.entry_size {
            1 => section.bytes[entry] as i64,
            2 => read_u16_le(section.bytes, entry).ok()? as i64,
            4 => read_i32_le(section.bytes, entry).ok()? as i64,
            _ => return None,
        };
        let target = (table.branch_base as i64).wrapping_add(disp.wrapping_mul(table.scale)) as u64;
        if target < start || target >= end {
            break;
        }
        targets.push(target);
        entry += table.entry_size;
    }
    Some(TargetsResult {
        file_offset: section.file_offset + offset,
        targets,
    })
}

fn find_references(arch: Arch, code: &MappedSection<'_>, slots: &HashSet<u64>) -> Vec<Reference> {
    match arch {
        Arch::X64 => x64_references(code, slots),
        Arch::Arm64 => arm64_references(code, slots),
    }
}

fn read_title_jump_table(
    arch: Arch,
    code: &MappedSection<'_>,
    offset: usize,
) -> Option<GenericJumpTable> {
    match arch {
        Arch::X64 => x64::read_x64_jump_table(code, offset).map(|t| GenericJumpTable {
            address: t.address,
            branch_base: t.branch_base,
            entry_size: t.entry_size,
            scale: t.scale,
            end: t.end,
        }),
        Arch::Arm64 => arm64::read_arm64_jump_table(code, offset).map(|t| GenericJumpTable {
            address: t.address,
            branch_base: t.branch_base,
            entry_size: t.entry_size,
            scale: t.scale,
            end: t.end,
        }),
    }
}

fn find_title_table(
    arch: Arch,
    code: &MappedSection<'_>,
    strings: &[MappedSection<'_>],
    sections: &[MappedSection<'_>],
    lookup: &FunctionLookup<'_>,
) -> Result<(GenericJumpTable, [usize; 3])> {
    let labels: Vec<Vec<u64>> = TITLES
        .iter()
        .map(|title| string_addresses(strings, title))
        .collect();
    let all_label_addrs: HashSet<u64> = labels.iter().flatten().copied().collect();
    let references = find_references(arch, code, &all_label_addrs);

    let step = match arch {
        Arch::X64 => 1,
        Arch::Arm64 => 4,
    };

    let mut candidates: Vec<(GenericJumpTable, [usize; 3])> = Vec::new();
    let mut checked_functions = HashSet::new();

    for reference in references.iter().filter(|r| labels[0].contains(&r.target)) {
        let range = lookup.find(
            CodeRange {
                start: reference.start,
                end: reference.end,
            },
            0,
        )?;
        if !checked_functions.insert(range.start) {
            continue;
        }
        let within: Vec<&Reference> = references
            .iter()
            .filter(|r| r.start >= range.start && r.end <= range.end)
            .collect();
        let branches: Vec<Vec<&Reference>> = labels
            .iter()
            .map(|addrs| {
                within
                    .iter()
                    .copied()
                    .filter(|r| addrs.contains(&r.target))
                    .collect()
            })
            .collect();
        if branches.iter().any(|m| m.is_empty()) {
            continue;
        }
        let first_title = within.iter().map(|r| r.start).min().unwrap() - code.address;
        let start_off = (range.start - code.address) as usize;
        let first_title_off = first_title as usize;

        let mut offset = start_off;
        while offset < first_title_off {
            if let Some(table) = read_title_jump_table(arch, code, offset)
                && table.end <= first_title_off
                && let Some(entries) = read_targets(
                    sections,
                    table,
                    code.address + table.end as u64,
                    range.end,
                    MAX_PANELS,
                )
                && !entries.targets.is_empty()
            {
                let mut panels = [None; 3];
                for (i, matches) in branches.iter().enumerate() {
                    let mut indices = HashSet::new();
                    for m in matches {
                        let best = entries
                            .targets
                            .iter()
                            .copied()
                            .filter(|&e| e <= m.start)
                            .max();
                        if let Some(target) = best {
                            let first_idx = entries.targets.iter().position(|&e| e == target);
                            let last_idx = entries.targets.iter().rposition(|&e| e == target);
                            if first_idx == last_idx
                                && let Some(idx) = first_idx
                            {
                                indices.insert(idx);
                            } else {
                                indices.insert(usize::MAX);
                            }
                        } else {
                            indices.insert(usize::MAX);
                        }
                    }
                    if indices.len() == 1 {
                        let idx = *indices.iter().next().unwrap();
                        if idx != usize::MAX {
                            panels[i] = Some(idx);
                        }
                    }
                }
                if let [Some(a), Some(b), Some(c)] = panels
                    && a != b
                    && b != c
                    && a != c
                {
                    candidates.push((table, [a, b, c]));
                }
            }
            offset += step;
        }
    }

    if candidates.len() == 1 {
        return Ok(candidates[0]);
    }
    if candidates.is_empty()
        && ["devtools-experiments", "settings-show-dev-tools"]
            .iter()
            .all(|t| !string_addresses(strings, t).is_empty())
    {
        return Err(PatcherError::ExperimentsPatch(
            "This build puts Experiments inside Dev Tools. It has no supported standalone Experiments entry."
                .into(),
        ));
    }
    Err(PatcherError::ExperimentsPatch(
        "Could not uniquely identify the Phoenix settings panel titles.".into(),
    ))
}

fn visibility_range(
    code: &MappedSection<'_>,
    lookup: &FunctionLookup<'_>,
    start: usize,
    end: usize,
    allow_leaf: bool,
) -> Result<CodeRange> {
    let reference = CodeRange {
        start: code.address + start as u64,
        end: code.address + end as u64,
    };
    match lookup.find(reference, 0) {
        Ok(range) => Ok(range),
        Err(err) if allow_leaf && err.to_string().contains("no function boundary") => {
            Ok(CodeRange {
                start: code.address.max(reference.start.saturating_sub(128)),
                end: (code.address + code.bytes.len() as u64).min(reference.end + 128),
            })
        }
        Err(err) => Err(err),
    }
}

/// Patches Phoenix Settings visibility table so the Experiments panel is shown.
pub fn patch_experiment_settings(bytes: &mut [u8]) -> Result<ExperimentsPatchReport> {
    let (dst_offset, src_offset, entry_size) = {
        let image = NativeImage::parse(bytes)?;
        let format = image.format();
        if !image.is_64_bit() {
            return Err(PatcherError::ExperimentsPatch(
                "Experiments settings patching requires a 64-bit x64 or ARM64 executable.".into(),
            ));
        }
        let arch = Arch::from_machine(format, image.machine()).ok_or_else(|| {
            PatcherError::ExperimentsPatch(
                "Experiments settings patching requires an x64 or ARM64 Phoenix executable.".into(),
            )
        })?;

        let code = image.section(image.text_section_name(), true)?;
        let rodata = image.section(image.constants_section_name(), false)?;
        let strings = if format == ImageFormat::MachO {
            vec![image.section("__TEXT,__cstring", false)?, rodata]
        } else {
            vec![rodata]
        };
        let sections = if format == ImageFormat::MachO {
            vec![rodata, code]
        } else {
            vec![rodata]
        };
        let lookup = image.function_lookup(&code)?;

        let (title_table, panels) = find_title_table(arch, &code, &strings, &sections, &lookup)?;

        let max_panel = panels.iter().copied().max().unwrap();
        let mut nearby = HashSet::new();
        for count in (max_panel + 1)..=MAX_PANELS {
            nearby.insert(title_table.address + (count * title_table.entry_size) as u64);
        }

        let mut candidates: Vec<(usize, usize, usize)> = Vec::new();
        for reference in find_references(arch, &code, &nearby) {
            let rel = (reference.start - code.address) as usize;
            match arch {
                Arch::X64 => {
                    let Some(dispatch) = x64::read_x64_visibility_dispatch(&code, rel) else {
                        continue;
                    };
                    if dispatch.table.address != reference.target || dispatch.count > MAX_PANELS {
                        continue;
                    }
                    let indices: Vec<isize> = panels
                        .iter()
                        .map(|&p| p as isize - dispatch.first_panel as isize)
                        .collect();
                    if indices
                        .iter()
                        .any(|&idx| idx < 0 || idx as usize >= dispatch.count)
                    {
                        continue;
                    }
                    let range = visibility_range(
                        &code,
                        &lookup,
                        dispatch.start,
                        dispatch.table.end,
                        format == ImageFormat::Pe,
                    )?;
                    let inline = dispatch.table.address >= code.address
                        && dispatch.table.address < code.address + code.bytes.len() as u64;
                    let end = if inline {
                        range.end.min(dispatch.table.address)
                    } else {
                        range.end
                    };
                    let generic = GenericJumpTable {
                        address: dispatch.table.address,
                        branch_base: dispatch.table.branch_base,
                        entry_size: dispatch.table.entry_size,
                        scale: dispatch.table.scale,
                        end: dispatch.table.end,
                    };
                    let Some(entries) =
                        read_targets(&sections, generic, range.start, end, dispatch.count)
                    else {
                        continue;
                    };
                    if entries.targets.len() != dispatch.count {
                        continue;
                    }
                    let [exp_i, bo_i, dev_i] =
                        [indices[0] as usize, indices[1] as usize, indices[2] as usize];
                    let restricted = entries.targets[bo_i];
                    if restricted != entries.targets[dev_i]
                        || x64::x64_returns_true(&code, restricted, range.start)
                    {
                        continue;
                    }
                    let visible: HashSet<u64> = entries
                        .targets
                        .iter()
                        .enumerate()
                        .filter(|&(idx, &t)| {
                            idx != exp_i && x64::x64_returns_true(&code, t, range.start)
                        })
                        .map(|(_, &t)| t)
                        .collect();
                    if visible.len() == 1 {
                        let visible_target = *visible.iter().next().unwrap();
                        if entries.targets[exp_i] == restricted
                            || entries.targets[exp_i] == visible_target
                        {
                            let src_idx = entries
                                .targets
                                .iter()
                                .position(|&t| t == visible_target)
                                .unwrap();
                            candidates.push((
                                entries.file_offset + exp_i * dispatch.table.entry_size,
                                entries.file_offset + src_idx * dispatch.table.entry_size,
                                dispatch.table.entry_size,
                            ));
                        }
                    }
                }
                Arch::Arm64 => {
                    let Some(dispatch) = arm64::read_arm64_visibility_dispatch(&code, rel) else {
                        continue;
                    };
                    if dispatch.table.address != reference.target || dispatch.count > MAX_PANELS {
                        continue;
                    }
                    let indices: Vec<isize> = panels
                        .iter()
                        .map(|&p| p as isize - dispatch.first_panel as isize)
                        .collect();
                    if indices
                        .iter()
                        .any(|&idx| idx < 0 || idx as usize >= dispatch.count)
                    {
                        continue;
                    }
                    let range = visibility_range(
                        &code,
                        &lookup,
                        dispatch.start,
                        dispatch.table.end,
                        format == ImageFormat::Pe,
                    )?;
                    let inline = dispatch.table.address >= code.address
                        && dispatch.table.address < code.address + code.bytes.len() as u64;
                    let end = if inline {
                        range.end.min(dispatch.table.address)
                    } else {
                        range.end
                    };
                    let generic = GenericJumpTable {
                        address: dispatch.table.address,
                        branch_base: dispatch.table.branch_base,
                        entry_size: dispatch.table.entry_size,
                        scale: dispatch.table.scale,
                        end: dispatch.table.end,
                    };
                    let Some(entries) =
                        read_targets(&sections, generic, range.start, end, dispatch.count)
                    else {
                        continue;
                    };
                    if entries.targets.len() != dispatch.count {
                        continue;
                    }
                    let [exp_i, bo_i, dev_i] =
                        [indices[0] as usize, indices[1] as usize, indices[2] as usize];
                    let restricted = entries.targets[bo_i];
                    if restricted != entries.targets[dev_i]
                        || arm64::arm64_visible_target(&code, &dispatch, range, restricted)
                    {
                        continue;
                    }
                    let visible: HashSet<u64> = entries
                        .targets
                        .iter()
                        .enumerate()
                        .filter(|&(idx, &t)| {
                            idx != exp_i
                                && arm64::arm64_visible_target(&code, &dispatch, range, t)
                        })
                        .map(|(_, &t)| t)
                        .collect();
                    if visible.len() == 1 {
                        let visible_target = *visible.iter().next().unwrap();
                        if entries.targets[exp_i] == restricted
                            || entries.targets[exp_i] == visible_target
                        {
                            let src_idx = entries
                                .targets
                                .iter()
                                .position(|&t| t == visible_target)
                                .unwrap();
                            candidates.push((
                                entries.file_offset + exp_i * dispatch.table.entry_size,
                                entries.file_offset + src_idx * dispatch.table.entry_size,
                                dispatch.table.entry_size,
                            ));
                        }
                    }
                }
            }
        }

        if candidates.len() != 1 {
            return Err(PatcherError::ExperimentsPatch(
                "Could not uniquely identify the Phoenix Experiments settings visibility entry."
                    .into(),
            ));
        }
        candidates[0]
    };

    let already_patched =
        bytes[dst_offset..dst_offset + entry_size] == bytes[src_offset..src_offset + entry_size];
    if !already_patched {
        bytes.copy_within(src_offset..src_offset + entry_size, dst_offset);
    }

    Ok(ExperimentsPatchReport {
        file_offset: dst_offset,
        entry_size,
        already_patched,
    })
}
