use std::fs::{self, File};
use std::io::Write;

use base64::Engine as _;
use brotli::CompressorWriter;
use phoenix_patcher::archive::{
    DesktopPatchOptions, NoopObserver, extract_and_patch_directory, pack_and_patch_zip,
};
use phoenix_patcher::download::{Platform, decompress_distro_to_tar, parse_sha256};
use phoenix_patcher::native::ImageFormat;
use phoenix_patcher::native::host::{ACCESS_EXPERIMENT, Arch, patch_phoenix_host};
use sha2::{Digest, Sha256};

fn build_synthetic_pe_x64() -> Vec<u8> {
    // Layout:
    // 0x000..0x200: DOS + PE headers + 3 sections (.text, .rdata, .pdata)
    // 0x200..0x400: .text   (RVA 0x1000, size 0x200)
    // 0x400..0x600: .rdata  (RVA 0x2000, size 0x200)
    // 0x600..0x800: .pdata  (RVA 0x3000, size 0x200)
    let image_base: u64 = 0x1_4000_0000;
    let mut buf = vec![0u8; 0x800];

    // DOS header
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    // PE header at 0x80
    let pe = 0x80;
    buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
    buf[pe + 4..pe + 6].copy_from_slice(&0x8664u16.to_le_bytes()); // x64
    buf[pe + 6..pe + 8].copy_from_slice(&3u16.to_le_bytes()); // 3 sections
    let opt_size: u16 = 240;
    buf[pe + 20..pe + 22].copy_from_slice(&opt_size.to_le_bytes());

    // Optional header PE32+
    let opt = pe + 24;
    buf[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    buf[opt + 24..opt + 32].copy_from_slice(&image_base.to_le_bytes());
    // Exception directory (index 3) -> .pdata at RVA 0x3000, size 12
    buf[opt + 112 + 3 * 8..opt + 112 + 3 * 8 + 4].copy_from_slice(&0x3000u32.to_le_bytes());
    buf[opt + 112 + 3 * 8 + 4..opt + 112 + 3 * 8 + 8].copy_from_slice(&12u32.to_le_bytes());

    // Section table
    let sec_table = opt + opt_size as usize;
    let write_sec = |b: &mut [u8], idx: usize, name: &[u8], rva: u32, raw_off: u32, chars: u32| {
        let e = sec_table + idx * 40;
        b[e..e + name.len()].copy_from_slice(name);
        b[e + 8..e + 12].copy_from_slice(&0x200u32.to_le_bytes()); // VirtualSize
        b[e + 12..e + 16].copy_from_slice(&rva.to_le_bytes());
        b[e + 16..e + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
        b[e + 20..e + 24].copy_from_slice(&raw_off.to_le_bytes());
        b[e + 36..e + 40].copy_from_slice(&chars.to_le_bytes());
    };
    write_sec(&mut buf, 0, b".text", 0x1000, 0x200, 0x6000_0020);
    write_sec(&mut buf, 1, b".rdata", 0x2000, 0x400, 0x4000_0040);
    write_sec(&mut buf, 2, b".pdata", 0x3000, 0x600, 0x4000_0040);

    // .rdata contents:
    // +0x00: experiment string
    let str_bytes = ACCESS_EXPERIMENT.as_bytes();
    buf[0x400..0x400 + str_bytes.len()].copy_from_slice(str_bytes);
    let str_va = image_base + 0x2000;

    // +0x40: fat pointer slot (ptr, len)
    let slot_va = image_base + 0x2040;
    buf[0x440..0x448].copy_from_slice(&str_va.to_le_bytes());
    buf[0x448..0x450].copy_from_slice(&(str_bytes.len() as u64).to_le_bytes());

    // +0x80: minimal x64 UNWIND_INFO (version 1, flags 0 -> not chained)
    buf[0x480] = 0x01;

    // .text contents:
    // Function at RVA 0x1010..0x1040 (file offset 0x210..0x240)
    // Prologue: 48 83 ec 28 (sub rsp, 0x28)
    buf[0x210..0x214].copy_from_slice(&[0x48, 0x83, 0xec, 0x28]);
    // At RVA 0x1014 (VA image_base + 0x1014): LEA RAX, [RIP + disp32] -> slot_va
    // Instruction: 48 8d 05 <disp32> (7 bytes, next PC = image_base + 0x101b)
    let disp = (slot_va as i64 - (image_base + 0x101b) as i64) as i32;
    buf[0x214..0x217].copy_from_slice(&[0x48, 0x8d, 0x05]);
    buf[0x217..0x21b].copy_from_slice(&disp.to_le_bytes());
    // Epilogue: 30 c0 c3 (xor al, al; ret)
    buf[0x21b..0x21e].copy_from_slice(&[0x30, 0xc0, 0xc3]);

    // .pdata entry: Begin=0x1010, End=0x1040, UnwindInfo=0x2080
    buf[0x600..0x604].copy_from_slice(&0x1010u32.to_le_bytes());
    buf[0x604..0x608].copy_from_slice(&0x1040u32.to_le_bytes());
    buf[0x608..0x60c].copy_from_slice(&0x2080u32.to_le_bytes());

    buf
}

fn build_synthetic_macho_arm64() -> Vec<u8> {
    // 0x0000..0x1000: header + load commands
    // 0x1000..0x2000: __TEXT (__text at 0x1000, __const at 0x1800), vmaddr 0x1_0000_0000
    // 0x2000..0x3000: __DATA_CONST (data segment), vmaddr 0x1_0000_2000
    // 0x3000..0x3200: __LINKEDIT (LC_FUNCTION_STARTS)
    let text_base: u64 = 0x1_0000_0000;
    let mut buf = vec![0u8; 0x3200];

    // Mach-O 64 header
    buf[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    buf[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
    buf[16..20].copy_from_slice(&3u32.to_le_bytes()); // ncmds = 3

    // Command 1: LC_SEGMENT_64 __TEXT with 2 sections (__text, __const)
    let c1 = 32;
    let c1_size: u32 = 72 + 2 * 80;
    buf[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    buf[c1 + 4..c1 + 8].copy_from_slice(&c1_size.to_le_bytes());
    buf[c1 + 8..c1 + 14].copy_from_slice(b"__TEXT");
    buf[c1 + 24..c1 + 32].copy_from_slice(&text_base.to_le_bytes());
    buf[c1 + 40..c1 + 48].copy_from_slice(&0u64.to_le_bytes());
    buf[c1 + 48..c1 + 56].copy_from_slice(&0x2000u64.to_le_bytes());
    buf[c1 + 60..c1 + 64].copy_from_slice(&5u32.to_le_bytes()); // r-x
    buf[c1 + 64..c1 + 68].copy_from_slice(&2u32.to_le_bytes()); // 2 sections

    // Section 0: __TEXT,__text (addr text_base + 0x1000, off 0x1000, size 0x400)
    let s0 = c1 + 72;
    buf[s0..s0 + 6].copy_from_slice(b"__text");
    buf[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
    buf[s0 + 32..s0 + 40].copy_from_slice(&(text_base + 0x1000).to_le_bytes());
    buf[s0 + 40..s0 + 48].copy_from_slice(&0x400u64.to_le_bytes());
    buf[s0 + 48..s0 + 52].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[s0 + 64..s0 + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());

    // Section 1: __TEXT,__const (addr text_base + 0x1800, off 0x1800, size 0x400)
    let s1 = s0 + 80;
    buf[s1..s1 + 7].copy_from_slice(b"__const");
    buf[s1 + 16..s1 + 22].copy_from_slice(b"__TEXT");
    buf[s1 + 32..s1 + 40].copy_from_slice(&(text_base + 0x1800).to_le_bytes());
    buf[s1 + 40..s1 + 48].copy_from_slice(&0x400u64.to_le_bytes());
    buf[s1 + 48..s1 + 52].copy_from_slice(&0x1800u32.to_le_bytes());
    buf[s1 + 64..s1 + 68].copy_from_slice(&0u32.to_le_bytes());

    // Command 2: LC_SEGMENT_64 __DATA_CONST (non-executable)
    let c2 = c1 + c1_size as usize;
    let c2_size: u32 = 72;
    buf[c2..c2 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    buf[c2 + 4..c2 + 8].copy_from_slice(&c2_size.to_le_bytes());
    buf[c2 + 8..c2 + 20].copy_from_slice(b"__DATA_CONST");
    buf[c2 + 24..c2 + 32].copy_from_slice(&(text_base + 0x2000).to_le_bytes());
    buf[c2 + 40..c2 + 48].copy_from_slice(&0x2000u64.to_le_bytes());
    buf[c2 + 48..c2 + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    buf[c2 + 60..c2 + 64].copy_from_slice(&3u32.to_le_bytes()); // rw-

    // Command 3: LC_FUNCTION_STARTS at 0x3000, size 8
    let c3 = c2 + c2_size as usize;
    buf[c3..c3 + 4].copy_from_slice(&0x26u32.to_le_bytes());
    buf[c3 + 4..c3 + 8].copy_from_slice(&16u32.to_le_bytes());
    buf[c3 + 8..c3 + 12].copy_from_slice(&0x3000u32.to_le_bytes());
    buf[c3 + 12..c3 + 16].copy_from_slice(&8u32.to_le_bytes());

    // Experiment string in __TEXT,__const at 0x1800 (VA text_base + 0x1800)
    let str_bytes = ACCESS_EXPERIMENT.as_bytes();
    buf[0x1800..0x1800 + str_bytes.len()].copy_from_slice(str_bytes);
    let str_va = text_base + 0x1800;

    // Slot in __DATA_CONST at 0x2080 (VA text_base + 0x2080)
    buf[0x2080..0x2088].copy_from_slice(&str_va.to_le_bytes());
    buf[0x2088..0x2090].copy_from_slice(&(str_bytes.len() as u64).to_le_bytes());

    // Function at text_base + 0x1020 (file offset 0x1020):
    // PC = 0x1_0000_1020, page = 0x1_0000_1000; target page = 0x1_0000_2000 => page delta = +1
    // ADRP X8, +1 page: immlo=1 (bits 30..29 = 01), immhi=0, Rd=8 => 0x9000_0008 | (1 << 29) = 0xb000_0008
    let adrp: u32 = 0xb000_0008;
    // ADD X8, X8, #0x80: 0x9100_0000 | (0x80 << 10) | (8 << 5) | 8
    let add: u32 = 0x9100_0000 | (0x80 << 10) | (8 << 5) | 8;
    let ret: u32 = 0xd65f_03c0;
    buf[0x1020..0x1024].copy_from_slice(&adrp.to_le_bytes());
    buf[0x1024..0x1028].copy_from_slice(&add.to_le_bytes());
    buf[0x1028..0x102c].copy_from_slice(&ret.to_le_bytes());

    // LC_FUNCTION_STARTS ULEB128: delta = 0x1020 (0xa0, 0x20), next delta = 0x20 (0x20), terminator 0x00
    buf[0x3000..0x3004].copy_from_slice(&[0xa0, 0x20, 0x20, 0x00]);

    buf
}

fn build_synthetic_elf_x64() -> Vec<u8> {
    // 0x0000..0x0100: ELF64 header + 2 program headers (RX load, RW load)
    // 0x1000..0x1200: .text (VA 0x1000)
    // 0x1200..0x1400: .rodata (VA 0x1200)
    // 0x1400..0x1440: .eh_frame_hdr (VA 0x1400)
    // 0x1440..0x1480: .eh_frame (VA 0x1440)
    // 0x2000..0x2100: .data (VA 0x2000)
    // 0x2100..0x2200: .rela.dyn (VA 0x2100, 1 entry = 24 bytes)
    // 0x2200..0x2300: .shstrtab
    // 0x2400..0x2600: section headers (8 sections)
    let mut buf = vec![0u8; 0x2800];

    // ELF64 header
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // 64-bit
    buf[5] = 1; // LE
    buf[6] = 1; // version
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[18..20].copy_from_slice(&0x3eu16.to_le_bytes()); // x86_64
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    buf[40..48].copy_from_slice(&0x2400u64.to_le_bytes()); // e_shoff
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
    buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    buf[60..62].copy_from_slice(&8u16.to_le_bytes()); // e_shnum
    buf[62..64].copy_from_slice(&7u16.to_le_bytes()); // e_shstrndx = 7

    // Program header 0: RX load covering 0x1000..0x1600
    let ph0 = 64;
    buf[ph0..ph0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    buf[ph0 + 4..ph0 + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    buf[ph0 + 8..ph0 + 16].copy_from_slice(&0x1000u64.to_le_bytes());
    buf[ph0 + 16..ph0 + 24].copy_from_slice(&0x1000u64.to_le_bytes());
    buf[ph0 + 32..ph0 + 40].copy_from_slice(&0x600u64.to_le_bytes());
    buf[ph0 + 40..ph0 + 48].copy_from_slice(&0x600u64.to_le_bytes());

    // Program header 1: RW load covering 0x2000..0x2200
    let ph1 = ph0 + 56;
    buf[ph1..ph1 + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[ph1 + 4..ph1 + 8].copy_from_slice(&6u32.to_le_bytes()); // PF_R | PF_W
    buf[ph1 + 8..ph1 + 16].copy_from_slice(&0x2000u64.to_le_bytes());
    buf[ph1 + 16..ph1 + 24].copy_from_slice(&0x2000u64.to_le_bytes());
    buf[ph1 + 32..ph1 + 40].copy_from_slice(&0x200u64.to_le_bytes());
    buf[ph1 + 40..ph1 + 48].copy_from_slice(&0x200u64.to_le_bytes());

    // .rodata at 0x1200: experiment string
    let str_bytes = ACCESS_EXPERIMENT.as_bytes();
    buf[0x1200..0x1200 + str_bytes.len()].copy_from_slice(str_bytes);

    // .data at 0x2020: length only (pointer comes from RELA addend!)
    buf[0x2028..0x2030].copy_from_slice(&(str_bytes.len() as u64).to_le_bytes());

    // .rela.dyn at 0x2100: R_X86_64_RELATIVE (8) for address 0x2020 -> addend 0x1200
    buf[0x2100..0x2108].copy_from_slice(&0x2020u64.to_le_bytes());
    buf[0x2108..0x2110].copy_from_slice(&8u64.to_le_bytes());
    buf[0x2110..0x2118].copy_from_slice(&0x1200i64.to_le_bytes());

    // .text function at VA 0x1010..0x1040:
    // 0x1010: 55 (push rbp)
    buf[0x1010] = 0x55;
    // 0x1011: 48 8d 05 <disp32> -> 0x2020 (next PC = 0x1018)
    let disp = (0x2020i64 - 0x1018i64) as i32;
    buf[0x1011..0x1014].copy_from_slice(&[0x48, 0x8d, 0x05]);
    buf[0x1014..0x1018].copy_from_slice(&disp.to_le_bytes());
    buf[0x1018..0x101a].copy_from_slice(&[0x5d, 0xc3]);

    // .eh_frame_hdr at 0x1400 (VA 0x1400)
    buf[0x1400..0x1404].copy_from_slice(&0x011b_033bu32.to_be_bytes());
    buf[0x1408..0x140c].copy_from_slice(&1u32.to_le_bytes()); // count = 1
    // Entry 0: start_rel = 0x1010 - 0x1400, fde_rel = 0x1440 - 0x1400
    buf[0x140c..0x1410].copy_from_slice(&(0x1010i32 - 0x1400).to_le_bytes());
    buf[0x1410..0x1414].copy_from_slice(&(0x1440i32 - 0x1400).to_le_bytes());

    // .eh_frame FDE at 0x1440 (VA 0x1440)
    buf[0x1440..0x1444].copy_from_slice(&16u32.to_le_bytes()); // size
    // initial_location at 0x1448 relative to 0x1448 -> 0x1010
    buf[0x1448..0x144c].copy_from_slice(&(0x1010i32 - 0x1448).to_le_bytes());
    buf[0x144c..0x1450].copy_from_slice(&0x30i32.to_le_bytes()); // length = 0x30

    // .shstrtab at 0x2200
    let names = b"\0.text\0.rodata\0.eh_frame_hdr\0.eh_frame\0.data\0.rela.dyn\0.shstrtab\0";
    buf[0x2200..0x2200 + names.len()].copy_from_slice(names);

    let write_sh = |b: &mut [u8], idx: usize, name_off: u32, sh_type: u32, flags: u64, addr: u64, off: u64, size: u64| {
        let e = 0x2400 + idx * 64;
        b[e..e + 4].copy_from_slice(&name_off.to_le_bytes());
        b[e + 4..e + 8].copy_from_slice(&sh_type.to_le_bytes());
        b[e + 8..e + 16].copy_from_slice(&flags.to_le_bytes());
        b[e + 16..e + 24].copy_from_slice(&addr.to_le_bytes());
        b[e + 24..e + 32].copy_from_slice(&off.to_le_bytes());
        b[e + 32..e + 40].copy_from_slice(&size.to_le_bytes());
    };
    write_sh(&mut buf, 1, 1, 1, 6, 0x1000, 0x1000, 0x200); // .text
    write_sh(&mut buf, 2, 7, 1, 2, 0x1200, 0x1200, 0x200); // .rodata
    write_sh(&mut buf, 3, 15, 1, 2, 0x1400, 0x1400, 0x40); // .eh_frame_hdr
    write_sh(&mut buf, 4, 29, 1, 2, 0x1440, 0x1440, 0x40); // .eh_frame
    write_sh(&mut buf, 5, 39, 1, 3, 0x2000, 0x2000, 0x100); // .data
    write_sh(&mut buf, 6, 45, 4, 2, 0x2100, 0x2100, 24); // .rela.dyn
    write_sh(&mut buf, 7, 55, 3, 0, 0, 0x2200, names.len() as u64); // .shstrtab

    buf
}

fn append_tar_entry(tar: &mut Vec<u8>, path: &str, mode: u32, data: &[u8]) {
    if path.len() > 100 {
        let mut long_bytes = path.as_bytes().to_vec();
        long_bytes.push(0);
        append_tar_raw(tar, "././@LongLink", b'L', 0o644, &long_bytes);
        append_tar_raw(tar, &path[..100], b'0', mode, data);
    } else {
        append_tar_raw(tar, path, b'0', mode, data);
    }
}

fn append_tar_raw(tar: &mut Vec<u8>, name: &str, typeflag: u8, mode: u32, data: &[u8]) {
    let mut header = [0u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    header[100..107].copy_from_slice(format!("{mode:07o}").as_bytes());
    header[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
    header[148..156].fill(b' ');
    header[156] = typeflag;
    let sum: u32 = header.iter().map(|&b| b as u32).sum();
    header[148..154].copy_from_slice(format!("{sum:06o}").as_bytes());
    header[154] = 0;
    header[155] = b' ';

    tar.extend_from_slice(&header);
    tar.extend_from_slice(data);
    let pad = (512 - (data.len() % 512)) % 512;
    tar.extend(std::iter::repeat_n(0u8, pad));
}

#[test]
fn test_parse_sha256_formats() {
    let hex_hash = "42e5004b371dbe9af550637d3e34f71936ceb514e058d4e834ab6c02114f7383";
    assert_eq!(parse_sha256(hex_hash).unwrap(), hex_hash);
    assert_eq!(parse_sha256(&hex_hash.to_uppercase()).unwrap(), hex_hash);

    let raw = hex::decode(hex_hash).unwrap();
    let sri = format!("sha256-{}", base64::engine::general_purpose::STANDARD.encode(raw));
    assert_eq!(parse_sha256(&sri).unwrap(), hex_hash);

    assert!(parse_sha256("not-a-hash").is_err());
    assert!(parse_sha256("sha256-AAAA").is_err());
}

#[test]
fn test_patch_pe_x64_and_idempotency() {
    let mut pe = build_synthetic_pe_x64();
    let report = patch_phoenix_host(&mut pe, Some(Arch::X64)).unwrap();
    assert_eq!(report.format, ImageFormat::Pe);
    assert_eq!(report.arch, Arch::X64);
    assert_eq!(report.file_offset, 0x210);
    assert!(!report.already_patched);
    assert_eq!(&pe[0x210..0x213], &[0xb0, 0x01, 0xc3]);

    let second = patch_phoenix_host(&mut pe, None).unwrap();
    assert!(second.already_patched);
}

#[test]
fn test_patch_macho_arm64() {
    let mut macho = build_synthetic_macho_arm64();
    let report = patch_phoenix_host(&mut macho, Some(Arch::Arm64)).unwrap();
    assert_eq!(report.format, ImageFormat::MachO);
    assert_eq!(report.arch, Arch::Arm64);
    assert_eq!(report.file_offset, 0x1020);
    assert!(!report.already_patched);
    assert_eq!(
        &macho[0x1020..0x1028],
        &[0x20, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6]
    );
}

#[test]
fn test_patch_elf_x64_with_rela() {
    let mut elf = build_synthetic_elf_x64();
    let report = patch_phoenix_host(&mut elf, Some(Arch::X64)).unwrap();
    assert_eq!(report.format, ImageFormat::Elf);
    assert_eq!(report.arch, Arch::X64);
    assert_eq!(report.file_offset, 0x1010);
    assert!(!report.already_patched);
    assert_eq!(&elf[0x1010..0x1013], &[0xb0, 0x01, 0xc3]);
}

#[test]
fn test_distro_decompress_extract_and_zip_roundtrip() {
    let temp = tempfile::tempdir().unwrap();
    let pe = build_synthetic_pe_x64();

    let mut tar_bytes = Vec::new();
    append_tar_entry(&mut tar_bytes, "delta_manifest.json", 0o644, b"{}");
    append_tar_entry(&mut tar_bytes, "files/DiscordDevelopment.exe", 0o755, &pe);
    append_tar_entry(&mut tar_bytes, "files/resources/info.txt", 0o644, b"phoenix");
    tar_bytes.extend(std::iter::repeat_n(0u8, 1024));

    let mut compressed = Vec::new();
    {
        let mut writer = CompressorWriter::new(&mut compressed, 4096, 4, 22);
        writer.write_all(&tar_bytes).unwrap();
    }

    let expected_sha = hex::encode(Sha256::digest(&compressed));
    let tar_path = temp.path().join("full.tar");
    let actual_sha = decompress_distro_to_tar(
        compressed.as_slice(),
        Some(&expected_sha),
        &tar_path,
        |_| {},
    )
    .unwrap();
    assert_eq!(actual_sha, expected_sha);

    let out_dir = temp.path().join("out_app");
    let opts = DesktopPatchOptions {
        experiments: false,
        compress_zip: true,
    };
    let mut obs = NoopObserver;
    let summary = extract_and_patch_directory(
        &tar_path,
        Platform::Win,
        Arch::X64,
        &out_dir,
        false,
        &opts,
        &mut obs,
    )
    .unwrap();
    assert_eq!(summary.executable_name, "DiscordDevelopment.exe");
    assert_eq!(summary.files_processed, 2);

    let patched_exe = fs::read(out_dir.join("DiscordDevelopment.exe")).unwrap();
    assert_eq!(&patched_exe[0x210..0x213], &[0xb0, 0x01, 0xc3]);
    assert_eq!(
        fs::read_to_string(out_dir.join("resources").join("info.txt")).unwrap(),
        "phoenix"
    );

    let out_zip = temp.path().join("out_app.zip");
    pack_and_patch_zip(
        &tar_path,
        Platform::Win,
        Arch::X64,
        &out_zip,
        false,
        &opts,
        &mut obs,
    )
    .unwrap();
    let mut archive = zip::ZipArchive::new(File::open(&out_zip).unwrap()).unwrap();
    assert_eq!(archive.len(), 2);
    assert!(archive.by_name("DiscordDevelopment.exe").is_ok());
    assert!(archive.by_name("resources/info.txt").is_ok());
}

#[test]
fn test_rejects_path_traversal_in_tar() {
    let temp = tempfile::tempdir().unwrap();
    let mut tar_bytes = Vec::new();
    append_tar_entry(&mut tar_bytes, "files/../evil.txt", 0o644, b"nope");
    tar_bytes.extend(std::iter::repeat_n(0u8, 1024));

    let tar_path = temp.path().join("bad.tar");
    fs::write(&tar_path, &tar_bytes).unwrap();

    let out_dir = temp.path().join("out");
    let mut obs = NoopObserver;
    let res = extract_and_patch_directory(
        &tar_path,
        Platform::Win,
        Arch::X64,
        &out_dir,
        false,
        &DesktopPatchOptions::default(),
        &mut obs,
    );
    assert!(res.is_err());
}
