use std::collections::{HashMap, HashSet};

use crate::crypto::{md5_digest, sha1_digest, sha256_digest, to_hex};
use crate::disasm_x64::{disassemble_raw_x64, disassemble_x64_with_context, DisasmContext};
use crate::types::{
    BinaryAnalysisReport, BinaryHashes, BinarySectionInfo, BinarySymbolInfo, ChecksecInfo,
    DisasmInstruction, ExtractedString, WasmModuleInfo,
};

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            ent -= p * p.log2();
        }
    }
    let clamped = ent.clamp(0.0, 8.0);
    (clamped * 1000.0).round() / 1000.0
}

pub fn analyze_binary(bytes: &[u8], _filename: Option<&str>) -> BinaryAnalysisReport {
    let hashes = BinaryHashes {
        md5: to_hex(&md5_digest(bytes)),
        sha1: to_hex(&sha1_digest(bytes)),
        sha256: to_hex(&sha256_digest(bytes)),
    };
    let overall_entropy = shannon_entropy(bytes);

    if bytes.len() >= 52 && &bytes[0..4] == b"\x7fELF" {
        if let Some(report) = parse_elf(bytes, hashes.clone(), overall_entropy) {
            return report;
        }
    }

    if bytes.len() >= 8 && &bytes[0..4] == b"\0asm" {
        return parse_wasm(bytes, hashes, overall_entropy);
    }

    parse_raw(bytes, hashes, overall_entropy)
}

fn parse_raw(bytes: &[u8], hashes: BinaryHashes, overall_entropy: f64) -> BinaryAnalysisReport {
    let sections = vec![BinarySectionInfo {
        name: ".raw".to_string(),
        addr: "0x00000000".to_string(),
        offset: 0,
        size: bytes.len(),
        entropy: overall_entropy,
        flags: "RWX".to_string(),
    }];

    let mut strings = Vec::new();
    extract_strings_from_slice(bytes, 0, 0, ".raw", 300, &mut strings);
    let instructions = disassemble_raw_x64(&bytes[..bytes.len().min(2048)], 0);

    BinaryAnalysisReport {
        format: "RAW".to_string(),
        arch: "raw".to_string(),
        endian: "little".to_string(),
        entry_point: "0x00000000".to_string(),
        file_size: bytes.len(),
        overall_entropy,
        hashes,
        checksec: ChecksecInfo {
            nx: false,
            pie: false,
            canary: false,
            relro: "None".to_string(),
            stripped: true,
        },
        sections,
        symbols: Vec::new(),
        instructions,
        strings,
        wasm_info: None,
    }
}

// ============================================================================
// Printable UTF-8 / ASCII String Extractor
// ============================================================================

fn extract_strings_from_slice(
    slice: &[u8],
    base_file_offset: usize,
    base_vaddr: u64,
    section_name: &str,
    max_total: usize,
    out: &mut Vec<ExtractedString>,
) {
    let mut i = 0usize;
    while i < slice.len() && out.len() < max_total {
        let start = i;
        let mut buf = String::new();
        let mut ascii_printable = 0usize;

        while i < slice.len() {
            let b = slice[i];
            if (0x20..=0x7e).contains(&b) {
                buf.push(b as char);
                ascii_printable += 1;
                i += 1;
            } else if b == b'\t' {
                buf.push(' ');
                ascii_printable += 1;
                i += 1;
            } else if b == b'\n' && ascii_printable >= 3 {
                // Allow trailing/embedded newline in format strings, stop or escape cleanly
                i += 1;
                if i < slice.len() && slice[i] == 0 {
                    break;
                }
                buf.push_str("\\n");
            } else if b >= 0xc2 && ascii_printable >= 2 {
                // Support valid printable multi-byte UTF-8 inside strings (e.g. em-dash '—')
                let rem = &slice[i..slice.len().min(i + 4)];
                let mut matched_utf8 = false;
                for clen in 2..=rem.len() {
                    if let Ok(s) = std::str::from_utf8(&rem[..clen]) {
                        if let Some(ch) = s.chars().next() {
                            if !ch.is_control() && ch.len_utf8() == clen {
                                buf.push(ch);
                                ascii_printable += 1;
                                i += clen;
                                matched_utf8 = true;
                                break;
                            }
                        }
                    }
                }
                if !matched_utf8 {
                    break;
                }
            } else {
                break;
            }
        }

        let trimmed = buf.trim_matches('\0');
        if ascii_printable >= 4 && trimmed.len() >= 4 {
            out.push(ExtractedString {
                offset: base_file_offset + start,
                addr: format!("0x{:08x}", base_vaddr.wrapping_add(start as u64)),
                value: trimmed.to_string(),
                section: section_name.to_string(),
            });
        }

        if i == start {
            i += 1;
        } else {
            i += 1;
        }
    }
}

// ============================================================================
// Real ELF32 & ELF64 Binary Parser
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

struct ElfReader<'a> {
    data: &'a [u8],
    endian: Endian,
    is_64: bool,
}

impl<'a> ElfReader<'a> {
    fn u16(&self, off: usize) -> Option<u16> {
        let s = self.data.get(off..off + 2)?;
        Some(match self.endian {
            Endian::Little => u16::from_le_bytes([s[0], s[1]]),
            Endian::Big => u16::from_be_bytes([s[0], s[1]]),
        })
    }

    fn u32(&self, off: usize) -> Option<u32> {
        let s = self.data.get(off..off + 4)?;
        Some(match self.endian {
            Endian::Little => u32::from_le_bytes([s[0], s[1], s[2], s[3]]),
            Endian::Big => u32::from_be_bytes([s[0], s[1], s[2], s[3]]),
        })
    }

    fn u64(&self, off: usize) -> Option<u64> {
        let s = self.data.get(off..off + 8)?;
        Some(match self.endian {
            Endian::Little => u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]),
            Endian::Big => u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]),
        })
    }

    fn addr_word(&self, off: usize) -> Option<u64> {
        if self.is_64 {
            self.u64(off)
        } else {
            self.u32(off).map(|v| v as u64)
        }
    }
}

#[derive(Clone)]
struct RawElfSection {
    name: String,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: usize,
    sh_size: usize,
    sh_link: u32,
    sh_entsize: usize,
}

fn read_nul_str(table: &[u8], offset: usize) -> String {
    if offset >= table.len() {
        return String::new();
    }
    let slice = &table[offset..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

fn format_elf_sh_flags(flags: u64) -> String {
    let mut s = String::new();
    if (flags & 0x2) != 0 {
        s.push('A');
    }
    if (flags & 0x1) != 0 {
        s.push('W');
    }
    if (flags & 0x4) != 0 {
        s.push('X');
    }
    if (flags & 0x10) != 0 {
        s.push('M');
    }
    if (flags & 0x20) != 0 {
        s.push('S');
    }
    if s.is_empty() {
        "-".to_string()
    } else {
        s
    }
}

fn clean_versioned_sym(name: &str) -> &str {
    name.split('@').next().unwrap_or(name)
}

fn is_canary_indicator(sym: &str) -> bool {
    sym.contains("__stack_chk_fail")
        || sym.contains("__stack_chk_guard")
        || sym.contains("__intel_security_cookie")
        || (sym.starts_with("__") && (sym.contains("_chk@") || sym.ends_with("_chk")))
}

fn parse_elf(
    bytes: &[u8],
    hashes: BinaryHashes,
    overall_entropy: f64,
) -> Option<BinaryAnalysisReport> {
    let ei_class = *bytes.get(4)?;
    let ei_data = *bytes.get(5)?;
    let is_64 = match ei_class {
        1 => false,
        2 => true,
        _ => return None,
    };
    let endian = match ei_data {
        1 => Endian::Little,
        2 => Endian::Big,
        _ => return None,
    };

    let r = ElfReader {
        data: bytes,
        endian,
        is_64,
    };

    let e_type = r.u16(16)?;
    let e_machine = r.u16(18)?;
    let e_entry = if is_64 { r.u64(24)? } else { r.u32(24)? as u64 };
    let e_phoff = if is_64 {
        r.u64(32)? as usize
    } else {
        r.u32(28)? as usize
    };
    let e_shoff = if is_64 {
        r.u64(40)? as usize
    } else {
        r.u32(32)? as usize
    };
    let (e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = if is_64 {
        (
            r.u16(54)? as usize,
            r.u16(56)? as usize,
            r.u16(58)? as usize,
            r.u16(60)? as usize,
            r.u16(62)? as usize,
        )
    } else {
        (
            r.u16(42)? as usize,
            r.u16(44)? as usize,
            r.u16(46)? as usize,
            r.u16(48)? as usize,
            r.u16(50)? as usize,
        )
    };

    let arch = match e_machine {
        62 => "x86_64".to_string(),
        3 => "i386".to_string(),
        183 => "aarch64".to_string(),
        40 => "arm".to_string(),
        243 => "riscv".to_string(),
        8 => "mips".to_string(),
        20 | 21 => "powerpc".to_string(),
        other => format!("elf-machine-0x{:x}", other),
    };

    // Parse Program Headers
    let mut load_segments: Vec<(u64, u64, usize, usize)> = Vec::new();
    let mut pt_dynamic_range: Option<(usize, usize)> = None;
    let mut gnu_stack_flags: Option<u32> = None;
    let mut has_gnu_relro = false;
    let mut has_interp = false;

    if e_phoff > 0 && e_phentsize >= if is_64 { 56 } else { 32 } {
        for idx in 0..e_phnum.min(128) {
            let off = e_phoff.saturating_add(idx.saturating_mul(e_phentsize));
            if off.saturating_add(e_phentsize) > bytes.len() {
                break;
            }
            let p_type = r.u32(off)?;
            let (p_flags, p_offset, p_vaddr, p_filesz, p_memsz) = if is_64 {
                (
                    r.u32(off + 4)?,
                    r.u64(off + 8)? as usize,
                    r.u64(off + 16)?,
                    r.u64(off + 32)? as usize,
                    r.u64(off + 40)?,
                )
            } else {
                (
                    r.u32(off + 24)?,
                    r.u32(off + 4)? as usize,
                    r.u32(off + 8)? as u64,
                    r.u32(off + 16)? as usize,
                    r.u32(off + 20)? as u64,
                )
            };

            match p_type {
                1 => {
                    // PT_LOAD
                    load_segments.push((p_vaddr, p_memsz, p_offset, p_filesz));
                }
                2 => {
                    // PT_DYNAMIC
                    pt_dynamic_range = Some((p_offset, p_filesz));
                }
                3 => {
                    // PT_INTERP
                    has_interp = true;
                }
                0x6474e551 => {
                    // PT_GNU_STACK
                    gnu_stack_flags = Some(p_flags);
                }
                0x6474e552 => {
                    // PT_GNU_RELRO
                    has_gnu_relro = true;
                }
                _ => {}
            }
        }
    }

    // Parse Section Headers
    let mut raw_sections: Vec<RawElfSection> = Vec::new();
    let mut name_offsets: Vec<usize> = Vec::new();
    let min_shent = if is_64 { 64 } else { 40 };

    if e_shoff > 0 && e_shentsize >= min_shent {
        for idx in 0..e_shnum.min(512) {
            let off = e_shoff.saturating_add(idx.saturating_mul(e_shentsize));
            if off.saturating_add(e_shentsize) > bytes.len() {
                break;
            }
            let sh_name = r.u32(off)? as usize;
            let sh_type = r.u32(off + 4)?;
            let (sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize) = if is_64 {
                (
                    r.u64(off + 8)?,
                    r.u64(off + 16)?,
                    r.u64(off + 24)? as usize,
                    r.u64(off + 32)? as usize,
                    r.u32(off + 40)?,
                    r.u64(off + 56)? as usize,
                )
            } else {
                (
                    r.u32(off + 8)? as u64,
                    r.u32(off + 12)? as u64,
                    r.u32(off + 16)? as usize,
                    r.u32(off + 20)? as usize,
                    r.u32(off + 24)?,
                    r.u32(off + 36)? as usize,
                )
            };
            name_offsets.push(sh_name);
            raw_sections.push(RawElfSection {
                name: String::new(),
                sh_type,
                sh_flags,
                sh_addr,
                sh_offset,
                sh_size,
                sh_link,
                sh_entsize,
            });
        }
    }

    if e_shstrndx < raw_sections.len() {
        let shstr = &raw_sections[e_shstrndx];
        let end = shstr.sh_offset.saturating_add(shstr.sh_size).min(bytes.len());
        if shstr.sh_offset < end {
            let table = bytes[shstr.sh_offset..end].to_vec();
            for (idx, sec) in raw_sections.iter_mut().enumerate() {
                sec.name = read_nul_str(&table, name_offsets[idx]);
            }
        }
    }

    let mut sections_info: Vec<BinarySectionInfo> = Vec::new();
    let mut has_symtab = false;
    let mut sh_dynamic_range: Option<(usize, usize)> = None;

    for (idx, sec) in raw_sections.iter().enumerate() {
        if idx == 0 && sec.sh_type == 0 && sec.sh_size == 0 && sec.name.is_empty() {
            continue;
        }
        if sec.sh_type == 2 && sec.sh_size > 0 {
            // SHT_SYMTAB
            has_symtab = true;
        }
        if sec.sh_type == 6 && sec.sh_size > 0 {
            // SHT_DYNAMIC
            sh_dynamic_range = Some((sec.sh_offset, sec.sh_size));
        }
        let entropy = if sec.sh_type == 8 || sec.sh_size == 0 {
            // SHT_NOBITS (.bss)
            0.0
        } else {
            let end = sec.sh_offset.saturating_add(sec.sh_size).min(bytes.len());
            if sec.sh_offset < end {
                shannon_entropy(&bytes[sec.sh_offset..end])
            } else {
                0.0
            }
        };

        sections_info.push(BinarySectionInfo {
            name: if sec.name.is_empty() {
                format!(".sec_{}", idx)
            } else {
                sec.name.clone()
            },
            addr: format!("0x{:08x}", sec.sh_addr),
            offset: sec.sh_offset,
            size: sec.sh_size,
            entropy,
            flags: format_elf_sh_flags(sec.sh_flags),
        });
    }

    // Parse .dynamic entries for DT_BIND_NOW / DT_FLAGS / DT_FLAGS_1
    let mut has_bind_now = false;
    let mut has_df1_pie = false;
    if let Some((dyn_off, dyn_sz)) = sh_dynamic_range.or(pt_dynamic_range) {
        let step = if is_64 { 16 } else { 8 };
        let end = dyn_off.saturating_add(dyn_sz).min(bytes.len());
        let mut cursor = dyn_off;
        while cursor + step <= end {
            let d_tag = r.addr_word(cursor).unwrap_or(0);
            let d_val = r.addr_word(cursor + step / 2).unwrap_or(0);
            if d_tag == 0 {
                break; // DT_NULL
            }
            if d_tag == 24 {
                // DT_BIND_NOW
                has_bind_now = true;
            } else if d_tag == 30 && (d_val & 0x8) != 0 {
                // DT_FLAGS & DF_BIND_NOW
                has_bind_now = true;
            } else if (d_tag & 0xffffffff) == 0x6ffffffb {
                // DT_FLAGS_1
                if (d_val & 0x1) != 0 {
                    // DF_1_NOW
                    has_bind_now = true;
                }
                if (d_val & 0x08000000) != 0 {
                    // DF_1_PIE
                    has_df1_pie = true;
                }
            }
            cursor += step;
        }
    }

    // Parse Symbol Tables (.dynsym + .symtab)
    let mut symbols_out: Vec<BinarySymbolInfo> = Vec::new();
    let mut seen_symbols: HashSet<(String, u64)> = HashSet::new();
    let mut dynsym_index_names: Vec<String> = Vec::new();
    let mut has_canary = false;

    let mut ctx = DisasmContext {
        is_32bit: !is_64,
        binary: Some(bytes),
        load_segments,
        func_labels: HashMap::new(),
        symbol_names: HashMap::new(),
        got_relocs: HashMap::new(),
        strings_by_addr: HashMap::new(),
    };

    for sec in &raw_sections {
        if sec.sh_type != 2 && sec.sh_type != 11 {
            // Only SHT_SYMTAB (2) and SHT_DYNSYM (11)
            continue;
        }
        let is_dynsym = sec.sh_type == 11;
        let str_sec_idx = sec.sh_link as usize;
        if str_sec_idx >= raw_sections.len() {
            continue;
        }
        let str_sec = &raw_sections[str_sec_idx];
        let str_end = str_sec
            .sh_offset
            .saturating_add(str_sec.sh_size)
            .min(bytes.len());
        if str_sec.sh_offset >= str_end {
            continue;
        }
        let strtab = &bytes[str_sec.sh_offset..str_end];

        // Also scan .dynstr directly for canary symbol names (works even on stripped binaries!)
        if is_dynsym {
            if let Ok(full_str) = std::str::from_utf8(strtab) {
                for part in full_str.split('\0') {
                    if is_canary_indicator(part) {
                        has_canary = true;
                    }
                }
            }
        }

        let default_ent = if is_64 { 24 } else { 16 };
        let entsize = if sec.sh_entsize >= default_ent {
            sec.sh_entsize
        } else {
            default_ent
        };
        let end = sec.sh_offset.saturating_add(sec.sh_size).min(bytes.len());
        let mut cursor = sec.sh_offset;
        while cursor + entsize <= end {
            let (st_name, st_info, _st_shndx, st_value, st_size) = if is_64 {
                (
                    r.u32(cursor).unwrap_or(0) as usize,
                    bytes[cursor + 4],
                    r.u16(cursor + 6).unwrap_or(0),
                    r.u64(cursor + 8).unwrap_or(0),
                    r.u64(cursor + 16).unwrap_or(0),
                )
            } else {
                (
                    r.u32(cursor).unwrap_or(0) as usize,
                    bytes[cursor + 12],
                    r.u16(cursor + 14).unwrap_or(0),
                    r.u32(cursor + 4).unwrap_or(0) as u64,
                    r.u32(cursor + 8).unwrap_or(0) as u64,
                )
            };

            let name = read_nul_str(strtab, st_name);
            if is_dynsym {
                dynsym_index_names.push(name.clone());
            }
            if is_canary_indicator(&name) {
                has_canary = true;
            }

            let st_bind = st_info >> 4;
            let st_type = st_info & 0x0f;

            if !name.is_empty() && st_type != 3 {
                let bind_str = match st_bind {
                    0 => "LOCAL",
                    1 => "GLOBAL",
                    2 => "WEAK",
                    _ => "OTHER",
                };
                let kind_str = match st_type {
                    0 => "NOTYPE",
                    1 => "OBJECT",
                    2 => "FUNC",
                    4 => "FILE",
                    6 => "TLS",
                    10 => "IFUNC",
                    _ => "OTHER",
                };

                if st_value != 0 {
                    let clean = clean_versioned_sym(&name).to_string();
                    if st_type == 2 || st_type == 10 {
                        ctx.func_labels.insert(st_value, clean.clone());
                    }
                    ctx.symbol_names.entry(st_value).or_insert(clean);
                }

                if seen_symbols.insert((name.clone(), st_value)) {
                    symbols_out.push(BinarySymbolInfo {
                        name,
                        addr: format!("0x{:08x}", st_value),
                        size: st_size,
                        bind: bind_str.to_string(),
                        kind: kind_str.to_string(),
                    });
                }
            }

            cursor += entsize;
        }
    }

    // Parse Relocations (.rela.plt, .rela.dyn, .rel.plt, .rel.dyn) to resolve GOT & PLT stubs
    let mut plt_reloc_order: Vec<String> = Vec::new();
    for sec in &raw_sections {
        if sec.sh_type != 4 && sec.sh_type != 9 {
            // SHT_RELA (4) or SHT_REL (9)
            continue;
        }
        let is_rela = sec.sh_type == 4;
        let min_ent = match (is_64, is_rela) {
            (true, true) => 24,
            (true, false) => 16,
            (false, true) => 12,
            (false, false) => 8,
        };
        let entsize = sec.sh_entsize.max(min_ent);
        let end = sec.sh_offset.saturating_add(sec.sh_size).min(bytes.len());
        let mut cursor = sec.sh_offset;
        let is_plt_rel = sec.name.contains(".plt");

        while cursor + entsize <= end {
            let (r_offset, sym_idx) = if is_64 {
                let off = r.u64(cursor).unwrap_or(0);
                let info = r.u64(cursor + 8).unwrap_or(0);
                (off, (info >> 32) as usize)
            } else {
                let off = r.u32(cursor).unwrap_or(0) as u64;
                let info = r.u32(cursor + 4).unwrap_or(0);
                (off, (info >> 8) as usize)
            };

            if sym_idx > 0 {
                if let Some(sym_name) = dynsym_index_names.get(sym_idx) {
                    if !sym_name.is_empty() {
                        let base = clean_versioned_sym(sym_name).to_string();
                        ctx.got_relocs.insert(r_offset, base.clone());
                        if is_plt_rel {
                            plt_reloc_order.push(base);
                        }
                    }
                }
            }
            cursor += entsize;
        }
    }

    // Resolve PLT stub addresses in .plt.sec, .plt.got, and .plt
    for sec in &raw_sections {
        if !(sec.name == ".plt" || sec.name == ".plt.sec" || sec.name == ".plt.got") {
            continue;
        }
        let end = sec.sh_offset.saturating_add(sec.sh_size).min(bytes.len());
        if sec.sh_offset >= end {
            continue;
        }
        let slice = &bytes[sec.sh_offset..end];
        let step = 16usize;
        let mut stub_off = 0usize;
        let mut stub_idx = 0usize;
        while stub_off + 6 <= slice.len() {
            let stub_vaddr = sec.sh_addr.wrapping_add(stub_off as u64);
            let sub = &slice[stub_off..(stub_off + step).min(slice.len())];

            // Pattern A: endbr64 (f3 0f 1e fa) followed by jmp qword ptr [rip + disp32] (ff 25 xx xx xx xx)
            // Pattern B: direct jmp qword ptr [rip + disp32] (ff 25 xx xx xx xx)
            let jmp_pos = if sub.len() >= 10 && sub[0..4] == [0xf3, 0x0f, 0x1e, 0xfa] && sub[4..6] == [0xff, 0x25] {
                Some(4usize)
            } else if sub.len() >= 6 && sub[0..2] == [0xff, 0x25] {
                Some(0usize)
            } else {
                None
            };

            if let Some(jp) = jmp_pos {
                let disp = i32::from_le_bytes([sub[jp + 2], sub[jp + 3], sub[jp + 4], sub[jp + 5]]);
                let next_ip = stub_vaddr.wrapping_add((jp + 6) as u64);
                let got_addr = (next_ip as i64).wrapping_add(disp as i64) as u64;
                if let Some(sym) = ctx.got_relocs.get(&got_addr) {
                    let plt_label = format!("{}@plt", sym);
                    ctx.func_labels.insert(stub_vaddr, plt_label);
                }
            } else if sec.name == ".plt" && stub_idx > 0 {
                // Classic non-CET PLT entry (stub 0 is dynamic resolver, stub 1..N are symbols)
                if let Some(sym) = plt_reloc_order.get(stub_idx - 1) {
                    ctx.func_labels
                        .entry(stub_vaddr)
                        .or_insert_with(|| format!("{}@plt", sym));
                }
            }

            stub_off += step;
            stub_idx += 1;
        }
    }

    if e_entry != 0 {
        ctx.func_labels
            .entry(e_entry)
            .or_insert_with(|| "_start".to_string());
    }
    ctx.is_32bit = !is_64;

    // Extract printable strings from .rodata*, .data*, .dynstr, .comment, .interp
    let mut strings_out: Vec<ExtractedString> = Vec::new();
    let string_sections: Vec<&RawElfSection> = raw_sections
        .iter()
        .filter(|s| {
            s.sh_type != 8
                && s.sh_size > 0
                && (s.name.starts_with(".rodata")
                    || s.name.starts_with(".data")
                    || s.name == ".dynstr"
                    || s.name == ".comment"
                    || s.name == ".interp")
        })
        .collect();

    if string_sections.is_empty() {
        extract_strings_from_slice(bytes, 0, 0, ".raw", 300, &mut strings_out);
    } else {
        for sec in string_sections {
            if strings_out.len() >= 300 {
                break;
            }
            let end = sec.sh_offset.saturating_add(sec.sh_size).min(bytes.len());
            if sec.sh_offset < end {
                extract_strings_from_slice(
                    &bytes[sec.sh_offset..end],
                    sec.sh_offset,
                    sec.sh_addr,
                    &sec.name,
                    300,
                    &mut strings_out,
                );
            }
        }
    }

    for s in &strings_out {
        if let Ok(addr_val) = u64::from_str_radix(s.addr.trim_start_matches("0x"), 16) {
            ctx.strings_by_addr.insert(addr_val, s.value.clone());
        }
    }

    // Disassemble x86_64 executable sections
    let mut instructions: Vec<DisasmInstruction> = Vec::new();
    if e_machine == 62 || e_machine == 3 {
        instructions = disassemble_elf_x64(bytes, &raw_sections, e_entry, &ctx);
    }

    // Sort symbols so user FUNC/OBJECT symbols appear prominently
    symbols_out.sort_by(|a, b| {
        let rank = |s: &BinarySymbolInfo| -> u8 {
            match s.kind.as_str() {
                "FUNC" if s.addr != "0x00000000" && !s.name.starts_with('_') => 0,
                "FUNC" if s.addr != "0x00000000" => 1,
                "OBJECT" if s.addr != "0x00000000" && !s.name.starts_with('_') => 2,
                "FUNC" => 3,
                "OBJECT" => 4,
                _ => 5,
            }
        };
        rank(a).cmp(&rank(b)).then_with(|| a.addr.cmp(&b.addr))
    });

    // Compute exact ChecksecInfo
    let nx = gnu_stack_flags.map(|f| (f & 0x1) == 0).unwrap_or(true);
    let pie = e_type == 3 && (e_entry != 0 || has_interp || has_df1_pie || true);
    let relro = if has_gnu_relro && has_bind_now {
        "Full".to_string()
    } else if has_gnu_relro {
        "Partial".to_string()
    } else {
        "None".to_string()
    };
    let stripped = !has_symtab;

    Some(BinaryAnalysisReport {
        format: if is_64 {
            "ELF64".to_string()
        } else {
            "ELF32".to_string()
        },
        arch,
        endian: match endian {
            Endian::Little => "little".to_string(),
            Endian::Big => "big".to_string(),
        },
        entry_point: format!("0x{:08x}", e_entry),
        file_size: bytes.len(),
        overall_entropy,
        hashes,
        checksec: ChecksecInfo {
            nx,
            pie,
            canary: has_canary,
            relro,
            stripped,
        },
        sections: sections_info,
        symbols: symbols_out,
        instructions,
        strings: strings_out,
        wasm_info: None,
    })
}

fn disassemble_elf_x64(
    bytes: &[u8],
    raw_sections: &[RawElfSection],
    e_entry: u64,
    ctx: &DisasmContext<'_>,
) -> Vec<DisasmInstruction> {
    const MAX_INSNS: usize = 450;

    let exec_secs: Vec<&RawElfSection> = raw_sections
        .iter()
        .filter(|s| {
            s.sh_size > 0
                && (s.name == ".plt.got"
                    || s.name == ".plt.sec"
                    || s.name == ".plt"
                    || s.name == ".text")
        })
        .collect();

    let total_exec_bytes: usize = exec_secs.iter().map(|s| s.sh_size).sum();

    // Fast & complete path: when .plt* + .text fits comfortably within 450 instructions (~1800 bytes),
    // disassemble .plt.got, .plt.sec, and .text completely in virtual address order!
    if !exec_secs.is_empty() && total_exec_bytes <= 1800 {
        let mut out = Vec::with_capacity(MAX_INSNS);
        for sec in &exec_secs {
            if sec.name == ".plt" && exec_secs.iter().any(|s| s.name == ".plt.sec") {
                // Skip raw .plt trampoline table when .plt.sec holds the real named symbol stubs
                continue;
            }
            let end = sec.sh_offset.saturating_add(sec.sh_size).min(bytes.len());
            if sec.sh_offset < end && out.len() < MAX_INSNS {
                let rem = MAX_INSNS - out.len();
                let mut part = disassemble_x64_with_context(
                    &bytes[sec.sh_offset..end],
                    sec.sh_addr,
                    sec.sh_offset,
                    rem,
                    ctx,
                );
                out.append(&mut part);
            }
        }
        return out;
    }

    // Large binary path: prioritize user functions (main, verify_access_token, check_serial,
    // legacy_echo, win_shell, and non-CRT FUNC symbols) + entry + .plt.sec/.plt up to 450 instructions
    let Some(text_sec) = raw_sections.iter().find(|s| s.name == ".text" && s.sh_size > 0) else {
        // Stripped section headers fallback: disassemble from entry point via PT_LOAD
        if let Some(off) = ctx.vaddr_to_file_offset(e_entry) {
            let end = (off + 1600).min(bytes.len());
            if off < end {
                return disassemble_x64_with_context(&bytes[off..end], e_entry, off, MAX_INSNS, ctx);
            }
        }
        return Vec::new();
    };

    let text_start = text_sec.sh_addr;
    let text_end = text_sec.sh_addr.saturating_add(text_sec.sh_size as u64);

    let mut func_starts: Vec<(u8, u64)> = Vec::new();
    for (&addr, name) in &ctx.func_labels {
        if addr >= text_start && addr < text_end {
            let priority = match name.as_str() {
                "main"
                | "verify_access_token"
                | "check_serial"
                | "legacy_echo"
                | "win_shell" => 0,
                n if !n.starts_with('_')
                    && n != "deregister_tm_clones"
                    && n != "register_tm_clones"
                    && n != "frame_dummy" =>
                {
                    1
                }
                "_start" => 2,
                _ => 3,
            };
            func_starts.push((priority, addr));
        }
    }
    if e_entry >= text_start && e_entry < text_end && !func_starts.iter().any(|&(_, a)| a == e_entry) {
        func_starts.push((2, e_entry));
    }
    if func_starts.is_empty() {
        func_starts.push((1, text_start));
    }

    let mut sorted_addrs: Vec<u64> = func_starts.iter().map(|&(_, a)| a).collect();
    sorted_addrs.sort_unstable();
    sorted_addrs.dedup();

    func_starts.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut out: Vec<DisasmInstruction> = Vec::with_capacity(MAX_INSNS);

    // Include up to 48 instructions of .plt.sec / .plt stubs first
    for sec in raw_sections
        .iter()
        .filter(|s| s.name == ".plt.sec" || s.name == ".plt.got")
    {
        let end = sec.sh_offset.saturating_add(sec.sh_size).min(bytes.len());
        if sec.sh_offset < end && out.len() < 48 {
            let mut part = disassemble_x64_with_context(
                &bytes[sec.sh_offset..end],
                sec.sh_addr,
                sec.sh_offset,
                48 - out.len(),
                ctx,
            );
            out.append(&mut part);
        }
    }

    for (_prio, start_addr) in func_starts {
        if out.len() >= MAX_INSNS {
            break;
        }
        let next_boundary = sorted_addrs
            .iter()
            .copied()
            .find(|&a| a > start_addr)
            .unwrap_or(text_end);
        let rel_off = (start_addr - text_start) as usize;
        let func_len = ((next_boundary - start_addr) as usize).min(512);
        let file_off = text_sec.sh_offset + rel_off;
        let file_end = file_off.saturating_add(func_len).min(bytes.len());
        if file_off < file_end {
            let budget = (MAX_INSNS - out.len()).min(120);
            let mut part = disassemble_x64_with_context(
                &bytes[file_off..file_end],
                start_addr,
                file_off,
                budget,
                ctx,
            );
            out.append(&mut part);
        }
    }

    out.sort_by(|a, b| a.offset.cmp(&b.offset));
    out
}

// ============================================================================
// Real WebAssembly (\0asm) Binary Module Parser & Bytecode Disassembler
// ============================================================================

fn read_uleb128(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = *bytes.get(*pos)?;
        *pos += 1;
        result |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn read_sleb128(bytes: &[u8], pos: &mut usize) -> Option<i64> {
    let mut result = 0i64;
    let mut shift = 0u32;
    let mut byte;
    for _ in 0..10 {
        byte = *bytes.get(*pos)?;
        *pos += 1;
        result |= ((byte & 0x7f) as i64) << shift;
        shift += 7;
        if (byte & 0x80) == 0 {
            if shift < 64 && (byte & 0x40) != 0 {
                result |= !0i64 << shift;
            }
            return Some(result);
        }
    }
    None
}

fn read_wasm_name(bytes: &[u8], pos: &mut usize) -> Option<String> {
    let len = read_uleb128(bytes, pos)? as usize;
    let s = bytes.get(*pos..pos.saturating_add(len))?;
    *pos += len;
    Some(String::from_utf8_lossy(s).into_owned())
}

fn skip_wasm_limits(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let flags = read_uleb128(bytes, pos)?;
    let initial = read_uleb128(bytes, pos)? as u32;
    if (flags & 0x01) != 0 {
        let _max = read_uleb128(bytes, pos)?;
    }
    Some(initial)
}

fn parse_wasm(bytes: &[u8], hashes: BinaryHashes, overall_entropy: f64) -> BinaryAnalysisReport {
    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let mut pos = 8usize;

    let mut sections: Vec<BinarySectionInfo> = Vec::new();
    let mut symbols: Vec<BinarySymbolInfo> = Vec::new();
    let mut imports: Vec<String> = Vec::new();
    let mut exports: Vec<String> = Vec::new();
    let mut imported_func_count = 0usize;
    let mut defined_func_count = 0usize;
    let mut memory_pages: Option<u32> = None;
    let mut start_func_idx: Option<usize> = None;
    let mut has_name_section = false;

    let mut func_export_names: HashMap<usize, String> = HashMap::new();
    let mut func_import_names: HashMap<usize, String> = HashMap::new();
    let mut code_bodies: Vec<(usize, usize)> = Vec::new(); // (file_offset, byte_len)
    let mut data_ranges: Vec<(usize, usize)> = Vec::new();

    while pos < bytes.len() {
        let sec_start = pos;
        let Some(sec_id) = bytes.get(pos).copied() else {
            break;
        };
        pos += 1;
        let Some(payload_len_u64) = read_uleb128(bytes, &mut pos) else {
            break;
        };
        let payload_len = payload_len_u64 as usize;
        let payload_start = pos;
        let payload_end = payload_start.saturating_add(payload_len).min(bytes.len());

        let mut sec_name = match sec_id {
            0 => "Custom".to_string(),
            1 => "Type".to_string(),
            2 => "Import".to_string(),
            3 => "Function".to_string(),
            4 => "Table".to_string(),
            5 => "Memory".to_string(),
            6 => "Global".to_string(),
            7 => "Export".to_string(),
            8 => "Start".to_string(),
            9 => "Element".to_string(),
            10 => "Code".to_string(),
            11 => "Data".to_string(),
            12 => "DataCount".to_string(),
            other => format!("Section({})", other),
        };

        let flags = match sec_id {
            10 => "R-X",
            5 | 6 | 11 => "RW-",
            _ => "R--",
        };

        let mut p = payload_start;
        match sec_id {
            0 => {
                if let Some(cname) = read_wasm_name(bytes, &mut p) {
                    if cname == "name" {
                        has_name_section = true;
                    }
                    sec_name = format!("custom:{}", cname);
                }
            }
            2 => {
                // Import section
                if let Some(count) = read_uleb128(bytes, &mut p) {
                    for _ in 0..(count as usize).min(4096) {
                        if p >= payload_end {
                            break;
                        }
                        let Some(module) = read_wasm_name(bytes, &mut p) else { break };
                        let Some(field) = read_wasm_name(bytes, &mut p) else { break };
                        let Some(&kind) = bytes.get(p) else { break };
                        p += 1;
                        let full_name = format!("{}::{}", module, field);
                        let kind_label = match kind {
                            0 => {
                                let _type_idx = read_uleb128(bytes, &mut p);
                                let fidx = imported_func_count;
                                imported_func_count += 1;
                                func_import_names.insert(fidx, full_name.clone());
                                "IMPORT_FUNC"
                            }
                            1 => {
                                p += 1; // elemtype
                                let _ = skip_wasm_limits(bytes, &mut p);
                                "IMPORT_TABLE"
                            }
                            2 => {
                                if let Some(pages) = skip_wasm_limits(bytes, &mut p) {
                                    if memory_pages.is_none() {
                                        memory_pages = Some(pages);
                                    }
                                }
                                "IMPORT_MEM"
                            }
                            3 => {
                                p += 2; // valtype + mutability
                                "IMPORT_GLOBAL"
                            }
                            _ => break,
                        };

                        imports.push(full_name.clone());
                        symbols.push(BinarySymbolInfo {
                            name: full_name,
                            addr: format!("0x{:08x}", payload_start),
                            size: 0,
                            bind: "GLOBAL".to_string(),
                            kind: kind_label.to_string(),
                        });
                    }
                }
            }
            3 => {
                // Function section
                if let Some(count) = read_uleb128(bytes, &mut p) {
                    defined_func_count = count as usize;
                }
            }
            5 => {
                // Memory section
                if let Some(count) = read_uleb128(bytes, &mut p) {
                    if count > 0 {
                        if let Some(pages) = skip_wasm_limits(bytes, &mut p) {
                            memory_pages = Some(pages);
                        }
                    }
                }
            }
            7 => {
                // Export section
                if let Some(count) = read_uleb128(bytes, &mut p) {
                    for _ in 0..(count as usize).min(4096) {
                        if p >= payload_end {
                            break;
                        }
                        let Some(name) = read_wasm_name(bytes, &mut p) else { break };
                        let Some(&kind) = bytes.get(p) else { break };
                        p += 1;
                        let Some(index) = read_uleb128(bytes, &mut p) else { break };
                        let idx_usize = index as usize;
                        if kind == 0 {
                            func_export_names.insert(idx_usize, name.clone());
                        }
                        let kind_label = match kind {
                            0 => "FUNC",
                            1 => "TABLE",
                            2 => "MEMORY",
                            3 => "GLOBAL",
                            _ => "EXPORT",
                        };
                        exports.push(name.clone());
                        symbols.push(BinarySymbolInfo {
                            name,
                            addr: format!("0x{:08x}", idx_usize),
                            size: 0,
                            bind: "GLOBAL".to_string(),
                            kind: kind_label.to_string(),
                        });
                    }
                }
            }
            8 => {
                if let Some(idx) = read_uleb128(bytes, &mut p) {
                    start_func_idx = Some(idx as usize);
                }
            }
            10 => {
                // Code section
                if let Some(body_count) = read_uleb128(bytes, &mut p) {
                    defined_func_count = defined_func_count.max(body_count as usize);
                    for _ in 0..(body_count as usize).min(65536) {
                        if p >= payload_end {
                            break;
                        }
                        let Some(body_size) = read_uleb128(bytes, &mut p) else { break };
                        let bsize = body_size as usize;
                        let bstart = p;
                        let bend = bstart.saturating_add(bsize).min(payload_end);
                        code_bodies.push((bstart, bend.saturating_sub(bstart)));
                        p = bend;
                    }
                }
            }
            11 => {
                data_ranges.push((payload_start, payload_end));
            }
            _ => {}
        }

        let sec_slice = &bytes[payload_start..payload_end];
        sections.push(BinarySectionInfo {
            name: sec_name,
            addr: format!("0x{:08x}", sec_start),
            offset: sec_start,
            size: payload_end.saturating_sub(sec_start),
            entropy: shannon_entropy(sec_slice),
            flags: flags.to_string(),
        });

        pos = payload_end;
    }

    // Update exported FUNC symbol addresses & sizes using Code section offsets!
    let mut entry_offset: usize = 0;
    for sym in &mut symbols {
        if sym.kind == "FUNC" {
            if let Ok(fidx) = usize::from_str_radix(sym.addr.trim_start_matches("0x"), 16) {
                if fidx >= imported_func_count {
                    let body_idx = fidx - imported_func_count;
                    if let Some(&(boff, blen)) = code_bodies.get(body_idx) {
                        sym.addr = format!("0x{:08x}", boff);
                        sym.size = blen as u64;
                        if sym.name == "_start" || sym.name == "main" || entry_offset == 0 {
                            if sym.name == "_start" || entry_offset == 0 {
                                entry_offset = boff;
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(sidx) = start_func_idx {
        if sidx >= imported_func_count {
            if let Some(&(boff, _)) = code_bodies.get(sidx - imported_func_count) {
                entry_offset = boff;
            }
        }
    }

    // Disassemble exported Wasm functions (prioritizing user exports & _start)
    let instructions = disassemble_wasm_bodies(
        bytes,
        imported_func_count,
        &code_bodies,
        &func_export_names,
        &func_import_names,
    );

    // Extract printable strings from Data sections (or full binary if no Data section)
    let mut strings = Vec::new();
    if data_ranges.is_empty() {
        extract_strings_from_slice(bytes, 0, 0, "wasm", 300, &mut strings);
    } else {
        for (dstart, dend) in data_ranges {
            if dstart < dend && strings.len() < 300 {
                extract_strings_from_slice(
                    &bytes[dstart..dend],
                    dstart,
                    dstart as u64,
                    "Data",
                    300,
                    &mut strings,
                );
            }
        }
    }

    let function_count = imported_func_count + defined_func_count;

    BinaryAnalysisReport {
        format: "WASM".to_string(),
        arch: "wasm32".to_string(),
        endian: "little".to_string(),
        entry_point: format!("0x{:08x}", entry_offset),
        file_size: bytes.len(),
        overall_entropy,
        hashes,
        checksec: ChecksecInfo {
            nx: true,
            pie: true,
            canary: false,
            relro: "Full".to_string(),
            stripped: !has_name_section,
        },
        sections,
        symbols,
        instructions,
        strings,
        wasm_info: Some(WasmModuleInfo {
            version,
            imports,
            exports,
            function_count,
            memory_pages,
        }),
    }
}

fn disassemble_wasm_bodies(
    bytes: &[u8],
    imported_funcs: usize,
    code_bodies: &[(usize, usize)],
    export_names: &HashMap<usize, String>,
    import_names: &HashMap<usize, String>,
) -> Vec<DisasmInstruction> {
    let mut target_bodies: Vec<(u8, usize, String)> = Vec::new();
    for (body_idx, &(boff, blen)) in code_bodies.iter().enumerate() {
        if blen == 0 || boff + blen > bytes.len() {
            continue;
        }
        let fidx = imported_funcs + body_idx;
        if let Some(exp) = export_names.get(&fidx) {
            let prio = if exp != "_start" && !exp.starts_with("__") {
                0
            } else {
                1
            };
            target_bodies.push((prio, body_idx, exp.clone()));
        }
    }
    if target_bodies.is_empty() {
        for body_idx in 0..code_bodies.len().min(6) {
            let fidx = imported_funcs + body_idx;
            target_bodies.push((2, body_idx, format!("func_{}", fidx)));
        }
    }
    target_bodies.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut out = Vec::with_capacity(200);
    for (_prio, body_idx, label) in target_bodies {
        if out.len() >= 200 {
            break;
        }
        let (boff, blen) = code_bodies[body_idx];
        let bend = (boff + blen).min(bytes.len());
        let mut p = boff;

        // Skip local declarations header at start of Wasm code body
        let Some(local_decl_count) = read_uleb128(bytes, &mut p) else {
            continue;
        };
        let mut ok_header = true;
        for _ in 0..(local_decl_count as usize).min(256) {
            if read_uleb128(bytes, &mut p).is_none() || p >= bend {
                ok_header = false;
                break;
            }
            p += 1; // valtype
        }
        if !ok_header || p >= bend {
            continue;
        }

        let mut first_in_func = true;
        let mut func_insns = 0usize;
        while p < bend && out.len() < 200 && func_insns < 60 {
            let insn_start = p;
            let op = bytes[p];
            p += 1;

            let (mnem, operands, comment): (&str, String, Option<String>) = match op {
                0x00 => ("unreachable", String::new(), None),
                0x01 => ("nop", String::new(), None),
                0x02 => {
                    p = (p + 1).min(bend);
                    ("block", String::new(), None)
                }
                0x03 => {
                    p = (p + 1).min(bend);
                    ("loop", String::new(), None)
                }
                0x04 => {
                    p = (p + 1).min(bend);
                    ("if", String::new(), None)
                }
                0x05 => ("else", String::new(), None),
                0x0b => ("end", String::new(), None),
                0x0c => {
                    let depth = read_uleb128(bytes, &mut p).unwrap_or(0);
                    ("br", format!("{}", depth), None)
                }
                0x0d => {
                    let depth = read_uleb128(bytes, &mut p).unwrap_or(0);
                    ("br_if", format!("{}", depth), None)
                }
                0x0f => ("return", String::new(), None),
                0x10 => {
                    let idx = read_uleb128(bytes, &mut p).unwrap_or(0) as usize;
                    let resolved = export_names
                        .get(&idx)
                        .or_else(|| import_names.get(&idx))
                        .cloned();
                    ("call", format!("func_{}", idx), resolved)
                }
                0x1a => ("drop", String::new(), None),
                0x1b => ("select", String::new(), None),
                0x20 => {
                    let idx = read_uleb128(bytes, &mut p).unwrap_or(0);
                    ("local.get", format!("${}", idx), None)
                }
                0x21 => {
                    let idx = read_uleb128(bytes, &mut p).unwrap_or(0);
                    ("local.set", format!("${}", idx), None)
                }
                0x22 => {
                    let idx = read_uleb128(bytes, &mut p).unwrap_or(0);
                    ("local.tee", format!("${}", idx), None)
                }
                0x23 => {
                    let idx = read_uleb128(bytes, &mut p).unwrap_or(0);
                    ("global.get", format!("${}", idx), None)
                }
                0x24 => {
                    let idx = read_uleb128(bytes, &mut p).unwrap_or(0);
                    ("global.set", format!("${}", idx), None)
                }
                0x28..=0x3e => {
                    let _align = read_uleb128(bytes, &mut p);
                    let offset = read_uleb128(bytes, &mut p).unwrap_or(0);
                    let m = match op {
                        0x28 => "i32.load",
                        0x29 => "i64.load",
                        0x2d => "i32.load8_u",
                        0x36 => "i32.store",
                        0x37 => "i64.store",
                        0x3a => "i32.store8",
                        _ => "mem.op",
                    };
                    (m, format!("offset=0x{:x}", offset), None)
                }
                0x41 => {
                    let val = read_sleb128(bytes, &mut p).unwrap_or(0);
                    ("i32.const", format!("{}", val), None)
                }
                0x42 => {
                    let val = read_sleb128(bytes, &mut p).unwrap_or(0);
                    ("i64.const", format!("{}", val), None)
                }
                0x45 => ("i32.eqz", String::new(), None),
                0x46 => ("i32.eq", String::new(), None),
                0x47 => ("i32.ne", String::new(), None),
                0x48 => ("i32.lt_s", String::new(), None),
                0x49 => ("i32.lt_u", String::new(), None),
                0x6a => ("i32.add", String::new(), None),
                0x6b => ("i32.sub", String::new(), None),
                0x6c => ("i32.mul", String::new(), None),
                0x71 => ("i32.and", String::new(), None),
                0x72 => ("i32.or", String::new(), None),
                0x73 => ("i32.xor", String::new(), None),
                0x74 => ("i32.shl", String::new(), None),
                0x76 => ("i32.shr_u", String::new(), None),
                _ => ("wasm.op", format!("0x{:02x}", op), None),
            };

            let end_p = p.min(bend);
            let hex = bytes[insn_start..end_p]
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect::<Vec<_>>()
                .join(" ");

            out.push(DisasmInstruction {
                addr: format!("0x{:08x}", insn_start),
                offset: insn_start,
                bytes_hex: hex,
                mnemonic: mnem.to_string(),
                operands,
                comment,
                symbol_label: if first_in_func {
                    first_in_func = false;
                    Some(label.clone())
                } else {
                    None
                },
            });
            func_insns += 1;
        }
    }

    out
}
