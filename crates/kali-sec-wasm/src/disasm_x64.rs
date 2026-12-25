use std::collections::HashMap;

use crate::types::DisasmInstruction;

#[derive(Default)]
pub struct DisasmContext<'a> {
    pub is_32bit: bool,
    pub binary: Option<&'a [u8]>,
    pub load_segments: Vec<(u64, u64, usize, usize)>, // (vaddr, memsz, file_off, filesz)
    pub func_labels: HashMap<u64, String>,
    pub symbol_names: HashMap<u64, String>,
    pub got_relocs: HashMap<u64, String>,
    pub strings_by_addr: HashMap<u64, String>,
}

impl<'a> DisasmContext<'a> {
    pub fn vaddr_to_file_offset(&self, vaddr: u64) -> Option<usize> {
        for &(seg_vaddr, _memsz, file_off, filesz) in &self.load_segments {
            if vaddr >= seg_vaddr && vaddr < seg_vaddr.saturating_add(filesz as u64) {
                let delta = (vaddr - seg_vaddr) as usize;
                return Some(file_off + delta);
            }
        }
        None
    }

    pub fn lookup_c_string_at(&self, vaddr: u64) -> Option<String> {
        if let Some(s) = self.strings_by_addr.get(&vaddr) {
            return Some(escape_for_comment(s, 64));
        }
        let bin = self.binary?;
        let off = self.vaddr_to_file_offset(vaddr)?;
        if off >= bin.len() {
            return None;
        }
        let max_scan = (bin.len() - off).min(96);
        let slice = &bin[off..off + max_scan];
        let end = slice.iter().position(|&b| b == 0).unwrap_or(max_scan);
        if end < 2 {
            return None;
        }
        let candidate = &slice[..end];
        let text = std::str::from_utf8(candidate).ok()?;
        let printable = text.chars().all(|ch| {
            !ch.is_control() || matches!(ch, '\n' | '\r' | '\t')
        });
        if printable {
            Some(escape_for_comment(text, 64))
        } else {
            None
        }
    }

    pub fn describe_target_addr(&self, target: u64) -> Option<String> {
        if let Some(sym) = self.func_labels.get(&target) {
            return Some(sym.clone());
        }
        if let Some(got) = self.got_relocs.get(&target) {
            return Some(got.clone());
        }
        if let Some(s) = self.lookup_c_string_at(target) {
            return Some(format!("\"{}\"", s));
        }
        if let Some(sym) = self.symbol_names.get(&target) {
            if sym != "_IO_stdin_used" {
                return Some(sym.clone());
            }
        }
        None
    }
}

fn escape_for_comment(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in s.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            _ => out.push(ch),
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OpSize {
    B8,
    B16,
    B32,
    B64,
}

const REG64: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
];
const REG32: [&str; 16] = [
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
    "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
];
const REG16: [&str; 16] = [
    "ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
    "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w",
];
const REG8_REX: [&str; 16] = [
    "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
    "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b",
];
const REG8_NOREX: [&str; 16] = [
    "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh",
    "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b",
];

const ALU_MNEMONICS: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
const SHIFT_MNEMONICS: [&str; 8] = ["rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"];
const CC_SUFFIXES: [&str; 16] = [
    "o", "no", "b", "ae", "e", "ne", "be", "a",
    "s", "ns", "p", "np", "l", "ge", "le", "g",
];

fn reg_name(idx: usize, size: OpSize, has_rex: bool) -> &'static str {
    let i = idx & 0x0f;
    match size {
        OpSize::B64 => REG64[i],
        OpSize::B32 => REG32[i],
        OpSize::B16 => REG16[i],
        OpSize::B8 => {
            if has_rex {
                REG8_REX[i]
            } else {
                REG8_NOREX[i]
            }
        }
    }
}

fn ptr_prefix(size: OpSize) -> &'static str {
    match size {
        OpSize::B8 => "byte ptr ",
        OpSize::B16 => "word ptr ",
        OpSize::B32 => "dword ptr ",
        OpSize::B64 => "qword ptr ",
    }
}

struct ModRmDecoded {
    reg_idx: usize,
    rm_str: String,
    consumed: usize,
    rip_disp: Option<i32>,
}

fn read_i8(bytes: &[u8], pos: usize) -> Option<i8> {
    bytes.get(pos).map(|&b| b as i8)
}

fn read_u8(bytes: &[u8], pos: usize) -> Option<u8> {
    bytes.get(pos).copied()
}

fn read_u16_le(bytes: &[u8], pos: usize) -> Option<u16> {
    if pos + 2 <= bytes.len() {
        Some(u16::from_le_bytes([bytes[pos], bytes[pos + 1]]))
    } else {
        None
    }
}

fn read_i32_le(bytes: &[u8], pos: usize) -> Option<i32> {
    if pos + 4 <= bytes.len() {
        Some(i32::from_le_bytes([
            bytes[pos],
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
        ]))
    } else {
        None
    }
}

fn read_u32_le(bytes: &[u8], pos: usize) -> Option<u32> {
    if pos + 4 <= bytes.len() {
        Some(u32::from_le_bytes([
            bytes[pos],
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
        ]))
    } else {
        None
    }
}

fn read_u64_le(bytes: &[u8], pos: usize) -> Option<u64> {
    if pos + 8 <= bytes.len() {
        Some(u64::from_le_bytes([
            bytes[pos],
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]))
    } else {
        None
    }
}

fn format_signed_disp(disp: i64, with_sign_prefix: bool) -> String {
    if disp == 0 && with_sign_prefix {
        return String::new();
    }
    if disp >= 0 {
        if with_sign_prefix {
            format!(" + 0x{:x}", disp)
        } else {
            format!("0x{:x}", disp)
        }
    } else {
        let abs = disp.unsigned_abs();
        if with_sign_prefix {
            format!(" - 0x{:x}", abs)
        } else {
            format!("-0x{:x}", abs)
        }
    }
}

fn decode_modrm(
    bytes: &[u8],
    pos: usize,
    rm_size: OpSize,
    include_ptr_prefix: bool,
    has_rex: bool,
    rex_r: bool,
    rex_x: bool,
    rex_b: bool,
) -> Option<ModRmDecoded> {
    let modrm = *bytes.get(pos)?;
    let mod_bits = (modrm >> 6) & 0x03;
    let reg_low = (modrm >> 3) & 0x07;
    let rm_low = modrm & 0x07;

    let reg_idx = (reg_low | if rex_r { 0x08 } else { 0 }) as usize;
    let rm_idx = (rm_low | if rex_b { 0x08 } else { 0 }) as usize;

    if mod_bits == 0b11 {
        return Some(ModRmDecoded {
            reg_idx,
            rm_str: reg_name(rm_idx, rm_size, has_rex).to_string(),
            consumed: 1,
            rip_disp: None,
        });
    }

    let mut cursor = pos + 1;
    let mut rip_disp = None;
    let prefix = if include_ptr_prefix {
        ptr_prefix(rm_size)
    } else {
        ""
    };

    let addr_expr = if mod_bits == 0b00 && rm_low == 5 {
        let disp = read_i32_le(bytes, cursor)?;
        cursor += 4;
        rip_disp = Some(disp);
        if disp >= 0 {
            format!("rip + 0x{:x}", disp as u64)
        } else {
            format!("rip - 0x{:x}", (disp as i64).unsigned_abs())
        }
    } else if rm_low == 4 {
        let sib = *bytes.get(cursor)?;
        cursor += 1;
        let scale = 1u8 << ((sib >> 6) & 0x03);
        let idx_low = (sib >> 3) & 0x07;
        let base_low = sib & 0x07;

        let idx_reg = (idx_low | if rex_x { 0x08 } else { 0 }) as usize;
        let base_reg = (base_low | if rex_b { 0x08 } else { 0 }) as usize;

        let has_index = idx_reg != 4; // RSP cannot be SIB index, R12 can
        let has_base = !(mod_bits == 0b00 && base_low == 5);

        let disp: i64 = if mod_bits == 0b00 && base_low == 5 {
            let d = read_i32_le(bytes, cursor)? as i64;
            cursor += 4;
            d
        } else if mod_bits == 0b01 {
            let d = read_i8(bytes, cursor)? as i64;
            cursor += 1;
            d
        } else if mod_bits == 0b10 {
            let d = read_i32_le(bytes, cursor)? as i64;
            cursor += 4;
            d
        } else {
            0
        };

        let mut parts = String::new();
        if has_base {
            parts.push_str(REG64[base_reg]);
        }
        if has_index {
            if !parts.is_empty() {
                parts.push_str(" + ");
            }
            if scale > 1 {
                parts.push_str(&format!("{}*{}", REG64[idx_reg], scale));
            } else {
                parts.push_str(REG64[idx_reg]);
            }
        }
        if parts.is_empty() {
            parts.push_str(&format!("0x{:x}", disp as u64));
        } else if disp != 0 {
            parts.push_str(&format_signed_disp(disp, true));
        }
        parts
    } else {
        let base_name = REG64[rm_idx];
        let disp: i64 = if mod_bits == 0b01 {
            let d = read_i8(bytes, cursor)? as i64;
            cursor += 1;
            d
        } else if mod_bits == 0b10 {
            let d = read_i32_le(bytes, cursor)? as i64;
            cursor += 4;
            d
        } else {
            0
        };

        if disp == 0 {
            base_name.to_string()
        } else {
            format!("{}{}", base_name, format_signed_disp(disp, true))
        }
    };

    Some(ModRmDecoded {
        reg_idx,
        rm_str: format!("{}[{}]", prefix, addr_expr),
        consumed: cursor - pos,
        rip_disp,
    })
}

fn format_bytes_hex(slice: &[u8]) -> String {
    let mut s = String::with_capacity(slice.len() * 3);
    for (i, &b) in slice.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn disassemble_x64_with_context(
    code: &[u8],
    base_vaddr: u64,
    base_file_offset: usize,
    max_instructions: usize,
    ctx: &DisasmContext<'_>,
) -> Vec<DisasmInstruction> {
    let limit = if max_instructions == 0 {
        450
    } else {
        max_instructions
    };
    let mut out = Vec::with_capacity(limit.min(code.len()));
    let mut idx = 0usize;

    while idx < code.len() && out.len() < limit {
        let vaddr = base_vaddr.wrapping_add(idx as u64);
        let file_offset = base_file_offset.wrapping_add(idx);
        let symbol_label = ctx.func_labels.get(&vaddr).cloned();

        let (len, mnemonic, operands, comment) = decode_one(&code[idx..], vaddr, ctx);
        let step = len.max(1).min(code.len() - idx);
        let bytes_hex = format_bytes_hex(&code[idx..idx + step]);

        out.push(DisasmInstruction {
            addr: format!("0x{:08x}", vaddr),
            offset: file_offset,
            bytes_hex,
            mnemonic,
            operands,
            comment,
            symbol_label,
        });

        idx += step;
    }

    out
}

pub fn disassemble_raw_x64(bytes: &[u8], base_addr: u64) -> Vec<DisasmInstruction> {
    let ctx = DisasmContext::default();
    disassemble_x64_with_context(bytes, base_addr, 0, 450, &ctx)
}

fn decode_one(
    slice: &[u8],
    vaddr: u64,
    ctx: &DisasmContext<'_>,
) -> (usize, String, String, Option<String>) {
    if slice.is_empty() {
        return (1, ".byte".to_string(), "0x00".to_string(), None);
    }

    // Check CET endbr64 / endbr32 before consuming 0xf3 prefix
    if slice.len() >= 4 && slice[0..4] == [0xf3, 0x0f, 0x1e, 0xfa] {
        return (4, "endbr64".to_string(), String::new(), None);
    }
    if slice.len() >= 4 && slice[0..4] == [0xf3, 0x0f, 0x1e, 0xfb] {
        return (4, "endbr32".to_string(), String::new(), None);
    }

    let mut pos = 0usize;
    let mut op_size_16 = false;
    let mut rep_f3 = false;
    let mut repne_f2 = false;

    while pos < slice.len() && pos < 12 {
        match slice[pos] {
            0x66 => {
                op_size_16 = true;
                pos += 1;
            }
            0x67 | 0xf0 | 0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 => {
                pos += 1;
            }
            0xf2 => {
                repne_f2 = true;
                pos += 1;
            }
            0xf3 => {
                rep_f3 = true;
                pos += 1;
            }
            _ => break,
        }
    }

    let mut has_rex = false;
    let mut rex_w = false;
    let mut rex_r = false;
    let mut rex_x = false;
    let mut rex_b = false;

    if !ctx.is_32bit && pos < slice.len() && (0x40..=0x4f).contains(&slice[pos]) {
        let rex = slice[pos];
        has_rex = true;
        rex_w = (rex & 0x08) != 0;
        rex_r = (rex & 0x04) != 0;
        rex_x = (rex & 0x02) != 0;
        rex_b = (rex & 0x01) != 0;
        pos += 1;
    }

    let Some(op) = read_u8(slice, pos) else {
        return fallback_byte(slice[0]);
    };
    pos += 1;

    let gpr_size = if rex_w {
        OpSize::B64
    } else if op_size_16 {
        OpSize::B16
    } else {
        OpSize::B32
    };

    let resolve_rip = |end_pos: usize, rip_disp: Option<i32>| -> Option<String> {
        let disp = rip_disp?;
        let target = if ctx.is_32bit {
            (disp as u32) as u64
        } else {
            let next_ip = vaddr.wrapping_add(end_pos as u64);
            (next_ip as i64).wrapping_add(disp as i64) as u64
        };
        if let Some(desc) = ctx.describe_target_addr(target) {
            Some(desc)
        } else {
            Some(format!("0x{:x}", target))
        }
    };

    let (dec_len, dec_mnem, mut dec_ops, dec_comment) = match op {
        // Standard ALU opcodes: 0x00..=0x3d
        0x00..=0x3d if (op & 0x07) <= 5 => {
            let alu_idx = ((op >> 3) & 0x07) as usize;
            let mnem = ALU_MNEMONICS[alu_idx];
            let sub = op & 0x07;
            match sub {
                0 => {
                    let Some(m) = decode_modrm(slice, pos, OpSize::B8, true, has_rex, rex_r, rex_x, rex_b) else {
                        return fallback_byte(slice[0]);
                    };
                    let end = pos + m.consumed;
                    let r = reg_name(m.reg_idx, OpSize::B8, has_rex);
                    let comment = resolve_rip(end, m.rip_disp);
                    (end, mnem.to_string(), format!("{}, {}", m.rm_str, r), comment)
                }
                1 => {
                    let Some(m) = decode_modrm(slice, pos, gpr_size, true, has_rex, rex_r, rex_x, rex_b) else {
                        return fallback_byte(slice[0]);
                    };
                    let end = pos + m.consumed;
                    let r = reg_name(m.reg_idx, gpr_size, has_rex);
                    let comment = resolve_rip(end, m.rip_disp);
                    (end, mnem.to_string(), format!("{}, {}", m.rm_str, r), comment)
                }
                2 => {
                    let Some(m) = decode_modrm(slice, pos, OpSize::B8, true, has_rex, rex_r, rex_x, rex_b) else {
                        return fallback_byte(slice[0]);
                    };
                    let end = pos + m.consumed;
                    let r = reg_name(m.reg_idx, OpSize::B8, has_rex);
                    let comment = resolve_rip(end, m.rip_disp);
                    (end, mnem.to_string(), format!("{}, {}", r, m.rm_str), comment)
                }
                3 => {
                    let Some(m) = decode_modrm(slice, pos, gpr_size, true, has_rex, rex_r, rex_x, rex_b) else {
                        return fallback_byte(slice[0]);
                    };
                    let end = pos + m.consumed;
                    let r = reg_name(m.reg_idx, gpr_size, has_rex);
                    let comment = resolve_rip(end, m.rip_disp);
                    (end, mnem.to_string(), format!("{}, {}", r, m.rm_str), comment)
                }
                4 => {
                    let Some(imm) = read_u8(slice, pos) else {
                        return fallback_byte(slice[0]);
                    };
                    (pos + 1, mnem.to_string(), format!("al, 0x{:x}", imm), None)
                }
                5 => {
                    if gpr_size == OpSize::B16 {
                        let Some(imm) = read_u16_le(slice, pos) else {
                            return fallback_byte(slice[0]);
                        };
                        (pos + 2, mnem.to_string(), format!("ax, 0x{:x}", imm), None)
                    } else {
                        let Some(imm) = read_i32_le(slice, pos) else {
                            return fallback_byte(slice[0]);
                        };
                        let acc = if rex_w { "rax" } else { "eax" };
                        let val = if rex_w {
                            (imm as i64) as u64
                        } else {
                            (imm as u32) as u64
                        };
                        (pos + 4, mnem.to_string(), format!("{}, 0x{:x}", acc, val), None)
                    }
                }
                _ => fallback_byte(slice[0]),
            }
        }

        // 32-bit mode: inc r32 / dec r32 (0x40..=0x4f)
        0x40..=0x47 if ctx.is_32bit => {
            let reg = (op - 0x40) as usize;
            let size = if op_size_16 { OpSize::B16 } else { OpSize::B32 };
            (pos, "inc".to_string(), reg_name(reg, size, false).to_string(), None)
        }
        0x48..=0x4f if ctx.is_32bit => {
            let reg = (op - 0x48) as usize;
            let size = if op_size_16 { OpSize::B16 } else { OpSize::B32 };
            (pos, "dec".to_string(), reg_name(reg, size, false).to_string(), None)
        }

        // push r32/r64 / pop r32/r64
        0x50..=0x57 => {
            let reg = ((op - 0x50) | if rex_b { 8 } else { 0 }) as usize;
            let size = if op_size_16 && !rex_w {
                OpSize::B16
            } else if ctx.is_32bit {
                OpSize::B32
            } else {
                OpSize::B64
            };
            (pos, "push".to_string(), reg_name(reg, size, has_rex).to_string(), None)
        }
        0x58..=0x5f => {
            let reg = ((op - 0x58) | if rex_b { 8 } else { 0 }) as usize;
            let size = if op_size_16 && !rex_w {
                OpSize::B16
            } else if ctx.is_32bit {
                OpSize::B32
            } else {
                OpSize::B64
            };
            (pos, "pop".to_string(), reg_name(reg, size, has_rex).to_string(), None)
        }

        // movsxd r64, r/m32
        0x63 => {
            let Some(m) = decode_modrm(slice, pos, OpSize::B32, true, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let end = pos + m.consumed;
            let dst_size = if rex_w { OpSize::B64 } else { OpSize::B32 };
            let r = reg_name(m.reg_idx, dst_size, has_rex);
            let comment = resolve_rip(end, m.rip_disp);
            (end, "movsxd".to_string(), format!("{}, {}", r, m.rm_str), comment)
        }

        // push imm32 / push imm8
        0x68 => {
            let Some(imm) = read_i32_le(slice, pos) else {
                return fallback_byte(slice[0]);
            };
            (pos + 4, "push".to_string(), format!("0x{:x}", imm as i64 as u64), None)
        }
        0x6a => {
            let Some(imm) = read_i8(slice, pos) else {
                return fallback_byte(slice[0]);
            };
            let formatted = if imm < 0 {
                format!("-0x{:x}", (imm as i64).unsigned_abs())
            } else {
                format!("0x{:x}", imm)
            };
            (pos + 1, "push".to_string(), formatted, None)
        }

        // imul r, r/m, imm32 / imm8
        0x69 => {
            let Some(m) = decode_modrm(slice, pos, gpr_size, true, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let mut end = pos + m.consumed;
            let imm_val = if gpr_size == OpSize::B16 {
                let Some(v) = read_u16_le(slice, end) else {
                    return fallback_byte(slice[0]);
                };
                end += 2;
                v as i64
            } else {
                let Some(v) = read_i32_le(slice, end) else {
                    return fallback_byte(slice[0]);
                };
                end += 4;
                v as i64
            };
            let r = reg_name(m.reg_idx, gpr_size, has_rex);
            let comment = resolve_rip(end, m.rip_disp);
            (
                end,
                "imul".to_string(),
                format!("{}, {}, {}", r, m.rm_str, format_signed_disp(imm_val, false)),
                comment,
            )
        }
        0x6b => {
            let Some(m) = decode_modrm(slice, pos, gpr_size, true, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let end_modrm = pos + m.consumed;
            let Some(imm) = read_i8(slice, end_modrm) else {
                return fallback_byte(slice[0]);
            };
            let end = end_modrm + 1;
            let r = reg_name(m.reg_idx, gpr_size, has_rex);
            let comment = resolve_rip(end, m.rip_disp);
            (
                end,
                "imul".to_string(),
                format!("{}, {}, {}", r, m.rm_str, format_signed_disp(imm as i64, false)),
                comment,
            )
        }

        // Short conditional jumps: 0x70..=0x7f
        0x70..=0x7f => {
            let Some(rel) = read_i8(slice, pos) else {
                return fallback_byte(slice[0]);
            };
            let end = pos + 1;
            let next_ip = vaddr.wrapping_add(end as u64);
            let target = (next_ip as i64).wrapping_add(rel as i64) as u64;
            let mnem = format!("j{}", CC_SUFFIXES[(op - 0x70) as usize]);
            let comment = ctx.describe_target_addr(target);
            (end, mnem, format!("0x{:x}", target), comment)
        }

        // Group 1 ALU r/m, imm
        0x80 | 0x82 => {
            let Some(m) = decode_modrm(slice, pos, OpSize::B8, true, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let end_mod = pos + m.consumed;
            let Some(imm) = read_u8(slice, end_mod) else {
                return fallback_byte(slice[0]);
            };
            let end = end_mod + 1;
            let mnem = ALU_MNEMONICS[m.reg_idx & 7];
            let comment = resolve_rip(end, m.rip_disp);
            (end, mnem.to_string(), format!("{}, 0x{:x}", m.rm_str, imm), comment)
        }
        0x81 => {
            let Some(m) = decode_modrm(slice, pos, gpr_size, true, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let mut end = pos + m.consumed;
            let imm_str = if gpr_size == OpSize::B16 {
                let Some(v) = read_u16_le(slice, end) else {
                    return fallback_byte(slice[0]);
                };
                end += 2;
                format!("0x{:x}", v)
            } else {
                let Some(v) = read_i32_le(slice, end) else {
                    return fallback_byte(slice[0]);
                };
                end += 4;
                if rex_w {
                    format!("0x{:x}", (v as i64) as u64)
                } else {
                    format!("0x{:x}", v as u32)
                }
            };
            let mnem = ALU_MNEMONICS[m.reg_idx & 7];
            let comment = resolve_rip(end, m.rip_disp);
            (end, mnem.to_string(), format!("{}, {}", m.rm_str, imm_str), comment)
        }
        0x83 => {
            let Some(m) = decode_modrm(slice, pos, gpr_size, true, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let end_mod = pos + m.consumed;
            let Some(imm) = read_i8(slice, end_mod) else {
                return fallback_byte(slice[0]);
            };
            let end = end_mod + 1;
            let mnem = ALU_MNEMONICS[m.reg_idx & 7];
            let imm_str = if imm < 0 && matches!(mnem, "and" | "or" | "xor") {
                if rex_w {
                    format!("0x{:x}", (imm as i64) as u64)
                } else {
                    format!("0x{:x}", (imm as i32) as u32)
                }
            } else {
                format_signed_disp(imm as i64, false)
            };
            let comment = resolve_rip(end, m.rip_disp);
            (end, mnem.to_string(), format!("{}, {}", m.rm_str, imm_str), comment)
        }

        // test / xchg
        0x84 | 0x86 => {
            let Some(m) = decode_modrm(slice, pos, OpSize::B8, true, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let end = pos + m.consumed;
            let r = reg_name(m.reg_idx, OpSize::B8, has_rex);
            let mnem = if op == 0x84 { "test" } else { "xchg" };
            let comment = resolve_rip(end, m.rip_disp);
            (end, mnem.to_string(), format!("{}, {}", m.rm_str, r), comment)
        }
        0x85 | 0x87 => {
            let Some(m) = decode_modrm(slice, pos, gpr_size, true, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let end = pos + m.consumed;
            let r = reg_name(m.reg_idx, gpr_size, has_rex);
            let mnem = if op == 0x85 { "test" } else { "xchg" };
            let comment = resolve_rip(end, m.rip_disp);
            (end, mnem.to_string(), format!("{}, {}", m.rm_str, r), comment)
        }

        // mov r/m, r and mov r, r/m
        0x88 => {
            let Some(m) = decode_modrm(slice, pos, OpSize::B8, true, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let end = pos + m.consumed;
            let r = reg_name(m.reg_idx, OpSize::B8, has_rex);
            let comment = resolve_rip(end, m.rip_disp);
            (end, "mov".to_string(), format!("{}, {}", m.rm_str, r), comment)
        }
        0x89 => {
            let Some(m) = decode_modrm(slice, pos, gpr_size, true, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let end = pos + m.consumed;
            let r = reg_name(m.reg_idx, gpr_size, has_rex);
            let comment = resolve_rip(end, m.rip_disp);
            (end, "mov".to_string(), format!("{}, {}", m.rm_str, r), comment)
        }
        0x8a => {
            let Some(m) = decode_modrm(slice, pos, OpSize::B8, true, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let end = pos + m.consumed;
            let r = reg_name(m.reg_idx, OpSize::B8, has_rex);
            let comment = resolve_rip(end, m.rip_disp);
            (end, "mov".to_string(), format!("{}, {}", r, m.rm_str), comment)
        }
        0x8b => {
            let Some(m) = decode_modrm(slice, pos, gpr_size, true, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let end = pos + m.consumed;
            let r = reg_name(m.reg_idx, gpr_size, has_rex);
            let comment = resolve_rip(end, m.rip_disp);
            (end, "mov".to_string(), format!("{}, {}", r, m.rm_str), comment)
        }

        // lea r, [mem]
        0x8d => {
            let Some(m) = decode_modrm(slice, pos, gpr_size, false, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let end = pos + m.consumed;
            let r = reg_name(m.reg_idx, gpr_size, has_rex);
            let comment = resolve_rip(end, m.rip_disp);
            (end, "lea".to_string(), format!("{}, {}", r, m.rm_str), comment)
        }

        // nop / pause / xchg ax, r
        0x90 => {
            if !rex_b {
                if rep_f3 {
                    (pos, "pause".to_string(), String::new(), None)
                } else {
                    (pos, "nop".to_string(), String::new(), None)
                }
            } else {
                let r = reg_name(8, gpr_size, has_rex);
                let acc = reg_name(0, gpr_size, has_rex);
                (pos, "xchg".to_string(), format!("{}, {}", acc, r), None)
            }
        }
        0x91..=0x97 => {
            let reg = ((op - 0x90) | if rex_b { 8 } else { 0 }) as usize;
            let r = reg_name(reg, gpr_size, has_rex);
            let acc = reg_name(0, gpr_size, has_rex);
            (pos, "xchg".to_string(), format!("{}, {}", acc, r), None)
        }

        0x98 => {
            let mnem = if rex_w {
                "cdqe"
            } else if op_size_16 {
                "cbw"
            } else {
                "cwde"
            };
            (pos, mnem.to_string(), String::new(), None)
        }
        0x99 => {
            let mnem = if rex_w {
                "cqo"
            } else if op_size_16 {
                "cwd"
            } else {
                "cdq"
            };
            (pos, mnem.to_string(), String::new(), None)
        }

        // String instructions & test al/eax, imm
        0xa4 => (pos, prefixed_str_op("movsb", rep_f3, repne_f2), String::new(), None),
        0xa5 => {
            let base = if rex_w { "movsq" } else if op_size_16 { "movsw" } else { "movsd" };
            (pos, prefixed_str_op(base, rep_f3, repne_f2), String::new(), None)
        }
        0xa6 => (pos, prefixed_str_op("cmpsb", rep_f3, repne_f2), String::new(), None),
        0xa7 => {
            let base = if rex_w { "cmpsq" } else if op_size_16 { "cmpsw" } else { "cmpsd" };
            (pos, prefixed_str_op(base, rep_f3, repne_f2), String::new(), None)
        }
        0xa8 => {
            let Some(imm) = read_u8(slice, pos) else {
                return fallback_byte(slice[0]);
            };
            (pos + 1, "test".to_string(), format!("al, 0x{:x}", imm), None)
        }
        0xa9 => {
            if gpr_size == OpSize::B16 {
                let Some(imm) = read_u16_le(slice, pos) else {
                    return fallback_byte(slice[0]);
                };
                (pos + 2, "test".to_string(), format!("ax, 0x{:x}", imm), None)
            } else {
                let Some(imm) = read_u32_le(slice, pos) else {
                    return fallback_byte(slice[0]);
                };
                let acc = if rex_w { "rax" } else { "eax" };
                (pos + 4, "test".to_string(), format!("{}, 0x{:x}", acc, imm), None)
            }
        }
        0xaa => (pos, prefixed_str_op("stosb", rep_f3, repne_f2), String::new(), None),
        0xab => {
            let base = if rex_w { "stosq" } else if op_size_16 { "stosw" } else { "stosd" };
            (pos, prefixed_str_op(base, rep_f3, repne_f2), String::new(), None)
        }
        0xac => (pos, prefixed_str_op("lodsb", rep_f3, repne_f2), String::new(), None),
        0xad => {
            let base = if rex_w { "lodsq" } else if op_size_16 { "lodsw" } else { "lodsd" };
            (pos, prefixed_str_op(base, rep_f3, repne_f2), String::new(), None)
        }
        0xae => (pos, prefixed_str_op("scasb", rep_f3, repne_f2), String::new(), None),
        0xaf => {
            let base = if rex_w { "scasq" } else if op_size_16 { "scasw" } else { "scasd" };
            (pos, prefixed_str_op(base, rep_f3, repne_f2), String::new(), None)
        }

        // mov r8, imm8
        0xb0..=0xb7 => {
            let Some(imm) = read_u8(slice, pos) else {
                return fallback_byte(slice[0]);
            };
            let reg = ((op - 0xb0) | if rex_b { 8 } else { 0 }) as usize;
            let r = reg_name(reg, OpSize::B8, has_rex);
            (pos + 1, "mov".to_string(), format!("{}, 0x{:x}", r, imm), None)
        }

        // mov r16/32/64, imm16/32/64
        0xb8..=0xbf => {
            let reg = ((op - 0xb8) | if rex_b { 8 } else { 0 }) as usize;
            if rex_w {
                let Some(imm) = read_u64_le(slice, pos) else {
                    return fallback_byte(slice[0]);
                };
                let r = reg_name(reg, OpSize::B64, has_rex);
                let comment = ctx.describe_target_addr(imm);
                (pos + 8, "movabs".to_string(), format!("{}, 0x{:x}", r, imm), comment)
            } else if op_size_16 {
                let Some(imm) = read_u16_le(slice, pos) else {
                    return fallback_byte(slice[0]);
                };
                let r = reg_name(reg, OpSize::B16, has_rex);
                (pos + 2, "mov".to_string(), format!("{}, 0x{:x}", r, imm), None)
            } else {
                let Some(imm) = read_u32_le(slice, pos) else {
                    return fallback_byte(slice[0]);
                };
                let r = reg_name(reg, OpSize::B32, has_rex);
                let comment = ctx.describe_target_addr(imm as u64);
                (pos + 4, "mov".to_string(), format!("{}, 0x{:x}", r, imm), comment)
            }
        }

        // Shifts Group 2: c0, c1, d0..=d3
        0xc0 | 0xc1 => {
            let sz = if op == 0xc0 { OpSize::B8 } else { gpr_size };
            let Some(m) = decode_modrm(slice, pos, sz, true, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let end_mod = pos + m.consumed;
            let Some(imm) = read_u8(slice, end_mod) else {
                return fallback_byte(slice[0]);
            };
            let end = end_mod + 1;
            let mnem = SHIFT_MNEMONICS[m.reg_idx & 7];
            let comment = resolve_rip(end, m.rip_disp);
            (end, mnem.to_string(), format!("{}, 0x{:x}", m.rm_str, imm), comment)
        }
        0xd0..=0xd3 => {
            let sz = if (op & 1) == 0 { OpSize::B8 } else { gpr_size };
            let Some(m) = decode_modrm(slice, pos, sz, true, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let end = pos + m.consumed;
            let mnem = SHIFT_MNEMONICS[m.reg_idx & 7];
            let count = if (op & 2) == 0 { "1" } else { "cl" };
            let comment = resolve_rip(end, m.rip_disp);
            (end, mnem.to_string(), format!("{}, {}", m.rm_str, count), comment)
        }

        // ret
        0xc2 => {
            let Some(imm) = read_u16_le(slice, pos) else {
                return fallback_byte(slice[0]);
            };
            (pos + 2, "ret".to_string(), format!("0x{:x}", imm), None)
        }
        0xc3 => (pos, "ret".to_string(), String::new(), None),

        // mov r/m, imm
        0xc6 => {
            let Some(m) = decode_modrm(slice, pos, OpSize::B8, true, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let end_mod = pos + m.consumed;
            let Some(imm) = read_u8(slice, end_mod) else {
                return fallback_byte(slice[0]);
            };
            let end = end_mod + 1;
            let comment = resolve_rip(end, m.rip_disp);
            (end, "mov".to_string(), format!("{}, 0x{:x}", m.rm_str, imm), comment)
        }
        0xc7 => {
            let Some(m) = decode_modrm(slice, pos, gpr_size, true, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let mut end = pos + m.consumed;
            let (imm_u64, imm_str) = if gpr_size == OpSize::B16 {
                let Some(v) = read_u16_le(slice, end) else {
                    return fallback_byte(slice[0]);
                };
                end += 2;
                (v as u64, format!("0x{:x}", v))
            } else {
                let Some(v) = read_i32_le(slice, end) else {
                    return fallback_byte(slice[0]);
                };
                end += 4;
                let val = if rex_w { (v as i64) as u64 } else { (v as u32) as u64 };
                (val, format!("0x{:x}", val))
            };
            let comment = resolve_rip(end, m.rip_disp).or_else(|| ctx.describe_target_addr(imm_u64));
            (end, "mov".to_string(), format!("{}, {}", m.rm_str, imm_str), comment)
        }

        // enter / leave / int3 / int
        0xc8 => {
            let Some(framesz) = read_u16_le(slice, pos) else {
                return fallback_byte(slice[0]);
            };
            let Some(nest) = read_u8(slice, pos + 2) else {
                return fallback_byte(slice[0]);
            };
            (pos + 3, "enter".to_string(), format!("0x{:x}, 0x{:x}", framesz, nest), None)
        }
        0xc9 => (pos, "leave".to_string(), String::new(), None),
        0xcc => (pos, "int3".to_string(), String::new(), None),
        0xcd => {
            let Some(imm) = read_u8(slice, pos) else {
                return fallback_byte(slice[0]);
            };
            (pos + 1, "int".to_string(), format!("0x{:x}", imm), None)
        }

        // call rel32, jmp rel32, jmp rel8
        0xe8 | 0xe9 => {
            let Some(rel) = read_i32_le(slice, pos) else {
                return fallback_byte(slice[0]);
            };
            let end = pos + 4;
            let next_ip = vaddr.wrapping_add(end as u64);
            let target = (next_ip as i64).wrapping_add(rel as i64) as u64;
            let mnem = if op == 0xe8 { "call" } else { "jmp" };
            let comment = ctx.describe_target_addr(target);
            (end, mnem.to_string(), format!("0x{:x}", target), comment)
        }
        0xeb => {
            let Some(rel) = read_i8(slice, pos) else {
                return fallback_byte(slice[0]);
            };
            let end = pos + 1;
            let next_ip = vaddr.wrapping_add(end as u64);
            let target = (next_ip as i64).wrapping_add(rel as i64) as u64;
            let comment = ctx.describe_target_addr(target);
            (end, "jmp".to_string(), format!("0x{:x}", target), comment)
        }

        0xf4 => (pos, "hlt".to_string(), String::new(), None),
        0xf5 => (pos, "cmc".to_string(), String::new(), None),

        // Group 3 unary / test: f6, f7
        0xf6 => {
            let Some(m) = decode_modrm(slice, pos, OpSize::B8, true, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let mut end = pos + m.consumed;
            match m.reg_idx & 7 {
                0 | 1 => {
                    let Some(imm) = read_u8(slice, end) else {
                        return fallback_byte(slice[0]);
                    };
                    end += 1;
                    let comment = resolve_rip(end, m.rip_disp);
                    (end, "test".to_string(), format!("{}, 0x{:x}", m.rm_str, imm), comment)
                }
                2 => (end, "not".to_string(), m.rm_str, resolve_rip(end, m.rip_disp)),
                3 => (end, "neg".to_string(), m.rm_str, resolve_rip(end, m.rip_disp)),
                4 => (end, "mul".to_string(), m.rm_str, resolve_rip(end, m.rip_disp)),
                5 => (end, "imul".to_string(), m.rm_str, resolve_rip(end, m.rip_disp)),
                6 => (end, "div".to_string(), m.rm_str, resolve_rip(end, m.rip_disp)),
                7 => (end, "idiv".to_string(), m.rm_str, resolve_rip(end, m.rip_disp)),
                _ => unreachable!(),
            }
        }
        0xf7 => {
            let Some(m) = decode_modrm(slice, pos, gpr_size, true, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let mut end = pos + m.consumed;
            match m.reg_idx & 7 {
                0 | 1 => {
                    let imm_str = if gpr_size == OpSize::B16 {
                        let Some(v) = read_u16_le(slice, end) else {
                            return fallback_byte(slice[0]);
                        };
                        end += 2;
                        format!("0x{:x}", v)
                    } else {
                        let Some(v) = read_u32_le(slice, end) else {
                            return fallback_byte(slice[0]);
                        };
                        end += 4;
                        format!("0x{:x}", v)
                    };
                    let comment = resolve_rip(end, m.rip_disp);
                    (end, "test".to_string(), format!("{}, {}", m.rm_str, imm_str), comment)
                }
                2 => (end, "not".to_string(), m.rm_str, resolve_rip(end, m.rip_disp)),
                3 => (end, "neg".to_string(), m.rm_str, resolve_rip(end, m.rip_disp)),
                4 => (end, "mul".to_string(), m.rm_str, resolve_rip(end, m.rip_disp)),
                5 => (end, "imul".to_string(), m.rm_str, resolve_rip(end, m.rip_disp)),
                6 => (end, "div".to_string(), m.rm_str, resolve_rip(end, m.rip_disp)),
                7 => (end, "idiv".to_string(), m.rm_str, resolve_rip(end, m.rip_disp)),
                _ => unreachable!(),
            }
        }

        0xf8 => (pos, "clc".to_string(), String::new(), None),
        0xf9 => (pos, "stc".to_string(), String::new(), None),
        0xfa => (pos, "cli".to_string(), String::new(), None),
        0xfb => (pos, "sti".to_string(), String::new(), None),
        0xfc => (pos, "cld".to_string(), String::new(), None),
        0xfd => (pos, "std".to_string(), String::new(), None),

        // Group 4: fe (inc/dec r/m8)
        0xfe => {
            let Some(m) = decode_modrm(slice, pos, OpSize::B8, true, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let end = pos + m.consumed;
            match m.reg_idx & 7 {
                0 => (end, "inc".to_string(), m.rm_str, resolve_rip(end, m.rip_disp)),
                1 => (end, "dec".to_string(), m.rm_str, resolve_rip(end, m.rip_disp)),
                _ => fallback_byte(slice[0]),
            }
        }

        // Group 5: ff (inc, dec, call, jmp, push)
        0xff => {
            // Note: call/jmp/push in 64-bit mode default to 64-bit operand size
            let probe = slice.get(pos).map(|b| (b >> 3) & 7).unwrap_or(7);
            let target_sz = if matches!(probe, 2 | 4 | 6) {
                OpSize::B64
            } else {
                gpr_size
            };
            let Some(m) = decode_modrm(slice, pos, target_sz, true, has_rex, rex_r, rex_x, rex_b) else {
                return fallback_byte(slice[0]);
            };
            let end = pos + m.consumed;
            let comment = resolve_rip(end, m.rip_disp);
            match m.reg_idx & 7 {
                0 => (end, "inc".to_string(), m.rm_str, comment),
                1 => (end, "dec".to_string(), m.rm_str, comment),
                2 => (end, "call".to_string(), m.rm_str, comment),
                4 => (end, "jmp".to_string(), m.rm_str, comment),
                6 => (end, "push".to_string(), m.rm_str, comment),
                _ => fallback_byte(slice[0]),
            }
        }

        // Two-byte 0x0f escape
        0x0f => {
            let Some(op2) = read_u8(slice, pos) else {
                return fallback_byte(slice[0]);
            };
            pos += 1;
            match op2 {
                0x05 => (pos, "syscall".to_string(), String::new(), None),
                0x0b => (pos, "ud2".to_string(), String::new(), None),
                0x1e | 0x1f => {
                    let Some(m) = decode_modrm(slice, pos, gpr_size, true, has_rex, rex_r, rex_x, rex_b) else {
                        return fallback_byte(slice[0]);
                    };
                    let end = pos + m.consumed;
                    (end, "nop".to_string(), m.rm_str, None)
                }
                0x31 => (pos, "rdtsc".to_string(), String::new(), None),
                0x40..=0x4f => {
                    let Some(m) = decode_modrm(slice, pos, gpr_size, true, has_rex, rex_r, rex_x, rex_b) else {
                        return fallback_byte(slice[0]);
                    };
                    let end = pos + m.consumed;
                    let r = reg_name(m.reg_idx, gpr_size, has_rex);
                    let mnem = format!("cmov{}", CC_SUFFIXES[(op2 - 0x40) as usize]);
                    let comment = resolve_rip(end, m.rip_disp);
                    (end, mnem, format!("{}, {}", r, m.rm_str), comment)
                }
                0x80..=0x8f => {
                    let Some(rel) = read_i32_le(slice, pos) else {
                        return fallback_byte(slice[0]);
                    };
                    let end = pos + 4;
                    let next_ip = vaddr.wrapping_add(end as u64);
                    let target = (next_ip as i64).wrapping_add(rel as i64) as u64;
                    let mnem = format!("j{}", CC_SUFFIXES[(op2 - 0x80) as usize]);
                    let comment = ctx.describe_target_addr(target);
                    (end, mnem, format!("0x{:x}", target), comment)
                }
                0x90..=0x9f => {
                    let Some(m) = decode_modrm(slice, pos, OpSize::B8, true, has_rex, rex_r, rex_x, rex_b) else {
                        return fallback_byte(slice[0]);
                    };
                    let end = pos + m.consumed;
                    let mnem = format!("set{}", CC_SUFFIXES[(op2 - 0x90) as usize]);
                    let comment = resolve_rip(end, m.rip_disp);
                    (end, mnem, m.rm_str, comment)
                }
                0xa2 => (pos, "cpuid".to_string(), String::new(), None),
                0xaf => {
                    let Some(m) = decode_modrm(slice, pos, gpr_size, true, has_rex, rex_r, rex_x, rex_b) else {
                        return fallback_byte(slice[0]);
                    };
                    let end = pos + m.consumed;
                    let r = reg_name(m.reg_idx, gpr_size, has_rex);
                    let comment = resolve_rip(end, m.rip_disp);
                    (end, "imul".to_string(), format!("{}, {}", r, m.rm_str), comment)
                }
                0xb0 | 0xc0 => {
                    let Some(m) = decode_modrm(slice, pos, OpSize::B8, true, has_rex, rex_r, rex_x, rex_b) else {
                        return fallback_byte(slice[0]);
                    };
                    let end = pos + m.consumed;
                    let r = reg_name(m.reg_idx, OpSize::B8, has_rex);
                    let mnem = if op2 == 0xb0 { "cmpxchg" } else { "xadd" };
                    let comment = resolve_rip(end, m.rip_disp);
                    (end, mnem.to_string(), format!("{}, {}", m.rm_str, r), comment)
                }
                0xb1 | 0xc1 => {
                    let Some(m) = decode_modrm(slice, pos, gpr_size, true, has_rex, rex_r, rex_x, rex_b) else {
                        return fallback_byte(slice[0]);
                    };
                    let end = pos + m.consumed;
                    let r = reg_name(m.reg_idx, gpr_size, has_rex);
                    let mnem = if op2 == 0xb1 { "cmpxchg" } else { "xadd" };
                    let comment = resolve_rip(end, m.rip_disp);
                    (end, mnem.to_string(), format!("{}, {}", m.rm_str, r), comment)
                }
                0xb6 | 0xbe => {
                    let Some(m) = decode_modrm(slice, pos, OpSize::B8, true, has_rex, rex_r, rex_x, rex_b) else {
                        return fallback_byte(slice[0]);
                    };
                    let end = pos + m.consumed;
                    let r = reg_name(m.reg_idx, gpr_size, has_rex);
                    let mnem = if op2 == 0xb6 { "movzx" } else { "movsx" };
                    let comment = resolve_rip(end, m.rip_disp);
                    (end, mnem.to_string(), format!("{}, {}", r, m.rm_str), comment)
                }
                0xb7 | 0xbf => {
                    let Some(m) = decode_modrm(slice, pos, OpSize::B16, true, has_rex, rex_r, rex_x, rex_b) else {
                        return fallback_byte(slice[0]);
                    };
                    let end = pos + m.consumed;
                    let r = reg_name(m.reg_idx, gpr_size, has_rex);
                    let mnem = if op2 == 0xb7 { "movzx" } else { "movsx" };
                    let comment = resolve_rip(end, m.rip_disp);
                    (end, mnem.to_string(), format!("{}, {}", r, m.rm_str), comment)
                }
                0xbc | 0xbd => {
                    let Some(m) = decode_modrm(slice, pos, gpr_size, true, has_rex, rex_r, rex_x, rex_b) else {
                        return fallback_byte(slice[0]);
                    };
                    let end = pos + m.consumed;
                    let r = reg_name(m.reg_idx, gpr_size, has_rex);
                    let mnem = if op2 == 0xbc { "bsf" } else { "bsr" };
                    let comment = resolve_rip(end, m.rip_disp);
                    (end, mnem.to_string(), format!("{}, {}", r, m.rm_str), comment)
                }
                0xc8..=0xcf => {
                    let reg = ((op2 - 0xc8) | if rex_b { 8 } else { 0 }) as usize;
                    let sz = if rex_w { OpSize::B64 } else { OpSize::B32 };
                    (pos, "bswap".to_string(), reg_name(reg, sz, has_rex).to_string(), None)
                }
                _ => fallback_byte(slice[0]),
            }
        }

        _ => fallback_byte(slice[0]),
    };

    let mut final_comment = dec_comment;
    if ctx.is_32bit {
        if dec_ops.contains('[') {
            for (r64, r32) in [
                ("rax", "eax"),
                ("rcx", "ecx"),
                ("rdx", "edx"),
                ("rbx", "ebx"),
                ("rsp", "esp"),
                ("rbp", "ebp"),
                ("rsi", "esi"),
                ("rdi", "edi"),
                ("rip + ", ""),
            ] {
                if dec_ops.contains(r64) {
                    dec_ops = dec_ops.replace(r64, r32);
                }
            }
        }
        if dec_mnem == "int" && dec_ops == "0x80" && final_comment.is_none() {
            final_comment = Some("Linux i386 syscall".to_string());
        }
    }

    (dec_len, dec_mnem, dec_ops, final_comment)
}

fn prefixed_str_op(base: &str, rep_f3: bool, repne_f2: bool) -> String {
    if rep_f3 {
        format!("rep {}", base)
    } else if repne_f2 {
        format!("repne {}", base)
    } else {
        base.to_string()
    }
}

#[inline]
fn fallback_byte(b: u8) -> (usize, String, String, Option<String>) {
    (1, ".byte".to_string(), format!("0x{:02x}", b), None)
}
