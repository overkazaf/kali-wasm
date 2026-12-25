//! ELF64 & WebAssembly binary header inspector for `file`, `readelf`, and `checksec`.

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let slice = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let slice = buf.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_cstr(buf: &[u8], off: usize) -> String {
    if off >= buf.len() {
        return String::new();
    }
    let end = buf[off..]
        .iter()
        .position(|&b| b == 0)
        .map(|p| off + p)
        .unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[off..end]).into_owned()
}

pub fn describe_file_magic(path: &str, data: &[u8]) -> String {
    if data.len() >= 20 && &data[0..4] == b"\x7fELF" {
        let class = match data[4] {
            1 => "32-bit",
            2 => "64-bit",
            _ => "unknown-class",
        };
        let endian = match data[5] {
            1 => "LSB",
            2 => "MSB",
            _ => "unknown-endian",
        };
        let e_type = read_u16_le(data, 16).unwrap_or(0);
        let type_desc = match e_type {
            1 => "relocatable",
            2 => "executable",
            3 => "pie executable",
            4 => "core file",
            _ => "object",
        };
        let e_machine = read_u16_le(data, 18).unwrap_or(0);
        let arch = match e_machine {
            0x3e => "x86-64",
            0x03 => "Intel 80386",
            0xb7 => "ARM aarch64",
            0xf3 => "RISC-V",
            _ => "unknown-arch",
        };
        let stripped = !has_elf64_section(data, ".symtab");
        let strip_str = if stripped { "stripped" } else { "not stripped" };
        return format!(
            "{}: ELF {} {} {}, {}, version 1 (SYSV), dynamically linked, {}",
            path, class, endian, type_desc, arch, strip_str
        );
    }

    if data.len() >= 8 && &data[0..4] == b"\0asm" {
        let ver = read_u32_le(data, 4).unwrap_or(1);
        return format!(
            "{}: WebAssembly (wasm) binary module version 0x{:x} (MVP)",
            path, ver
        );
    }

    if data.starts_with(b"#!") {
        let line_end = data.iter().position(|&b| b == b'\n').unwrap_or(data.len().min(80));
        let shebang = String::from_utf8_lossy(&data[2..line_end]).trim().to_string();
        return format!(
            "{}: POSIX shell script executable ({}), ASCII text",
            path, shebang
        );
    }

    if data.is_empty() {
        return format!("{}: empty", path);
    }

    if std::str::from_utf8(data).is_ok() && !data.contains(&0) {
        return format!("{}: UTF-8 Unicode text", path);
    }

    format!("{}: data ({} bytes)", path, data.len())
}

fn has_elf64_section(data: &[u8], target_name: &str) -> bool {
    if data.len() < 64 || &data[0..4] != b"\x7fELF" || data[4] != 2 {
        return false;
    }
    let shoff = read_u64_le(data, 40).unwrap_or(0) as usize;
    let shentsize = read_u16_le(data, 58).unwrap_or(0) as usize;
    let shnum = read_u16_le(data, 60).unwrap_or(0) as usize;
    let shstrndx = read_u16_le(data, 62).unwrap_or(0) as usize;
    if shoff == 0 || shentsize < 64 || shnum == 0 || shstrndx >= shnum {
        return false;
    }
    let str_hdr_off = shoff + shstrndx * shentsize;
    let strtab_off = read_u64_le(data, str_hdr_off + 24).unwrap_or(0) as usize;
    for i in 0..shnum {
        let off = shoff + i * shentsize;
        if let Some(name_idx) = read_u32_le(data, off) {
            let name = read_cstr(data, strtab_off + name_idx as usize);
            if name == target_name {
                return true;
            }
        }
    }
    false
}

pub fn run_readelf(path: &str, data: &[u8], show_header: bool, show_sections: bool) -> Result<String, String> {
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        return Err(format!("readelf: Error: '{}': Failed to read file header (not an ELF file)", path));
    }
    if data[4] != 2 {
        return Err(format!("readelf: Error: '{}': Only ELF64 supported in kernel inspector", path));
    }

    let e_type = read_u16_le(data, 16).unwrap_or(0);
    let e_machine = read_u16_le(data, 18).unwrap_or(0);
    let e_entry = read_u64_le(data, 24).unwrap_or(0);
    let e_phoff = read_u64_le(data, 32).unwrap_or(0);
    let e_shoff = read_u64_le(data, 40).unwrap_or(0);
    let e_ehsize = read_u16_le(data, 52).unwrap_or(0);
    let e_phentsize = read_u16_le(data, 54).unwrap_or(0);
    let e_phnum = read_u16_le(data, 56).unwrap_or(0);
    let e_shentsize = read_u16_le(data, 58).unwrap_or(0);
    let e_shnum = read_u16_le(data, 60).unwrap_or(0);
    let e_shstrndx = read_u16_le(data, 62).unwrap_or(0);

    let mut out = String::new();
    if show_header {
        let magic_hex: Vec<String> = data[0..16].iter().map(|b| format!("{:02x}", b)).collect();
        let type_str = match e_type {
            1 => "REL (Relocatable file)",
            2 => "EXEC (Executable file)",
            3 => "DYN (Position-Independent Executable file)",
            _ => "UNKNOWN",
        };
        let machine_str = match e_machine {
            0x3e => "Advanced Micro Devices X86-64",
            0xb7 => "AArch64",
            _ => "Generic ELF Machine",
        };
        out.push_str("ELF Header:\n");
        out.push_str(&format!("  Magic:   {}\n", magic_hex.join(" ")));
        out.push_str("  Class:                             ELF64\n");
        out.push_str("  Data:                              2's complement, little endian\n");
        out.push_str("  Version:                           1 (current)\n");
        out.push_str("  OS/ABI:                            UNIX - System V\n");
        out.push_str(&format!("  Type:                              {}\n", type_str));
        out.push_str(&format!("  Machine:                           {}\n", machine_str));
        out.push_str(&format!("  Entry point address:               0x{:x}\n", e_entry));
        out.push_str(&format!("  Start of program headers:          {} (bytes into file)\n", e_phoff));
        out.push_str(&format!("  Start of section headers:          {} (bytes into file)\n", e_shoff));
        out.push_str(&format!("  Size of this header:               {} (bytes)\n", e_ehsize));
        out.push_str(&format!("  Size of program headers:           {} (bytes)\n", e_phentsize));
        out.push_str(&format!("  Number of program headers:         {}\n", e_phnum));
        out.push_str(&format!("  Size of section headers:           {} (bytes)\n", e_shentsize));
        out.push_str(&format!("  Number of section headers:         {}\n", e_shnum));
        out.push_str(&format!("  Section header string table index: {}\n", e_shstrndx));
    }

    if show_sections {
        if !out.is_empty() {
            out.push('\n');
        }
        let shoff = e_shoff as usize;
        let shentsize = e_shentsize as usize;
        let shnum = e_shnum as usize;
        let shstrndx = e_shstrndx as usize;
        out.push_str(&format!(
            "There are {} section headers, starting at offset 0x{:x}:\n\n",
            shnum, shoff
        ));
        out.push_str("Section Headers:\n");
        out.push_str("  [Nr] Name              Type             Address           Offset   Size     Flg\n");
        if shoff > 0 && shentsize >= 64 && shstrndx < shnum {
            let str_hdr_off = shoff + shstrndx * shentsize;
            let strtab_off = read_u64_le(data, str_hdr_off + 24).unwrap_or(0) as usize;
            for i in 0..shnum {
                let off = shoff + i * shentsize;
                if off + 64 > data.len() {
                    break;
                }
                let name_idx = read_u32_le(data, off).unwrap_or(0) as usize;
                let sh_type = read_u32_le(data, off + 4).unwrap_or(0);
                let sh_flags = read_u64_le(data, off + 8).unwrap_or(0);
                let sh_addr = read_u64_le(data, off + 16).unwrap_or(0);
                let sh_offset = read_u64_le(data, off + 24).unwrap_or(0);
                let sh_size = read_u64_le(data, off + 32).unwrap_or(0);

                let name = read_cstr(data, strtab_off + name_idx);
                let type_name = match sh_type {
                    0 => "NULL",
                    1 => "PROGBITS",
                    2 => "SYMTAB",
                    3 => "STRTAB",
                    4 => "RELA",
                    5 => "HASH",
                    6 => "DYNAMIC",
                    7 => "NOTE",
                    8 => "NOBITS",
                    11 => "DYNSYM",
                    14 => "INIT_ARRAY",
                    15 => "FINI_ARRAY",
                    _ => "OTHER",
                };
                let mut flg = String::new();
                if sh_flags & 0x1 != 0 {
                    flg.push('W');
                }
                if sh_flags & 0x2 != 0 {
                    flg.push('A');
                }
                if sh_flags & 0x4 != 0 {
                    flg.push('X');
                }
                out.push_str(&format!(
                    "  [{:2}] {:<17} {:<16} {:016x}  {:06x}   {:06x}   {}\n",
                    i,
                    if name.len() > 17 { &name[..17] } else { &name },
                    type_name,
                    sh_addr,
                    sh_offset,
                    sh_size,
                    flg
                ));
            }
        }
    }

    Ok(out)
}

pub fn run_checksec(path: &str, data: &[u8]) -> Result<String, String> {
    if data.len() < 64 || &data[0..4] != b"\x7fELF" || data[4] != 2 {
        return Err(format!("checksec: '{}': Not a valid ELF64 binary", path));
    }

    let e_type = read_u16_le(data, 16).unwrap_or(0);
    let phoff = read_u64_le(data, 32).unwrap_or(0) as usize;
    let phentsize = read_u16_le(data, 54).unwrap_or(0) as usize;
    let phnum = read_u16_le(data, 56).unwrap_or(0) as usize;

    let mut has_gnu_relro = false;
    let mut bind_now = false;
    let mut nx_enabled = true;

    if phoff > 0 && phentsize >= 56 {
        for i in 0..phnum {
            let off = phoff + i * phentsize;
            if off + 56 > data.len() {
                break;
            }
            let p_type = read_u32_le(data, off).unwrap_or(0);
            let p_flags = read_u32_le(data, off + 4).unwrap_or(0);
            let p_offset = read_u64_le(data, off + 8).unwrap_or(0) as usize;
            let p_filesz = read_u64_le(data, off + 32).unwrap_or(0) as usize;

            // PT_GNU_STACK = 0x6474e551; PF_X = 0x1
            if p_type == 0x6474_e551 {
                nx_enabled = (p_flags & 0x1) == 0;
            }
            // PT_GNU_RELRO = 0x6474e552
            if p_type == 0x6474_e552 {
                has_gnu_relro = true;
            }
            // PT_DYNAMIC = 2
            if p_type == 2 && p_offset + p_filesz <= data.len() {
                let mut cur = p_offset;
                while cur + 16 <= p_offset + p_filesz {
                    let d_tag = read_u64_le(data, cur).unwrap_or(0);
                    let d_val = read_u64_le(data, cur + 8).unwrap_or(0);
                    if d_tag == 0 {
                        break;
                    }
                    // DT_BIND_NOW = 24, DT_FLAGS (30) & DF_BIND_NOW (0x8), DT_FLAGS_1 (0x6ffffffb) & DF_1_NOW (0x1)
                    if d_tag == 24
                        || (d_tag == 30 && (d_val & 0x8) != 0)
                        || (d_tag == 0x6fff_fffb && (d_val & 0x1) != 0)
                    {
                        bind_now = true;
                    }
                    cur += 16;
                }
            }
        }
    }

    let relro = if has_gnu_relro && bind_now {
        "Full RELRO"
    } else if has_gnu_relro {
        "Partial RELRO"
    } else {
        "No RELRO"
    };

    let canary = if data.windows(16).any(|w| w == b"__stack_chk_fail") {
        "Canary found"
    } else {
        "No canary found"
    };

    let nx = if nx_enabled { "NX enabled" } else { "NX disabled" };
    let pie = if e_type == 3 { "PIE enabled" } else { "No PIE (0x400000)" };
    let symbols = if has_elf64_section(data, ".symtab") {
        "No Symbols stripped"
    } else {
        "Stripped"
    };

    let mut out = String::new();
    out.push_str("RELRO           STACK CANARY      NX            PIE             SYMBOLS              FILENAME\n");
    out.push_str(&format!(
        "{:<15} {:<17} {:<13} {:<15} {:<20} {}\n",
        relro, canary, nx, pie, symbols, path
    ));
    Ok(out)
}
