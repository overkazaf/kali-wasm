use std::fs;

fn read_u16(b: &[u8], off: usize, le: bool) -> u16 {
    if off + 2 > b.len() {
        return 0;
    }
    if le {
        u16::from_le_bytes([b[off], b[off + 1]])
    } else {
        u16::from_be_bytes([b[off], b[off + 1]])
    }
}

fn read_u32(b: &[u8], off: usize, le: bool) -> u32 {
    if off + 4 > b.len() {
        return 0;
    }
    let arr = [b[off], b[off + 1], b[off + 2], b[off + 3]];
    if le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    }
}

fn read_u64(b: &[u8], off: usize, le: bool) -> u64 {
    if off + 8 > b.len() {
        return 0;
    }
    let arr = [
        b[off], b[off + 1], b[off + 2], b[off + 3],
        b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ];
    if le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    }
}

pub fn cmd_kalifetch() -> i32 {
    let version = fs::read_to_string("/proc/version").unwrap_or_else(|_| "Linux 6.8.12 i686".into());
    let kver = version.split_whitespace().nth(2).unwrap_or("6.8.12");
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let cpu_model = cpuinfo
        .lines()
        .find(|l| l.starts_with("model name"))
        .and_then(|l| l.split(':').nth(1))
        .map(|s| s.trim())
        .unwrap_or("Intel Pentium II/III (v86 Wasm JIT)");
    let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mem_total_kb: u64 = meminfo
        .lines()
        .find(|l| l.starts_with("MemTotal:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(131072);
    let mem_avail_kb: u64 = meminfo
        .lines()
        .find(|l| l.starts_with("MemAvailable:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(98304);
    let uptime_sec: u64 = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.split('.').next()?.parse().ok())
        .unwrap_or(0);
    let mac = fs::read_to_string("/sys/class/net/eth0/address")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "00:22:15:xx:xx:xx".into());
    let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "kali".into());

    println!("\x1b[1;36m      ..............              \x1b[1;34mroot@{}\x1b[0m", hostname);
    println!("\x1b[1;36m    ..,;:ccc,.                    \x1b[0m----------------------------");
    println!("\x1b[1;36m  ......''';lxO.                  \x1b[1;36mOS\x1b[0m:      KaliWasm Linux (Hardware i686 VM)");
    println!("\x1b[1;36m .....''''..........,:ld;         \x1b[1;36mKernel\x1b[0m:  {} (Ring-0 x86)", kver);
    println!("\x1b[1;36m           .';;;:::;,,.x,         \x1b[1;36mCPU\x1b[0m:     {}", cpu_model);
    println!("\x1b[1;36m      ..'''.            0Xxoc:,.  \x1b[1;36mUptime\x1b[0m:  {}s", uptime_sec);
    println!(
        "\x1b[1;36m  ....                ,ONkc;,;cokOdc',. \x1b[1;36mMemory\x1b[0m:  {} MiB / {} MiB",
        (mem_total_kb.saturating_sub(mem_avail_kb)) / 1024,
        mem_total_kb / 1024
    );
    println!("\x1b[1;36m .                   OMo           ':ddo. \x1b[1;36mNIC\x1b[0m:     eth0 ({})", mac);
    println!("\x1b[1;36m                    dMc               :OO; \x1b[1;36m9P Mount\x1b[0m: /mnt <-> Kali Desktop VFS");
    0
}

pub fn cmd_checksec(args: &[String]) -> i32 {
    let Some(path) = args.first() else {
        eprintln!("Usage: checksec <elf-file>");
        return 1;
    };
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("checksec: {}: {}", path, e);
            return 1;
        }
    };
    if bytes.len() < 52 || &bytes[0..4] != b"\x7fELF" {
        eprintln!("checksec: {}: Not an ELF file", path);
        return 1;
    }
    let is_64 = bytes[4] == 2;
    let le = bytes[5] != 2;
    let e_type = read_u16(&bytes, 16, le);
    let (phoff, phentsize, phnum, shoff, shentsize, shnum) = if is_64 {
        (
            read_u64(&bytes, 32, le) as usize,
            read_u16(&bytes, 54, le) as usize,
            read_u16(&bytes, 56, le) as usize,
            read_u64(&bytes, 40, le) as usize,
            read_u16(&bytes, 58, le) as usize,
            read_u16(&bytes, 60, le) as usize,
        )
    } else {
        (
            read_u32(&bytes, 28, le) as usize,
            read_u16(&bytes, 42, le) as usize,
            read_u16(&bytes, 44, le) as usize,
            read_u32(&bytes, 32, le) as usize,
            read_u16(&bytes, 46, le) as usize,
            read_u16(&bytes, 48, le) as usize,
        )
    };

    let mut nx = true;
    let mut has_relro = false;
    for i in 0..phnum {
        let off = phoff + i * phentsize;
        if off + phentsize > bytes.len() {
            break;
        }
        let p_type = read_u32(&bytes, off, le);
        let p_flags = if is_64 {
            read_u32(&bytes, off + 4, le)
        } else {
            read_u32(&bytes, off + 24, le)
        };
        if p_type == 0x6474e551 {
            nx = (p_flags & 1) == 0;
        } else if p_type == 0x6474e552 {
            has_relro = true;
        }
    }

    let mut has_symtab = false;
    for i in 0..shnum {
        let off = shoff + i * shentsize;
        if off + shentsize > bytes.len() {
            break;
        }
        let sh_type = read_u32(&bytes, off + 4, le);
        if sh_type == 2 {
            has_symtab = true;
        }
    }

    let canary = bytes
        .windows(16)
        .any(|w| w == b"__stack_chk_fail");
    let pie = e_type == 3;
    let arch = if is_64 { "ELF64" } else { "ELF32" };

    println!("FILE:     {} ({})", path, arch);
    println!(
        "RELRO:    {}",
        if has_relro { "\x1b[32mRELRO Enabled\x1b[0m" } else { "\x1b[31mNo RELRO\x1b[0m" }
    );
    println!(
        "CANARY:   {}",
        if canary { "\x1b[32mCanary Found\x1b[0m" } else { "\x1b[33mNo Canary\x1b[0m" }
    );
    println!(
        "NX:       {}",
        if nx { "\x1b[32mNX Enabled\x1b[0m" } else { "\x1b[31mNX Disabled\x1b[0m" }
    );
    println!(
        "PIE:      {}",
        if pie { "\x1b[32mPIE Enabled\x1b[0m" } else { "\x1b[33mNo PIE\x1b[0m" }
    );
    println!(
        "SYMBOLS:  {}",
        if has_symtab { "\x1b[32mNot Stripped (.symtab)\x1b[0m" } else { "\x1b[33mStripped\x1b[0m" }
    );
    0
}

pub fn cmd_readelf(args: &[String]) -> i32 {
    let path = args.iter().find(|a| !a.starts_with('-'));
    let Some(path) = path else {
        eprintln!("Usage: readelf [-h] [-S] <elf-file>");
        return 1;
    };
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("readelf: {}: {}", path, e);
            return 1;
        }
    };
    if bytes.len() < 52 || &bytes[0..4] != b"\x7fELF" {
        eprintln!("readelf: {}: Not an ELF file", path);
        return 1;
    }
    let is_64 = bytes[4] == 2;
    let le = bytes[5] != 2;
    let e_type = read_u16(&bytes, 16, le);
    let e_machine = read_u16(&bytes, 18, le);
    let e_entry = if is_64 {
        read_u64(&bytes, 24, le)
    } else {
        read_u32(&bytes, 24, le) as u64
    };
    println!("ELF Header ({}):", path);
    println!("  Class:                             {}", if is_64 { "ELF64" } else { "ELF32" });
    println!("  Data:                              {}", if le { "2's complement, little endian" } else { "big endian" });
    println!("  Type:                              0x{:x}", e_type);
    println!("  Machine:                           0x{:x}", e_machine);
    println!("  Entry point address:               0x{:x}", e_entry);
    0
}
