//! Coreutils, POSIX file utilities, system introspection, network config,
//! package manager (`apt`), `kalifetch`/`neofetch`, and desktop GUI launchers.

use crate::crypto::{base64_decode, base64_encode, md5_hex, sha256_hex};
use crate::elf;
use crate::shell::{CmdOutput, Kernel};
use crate::types::{DesktopActionEvent, VfsEntry, VfsNodeKind};
use crate::vfs::{normalize_path, parent_and_name, KERNEL_PROC_VERSION};

pub fn try_exec_core(
    kernel: &mut Kernel,
    session_id: &str,
    cmd: &str,
    args: &[String],
    stdin: &str,
    is_tty: bool,
) -> Option<CmdOutput> {
    match cmd {
        "ls" => Some(cmd_ls(kernel, session_id, args, is_tty)),
        "ll" => {
            let mut full = vec!["-la".to_string()];
            full.extend_from_slice(args);
            Some(cmd_ls(kernel, session_id, &full, is_tty))
        }
        "la" => {
            let mut full = vec!["-a".to_string()];
            full.extend_from_slice(args);
            Some(cmd_ls(kernel, session_id, &full, is_tty))
        }
        "cd" => Some(cmd_cd(kernel, session_id, args)),
        "pwd" => {
            let cwd = kernel.session_cwd(session_id);
            Some(CmdOutput::ok(format!("{}\n", cwd)))
        }
        "cat" => Some(cmd_cat(kernel, session_id, args, stdin)),
        "head" => Some(cmd_head_tail(kernel, session_id, args, stdin, true)),
        "tail" => Some(cmd_head_tail(kernel, session_id, args, stdin, false)),
        "grep" | "egrep" => Some(cmd_grep(kernel, session_id, args, stdin, is_tty)),
        "find" => Some(cmd_find(kernel, session_id, args)),
        "sed" => Some(cmd_sed(kernel, session_id, args, stdin)),
        "awk" => Some(cmd_awk(kernel, session_id, args, stdin)),
        "cut" => Some(cmd_cut(kernel, session_id, args, stdin)),
        "sort" => Some(cmd_sort(kernel, session_id, args, stdin)),
        "uniq" => Some(cmd_uniq(kernel, session_id, args, stdin)),
        "wc" => Some(cmd_wc(kernel, session_id, args, stdin)),
        "tr" => Some(cmd_tr(args, stdin)),
        "tee" => Some(cmd_tee(kernel, session_id, args, stdin)),
        "mkdir" => Some(cmd_mkdir(kernel, session_id, args)),
        "rm" | "rmdir" => Some(cmd_rm(kernel, session_id, cmd, args)),
        "cp" => Some(cmd_cp(kernel, session_id, args)),
        "mv" => Some(cmd_mv(kernel, session_id, args)),
        "touch" => Some(cmd_touch(kernel, session_id, args)),
        "ln" => Some(cmd_ln(kernel, session_id, args)),
        "chmod" => Some(cmd_chmod(kernel, session_id, args)),
        "chown" => Some(cmd_chown(kernel, session_id, args)),
        "stat" => Some(cmd_stat(kernel, session_id, args)),
        "file" => Some(cmd_file(kernel, session_id, args)),
        "tree" => Some(cmd_tree(kernel, session_id, args, is_tty)),
        "xxd" => Some(cmd_xxd(kernel, session_id, args, stdin)),
        "hexdump" => Some(cmd_hexdump(kernel, session_id, args, stdin)),
        "strings" => Some(cmd_strings(kernel, session_id, args, stdin)),
        "base64" => Some(cmd_base64(kernel, session_id, args, stdin)),
        "md5sum" => Some(cmd_hashsum(kernel, session_id, args, stdin, false)),
        "sha256sum" => Some(cmd_hashsum(kernel, session_id, args, stdin, true)),
        "diff" => Some(cmd_diff(kernel, session_id, args)),
        "echo" => Some(cmd_echo(args)),
        "printf" => Some(cmd_printf(args)),
        "env" | "printenv" => Some(cmd_env(kernel, session_id, args)),
        "export" => Some(cmd_export(kernel, session_id, args)),
        "which" | "type" => Some(cmd_which(kernel, args)),
        "whoami" => {
            let u = kernel.get_session(session_id).user.clone();
            Some(CmdOutput::ok(format!("{}\n", u)))
        }
        "id" => {
            let s = kernel.get_session(session_id);
            let line = if s.uid == 0 {
                "uid=0(root) gid=0(root) groups=0(root)\n".to_string()
            } else {
                format!(
                    "uid={}({}) gid={}({}) groups=1000(kali),4(adm),27(sudo),132(wireshark)\n",
                    s.uid, s.user, s.gid, s.user
                )
            };
            Some(CmdOutput::ok(line))
        }
        "hostname" => Some(CmdOutput::ok("kali\n".to_string())),
        "uname" => Some(cmd_uname(args)),
        "uptime" => Some(cmd_uptime(kernel, args)),
        "date" => Some(CmdOutput::ok("Fri Dec 25 11:48:00 UTC 2026\n".to_string())),
        "free" => Some(cmd_free(kernel, args)),
        "df" => Some(cmd_df(kernel, args)),
        "du" => Some(cmd_du(kernel, session_id, args)),
        "ps" => Some(cmd_ps(kernel, args)),
        "top" | "htop" => Some(cmd_top(kernel)),
        "kill" => Some(cmd_kill(kernel, args)),
        "dmesg" => Some(CmdOutput::ok(format!("{}\n", kernel.dmesg_log.join("\n")))),
        "lscpu" => Some(CmdOutput::ok(
            "Architecture:            wasm32\n\
             CPU op-mode(s):          32-bit, 64-bit WASI linear address space\n\
             Byte Order:              Little Endian\n\
             CPU(s):                  4\n\
             Vendor ID:               KaliWasmVirtualCPU\n\
             Model name:              WebAssembly wasm32-unknown-unknown Core (SIMD128)\n\
             CPU MHz:                 3200.000\n\
             Flags:                   wasm32 simd128 bulk_memory sign_ext mutable_globals\n"
                .to_string(),
        )),
        "lsmod" => Some(CmdOutput::ok(
            "Module                  Size  Used by\n\
             kali_vfs               98304  3\n\
             wasm_net_eth0          65536  2\n\
             nf_packet_capture      49152  1\n\
             wasi_preview1_exec     81920  0\n\
             elf64_binfmt_inspect   32768  0\n"
                .to_string(),
        )),
        "sysctl" => Some(cmd_sysctl(args)),
        "ip" => Some(cmd_ip(args)),
        "ifconfig" => Some(CmdOutput::ok(
            "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n\
             \x20       inet 10.13.37.2  netmask 255.255.255.0  broadcast 10.13.37.255\n\
             \x20       ether 02:42:0a:0d:25:02  txqueuelen 1000  (Ethernet)\n\n\
             lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n\
             \x20       inet 127.0.0.1  netmask 255.0.0.0\n\
             \x20       loop  txqueuelen 1000  (Local Loopback)\n"
                .to_string(),
        )),
        "netstat" | "ss" => Some(CmdOutput::ok(
            "Netid  State   Recv-Q  Send-Q  Local Address:Port   Peer Address:Port  Process\n\
             tcp    ESTAB   0       0       10.13.37.2:51808     10.13.37.1:22      users:((\"NetworkManager\",pid=74))\n\
             tcp    LISTEN  0       128     127.0.0.1:3306       0.0.0.0:*          users:((\"wasm-systemd\",pid=1))\n\
             udp    UNCONN  0       0       10.13.37.2:68        10.13.37.1:67      users:((\"NetworkManager\",pid=74))\n"
                .to_string(),
        )),
        "clear" | "reset" => {
            let mut out = CmdOutput::ok(String::new());
            out.actions.push(DesktopActionEvent::Clear);
            Some(out)
        }
        "history" => {
            let hist = &kernel.get_session(session_id).history;
            let mut s = String::new();
            for (idx, line) in hist.iter().enumerate() {
                s.push_str(&format!("{:4}  {}\n", idx + 1, line));
            }
            Some(CmdOutput::ok(s))
        }
        "man" => Some(cmd_man(args)),
        "help" => Some(cmd_help()),
        "apt" | "apt-get" => Some(cmd_apt(kernel, session_id, args)),
        "kalifetch" | "neofetch" | "fastfetch" => Some(cmd_kalifetch(kernel, session_id)),
        "true" | ":" => Some(CmdOutput::ok(String::new())),
        "false" => Some(CmdOutput::err(String::new(), 1)),
        "sleep" => Some(CmdOutput::ok(String::new())),
        "kali-undercover" => {
            let mut out = CmdOutput::ok("[*] Toggling Kali Undercover Mode (Windows 11 disguise)...\n".to_string());
            out.actions.push(DesktopActionEvent::ToggleUndercover);
            Some(out)
        }
        "kalire" | "kali-re" | "kalishark" | "wireshark" | "kali-shark" | "zenmap"
        | "kaliproxy" | "web-proxy" | "burpsuite" | "kalicrypt" | "cyber-crypt"
        | "cyberchef" | "thunar" | "mousepad" | "taskmgr" | "task-manager"
        | "xfce4-taskmanager" | "qterminal" => {
            Some(cmd_open_gui_app(kernel, session_id, cmd, args))
        }
        _ => None,
    }
}

fn cmd_open_gui_app(
    kernel: &Kernel,
    session_id: &str,
    cmd: &str,
    args: &[String],
) -> CmdOutput {
    let app_id = match cmd {
        "kalire" | "kali-re" => "kali-re",
        "kalishark" | "wireshark" | "kali-shark" => "kali-shark",
        "zenmap" => "zenmap",
        "kaliproxy" | "web-proxy" | "burpsuite" => "web-proxy",
        "kalicrypt" | "cyber-crypt" | "cyberchef" => "cyber-crypt",
        "thunar" => "thunar",
        "mousepad" => "mousepad",
        "taskmgr" | "task-manager" | "xfce4-taskmanager" => "task-manager",
        _ => "qterminal",
    };

    let payload_args = if let Some(first) = args.first() {
        let resolved = kernel.resolve_user_path(session_id, first);
        match app_id {
            "zenmap" => Some(serde_json::json!({ "target": first })),
            "web-proxy" => Some(serde_json::json!({ "url": first })),
            _ => Some(serde_json::json!({ "path": resolved, "filePath": resolved })),
        }
    } else {
        None
    };

    let mut out = CmdOutput::ok(format!("[*] Launching desktop application '{}'...\n", app_id));
    out.actions.push(DesktopActionEvent::OpenApp {
        app_id: app_id.to_string(),
        args: payload_args,
    });
    out
}

fn format_human_size(size: usize) -> String {
    if size < 1024 {
        format!("{}B", size)
    } else if size < 1024 * 1024 {
        format!("{:.1}K", size as f64 / 1024.0)
    } else {
        format!("{:.1}M", size as f64 / (1024.0 * 1024.0))
    }
}

fn colorize_entry(entry: &VfsEntry, is_tty: bool) -> String {
    if !is_tty {
        return entry.name.clone();
    }
    match entry.kind {
        VfsNodeKind::Dir => format!("\x1b[1;34m{}\x1b[0m", entry.name),
        VfsNodeKind::Symlink => format!("\x1b[1;36m{}\x1b[0m", entry.name),
        VfsNodeKind::Device => format!("\x1b[1;33m{}\x1b[0m", entry.name),
        VfsNodeKind::Proc => format!("\x1b[0;36m{}\x1b[0m", entry.name),
        VfsNodeKind::File => {
            if (entry.mode & 0o111) != 0
                || entry.name.ends_with(".wasm")
                || entry.name.ends_with(".elf")
                || entry.name.ends_with(".sh")
            {
                format!("\x1b[1;32m{}\x1b[0m", entry.name)
            } else {
                entry.name.clone()
            }
        }
    }
}

fn cmd_ls(kernel: &Kernel, session_id: &str, args: &[String], is_tty: bool) -> CmdOutput {
    let mut long = false;
    let mut all = false;
    let mut human = false;
    let mut one_per_line = !is_tty;
    let mut targets = Vec::new();

    for a in args {
        if a.starts_with('-') && a.len() > 1 {
            for ch in a.chars().skip(1) {
                match ch {
                    'l' => long = true,
                    'a' | 'A' => all = true,
                    'h' => human = true,
                    '1' => one_per_line = true,
                    _ => {}
                }
            }
        } else {
            targets.push(a.clone());
        }
    }

    if targets.is_empty() {
        targets.push(".".to_string());
    }

    let mut out = String::new();
    let mut stderr = String::new();
    let mut code = 0;

    for (idx, t) in targets.iter().enumerate() {
        let resolved = kernel.resolve_user_path(session_id, t);
        let Some(st) = kernel.stat_entry(&resolved) else {
            stderr.push_str(&format!("ls: cannot access '{}': No such file or directory\n", t));
            code = 2;
            continue;
        };

        if st.kind != VfsNodeKind::Dir {
            out.push_str(&format_ls_line(&st, long, human, is_tty));
            out.push('\n');
            continue;
        }

        if targets.len() > 1 {
            if idx > 0 {
                out.push('\n');
            }
            out.push_str(&format!("{}:\n", t));
        }

        match kernel.list_dir_entries(&resolved) {
            Ok(mut entries) => {
                if !all {
                    entries.retain(|e| !e.name.starts_with('.'));
                }
                if long {
                    out.push_str(&format!("total {}\n", entries.len() * 4));
                    for e in &entries {
                        out.push_str(&format_ls_line(e, true, human, is_tty));
                        out.push('\n');
                    }
                } else if one_per_line {
                    for e in &entries {
                        out.push_str(&colorize_entry(e, is_tty));
                        out.push('\n');
                    }
                } else if !entries.is_empty() {
                    let colored: Vec<String> =
                        entries.iter().map(|e| colorize_entry(e, is_tty)).collect();
                    out.push_str(&colored.join("  "));
                    out.push('\n');
                }
            }
            Err(e) => {
                stderr.push_str(&format!("ls: {}\n", e));
                code = 2;
            }
        }
    }

    CmdOutput {
        stdout: out,
        stderr,
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: None,
    }
}

fn format_ls_line(e: &VfsEntry, long: bool, human: bool, is_tty: bool) -> String {
    let display_name = if let Some(target) = &e.symlink_target {
        format!("{} -> {}", colorize_entry(e, is_tty), target)
    } else {
        colorize_entry(e, is_tty)
    };
    if !long {
        return display_name;
    }
    let size_col = if human {
        format!("{:>7}", format_human_size(e.size))
    } else {
        format!("{:>8}", e.size)
    };
    format!(
        "{} 1 {:<8} {:<8} {} Dec 25 11:45 {}",
        e.mode_str, e.owner, e.group, size_col, display_name
    )
}

fn cmd_cd(kernel: &mut Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    let target = match args.first().map(|s| s.as_str()) {
        None | Some("~") => kernel.session_home(session_id),
        Some("-") => kernel.get_session(session_id).prev_cwd.clone(),
        Some(p) => kernel.resolve_user_path(session_id, p),
    };
    let resolved = kernel.vfs.resolve_symlinks(&target);
    match kernel.stat_entry(&resolved) {
        Some(entry) if entry.kind == VfsNodeKind::Dir => {
            let sess = kernel.get_session_mut(session_id);
            sess.prev_cwd = sess.cwd.clone();
            sess.cwd = resolved.clone();
            sess.env.insert("PWD".to_string(), resolved);
            CmdOutput::ok(String::new())
        }
        Some(_) => CmdOutput::err(format!("cd: not a directory: {}\n", args[0]), 1),
        None => CmdOutput::err(
            format!(
                "cd: no such file or directory: {}\n",
                args.first().map(|s| s.as_str()).unwrap_or("~")
            ),
            1,
        ),
    }
}

fn read_input_or_files(
    kernel: &mut Kernel,
    session_id: &str,
    files: &[String],
    stdin: &str,
    cmd_name: &str,
) -> (Vec<(String, Vec<u8>)>, String, i32) {
    if files.is_empty() {
        return (
            vec![("-".to_string(), stdin.as_bytes().to_vec())],
            String::new(),
            0,
        );
    }
    let mut results = Vec::new();
    let mut stderr = String::new();
    let mut code = 0;
    for f in files {
        if f == "-" {
            results.push(("-".to_string(), stdin.as_bytes().to_vec()));
            continue;
        }
        let resolved = kernel.resolve_user_path(session_id, f);
        match kernel.read_file_bytes_internal(&resolved) {
            Ok(bytes) => results.push((f.clone(), bytes)),
            Err(e) => {
                stderr.push_str(&format!("{}: {}\n", cmd_name, e));
                code = 1;
            }
        }
    }
    (results, stderr, code)
}

fn cmd_cat(kernel: &mut Kernel, session_id: &str, args: &[String], stdin: &str) -> CmdOutput {
    let mut number_lines = false;
    let mut files = Vec::new();
    for a in args {
        if a == "-n" {
            number_lines = true;
        } else {
            files.push(a.clone());
        }
    }
    let (blobs, stderr, code) = read_input_or_files(kernel, session_id, &files, stdin, "cat");
    let mut out = String::new();
    let mut line_no = 1usize;
    for (_, bytes) in blobs {
        let text = String::from_utf8_lossy(&bytes);
        if number_lines {
            for line in text.lines() {
                out.push_str(&format!("{:6}\t{}\n", line_no, line));
                line_no += 1;
            }
        } else {
            out.push_str(&text);
        }
    }
    CmdOutput {
        stdout: out,
        stderr,
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: None,
    }
}

fn cmd_head_tail(
    kernel: &mut Kernel,
    session_id: &str,
    args: &[String],
    stdin: &str,
    is_head: bool,
) -> CmdOutput {
    let mut count = 10usize;
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-n" && i + 1 < args.len() {
            i += 1;
            count = args[i].parse::<usize>().unwrap_or(10);
        } else if let Some(num) = a.strip_prefix("-n") {
            count = num.parse::<usize>().unwrap_or(10);
        } else if a.starts_with('-') && a[1..].chars().all(|c| c.is_ascii_digit()) {
            count = a[1..].parse::<usize>().unwrap_or(10);
        } else {
            files.push(a.clone());
        }
        i += 1;
    }

    let name = if is_head { "head" } else { "tail" };
    let (blobs, stderr, code) = read_input_or_files(kernel, session_id, &files, stdin, name);
    let mut out = String::new();
    for (idx, (fname, bytes)) in blobs.iter().enumerate() {
        if blobs.len() > 1 {
            if idx > 0 {
                out.push('\n');
            }
            out.push_str(&format!("==> {} <==\n", fname));
        }
        let text = String::from_utf8_lossy(bytes);
        let lines: Vec<&str> = text.lines().collect();
        let slice = if is_head {
            &lines[..lines.len().min(count)]
        } else {
            let start = lines.len().saturating_sub(count);
            &lines[start..]
        };
        for l in slice {
            out.push_str(l);
            out.push('\n');
        }
    }
    CmdOutput {
        stdout: out,
        stderr,
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: None,
    }
}

fn match_pattern_line(line: &str, pattern: &str, ignore_case: bool) -> bool {
    let hay = if ignore_case {
        line.to_ascii_lowercase()
    } else {
        line.to_string()
    };
    let pat = if ignore_case {
        pattern.to_ascii_lowercase()
    } else {
        pattern.to_string()
    };

    for alt in pat.split('|') {
        if match_single_regex(&hay, alt) {
            return true;
        }
    }
    false
}

fn match_single_regex(hay: &str, pat: &str) -> bool {
    let anchored_start = pat.starts_with('^');
    let anchored_end = pat.ends_with('$');
    let core = pat
        .strip_prefix('^')
        .unwrap_or(pat)
        .strip_suffix('$')
        .unwrap_or_else(|| pat.strip_prefix('^').unwrap_or(pat));

    if let Some((left, right)) = core.split_once(".*") {
        if let Some(pos) = hay.find(left) {
            if anchored_start && pos != 0 {
                return false;
            }
            let after = &hay[pos + left.len()..];
            return if anchored_end {
                after.ends_with(right)
            } else {
                after.contains(right)
            };
        }
        return false;
    }

    match (anchored_start, anchored_end) {
        (true, true) => hay == core,
        (true, false) => hay.starts_with(core),
        (false, true) => hay.ends_with(core),
        (false, false) => hay.contains(core),
    }
}

fn cmd_grep(
    kernel: &mut Kernel,
    session_id: &str,
    args: &[String],
    stdin: &str,
    _is_tty: bool,
) -> CmdOutput {
    let mut ignore_case = false;
    let mut line_num = false;
    let mut invert = false;
    let mut recursive = false;
    let mut count_only = false;
    let mut positional = Vec::new();

    for a in args {
        if a.starts_with('-') && a.len() > 1 {
            for ch in a.chars().skip(1) {
                match ch {
                    'i' => ignore_case = true,
                    'n' => line_num = true,
                    'v' => invert = true,
                    'r' | 'R' => recursive = true,
                    'c' => count_only = true,
                    'E' | 'e' | 'H' | 'a' => {}
                    _ => {}
                }
            }
        } else {
            positional.push(a.clone());
        }
    }

    if positional.is_empty() {
        return CmdOutput::err("Usage: grep [OPTION]... PATTERN [FILE]...\n".to_string(), 2);
    }

    let pattern = positional[0].clone();
    let targets = &positional[1..];

    let mut file_list: Vec<(String, Vec<u8>)> = Vec::new();
    let mut stderr = String::new();

    if targets.is_empty() {
        if recursive {
            let cwd = kernel.session_cwd(session_id);
            collect_recursive_files(kernel, &cwd, &mut file_list);
        } else {
            file_list.push(("(stdin)".to_string(), stdin.as_bytes().to_vec()));
        }
    } else {
        for t in targets {
            let resolved = kernel.resolve_user_path(session_id, t);
            if let Some(st) = kernel.stat_entry(&resolved) {
                if st.kind == VfsNodeKind::Dir {
                    if recursive {
                        collect_recursive_files(kernel, &resolved, &mut file_list);
                    } else {
                        stderr.push_str(&format!("grep: {}: Is a directory\n", t));
                    }
                    continue;
                }
            }
            match kernel.read_file_bytes_internal(&resolved) {
                Ok(b) => file_list.push((t.clone(), b)),
                Err(e) => stderr.push_str(&format!("grep: {}\n", e)),
            }
        }
    }

    let show_filename = file_list.len() > 1 || recursive;
    let mut out = String::new();
    let mut total_matches = 0usize;

    for (label, bytes) in &file_list {
        let text = String::from_utf8_lossy(bytes);
        let mut file_matches = 0usize;
        for (idx, line) in text.lines().enumerate() {
            let mut matched = match_pattern_line(line, &pattern, ignore_case);
            if invert {
                matched = !matched;
            }
            if matched {
                file_matches += 1;
                total_matches += 1;
                if !count_only {
                    if show_filename {
                        out.push_str(label);
                        out.push(':');
                    }
                    if line_num {
                        out.push_str(&format!("{}:", idx + 1));
                    }
                    out.push_str(line);
                    out.push('\n');
                }
            }
        }
        if count_only {
            if show_filename {
                out.push_str(&format!("{}:{}\n", label, file_matches));
            } else {
                out.push_str(&format!("{}\n", file_matches));
            }
        }
    }

    CmdOutput {
        stdout: out,
        stderr,
        exit_code: if total_matches > 0 { 0 } else { 1 },
        actions: Vec::new(),
        vfs_changed: None,
    }
}

fn collect_recursive_files(kernel: &mut Kernel, root_dir: &str, out: &mut Vec<(String, Vec<u8>)>) {
    let prefix = if root_dir == "/" {
        "/".to_string()
    } else {
        format!("{}/", root_dir)
    };
    let keys: Vec<String> = kernel
        .vfs
        .nodes
        .iter()
        .filter(|(k, n)| {
            n.kind == VfsNodeKind::File
                && (*k == root_dir || k.starts_with(&prefix))
                && !k.starts_with("/proc/")
                && !k.starts_with("/dev/")
        })
        .map(|(k, _)| k.clone())
        .collect();
    for k in keys {
        if let Ok(b) = kernel.read_file_bytes_internal(&k) {
            out.push((k, b));
        }
    }
}

pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn cmd_find(kernel: &Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    let mut start_path = ".".to_string();
    let mut name_pat: Option<String> = None;
    let mut type_filter: Option<VfsNodeKind> = None;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-name" | "-iname" if i + 1 < args.len() => {
                i += 1;
                name_pat = Some(args[i].clone());
            }
            "-type" if i + 1 < args.len() => {
                i += 1;
                type_filter = match args[i].as_str() {
                    "f" => Some(VfsNodeKind::File),
                    "d" => Some(VfsNodeKind::Dir),
                    "l" => Some(VfsNodeKind::Symlink),
                    _ => None,
                };
            }
            _ if !a.starts_with('-') && i == 0 => {
                start_path = a.to_string();
            }
            _ => {}
        }
        i += 1;
    }

    let root_norm = kernel.resolve_user_path(session_id, &start_path);
    let prefix = if root_norm == "/" {
        "/".to_string()
    } else {
        format!("{}/", root_norm)
    };

    let mut out = String::new();
    for (path, node) in &kernel.vfs.nodes {
        if path != &root_norm && !path.starts_with(&prefix) {
            continue;
        }
        if let Some(tf) = type_filter {
            if node.kind != tf {
                continue;
            }
        }
        if let Some(ref pat) = name_pat {
            let base = parent_and_name(path)
                .map(|(_, n)| n)
                .unwrap_or_else(|| "/".to_string());
            if !wildcard_match(&pat.to_ascii_lowercase(), &base.to_ascii_lowercase()) {
                continue;
            }
        }
        out.push_str(path);
        out.push('\n');
    }
    CmdOutput::ok(out)
}

fn cmd_sed(kernel: &mut Kernel, session_id: &str, args: &[String], stdin: &str) -> CmdOutput {
    let mut in_place = false;
    let mut expr: Option<String> = None;
    let mut files = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-i" {
            in_place = true;
        } else if a == "-e" && i + 1 < args.len() {
            i += 1;
            expr = Some(args[i].clone());
        } else if expr.is_none() {
            expr = Some(a.clone());
        } else {
            files.push(a.clone());
        }
        i += 1;
    }

    let Some(script) = expr else {
        return CmdOutput::err("Usage: sed 's/old/new/g' [file]\n".to_string(), 1);
    };

    // Parse s/old/new/flags
    let Some(rest) = script.strip_prefix('s') else {
        return CmdOutput::err(format!("sed: unsupported expression '{}'\n", script), 1);
    };
    let mut chars = rest.chars();
    let Some(delim) = chars.next() else {
        return CmdOutput::err("sed: invalid substitution\n".to_string(), 1);
    };
    let parts: Vec<&str> = rest[delim.len_utf8()..].split(delim).collect();
    if parts.len() < 2 {
        return CmdOutput::err("sed: unterminated `s' command\n".to_string(), 1);
    }
    let old_pat = parts[0];
    let new_rep = parts[1];
    let flags = parts.get(2).copied().unwrap_or("");
    let global = flags.contains('g');

    let (blobs, stderr, code) = read_input_or_files(kernel, session_id, &files, stdin, "sed");
    let mut out = String::new();
    let mut changed_vfs = None;

    for (fname, bytes) in blobs {
        let text = String::from_utf8_lossy(&bytes);
        let mut transformed = String::new();
        for line in text.lines() {
            let updated = if old_pat.is_empty() {
                line.to_string()
            } else if global {
                line.replace(old_pat, new_rep)
            } else {
                line.replacen(old_pat, new_rep, 1)
            };
            transformed.push_str(&updated);
            transformed.push('\n');
        }
        if in_place && fname != "-" {
            let resolved = kernel.resolve_user_path(session_id, &fname);
            let s = kernel.get_session(session_id).clone();
            if let Ok(p) = kernel.vfs.write_bytes(
                &resolved,
                transformed.as_bytes(),
                None,
                s.uid,
                s.gid,
                kernel.now_unix_sec,
                false,
            ) {
                changed_vfs = Some(p);
            }
        } else {
            out.push_str(&transformed);
        }
    }

    CmdOutput {
        stdout: out,
        stderr,
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: changed_vfs,
    }
}

fn cmd_awk(kernel: &mut Kernel, session_id: &str, args: &[String], stdin: &str) -> CmdOutput {
    let mut field_sep: Option<String> = None;
    let mut program: Option<String> = None;
    let mut files = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-F" && i + 1 < args.len() {
            i += 1;
            field_sep = Some(args[i].clone());
        } else if let Some(sep) = a.strip_prefix("-F") {
            field_sep = Some(sep.to_string());
        } else if program.is_none() {
            program = Some(a.clone());
        } else {
            files.push(a.clone());
        }
        i += 1;
    }

    let Some(prog) = program else {
        return CmdOutput::err("Usage: awk [-F sep] '{print $1}' [file]\n".to_string(), 1);
    };

    // Optional /pattern/ before {print ...}
    let trimmed = prog.trim();
    let (filter_pat, action_body) = if let Some(after_slash) = trimmed.strip_prefix('/') {
        if let Some(end_slash) = after_slash.find('/') {
            let pat = &after_slash[..end_slash];
            let rest = after_slash[end_slash + 1..].trim();
            (Some(pat.to_string()), rest)
        } else {
            (None, trimmed)
        }
    } else {
        (None, trimmed)
    };

    let inner = action_body
        .trim_start_matches('{')
        .trim_end_matches('}')
        .trim();
    let print_spec = inner.strip_prefix("print").map(|s| s.trim()).unwrap_or("$0");

    let (blobs, stderr, code) = read_input_or_files(kernel, session_id, &files, stdin, "awk");
    let mut out = String::new();
    let mut nr = 0usize;

    for (_, bytes) in blobs {
        let text = String::from_utf8_lossy(&bytes);
        for line in text.lines() {
            nr += 1;
            if let Some(ref pat) = filter_pat {
                if !line.contains(pat.as_str()) {
                    continue;
                }
            }
            let fields: Vec<&str> = if let Some(ref sep) = field_sep {
                line.split(sep.as_str()).collect()
            } else {
                line.split_whitespace().collect()
            };

            if print_spec.is_empty() || print_spec == "$0" {
                out.push_str(line);
                out.push('\n');
                continue;
            }

            let items = split_awk_print_args(print_spec);
            let mut rendered = Vec::new();
            for item in items {
                let tok = item.trim();
                if tok.starts_with('"') && tok.ends_with('"') && tok.len() >= 2 {
                    rendered.push(tok[1..tok.len() - 1].to_string());
                } else if tok == "$0" {
                    rendered.push(line.to_string());
                } else if tok == "$NF" {
                    rendered.push(fields.last().copied().unwrap_or("").to_string());
                } else if tok == "NR" {
                    rendered.push(nr.to_string());
                } else if tok == "NF" {
                    rendered.push(fields.len().to_string());
                } else if let Some(num_str) = tok.strip_prefix('$') {
                    if let Ok(idx) = num_str.parse::<usize>() {
                        if idx == 0 {
                            rendered.push(line.to_string());
                        } else {
                            rendered.push(fields.get(idx - 1).copied().unwrap_or("").to_string());
                        }
                    }
                } else {
                    rendered.push(tok.to_string());
                }
            }
            out.push_str(&rendered.join(" "));
            out.push('\n');
        }
    }

    CmdOutput {
        stdout: out,
        stderr,
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: None,
    }
}

fn split_awk_print_args(spec: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in spec.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(ch);
            }
            ',' if !in_quotes => {
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_string());
                }
                cur.clear();
            }
            ' ' | '\t' if !in_quotes => {
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_string());
                    cur.clear();
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn cmd_cut(kernel: &mut Kernel, session_id: &str, args: &[String], stdin: &str) -> CmdOutput {
    let mut delim = '\t';
    let mut field_spec: Option<String> = None;
    let mut char_spec: Option<String> = None;
    let mut files = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-d" && i + 1 < args.len() {
            i += 1;
            delim = args[i].chars().next().unwrap_or('\t');
        } else if let Some(d) = a.strip_prefix("-d") {
            delim = d.chars().next().unwrap_or('\t');
        } else if a == "-f" && i + 1 < args.len() {
            i += 1;
            field_spec = Some(args[i].clone());
        } else if let Some(f) = a.strip_prefix("-f") {
            field_spec = Some(f.to_string());
        } else if a == "-c" && i + 1 < args.len() {
            i += 1;
            char_spec = Some(args[i].clone());
        } else if let Some(c) = a.strip_prefix("-c") {
            char_spec = Some(c.to_string());
        } else {
            files.push(a.clone());
        }
        i += 1;
    }

    let indices = parse_index_list(field_spec.as_deref().or(char_spec.as_deref()).unwrap_or("1"));
    let (blobs, stderr, code) = read_input_or_files(kernel, session_id, &files, stdin, "cut");
    let mut out = String::new();

    for (_, bytes) in blobs {
        let text = String::from_utf8_lossy(&bytes);
        for line in text.lines() {
            if char_spec.is_some() {
                let chars: Vec<char> = line.chars().collect();
                let picked: String = indices
                    .iter()
                    .filter_map(|&idx| idx.checked_sub(1).and_then(|i| chars.get(i)).copied())
                    .collect();
                out.push_str(&picked);
                out.push('\n');
            } else {
                let parts: Vec<&str> = line.split(delim).collect();
                if parts.len() == 1 {
                    out.push_str(line);
                    out.push('\n');
                } else {
                    let picked: Vec<&str> = indices
                        .iter()
                        .filter_map(|&idx| idx.checked_sub(1).and_then(|i| parts.get(i)).copied())
                        .collect();
                    let sep = delim.to_string();
                    out.push_str(&picked.join(&sep));
                    out.push('\n');
                }
            }
        }
    }

    CmdOutput {
        stdout: out,
        stderr,
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: None,
    }
}

fn parse_index_list(spec: &str) -> Vec<usize> {
    let mut out = Vec::new();
    for seg in spec.split(',') {
        if let Some((a, b)) = seg.split_once('-') {
            let start = a.parse::<usize>().unwrap_or(1).max(1);
            let end = b.parse::<usize>().unwrap_or(start.saturating_add(32));
            for k in start..=end {
                out.push(k);
            }
        } else if let Ok(v) = seg.parse::<usize>() {
            out.push(v);
        }
    }
    out
}

fn cmd_sort(kernel: &mut Kernel, session_id: &str, args: &[String], stdin: &str) -> CmdOutput {
    let mut reverse = false;
    let mut numeric = false;
    let mut unique = false;
    let mut files = Vec::new();

    for a in args {
        if a.starts_with('-') && a.len() > 1 {
            for ch in a.chars().skip(1) {
                match ch {
                    'r' => reverse = true,
                    'n' => numeric = true,
                    'u' => unique = true,
                    _ => {}
                }
            }
        } else {
            files.push(a.clone());
        }
    }

    let (blobs, stderr, code) = read_input_or_files(kernel, session_id, &files, stdin, "sort");
    let mut lines: Vec<String> = Vec::new();
    for (_, bytes) in blobs {
        for l in String::from_utf8_lossy(&bytes).lines() {
            lines.push(l.to_string());
        }
    }

    if numeric {
        lines.sort_by(|a, b| {
            let na = a.trim().split_whitespace().next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
            let nb = b.trim().split_whitespace().next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
            na.partial_cmp(&nb).unwrap_or(std::cmp::Ordering::Equal)
        });
    } else {
        lines.sort();
    }
    if unique {
        lines.dedup();
    }
    if reverse {
        lines.reverse();
    }

    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    CmdOutput {
        stdout: out,
        stderr,
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: None,
    }
}

fn cmd_uniq(kernel: &mut Kernel, session_id: &str, args: &[String], stdin: &str) -> CmdOutput {
    let mut show_count = false;
    let mut only_dups = false;
    let mut files = Vec::new();
    for a in args {
        if a == "-c" {
            show_count = true;
        } else if a == "-d" {
            only_dups = true;
        } else if !a.starts_with('-') {
            files.push(a.clone());
        }
    }

    let (blobs, stderr, code) = read_input_or_files(kernel, session_id, &files, stdin, "uniq");
    let mut groups: Vec<(String, usize)> = Vec::new();
    for (_, bytes) in blobs {
        for l in String::from_utf8_lossy(&bytes).lines() {
            if let Some(last) = groups.last_mut() {
                if last.0 == l {
                    last.1 += 1;
                    continue;
                }
            }
            groups.push((l.to_string(), 1));
        }
    }

    let mut out = String::new();
    for (line, cnt) in groups {
        if only_dups && cnt < 2 {
            continue;
        }
        if show_count {
            out.push_str(&format!("{:7} {}\n", cnt, line));
        } else {
            out.push_str(&format!("{}\n", line));
        }
    }

    CmdOutput {
        stdout: out,
        stderr,
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: None,
    }
}

fn cmd_wc(kernel: &mut Kernel, session_id: &str, args: &[String], stdin: &str) -> CmdOutput {
    let mut flag_l = false;
    let mut flag_w = false;
    let mut flag_c = false;
    let mut files = Vec::new();

    for a in args {
        if a.starts_with('-') && a.len() > 1 {
            for ch in a.chars().skip(1) {
                match ch {
                    'l' => flag_l = true,
                    'w' => flag_w = true,
                    'c' | 'm' => flag_c = true,
                    _ => {}
                }
            }
        } else {
            files.push(a.clone());
        }
    }
    if !flag_l && !flag_w && !flag_c {
        flag_l = true;
        flag_w = true;
        flag_c = true;
    }

    let (blobs, stderr, code) = read_input_or_files(kernel, session_id, &files, stdin, "wc");
    let mut out = String::new();
    for (fname, bytes) in blobs {
        let text = String::from_utf8_lossy(&bytes);
        let lines = text.bytes().filter(|&b| b == b'\n').count();
        let words = text.split_whitespace().count();
        let byte_len = bytes.len();

        let mut cols = Vec::new();
        if flag_l {
            cols.push(format!("{}", lines));
        }
        if flag_w {
            cols.push(format!("{}", words));
        }
        if flag_c {
            cols.push(format!("{}", byte_len));
        }
        if fname != "-" {
            cols.push(fname);
        }
        out.push_str(&cols.join(" "));
        out.push('\n');
    }

    CmdOutput {
        stdout: out,
        stderr,
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: None,
    }
}

fn expand_tr_set(spec: &str) -> Vec<char> {
    let unescaped = interpret_escapes(spec);
    let chars: Vec<char> = unescaped.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if i + 2 < chars.len() && chars[i + 1] == '-' && chars[i] <= chars[i + 2] {
            for c in chars[i]..=chars[i + 2] {
                out.push(c);
            }
            i += 3;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

fn cmd_tr(args: &[String], stdin: &str) -> CmdOutput {
    let mut delete_mode = false;
    let mut sets = Vec::new();
    for a in args {
        if a == "-d" {
            delete_mode = true;
        } else {
            sets.push(a.clone());
        }
    }
    if sets.is_empty() {
        return CmdOutput::err("Usage: tr [-d] SET1 [SET2]\n".to_string(), 1);
    }
    let set1 = expand_tr_set(&sets[0]);
    if delete_mode {
        let out: String = stdin.chars().filter(|c| !set1.contains(c)).collect();
        return CmdOutput::ok(out);
    }
    let set2 = sets.get(1).map(|s| expand_tr_set(s)).unwrap_or_default();
    if set2.is_empty() {
        return CmdOutput::ok(stdin.to_string());
    }
    let out: String = stdin
        .chars()
        .map(|c| {
            if let Some(pos) = set1.iter().position(|&x| x == c) {
                set2[pos.min(set2.len() - 1)]
            } else {
                c
            }
        })
        .collect();
    CmdOutput::ok(out)
}

fn cmd_tee(kernel: &mut Kernel, session_id: &str, args: &[String], stdin: &str) -> CmdOutput {
    let mut append = false;
    let mut files = Vec::new();
    for a in args {
        if a == "-a" {
            append = true;
        } else {
            files.push(a.clone());
        }
    }
    let sess = kernel.get_session(session_id).clone();
    let mut stderr = String::new();
    let mut changed = None;
    for f in files {
        let resolved = kernel.resolve_user_path(session_id, &f);
        match kernel.vfs.write_bytes(
            &resolved,
            stdin.as_bytes(),
            None,
            sess.uid,
            sess.gid,
            kernel.now_unix_sec,
            append,
        ) {
            Ok(p) => changed = Some(p),
            Err(e) => stderr.push_str(&format!("tee: {}\n", e)),
        }
    }
    CmdOutput {
        stdout: stdin.to_string(),
        stderr,
        exit_code: 0,
        actions: Vec::new(),
        vfs_changed: changed,
    }
}

fn cmd_mkdir(kernel: &mut Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    let mut parents = false;
    let mut dirs = Vec::new();
    for a in args {
        if a == "-p" || a == "--parents" {
            parents = true;
        } else if !a.starts_with('-') {
            dirs.push(a.clone());
        }
    }
    if dirs.is_empty() {
        return CmdOutput::err("mkdir: missing operand\n".to_string(), 1);
    }
    let sess = kernel.get_session(session_id).clone();
    let mut stderr = String::new();
    let mut code = 0;
    let mut changed = None;
    for d in dirs {
        let resolved = kernel.resolve_user_path(session_id, &d);
        let res = if parents {
            kernel.vfs.mkdir_p(&resolved, sess.uid, sess.gid, kernel.now_unix_sec)
        } else {
            kernel.vfs.mkdir(&resolved, sess.uid, sess.gid, kernel.now_unix_sec)
        };
        match res {
            Ok(p) => changed = Some(p),
            Err(e) => {
                stderr.push_str(&format!("mkdir: cannot create directory '{}': {}\n", d, e));
                code = 1;
            }
        }
    }
    CmdOutput {
        stdout: String::new(),
        stderr,
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: changed,
    }
}

fn cmd_rm(kernel: &mut Kernel, session_id: &str, cmd: &str, args: &[String]) -> CmdOutput {
    let mut recursive = false;
    let mut force = false;
    let mut targets = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 {
            for ch in a.chars().skip(1) {
                match ch {
                    'r' | 'R' => recursive = true,
                    'f' => force = true,
                    _ => {}
                }
            }
        } else {
            targets.push(a.clone());
        }
    }
    if targets.is_empty() {
        return if force {
            CmdOutput::ok(String::new())
        } else {
            CmdOutput::err(format!("{}: missing operand\n", cmd), 1)
        };
    }
    let mut stderr = String::new();
    let mut code = 0;
    let mut changed = None;
    for t in targets {
        let resolved = kernel.resolve_user_path(session_id, &t);
        match kernel.vfs.remove(&resolved, recursive) {
            Ok(p) => changed = Some(p),
            Err(e) => {
                if !force {
                    stderr.push_str(&format!("{}: cannot remove '{}': {}\n", cmd, t, e));
                    code = 1;
                }
            }
        }
    }
    CmdOutput {
        stdout: String::new(),
        stderr,
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: changed,
    }
}

fn cmd_cp(kernel: &mut Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    let mut recursive = false;
    let mut paths = Vec::new();
    for a in args {
        if a == "-r" || a == "-R" || a == "-rf" || a == "-a" {
            recursive = true;
        } else if !a.starts_with('-') {
            paths.push(a.clone());
        }
    }
    if paths.len() < 2 {
        return CmdOutput::err("Usage: cp [-r] SOURCE DEST\n".to_string(), 1);
    }
    let src = kernel.resolve_user_path(session_id, &paths[0]);
    let dst = kernel.resolve_user_path(session_id, &paths[1]);
    match kernel.vfs.copy(&src, &dst, recursive, kernel.now_unix_sec) {
        Ok(p) => CmdOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
            actions: Vec::new(),
            vfs_changed: Some(p),
        },
        Err(e) => CmdOutput::err(format!("cp: {}\n", e), 1),
    }
}

fn cmd_mv(kernel: &mut Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    let paths: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    if paths.len() < 2 {
        return CmdOutput::err("Usage: mv SOURCE DEST\n".to_string(), 1);
    }
    let src = kernel.resolve_user_path(session_id, paths[0]);
    let dst = kernel.resolve_user_path(session_id, paths[1]);
    match kernel.vfs.rename(&src, &dst, kernel.now_unix_sec) {
        Ok(p) => CmdOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
            actions: Vec::new(),
            vfs_changed: Some(p),
        },
        Err(e) => CmdOutput::err(format!("mv: {}\n", e), 1),
    }
}

fn cmd_touch(kernel: &mut Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    if args.is_empty() {
        return CmdOutput::err("touch: missing file operand\n".to_string(), 1);
    }
    let sess = kernel.get_session(session_id).clone();
    let mut stderr = String::new();
    let mut code = 0;
    let mut changed = None;
    for a in args {
        if a.starts_with('-') {
            continue;
        }
        let resolved = kernel.resolve_user_path(session_id, a);
        if let Some(existing) = kernel.vfs.nodes.get_mut(&resolved) {
            existing.mtime = kernel.now_unix_sec;
            changed = Some(resolved);
        } else {
            match kernel.vfs.write_bytes(
                &resolved,
                b"",
                Some(0o644),
                sess.uid,
                sess.gid,
                kernel.now_unix_sec,
                false,
            ) {
                Ok(p) => changed = Some(p),
                Err(e) => {
                    stderr.push_str(&format!("touch: {}\n", e));
                    code = 1;
                }
            }
        }
    }
    CmdOutput {
        stdout: String::new(),
        stderr,
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: changed,
    }
}

fn cmd_ln(kernel: &mut Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    let mut paths = Vec::new();
    for a in args {
        if a != "-s" && a != "-sf" {
            paths.push(a.clone());
        }
    }
    if paths.len() < 2 {
        return CmdOutput::err("Usage: ln -s TARGET LINK_NAME\n".to_string(), 1);
    }
    let sess = kernel.get_session(session_id).clone();
    let link_path = kernel.resolve_user_path(session_id, &paths[1]);
    match kernel.vfs.symlink(&paths[0], &link_path, sess.uid, sess.gid, kernel.now_unix_sec) {
        Ok(p) => CmdOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
            actions: Vec::new(),
            vfs_changed: Some(p),
        },
        Err(e) => CmdOutput::err(format!("ln: {}\n", e), 1),
    }
}

fn cmd_chmod(kernel: &mut Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    if args.len() < 2 {
        return CmdOutput::err("Usage: chmod MODE FILE...\n".to_string(), 1);
    }
    let mode_spec = &args[0];
    let mut stderr = String::new();
    let mut code = 0;
    let mut changed = None;

    for target in &args[1..] {
        let resolved = kernel.resolve_user_path(session_id, target);
        let cur_mode = kernel.vfs.nodes.get(&resolved).map(|n| n.mode).unwrap_or(0o644);
        let new_mode = if let Ok(oct) = u32::from_str_radix(mode_spec, 8) {
            oct
        } else if mode_spec.contains("+x") {
            cur_mode | 0o111
        } else if mode_spec.contains("-x") {
            cur_mode & !0o111
        } else if mode_spec.contains("+w") {
            cur_mode | 0o200
        } else if mode_spec.contains("-w") {
            cur_mode & !0o222
        } else {
            return CmdOutput::err(format!("chmod: invalid mode: '{}'\n", mode_spec), 1);
        };

        match kernel.vfs.chmod(&resolved, new_mode, kernel.now_unix_sec) {
            Ok(p) => changed = Some(p),
            Err(e) => {
                stderr.push_str(&format!("chmod: {}\n", e));
                code = 1;
            }
        }
    }

    CmdOutput {
        stdout: String::new(),
        stderr,
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: changed,
    }
}

fn cmd_chown(kernel: &mut Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    if args.len() < 2 {
        return CmdOutput::err("Usage: chown OWNER[:GROUP] FILE...\n".to_string(), 1);
    }
    let owner_spec = args[0].split(':').next().unwrap_or("kali");
    let uid = match owner_spec {
        "root" | "0" => 0,
        "www-data" | "33" => 33,
        _ => 1000,
    };
    let mut stderr = String::new();
    let mut code = 0;
    let mut changed = None;
    for target in &args[1..] {
        let resolved = kernel.resolve_user_path(session_id, target);
        match kernel.vfs.chown(&resolved, uid, uid, kernel.now_unix_sec) {
            Ok(p) => changed = Some(p),
            Err(e) => {
                stderr.push_str(&format!("chown: {}\n", e));
                code = 1;
            }
        }
    }
    CmdOutput {
        stdout: String::new(),
        stderr,
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: changed,
    }
}

fn cmd_stat(kernel: &Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    if args.is_empty() {
        return CmdOutput::err("stat: missing operand\n".to_string(), 1);
    }
    let mut out = String::new();
    let mut stderr = String::new();
    let mut code = 0;
    for a in args {
        let resolved = kernel.resolve_user_path(session_id, a);
        match kernel.stat_entry(&resolved) {
            Some(e) => {
                out.push_str(&format!(
                    "  File: {}\n\
                       Size: {:<12} Inode: {:<10} Type: {:?}\n\
                     Access: ({:04o}/{})  Uid: ({:>4}/{:>6})   Gid: ({:>4}/{:>6})\n\
                     Modify: {}\n",
                    e.path, e.size, e.inode, e.kind, e.mode, e.mode_str, e.uid, e.owner, e.gid, e.group, e.mtime
                ));
            }
            None => {
                stderr.push_str(&format!("stat: cannot statx '{}': No such file or directory\n", a));
                code = 1;
            }
        }
    }
    CmdOutput {
        stdout: out,
        stderr,
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: None,
    }
}

fn cmd_file(kernel: &mut Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    if args.is_empty() {
        return CmdOutput::err("Usage: file FILE...\n".to_string(), 1);
    }
    let mut out = String::new();
    let mut stderr = String::new();
    let mut code = 0;
    for a in args {
        if a.starts_with('-') {
            continue;
        }
        let resolved = kernel.resolve_user_path(session_id, a);
        let Some(st) = kernel.stat_entry(&resolved) else {
            stderr.push_str(&format!("{}: cannot open (No such file or directory)\n", a));
            code = 1;
            continue;
        };
        match st.kind {
            VfsNodeKind::Dir => out.push_str(&format!("{}: directory\n", a)),
            VfsNodeKind::Symlink => out.push_str(&format!(
                "{}: symbolic link to {}\n",
                a,
                st.symlink_target.unwrap_or_default()
            )),
            VfsNodeKind::Device => out.push_str(&format!("{}: character special\n", a)),
            VfsNodeKind::Proc => out.push_str(&format!("{}: virtual procfs text\n", a)),
            VfsNodeKind::File => match kernel.read_file_bytes_internal(&resolved) {
                Ok(bytes) => {
                    out.push_str(&elf::describe_file_magic(a, &bytes));
                    out.push('\n');
                }
                Err(e) => {
                    stderr.push_str(&format!("{}\n", e));
                    code = 1;
                }
            },
        }
    }
    CmdOutput {
        stdout: out,
        stderr,
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: None,
    }
}

fn cmd_tree(kernel: &Kernel, session_id: &str, args: &[String], is_tty: bool) -> CmdOutput {
    let mut max_depth = 3usize;
    let mut show_hidden = false;
    let mut target = ".".to_string();

    let mut i = 0;
    while i < args.len() {
        if args[i] == "-L" && i + 1 < args.len() {
            i += 1;
            max_depth = args[i].parse::<usize>().unwrap_or(3);
        } else if args[i] == "-a" {
            show_hidden = true;
        } else if !args[i].starts_with('-') {
            target = args[i].clone();
        }
        i += 1;
    }

    let resolved = kernel.resolve_user_path(session_id, &target);
    let mut out = format!("{}\n", target);
    let mut dir_count = 0usize;
    let mut file_count = 0usize;
    render_tree_node(
        kernel,
        &resolved,
        "",
        0,
        max_depth,
        show_hidden,
        is_tty,
        &mut out,
        &mut dir_count,
        &mut file_count,
    );
    out.push_str(&format!("\n{} directories, {} files\n", dir_count, file_count));
    CmdOutput::ok(out)
}

#[allow(clippy::too_many_arguments)]
fn render_tree_node(
    kernel: &Kernel,
    dir_path: &str,
    prefix: &str,
    depth: usize,
    max_depth: usize,
    show_hidden: bool,
    is_tty: bool,
    out: &mut String,
    dir_count: &mut usize,
    file_count: &mut usize,
) {
    if depth >= max_depth {
        return;
    }
    let Ok(mut entries) = kernel.list_dir_entries(dir_path) else {
        return;
    };
    if !show_hidden {
        entries.retain(|e| !e.name.starts_with('.'));
    }
    let total = entries.len();
    for (idx, entry) in entries.into_iter().enumerate() {
        let is_last = idx + 1 == total;
        let branch = if is_last { "└── " } else { "├── " };
        out.push_str(&format!("{}{}{}\n", prefix, branch, colorize_entry(&entry, is_tty)));
        if entry.kind == VfsNodeKind::Dir {
            *dir_count += 1;
            let child_prefix = format!("{}{}", prefix, if is_last { "    " } else { "│   " });
            render_tree_node(
                kernel,
                &entry.path,
                &child_prefix,
                depth + 1,
                max_depth,
                show_hidden,
                is_tty,
                out,
                dir_count,
                file_count,
            );
        } else {
            *file_count += 1;
        }
    }
}

fn cmd_xxd(kernel: &mut Kernel, session_id: &str, args: &[String], stdin: &str) -> CmdOutput {
    let mut limit = 512usize;
    let mut plain = false;
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-l" && i + 1 < args.len() {
            i += 1;
            limit = args[i].parse::<usize>().unwrap_or(512);
        } else if args[i] == "-p" {
            plain = true;
        } else if !args[i].starts_with('-') {
            files.push(args[i].clone());
        }
        i += 1;
    }

    let (blobs, stderr, code) = read_input_or_files(kernel, session_id, &files, stdin, "xxd");
    let mut out = String::new();
    for (_, bytes) in blobs {
        let slice = &bytes[..bytes.len().min(limit)];
        if plain {
            for b in slice {
                out.push_str(&format!("{:02x}", b));
            }
            out.push('\n');
        } else {
            for (row_idx, chunk) in slice.chunks(16).enumerate() {
                out.push_str(&format!("{:08x}: ", row_idx * 16));
                for col in 0..16 {
                    if col < chunk.len() {
                        out.push_str(&format!("{:02x}", chunk[col]));
                    } else {
                        out.push_str("  ");
                    }
                    if col % 2 == 1 {
                        out.push(' ');
                    }
                }
                out.push(' ');
                for &b in chunk {
                    let c = if (0x20..=0x7e).contains(&b) { b as char } else { '.' };
                    out.push(c);
                }
                out.push('\n');
            }
        }
    }
    CmdOutput {
        stdout: out,
        stderr,
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: None,
    }
}

fn cmd_hexdump(kernel: &mut Kernel, session_id: &str, args: &[String], stdin: &str) -> CmdOutput {
    let mut limit = 512usize;
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-n" && i + 1 < args.len() {
            i += 1;
            limit = args[i].parse::<usize>().unwrap_or(512);
        } else if !args[i].starts_with('-') {
            files.push(args[i].clone());
        }
        i += 1;
    }

    let (blobs, stderr, code) = read_input_or_files(kernel, session_id, &files, stdin, "hexdump");
    let mut out = String::new();
    for (_, bytes) in blobs {
        let slice = &bytes[..bytes.len().min(limit)];
        for (row_idx, chunk) in slice.chunks(16).enumerate() {
            out.push_str(&format!("{:08x}  ", row_idx * 16));
            for col in 0..16 {
                if col < chunk.len() {
                    out.push_str(&format!("{:02x} ", chunk[col]));
                } else {
                    out.push_str("   ");
                }
                if col == 7 {
                    out.push(' ');
                }
            }
            out.push_str(" |");
            for &b in chunk {
                out.push(if (0x20..=0x7e).contains(&b) { b as char } else { '.' });
            }
            out.push_str("|\n");
        }
        out.push_str(&format!("{:08x}\n", slice.len()));
    }
    CmdOutput {
        stdout: out,
        stderr,
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: None,
    }
}

fn cmd_strings(kernel: &mut Kernel, session_id: &str, args: &[String], stdin: &str) -> CmdOutput {
    let mut min_len = 4usize;
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-n" && i + 1 < args.len() {
            i += 1;
            min_len = args[i].parse::<usize>().unwrap_or(4).max(1);
        } else if !args[i].starts_with('-') {
            files.push(args[i].clone());
        }
        i += 1;
    }

    let (blobs, stderr, code) = read_input_or_files(kernel, session_id, &files, stdin, "strings");
    let mut out = String::new();
    for (_, bytes) in blobs {
        let mut cur = String::new();
        for &b in &bytes {
            if (0x20..=0x7e).contains(&b) || b == b'\t' {
                cur.push(b as char);
            } else {
                if cur.len() >= min_len {
                    out.push_str(&cur);
                    out.push('\n');
                }
                cur.clear();
            }
        }
        if cur.len() >= min_len {
            out.push_str(&cur);
            out.push('\n');
        }
    }
    CmdOutput {
        stdout: out,
        stderr,
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: None,
    }
}

fn cmd_base64(kernel: &mut Kernel, session_id: &str, args: &[String], stdin: &str) -> CmdOutput {
    let mut decode = false;
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-d" | "--decode" | "-D" => decode = true,
            "-w" if i + 1 < args.len() => i += 1,
            a if a.starts_with("-w") => {}
            a => files.push(a.to_string()),
        }
        i += 1;
    }
    let (blobs, stderr, code) = read_input_or_files(kernel, session_id, &files, stdin, "base64");
    if code != 0 {
        return CmdOutput::err(stderr, code);
    }
    let mut combined = Vec::new();
    for (_, b) in blobs {
        combined.extend_from_slice(&b);
    }
    if decode {
        let s = String::from_utf8_lossy(&combined);
        match base64_decode(&s) {
            Ok(raw) => CmdOutput::ok(String::from_utf8_lossy(&raw).into_owned()),
            Err(e) => CmdOutput::err(format!("{}\n", e), 1),
        }
    } else {
        CmdOutput::ok(format!("{}\n", base64_encode(&combined)))
    }
}

fn cmd_hashsum(
    kernel: &mut Kernel,
    session_id: &str,
    args: &[String],
    stdin: &str,
    is_sha256: bool,
) -> CmdOutput {
    let name = if is_sha256 { "sha256sum" } else { "md5sum" };
    let files: Vec<String> = args.iter().filter(|a| !a.starts_with('-')).cloned().collect();
    let (blobs, stderr, code) = read_input_or_files(kernel, session_id, &files, stdin, name);
    let mut out = String::new();
    for (fname, bytes) in blobs {
        let digest = if is_sha256 {
            sha256_hex(&bytes)
        } else {
            md5_hex(&bytes)
        };
        out.push_str(&format!("{}  {}\n", digest, fname));
    }
    CmdOutput {
        stdout: out,
        stderr,
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: None,
    }
}

fn cmd_diff(kernel: &mut Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    let files: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    if files.len() < 2 {
        return CmdOutput::err("Usage: diff [-u] FILE1 FILE2\n".to_string(), 2);
    }
    let p1 = kernel.resolve_user_path(session_id, files[0]);
    let p2 = kernel.resolve_user_path(session_id, files[1]);
    let b1 = match kernel.read_file_bytes_internal(&p1) {
        Ok(b) => b,
        Err(e) => return CmdOutput::err(format!("diff: {}\n", e), 2),
    };
    let b2 = match kernel.read_file_bytes_internal(&p2) {
        Ok(b) => b,
        Err(e) => return CmdOutput::err(format!("diff: {}\n", e), 2),
    };
    if b1 == b2 {
        return CmdOutput::ok(String::new());
    }
    let s1 = String::from_utf8_lossy(&b1);
    let s2 = String::from_utf8_lossy(&b2);
    let l1: Vec<&str> = s1.lines().collect();
    let l2: Vec<&str> = s2.lines().collect();
    let mut out = format!("--- {}\n+++ {}\n", files[0], files[1]);
    let max_len = l1.len().max(l2.len());
    for i in 0..max_len {
        match (l1.get(i), l2.get(i)) {
            (Some(a), Some(b)) if a == b => out.push_str(&format!(" {}\n", a)),
            (Some(a), Some(b)) => {
                out.push_str(&format!("-{}\n+{}\n", a, b));
            }
            (Some(a), None) => out.push_str(&format!("-{}\n", a)),
            (None, Some(b)) => out.push_str(&format!("+{}\n", b)),
            (None, None) => {}
        }
    }
    CmdOutput {
        stdout: out,
        stderr: String::new(),
        exit_code: 1,
        actions: Vec::new(),
        vfs_changed: None,
    }
}

pub fn interpret_escapes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            i += 1;
            match chars[i] {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                '\\' => out.push('\\'),
                'e' => out.push('\x1b'),
                '0' if i + 2 < chars.len() && chars[i + 1] == '3' && chars[i + 2] == '3' => {
                    out.push('\x1b');
                    i += 2;
                }
                'x' if i + 2 < chars.len() => {
                    let hex_str: String = chars[i + 1..=i + 2].iter().collect();
                    if let Ok(v) = u8::from_str_radix(&hex_str, 16) {
                        out.push(v as char);
                        i += 2;
                    } else {
                        out.push_str("\\x");
                    }
                }
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(chars[i]);
        }
        i += 1;
    }
    out
}

fn cmd_echo(args: &[String]) -> CmdOutput {
    let mut newline = true;
    let mut escapes = false;
    let mut idx = 0;
    while idx < args.len() {
        let a = args[idx].as_str();
        if a == "-n" {
            newline = false;
            idx += 1;
        } else if a == "-e" {
            escapes = true;
            idx += 1;
        } else if a == "-ne" || a == "-en" {
            newline = false;
            escapes = true;
            idx += 1;
        } else {
            break;
        }
    }
    let joined = args[idx..].join(" ");
    let mut out = if escapes {
        interpret_escapes(&joined)
    } else {
        joined
    };
    if newline {
        out.push('\n');
    }
    CmdOutput::ok(out)
}

fn cmd_printf(args: &[String]) -> CmdOutput {
    if args.is_empty() {
        return CmdOutput::ok(String::new());
    }
    let fmt = interpret_escapes(&args[0]);
    let mut arg_idx = 1usize;
    let mut out = String::new();
    let chars: Vec<char> = fmt.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' && i + 1 < chars.len() {
            i += 1;
            let val = args.get(arg_idx).map(|s| s.as_str()).unwrap_or("");
            match chars[i] {
                '%' => out.push('%'),
                's' => {
                    out.push_str(val);
                    arg_idx += 1;
                }
                'd' | 'i' => {
                    let n = val.parse::<i64>().unwrap_or(0);
                    out.push_str(&n.to_string());
                    arg_idx += 1;
                }
                'x' => {
                    let n = val.parse::<u64>().unwrap_or(0);
                    out.push_str(&format!("{:x}", n));
                    arg_idx += 1;
                }
                'X' => {
                    let n = val.parse::<u64>().unwrap_or(0);
                    out.push_str(&format!("{:X}", n));
                    arg_idx += 1;
                }
                other => {
                    out.push('%');
                    out.push(other);
                }
            }
        } else {
            out.push(chars[i]);
        }
        i += 1;
    }
    CmdOutput::ok(out)
}

fn cmd_env(kernel: &Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    let env = &kernel.get_session(session_id).env;
    if let Some(key) = args.first() {
        if let Some(val) = env.get(key) {
            return CmdOutput::ok(format!("{}\n", val));
        }
        return CmdOutput::err(String::new(), 1);
    }
    let mut out = String::new();
    for (k, v) in env {
        out.push_str(&format!("{}={}\n", k, v));
    }
    CmdOutput::ok(out)
}

fn cmd_export(kernel: &mut Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    if args.is_empty() {
        return cmd_env(kernel, session_id, args);
    }
    let sess = kernel.get_session_mut(session_id);
    for a in args {
        if let Some((k, v)) = a.split_once('=') {
            sess.env.insert(k.trim().to_string(), v.to_string());
        }
    }
    CmdOutput::ok(String::new())
}

fn cmd_which(kernel: &Kernel, args: &[String]) -> CmdOutput {
    if args.is_empty() {
        return CmdOutput::err(String::new(), 1);
    }
    let mut out = String::new();
    let mut code = 0;
    for name in args {
        let local_wasm = format!("/usr/local/bin/{}.wasm", name);
        let local_exact = format!("/usr/local/bin/{}", name);
        if kernel.vfs.nodes.contains_key(&local_exact) {
            out.push_str(&format!("{}\n", local_exact));
        } else if kernel.vfs.nodes.contains_key(&local_wasm) {
            out.push_str(&format!("{}\n", local_wasm));
        } else if kernel.all_command_names().contains(name) {
            out.push_str(&format!("/usr/bin/{}\n", name));
        } else {
            code = 1;
        }
    }
    CmdOutput {
        stdout: out,
        stderr: String::new(),
        exit_code: code,
        actions: Vec::new(),
        vfs_changed: None,
    }
}

fn cmd_uname(args: &[String]) -> CmdOutput {
    if args.is_empty() {
        return CmdOutput::ok("Linux\n".to_string());
    }
    let mut all = false;
    let mut r = false;
    let mut m = false;
    let mut s = false;
    for a in args {
        if a.contains('a') {
            all = true;
        }
        if a.contains('r') {
            r = true;
        }
        if a.contains('m') {
            m = true;
        }
        if a.contains('s') {
            s = true;
        }
    }
    if all {
        CmdOutput::ok(
            "Linux kali 6.12.8-kali-wasm #1 SMP PREEMPT_DYNAMIC Fri Dec 25 11:40:00 UTC 2026 wasm32 GNU/Linux\n"
                .to_string(),
        )
    } else {
        let mut parts = Vec::new();
        if s {
            parts.push("Linux");
        }
        if r {
            parts.push("6.12.8-kali-wasm");
        }
        if m {
            parts.push("wasm32");
        }
        if parts.is_empty() {
            parts.push("Linux");
        }
        CmdOutput::ok(format!("{}\n", parts.join(" ")))
    }
}

fn cmd_uptime(kernel: &Kernel, args: &[String]) -> CmdOutput {
    let up = kernel.uptime_sec();
    let mins = up / 60;
    let secs = up % 60;
    if args.iter().any(|a| a == "-p") {
        return CmdOutput::ok(format!("up {} minutes, {} seconds\n", mins, secs));
    }
    CmdOutput::ok(format!(
        " 11:48:12 up {} min, {} sec,  1 user,  load average: 0.14, 0.09, 0.05\n",
        mins, secs
    ))
}

fn cmd_free(kernel: &Kernel, args: &[String]) -> CmdOutput {
    let human = args.iter().any(|a| a.contains('h'));
    let pages = kernel.wasm_pages();
    let used_kb = pages * 64 + kernel.vfs.total_used_bytes() / 1024;
    let total_kb = 1_048_576usize;
    let free_kb = total_kb.saturating_sub(used_kb);
    if human {
        CmdOutput::ok(format!(
            "               total        used        free      shared  buff/cache   available\n\
             Mem:          1.0Gi      {:5.1}Mi      {:5.1}Mi       1.2Mi      20.0Mi      {:5.1}Mi\n\
             Swap:            0B          0B          0B\n",
            used_kb as f64 / 1024.0,
            free_kb as f64 / 1024.0,
            (free_kb + 16384) as f64 / 1024.0
        ))
    } else {
        CmdOutput::ok(format!(
            "               total        used        free      shared  buff/cache   available\n\
             Mem:         {:7}     {:7}     {:7}        1228       20480     {:7}\n\
             Swap:              0           0           0\n",
            total_kb,
            used_kb,
            free_kb,
            free_kb + 16384
        ))
    }
}

fn cmd_df(kernel: &Kernel, _args: &[String]) -> CmdOutput {
    let used_kb = (kernel.vfs.total_used_bytes() / 1024).max(12);
    let total_kb = 262_144usize;
    let avail_kb = total_kb.saturating_sub(used_kb);
    let pct = ((used_kb * 100) / total_kb).max(1);
    CmdOutput::ok(format!(
        "Filesystem      Size  Used Avail Use% Mounted on\n\
         kali-vfs        256M  {:3.1}M  {:3.0}M  {:2}% /\n\
         devtmpfs         64M     0   64M   0% /dev\n\
         tmpfs           128M   12K  128M   1% /tmp\n",
        used_kb as f64 / 1024.0,
        avail_kb as f64 / 1024.0,
        pct
    ))
}

fn cmd_du(kernel: &Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    let mut target = ".".to_string();
    for a in args {
        if !a.starts_with('-') {
            target = a.clone();
        }
    }
    let resolved = kernel.resolve_user_path(session_id, &target);
    let prefix = if resolved == "/" {
        "/".to_string()
    } else {
        format!("{}/", resolved)
    };
    let bytes: usize = kernel
        .vfs
        .nodes
        .iter()
        .filter(|(k, _)| *k == &resolved || k.starts_with(&prefix))
        .map(|(_, n)| n.data.len())
        .sum();
    CmdOutput::ok(format!("{}\t{}\n", format_human_size(bytes), target))
}

fn cmd_ps(kernel: &Kernel, args: &[String]) -> CmdOutput {
    let aux = args.iter().any(|a| a.contains('a') || a.contains('e') || a.contains('u'));
    let mut out = String::new();
    if aux {
        out.push_str("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n");
        for p in &kernel.processes {
            out.push_str(&format!(
                "{:<10} {:5} {:4.1} {:4.1} {:6} {:5} {:<8} {:<4} {:<7} 0:00 {}\n",
                p.user,
                p.pid,
                p.cpu_pct,
                (p.mem_kb as f32 / 10485.76).min(99.9),
                p.mem_kb * 3,
                p.mem_kb,
                p.tty,
                p.state,
                p.start_time,
                p.command
            ));
        }
    } else {
        out.push_str("  PID TTY          TIME CMD\n");
        for p in &kernel.processes {
            out.push_str(&format!("{:5} {:<8} 00:00:00 {}\n", p.pid, p.tty, p.command));
        }
    }
    CmdOutput::ok(out)
}

fn cmd_top(kernel: &Kernel) -> CmdOutput {
    let pages = kernel.wasm_pages();
    let mut out = format!(
        "top - 11:48:30 up {} min,  1 user,  load average: 0.14, 0.09, 0.05\n\
         Tasks: {:3} total,   1 running, {:3} sleeping,   0 stopped,   0 zombie\n\
         %Cpu(s):  2.4 us,  0.8 sy,  0.0 ni, 96.8 id,  0.0 wa\n\
         MiB Mem :   1024.0 total,   {:6.1} free,     {:4.1} used (Wasm {} pages)\n\n",
        kernel.uptime_sec() / 60,
        kernel.processes.len(),
        kernel.processes.len().saturating_sub(1),
        1000.0 - (pages as f64 * 0.0625),
        pages as f64 * 0.0625,
        pages
    );
    out.push_str(&cmd_ps(kernel, &["aux".to_string()]).stdout);
    CmdOutput::ok(out)
}

fn cmd_kill(kernel: &mut Kernel, args: &[String]) -> CmdOutput {
    let pid_arg = args.iter().rev().find(|a| !a.starts_with('-'));
    let Some(pid_str) = pid_arg else {
        return CmdOutput::err("Usage: kill [-9] PID\n".to_string(), 1);
    };
    let Ok(pid) = pid_str.parse::<u32>() else {
        return CmdOutput::err(format!("kill: ({}) - Invalid PID\n", pid_str), 1);
    };
    if pid <= 1 {
        return CmdOutput::err("kill: (1) - Operation not permitted (cannot kill init)\n".to_string(), 1);
    }
    if kernel.kill_process(pid) {
        CmdOutput::ok(String::new())
    } else {
        CmdOutput::err(format!("kill: ({}) - No such process\n", pid), 1)
    }
}

fn cmd_sysctl(args: &[String]) -> CmdOutput {
    let pairs = [
        ("kernel.ostype", "Linux"),
        ("kernel.osrelease", "6.12.8-kali-wasm"),
        ("kernel.hostname", "kali"),
        ("kernel.randomize_va_space", "2"),
        ("net.ipv4.ip_forward", "0"),
        ("vm.wasm_linear_sandbox", "1"),
    ];
    if args.is_empty() || args[0] == "-a" {
        let mut s = String::new();
        for (k, v) in pairs {
            s.push_str(&format!("{} = {}\n", k, v));
        }
        return CmdOutput::ok(s);
    }
    for (k, v) in pairs {
        if k == args[0] {
            return CmdOutput::ok(format!("{} = {}\n", k, v));
        }
    }
    CmdOutput::err(format!("sysctl: cannot stat /proc/sys/{}\n", args[0]), 1)
}

fn cmd_ip(args: &[String]) -> CmdOutput {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("addr");
    if sub.starts_with('r') {
        return CmdOutput::ok(
            "default via 10.13.37.1 dev eth0 proto dhcp src 10.13.37.2 metric 100\n\
             10.13.37.0/24 dev eth0 proto kernel scope link src 10.13.37.2 metric 100\n"
                .to_string(),
        );
    }
    if sub.starts_with('n') {
        return CmdOutput::ok(
            "10.13.37.1 dev eth0 lladdr 00:1a:2b:13:37:01 REACHABLE\n\
             10.13.37.10 dev eth0 lladdr 00:1a:2b:13:37:0a REACHABLE\n\
             10.13.37.20 dev eth0 lladdr 00:1a:2b:13:37:14 STALE\n\
             10.13.37.30 dev eth0 lladdr 00:1a:2b:13:37:1e STALE\n\
             10.13.37.99 dev eth0 lladdr 00:1a:2b:13:37:63 REACHABLE\n"
                .to_string(),
        );
    }
    CmdOutput::ok(
        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN group default qlen 1000\n\
         \x20   link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n\
         \x20   inet 127.0.0.1/8 scope host lo\n\
         2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP group default qlen 1000\n\
         \x20   link/ether 02:42:0a:0d:25:02 brd ff:ff:ff:ff:ff:ff\n\
         \x20   inet 10.13.37.2/24 brd 10.13.37.255 scope global dynamic eth0\n"
            .to_string(),
    )
}

fn cmd_apt(kernel: &mut Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("help");
    match sub {
        "update" => CmdOutput::ok(
            "Get:1 http://http.kali.org/kali kali-rolling InRelease [41.5 kB]\n\
             Get:2 http://http.kali.org/kali kali-rolling/main wasm32 Packages [19.8 MB]\n\
             Fetched 19.8 MB in 0.4s (49.5 MB/s)\n\
             Reading package lists... Done\n\
             Building dependency tree... Done\n\
             All packages are up to date.\n"
                .to_string(),
        ),
        "list" => {
            let mut out = String::from("Listing... Done\n");
            for (name, ver, _desc) in &kernel.installed_pkgs {
                out.push_str(&format!("{}/kali-rolling,now {} wasm32 [installed]\n", name, ver));
            }
            CmdOutput::ok(out)
        }
        "search" => {
            let q = args.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            let mut out = String::from("Sorting... Done\nFull Text Search... Done\n");
            for (name, ver, desc) in &kernel.installed_pkgs {
                if q.is_empty()
                    || name.to_ascii_lowercase().contains(&q)
                    || desc.to_ascii_lowercase().contains(&q)
                {
                    out.push_str(&format!("{}/kali-rolling {} wasm32\n  {}\n\n", name, ver, desc));
                }
            }
            CmdOutput::ok(out)
        }
        "install" => {
            let Some(pkg) = args.get(1) else {
                return CmdOutput::err("apt install: missing package name\n".to_string(), 1);
            };
            if !kernel.installed_pkgs.iter().any(|(n, _, _)| n == pkg) {
                kernel.installed_pkgs.push((
                    pkg.clone(),
                    "2026.4-1kali1".to_string(),
                    format!("KaliWasm user-installed package ({})", pkg),
                ));
                let bin_path = normalize_path("/", &format!("/usr/bin/{}", pkg), "/home/kali");
                let sess = kernel.get_session(session_id).clone();
                let _ = kernel.vfs.write_bytes(
                    &bin_path,
                    format!("#!/bin/sh\necho \"[{}] v2026.4-1kali1 active in KaliWasm\"\n", pkg).as_bytes(),
                    Some(0o755),
                    sess.uid,
                    sess.gid,
                    kernel.now_unix_sec,
                    false,
                );
                return CmdOutput {
                    stdout: format!(
                        "Reading package lists... Done\n\
                         The following NEW packages will be installed:\n  {}\n\
                         Unpacking {} (2026.4-1kali1) ...\n\
                         Setting up {} (2026.4-1kali1) ...\n",
                        pkg, pkg, pkg
                    ),
                    stderr: String::new(),
                    exit_code: 0,
                    actions: Vec::new(),
                    vfs_changed: Some(bin_path),
                };
            }
            CmdOutput::ok(format!(
                "Reading package lists... Done\n{} is already the newest version (2026.4-1kali1).\n",
                pkg
            ))
        }
        _ => CmdOutput::ok(
            "apt 2.9.8 (wasm32)\nUsage: apt [update | list --installed | search <query> | install <pkg>]\n"
                .to_string(),
        ),
    }
}

fn cmd_kalifetch(kernel: &Kernel, session_id: &str) -> CmdOutput {
    let sess = kernel.get_session(session_id);
    let pages = kernel.wasm_pages();
    let wasm_mib = (pages as f64 * 64.0) / 1024.0;
    let vfs_nodes = kernel.vfs.nodes.len();
    let up_min = kernel.uptime_sec() / 60;
    let up_sec = kernel.uptime_sec() % 60;

    let c = "\x1b[1;36m";
    let b = "\x1b[1;34m";
    let r = "\x1b[0m";

    let out = format!(
        "{b}..............                                  {c}{user}{r}@{c}kali{r}\n\
         {b}            ..,;:ccc,.                          {r}-----------------\n\
         {b}          ......''';lxO.                        {c}OS{r}: Kali GNU/Linux Rolling 2026.4 wasm32\n\
         {b}.....''''..........,:ld;                        {c}Host{r}: Browser Wasm Sandbox\n\
         {b}           .';;;:::;,,.x,                       {c}Kernel{r}: 6.12.8-kali-wasm\n\
         {b}      ..'''.            0Xxoc:,.  ...           {c}Uptime{r}: {up_min} mins, {up_sec} secs\n\
         {b}  ....                ,ONkc;,;cokOdc',.         {c}Packages{r}: {pkgs} (dpkg-wasm)\n\
         {b} .                   OMo           ':ddo.       {c}Shell{r}: zsh 5.9-wasm\n\
         {b}                    dMc               :OO;      {c}DE{r}: Xfce 4.18 (Kali Dark)\n\
         {b}                    0M.                 .:o.    {c}Terminal{r}: QTerminal Wasm\n\
         {b}                    ;Wd                         {c}CPU{r}: WebAssembly Virtual Core (simd128)\n\
         {b}                     ;XO,                       {c}Memory{r}: {wasm_mib:.1}MiB / 1024.0MiB ({pages} pages)\n\
         {b}                       ,d0Odlc;,..              {c}VFS{r}: {vfs_nodes} inodes mounted (rw)\n\
         {b}                           ..',;:cdOOd::,.      {c}Local IP{r}: 10.13.37.2/24 (eth0)\n\
         {b}                                    .:d;.':;.   \n\
         {b}                                       'd,  .'  \x1b[40m   \x1b[41m   \x1b[42m   \x1b[43m   \x1b[44m   \x1b[45m   \x1b[46m   \x1b[47m   {r}\n\n",
        b = b,
        c = c,
        r = r,
        user = sess.user,
        up_min = up_min,
        up_sec = up_sec,
        pkgs = kernel.installed_pkgs.len(),
        wasm_mib = wasm_mib,
        pages = pages,
        vfs_nodes = vfs_nodes,
    );
    CmdOutput::ok(out)
}

fn cmd_man(args: &[String]) -> CmdOutput {
    let Some(topic) = args.first() else {
        return CmdOutput::err("What manual page do you want?\nFor example, try 'man nmap' or 'help'.\n".to_string(), 1);
    };
    let page = match topic.as_str() {
        "nmap" => "NMAP(1) — Network exploration tool and security / port scanner\nSYNOPSIS: nmap [-sS] [-sV] [-sC] [-A] [-p ports] [--script=vuln] <target|CIDR>\nEXAMPLE:  nmap -sV --script=vuln 10.13.37.0/24\n",
        "sqlmap" => "SQLMAP(1) — Automatic SQL injection and database takeover tool\nSYNOPSIS: sqlmap -u <URL> [--dbs] [--dump]\nEXAMPLE:  sqlmap -u \"http://10.13.37.10/products?id=1\" --dump\n",
        "john" => "JOHN(8) — John the Ripper password cracker (pure Rust MD5/SHA256 engine)\nSYNOPSIS: john [--wordlist=/usr/share/wordlists/rockyou.txt] <hashfile>\n",
        "hashcat" => "HASHCAT(1) — Advanced password recovery utility\nSYNOPSIS: hashcat [-m 0|-m 1400] <hashfile|hash> [wordlist]\n",
        "hydra" => "HYDRA(1) — Fast network logon cracker\nSYNOPSIS: hydra -l <login> -P <wordlist> <ssh://IP | http-post-form://IP/admin>\n",
        "nc" | "netcat" => "NC(1) — Arbitrary TCP and UDP connections and listens\nSYNOPSIS: nc <host> <port> [payload]   (also accepts piped stdin)\nEXAMPLE:  echo KALI-VAULT-7F9A-2026 | nc 10.13.37.99 31337\n",
        "msfconsole" => "MSFCONSOLE(1) — Metasploit Framework Console\nSYNOPSIS: msfconsole -x \"use auxiliary/scanner/redis/redis_server; set RHOSTS 10.13.37.20; run\"\n",
        _ => return CmdOutput::ok(format!(
            "{}(1) — KaliWasm OS Manual\nBuilt-in kernel/userland command `{}`. Run `{} --help` or `help` for full command reference.\n",
            topic.to_ascii_uppercase(), topic, topic
        )),
    };
    CmdOutput::ok(page.to_string())
}

fn cmd_help() -> CmdOutput {
    CmdOutput::ok(
        "\x1b[1;36m=== KaliWasm OS Shell & Security Toolkit (Linux 6.12.8-kali-wasm) ===\x1b[0m\n\
         \x1b[1;34m[Coreutils & VFS]\x1b[0m  ls, cd, pwd, cat, head, tail, grep, find, sed, awk, cut, sort, uniq, wc, tr,\n\
                            mkdir, rm, cp, mv, touch, ln, chmod, chown, stat, file, tree, diff, tee, xargs\n\
         \x1b[1;34m[Binary & Crypto]\x1b[0m  strings, xxd, hexdump, readelf, checksec, base64, md5sum, sha256sum\n\
         \x1b[1;34m[System & Net]\x1b[0m     ps, top, kill, uname, uptime, free, df, dmesg, lscpu, lsmod, sysctl,\n\
                            ip, ifconfig, ss, netstat, sudo, su, apt, kalifetch, neofetch\n\
         \x1b[1;34m[Kali Offensive]\x1b[0m   nmap, arp-scan, ping, dig, whois, whatweb, nikto, gobuster, sqlmap, curl,\n\
                            nc, ssh, redis-cli, hydra, john, hashcat, searchsploit, msfconsole, tcpdump\n\
         \x1b[1;34m[WASI & Desktop]\x1b[0m   wasi-sysinfo, wasi-hash, wasi-xor, wasi-ctf, kalire, kalishark, zenmap,\n\
                            kaliproxy, kalicrypt, thunar, mousepad, taskmgr, kali-undercover\n\
         \nRead \x1b[1;32m~/Desktop/README-CYBER-RANGE.md\x1b[0m for the full 10.13.37.0/24 CTF walkthrough!\n"
            .to_string(),
    )
}

#[allow(dead_code)]
fn _kernel_ver_ref() -> &'static str {
    KERNEL_PROC_VERSION
}
