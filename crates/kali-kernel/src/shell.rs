//! Kernel state, process table, multi-session POSIX shell parser/executor,
//! pipes, redirections, environment expansion, globbing, script runner, and tab completion.

use crate::commands_core::{ try_exec_core, wildcard_match };
use crate::commands_sec::try_exec_sec;
use crate::types::{
    DesktopActionEvent, KernelStats, ProcessInfo, PromptInfo, ShellExecResult, VfsEntry,
    VfsNodeKind,
};
use crate::vfs::{normalize_path, parent_and_name, ProcContext, Vfs};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub actions: Vec<DesktopActionEvent>,
    pub vfs_changed: Option<String>,
}

impl CmdOutput {
    pub fn ok(stdout: String) -> Self {
        Self {
            stdout,
            stderr: String::new(),
            exit_code: 0,
            actions: Vec::new(),
            vfs_changed: None,
        }
    }

    pub fn err(stderr: String, exit_code: i32) -> Self {
        Self {
            stdout: String::new(),
            stderr,
            exit_code,
            actions: Vec::new(),
            vfs_changed: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ShellSession {
    pub cwd: String,
    pub prev_cwd: String,
    pub user: String,
    pub uid: u32,
    pub gid: u32,
    pub user_stack: Vec<(String, u32, u32)>,
    pub env: BTreeMap<String, String>,
    pub history: Vec<String>,
    pub last_exit_code: i32,
}

impl ShellSession {
    pub fn new_default() -> Self {
        let mut env = BTreeMap::new();
        env.insert("USER".to_string(), "kali".to_string());
        env.insert("LOGNAME".to_string(), "kali".to_string());
        env.insert("HOME".to_string(), "/home/kali".to_string());
        env.insert(
            "PATH".to_string(),
            "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin".to_string(),
        );
        env.insert("SHELL".to_string(), "/bin/zsh".to_string());
        env.insert("TERM".to_string(), "xterm-256color".to_string());
        env.insert("LANG".to_string(), "en_US.UTF-8".to_string());
        env.insert("HOSTNAME".to_string(), "kali".to_string());
        env.insert("PWD".to_string(), "/home/kali".to_string());

        Self {
            cwd: "/home/kali".to_string(),
            prev_cwd: "/home/kali".to_string(),
            user: "kali".to_string(),
            uid: 1000,
            gid: 1000,
            user_stack: Vec::new(),
            env,
            history: Vec::new(),
            last_exit_code: 0,
        }
    }

    pub fn home_dir(&self) -> String {
        if self.uid == 0 {
            "/root".to_string()
        } else {
            self.env
                .get("HOME")
                .cloned()
                .unwrap_or_else(|| "/home/kali".to_string())
        }
    }
}

pub struct Kernel {
    pub boot_unix_sec: u64,
    pub now_unix_sec: u64,
    pub vfs: Vfs,
    pub net: crate::net::CyberRange,
    pub processes: Vec<ProcessInfo>,
    pub next_pid: u32,
    pub dmesg_log: Vec<String>,
    pub sessions: BTreeMap<String, ShellSession>,
    pub fallback_session: ShellSession,
    pub installed_pkgs: Vec<(String, String, String)>,
}

impl Kernel {
    pub fn new(now_unix_sec: u64) -> Self {
        let boot = if now_unix_sec == 0 { 1_766_663_200 } else { now_unix_sec };
        let mut sessions = BTreeMap::new();
        sessions.insert("default".to_string(), ShellSession::new_default());

        Self {
            boot_unix_sec: boot,
            now_unix_sec: boot,
            vfs: Vfs::new(boot),
            net: crate::net::CyberRange::new(),
            processes: build_baseline_processes(),
            next_pid: 210,
            dmesg_log: build_dmesg_log(),
            sessions,
            fallback_session: ShellSession::new_default(),
            installed_pkgs: build_default_packages(),
        }
    }

    pub fn update_clock(&mut self, now_unix_sec: u64) {
        if now_unix_sec >= self.boot_unix_sec {
            self.now_unix_sec = now_unix_sec;
            let elapsed = (now_unix_sec - self.boot_unix_sec) as f64;
            self.net.advance_clock(elapsed);
        }
    }

    pub fn uptime_sec(&self) -> u64 {
        self.now_unix_sec.saturating_sub(self.boot_unix_sec).max(1)
    }

    pub fn wasm_pages(&self) -> usize {
        #[cfg(target_arch = "wasm32")]
        {
            core::arch::wasm32::memory_size(0)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            32
        }
    }

    pub fn proc_ctx(&self) -> ProcContext<'_> {
        ProcContext {
            uptime_sec: self.uptime_sec(),
            wasm_pages: self.wasm_pages(),
            processes: &self.processes,
            rx_packets: self.net.rx_packets,
            tx_packets: self.net.tx_packets,
            rx_bytes: self.net.rx_bytes,
            tx_bytes: self.net.tx_bytes,
            now_sec: self.now_unix_sec,
        }
    }

    pub fn get_session(&self, session_id: &str) -> &ShellSession {
        let key = if session_id.is_empty() { "default" } else { session_id };
        self.sessions.get(key).unwrap_or(&self.fallback_session)
    }

    pub fn get_session_mut(&mut self, session_id: &str) -> &mut ShellSession {
        let key = if session_id.is_empty() {
            "default".to_string()
        } else {
            session_id.to_string()
        };
        self.sessions
            .entry(key)
            .or_insert_with(ShellSession::new_default)
    }

    pub fn session_cwd(&self, session_id: &str) -> String {
        self.get_session(session_id).cwd.clone()
    }

    pub fn session_home(&self, session_id: &str) -> String {
        self.get_session(session_id).home_dir()
    }

    pub fn resolve_user_path(&self, session_id: &str, input: &str) -> String {
        let s = self.get_session(session_id);
        normalize_path(&s.cwd, input, &s.home_dir())
    }

    pub fn stat_entry(&self, norm_path: &str) -> Option<VfsEntry> {
        let ctx = self.proc_ctx();
        self.vfs.stat(norm_path, &ctx)
    }

    pub fn list_dir_entries(&self, norm_path: &str) -> Result<Vec<VfsEntry>, String> {
        let ctx = self.proc_ctx();
        self.vfs.list_dir(norm_path, &ctx)
    }

    pub fn read_file_bytes_internal(&mut self, norm_path: &str) -> Result<Vec<u8>, String> {
        let uptime_sec = self.uptime_sec();
        let wasm_pages = self.wasm_pages();
        let rx_packets = self.net.rx_packets;
        let tx_packets = self.net.tx_packets;
        let rx_bytes = self.net.rx_bytes;
        let tx_bytes = self.net.tx_bytes;
        let now_sec = self.now_unix_sec;
        let procs = self.processes.clone();
        let ctx = ProcContext {
            uptime_sec,
            wasm_pages,
            processes: &procs,
            rx_packets,
            tx_packets,
            rx_bytes,
            tx_bytes,
            now_sec,
        };
        self.vfs.read_bytes(norm_path, &ctx)
    }

    pub fn kill_process(&mut self, pid: u32) -> bool {
        if pid <= 1 {
            return false;
        }
        let before = self.processes.len();
        self.processes.retain(|p| p.pid != pid);
        self.processes.len() < before
    }

    pub fn get_prompt_info(&self, session_id: &str) -> PromptInfo {
        let s = self.get_session(session_id);
        PromptInfo {
            user: s.user.clone(),
            uid: s.uid,
            hostname: "kali".to_string(),
            cwd: s.cwd.clone(),
        }
    }

    pub fn get_stats(&self) -> KernelStats {
        let pages = self.wasm_pages();
        let s = self.get_session("default");
        KernelStats {
            kernel_version: "6.12.8-kali-wasm".to_string(),
            arch: "wasm32".to_string(),
            uptime_sec: self.uptime_sec(),
            wasm_memory_bytes: pages * 65536,
            wasm_pages: pages,
            vfs_total_nodes: self.vfs.nodes.len(),
            vfs_used_bytes: self.vfs.total_used_bytes(),
            process_count: self.processes.len(),
            packet_count: self.net.packets.len(),
            current_user: s.user.clone(),
            current_uid: s.uid,
            cwd: s.cwd.clone(),
        }
    }

    pub fn all_command_names(&self) -> Vec<String> {
        let builtins = [
            "ls", "ll", "la", "cd", "pwd", "cat", "head", "tail", "grep", "egrep", "find", "sed",
            "awk", "cut", "sort", "uniq", "wc", "tr", "tee", "xargs", "mkdir", "rm", "rmdir", "cp",
            "mv", "touch", "ln", "chmod", "chown", "stat", "file", "tree", "xxd", "hexdump",
            "strings", "base64", "md5sum", "sha256sum", "diff", "echo", "printf", "env",
            "printenv", "export", "which", "type", "whoami", "id", "hostname", "uname", "uptime",
            "date", "free", "df", "du", "ps", "top", "htop", "kill", "dmesg", "lscpu", "lsmod",
            "sysctl", "ip", "ifconfig", "netstat", "ss", "clear", "history", "man", "help", "apt",
            "apt-get", "kalifetch", "neofetch", "sudo", "su", "exit", "sh", "bash", "zsh", "wasi",
            "nmap", "arp-scan", "ping", "whois", "dig", "nslookup", "host", "whatweb", "nikto",
            "gobuster", "sqlmap", "curl", "wget", "nc", "netcat", "redis-cli", "ssh", "hydra",
            "john", "hashcat", "searchsploit", "msfconsole", "tcpdump", "readelf", "checksec",
            "kalire", "kalishark", "wireshark", "zenmap", "kaliproxy", "kalicrypt", "thunar",
            "mousepad", "taskmgr", "qterminal", "kali-undercover",
        ];

        let mut set: BTreeSet<String> = builtins.iter().map(|s| s.to_string()).collect();

        // Add WASI binaries and executables in /usr/local/bin and /usr/bin
        for path in self.vfs.nodes.keys() {
            if let Some(name) = path.strip_prefix("/usr/local/bin/") {
                if !name.contains('/') && !name.is_empty() {
                    set.insert(name.to_string());
                    if let Some(bare) = name.strip_suffix(".wasm") {
                        set.insert(bare.to_string());
                    }
                }
            } else if let Some(name) = path.strip_prefix("/usr/bin/") {
                if !name.contains('/') && !name.is_empty() {
                    set.insert(name.to_string());
                }
            }
        }
        set.into_iter().collect()
    }

    pub fn complete(&self, partial_line: &str, session_id: &str) -> Vec<String> {
        let trimmed_start = partial_line.trim_start();
        if trimmed_start.is_empty() {
            return Vec::new();
        }

        // Determine active command segment (after last unquoted |, ;, &)
        let seg_offset = partial_line
            .rfind(['|', ';', '&'])
            .map(|idx| idx + 1)
            .unwrap_or(0);
        let seg = &partial_line[seg_offset..];
        let seg_trimmed_start = seg.trim_start();

        let last_space = seg.rfind(' ');
        let (is_cmd_pos, token) = match last_space {
            None => (true, seg_trimmed_start),
            Some(sp_idx) => {
                let before = seg[..sp_idx].trim();
                let tok = &seg[sp_idx + 1..];
                // After `sudo` or `which` or `man` or `wasi`, still complete commands or paths!
                let cmd_context = before.is_empty() || before == "sudo";
                (cmd_context, tok)
            }
        };

        if is_cmd_pos && !token.contains('/') && !token.starts_with('.') && !token.starts_with('~') {
            return self
                .all_command_names()
                .into_iter()
                .filter(|c| c.starts_with(token))
                .collect();
        }

        // Path completion against VFS
        self.complete_vfs_path(session_id, token)
    }

    fn complete_vfs_path(&self, session_id: &str, token: &str) -> Vec<String> {
        let s = self.get_session(session_id);
        let home = s.home_dir();

        let (dir_prefix_display, dir_to_list, file_prefix) = if let Some(slash_idx) = token.rfind('/') {
            let disp = &token[..=slash_idx];
            let fpref = &token[slash_idx + 1..];
            let norm_dir = normalize_path(&s.cwd, disp, &home);
            (disp.to_string(), norm_dir, fpref.to_string())
        } else if token == "~" {
            return vec!["~/".to_string()];
        } else {
            (String::new(), s.cwd.clone(), token.to_string())
        };

        let Ok(entries) = self.list_dir_entries(&dir_to_list) else {
            return Vec::new();
        };

        let show_hidden = file_prefix.starts_with('.');
        let mut matches = Vec::new();
        for entry in entries {
            if !show_hidden && entry.name.starts_with('.') {
                continue;
            }
            if entry.name.starts_with(&file_prefix) {
                let suffix = if entry.kind == VfsNodeKind::Dir { "/" } else { "" };
                matches.push(format!("{}{}{}", dir_prefix_display, entry.name, suffix));
            }
        }
        matches
    }

    pub fn exec_shell(&mut self, command_line: &str, session_id: &str) -> (ShellExecResult, Option<String>) {
        let sid = if session_id.is_empty() { "default" } else { session_id };
        let _ = self.get_session_mut(sid);

        let trimmed = command_line.trim();
        if !trimmed.is_empty() {
            let sess = self.get_session_mut(sid);
            if sess.history.last().map(|s| s.as_str()) != Some(trimmed) {
                sess.history.push(trimmed.to_string());
            }
        }

        let start_pkt_seq = self.net.next_packet_id;

        // Transient process entry while executing
        let transient_pid = self.next_pid;
        self.next_pid += 1;
        if !trimmed.is_empty() {
            let s = self.get_session(sid).clone();
            self.processes.push(ProcessInfo {
                pid: transient_pid,
                ppid: 115,
                user: s.user,
                uid: s.uid,
                state: "R".to_string(),
                cpu_pct: 1.8,
                mem_kb: 3200,
                tty: "pts/0".to_string(),
                start_time: "11:48".to_string(),
                command: trimmed.to_string(),
            });
        }

        let out = self.eval_script_line(trimmed, sid, &[], 0);

        self.processes.retain(|p| p.pid != transient_pid);
        self.get_session_mut(sid).last_exit_code = out.exit_code;

        let packets_emitted = (self.net.next_packet_id - start_pkt_seq) as usize;
        let sess = self.get_session(sid);
        let result = ShellExecResult {
            stdout: out.stdout,
            stderr: out.stderr,
            exit_code: out.exit_code,
            cwd: sess.cwd.clone(),
            user: sess.user.clone(),
            uid: sess.uid,
            hostname: "kali".to_string(),
            packets_emitted,
            actions: if out.actions.is_empty() {
                None
            } else {
                Some(out.actions)
            },
        };
        (result, out.vfs_changed)
    }

    fn eval_script_line(
        &mut self,
        raw_line: &str,
        session_id: &str,
        pos_args: &[String],
        script_depth: usize,
    ) -> CmdOutput {
        let stripped = strip_unquoted_comment(raw_line);
        if stripped.trim().is_empty() {
            return CmdOutput::ok(String::new());
        }

        let chain = split_command_chain(&stripped);
        let mut combined_stdout = String::new();
        let mut combined_stderr = String::new();
        let mut last_code = 0i32;
        let mut all_actions: Vec<DesktopActionEvent> = Vec::new();
        let mut last_vfs_changed: Option<String> = None;

        for (op_before, pipeline_str) in chain {
            match op_before {
                ChainOp::Always => {}
                ChainOp::And if last_code != 0 => continue,
                ChainOp::Or if last_code == 0 => continue,
                ChainOp::And | ChainOp::Or => {}
            }

            let res = self.eval_pipeline(&pipeline_str, session_id, pos_args, script_depth);
            combined_stdout.push_str(&res.stdout);
            combined_stderr.push_str(&res.stderr);
            last_code = res.exit_code;
            self.get_session_mut(session_id).last_exit_code = last_code;
            all_actions.extend(res.actions);
            if res.vfs_changed.is_some() {
                last_vfs_changed = res.vfs_changed;
            }
        }

        CmdOutput {
            stdout: combined_stdout,
            stderr: combined_stderr,
            exit_code: last_code,
            actions: all_actions,
            vfs_changed: last_vfs_changed,
        }
    }

    fn eval_pipeline(
        &mut self,
        pipeline_str: &str,
        session_id: &str,
        pos_args: &[String],
        script_depth: usize,
    ) -> CmdOutput {
        let stages = split_unquoted_pipes(pipeline_str);
        if stages.is_empty() {
            return CmdOutput::ok(String::new());
        }

        let mut pipe_input = String::new();
        let mut accumulated_stderr = String::new();
        let mut last_code = 0i32;
        let mut all_actions = Vec::new();
        let mut vfs_changed = None;

        for (idx, stage_raw) in stages.iter().enumerate() {
            let is_last = idx + 1 == stages.len();
            let parsed = match self.parse_stage(stage_raw, session_id, pos_args) {
                Ok(p) => p,
                Err(msg) => return CmdOutput::err(format!("{}\n", msg), 2),
            };

            let stage_stdin = if let Some(ref in_file) = parsed.stdin_file {
                let resolved = self.resolve_user_path(session_id, in_file);
                match self.read_file_bytes_internal(&resolved) {
                    Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                    Err(e) => {
                        return CmdOutput::err(format!("zsh: {}\n", e), 1);
                    }
                }
            } else {
                pipe_input.clone()
            };

            let is_tty = is_last && parsed.stdout_redirect.is_none();
            let mut stage_out = self.exec_single_stage(
                session_id,
                &parsed.argv,
                &parsed.inline_env,
                &stage_stdin,
                is_tty,
                script_depth,
            );

            if parsed.merge_stderr_to_stdout {
                stage_out.stdout.push_str(&stage_out.stderr);
                stage_out.stderr.clear();
            }

            if let Some((ref err_target, append_err)) = parsed.stderr_redirect {
                let resolved = self.resolve_user_path(session_id, err_target);
                let sess = self.get_session(session_id).clone();
                if let Ok(p) = self.vfs.write_bytes(
                    &resolved,
                    stage_out.stderr.as_bytes(),
                    None,
                    sess.uid,
                    sess.gid,
                    self.now_unix_sec,
                    append_err,
                ) {
                    if !p.starts_with("/dev/") {
                        vfs_changed = Some(p);
                    }
                }
                stage_out.stderr.clear();
            }

            if let Some((ref out_target, append_out)) = parsed.stdout_redirect {
                let resolved = self.resolve_user_path(session_id, out_target);
                let sess = self.get_session(session_id).clone();
                match self.vfs.write_bytes(
                    &resolved,
                    stage_out.stdout.as_bytes(),
                    None,
                    sess.uid,
                    sess.gid,
                    self.now_unix_sec,
                    append_out,
                ) {
                    Ok(p) => {
                        if !p.starts_with("/dev/") {
                            vfs_changed = Some(p);
                        }
                        stage_out.stdout.clear();
                    }
                    Err(e) => {
                        stage_out.stderr.push_str(&format!("zsh: {}\n", e));
                        stage_out.exit_code = 1;
                    }
                }
            }

            if stage_out.vfs_changed.is_some() {
                vfs_changed = stage_out.vfs_changed;
            }
            accumulated_stderr.push_str(&stage_out.stderr);
            all_actions.extend(stage_out.actions);
            last_code = stage_out.exit_code;
            pipe_input = stage_out.stdout;
        }

        CmdOutput {
            stdout: pipe_input,
            stderr: accumulated_stderr,
            exit_code: last_code,
            actions: all_actions,
            vfs_changed,
        }
    }

    fn exec_single_stage(
        &mut self,
        session_id: &str,
        argv: &[String],
        inline_env: &[(String, String)],
        stdin: &str,
        is_tty: bool,
        script_depth: usize,
    ) -> CmdOutput {
        if argv.is_empty() {
            let sess = self.get_session_mut(session_id);
            for (k, v) in inline_env {
                sess.env.insert(k.clone(), v.clone());
            }
            return CmdOutput::ok(String::new());
        }

        // Apply temporary inline env vars if any
        let mut prev_env: Vec<(String, Option<String>)> = Vec::new();
        {
            let sess = self.get_session_mut(session_id);
            for (k, v) in inline_env {
                prev_env.push((k.clone(), sess.env.insert(k.clone(), v.clone())));
            }
        }

        let res = self.dispatch_command(session_id, &argv[0], &argv[1..], stdin, is_tty, script_depth);

        if !prev_env.is_empty() && argv[0] != "export" {
            let sess = self.get_session_mut(session_id);
            for (k, old) in prev_env {
                match old {
                    Some(v) => {
                        sess.env.insert(k, v);
                    }
                    None => {
                        sess.env.remove(&k);
                    }
                }
            }
        }

        res
    }

    fn dispatch_command(
        &mut self,
        session_id: &str,
        cmd: &str,
        args: &[String],
        stdin: &str,
        is_tty: bool,
        script_depth: usize,
    ) -> CmdOutput {
        // 1. Privilege & session commands
        match cmd {
            "sudo" => return self.cmd_sudo(session_id, args, stdin, is_tty, script_depth),
            "su" => return self.cmd_su(session_id, args),
            "exit" | "logout" => return self.cmd_exit(session_id),
            "xargs" => return self.cmd_xargs(session_id, args, stdin, is_tty, script_depth),
            "sh" | "bash" | "zsh" | "source" | "." => {
                return self.cmd_run_shell_script(session_id, args, script_depth);
            }
            "wasi" => {
                let Some(wasm_arg) = args.first() else {
                    return CmdOutput::err("Usage: wasi <path/to/module.wasm> [args...]\n".to_string(), 1);
                };
                return self.emit_wasi_execution(session_id, wasm_arg, &args[1..], stdin);
            }
            _ => {}
        }

        // 2. Direct `.wasm` path execution (e.g. `./foo.wasm` or `/usr/local/bin/wasi-sysinfo.wasm`)
        if cmd.ends_with(".wasm") {
            return self.emit_wasi_execution(session_id, cmd, args, stdin);
        }

        // 3. Direct path execution (`./recon.sh`, `/home/kali/scripts/recon.sh`, `/opt/samples/vault_auth.elf`)
        if cmd.contains('/') {
            let resolved = self.resolve_user_path(session_id, cmd);
            let Some(st) = self.stat_entry(&resolved) else {
                return CmdOutput::err(format!("zsh: no such file or directory: {}\n", cmd), 127);
            };
            if st.kind == VfsNodeKind::Dir {
                // Auto-cd convenience like zsh AUTO_CD!
                return try_exec_core(self, session_id, "cd", &[cmd.to_string()], stdin, is_tty)
                    .unwrap_or_else(|| CmdOutput::ok(String::new()));
            }
            if let Ok(bytes) = self.read_file_bytes_internal(&resolved) {
                if bytes.starts_with(b"\0asm") {
                    return self.emit_wasi_execution(session_id, &resolved, args, stdin);
                }
                if bytes.starts_with(b"\x7fELF") {
                    return emulate_sample_elf(&resolved, args);
                }
                if (st.mode & 0o111) == 0 {
                    return CmdOutput::err(format!("zsh: permission denied: {}\n", cmd), 126);
                }
                let mut script_args = vec![resolved];
                script_args.extend_from_slice(args);
                return self.cmd_run_shell_script(session_id, &script_args, script_depth);
            }
        }

        // 4. Check `/usr/local/bin/<cmd>.wasm` or `/usr/local/bin/<cmd>` BEFORE or AFTER builtins:
        // Checking WASI binaries in `/usr/local/bin/` first allows userland WASI tools like `wasi-sysinfo`!
        let local_wasm = format!("/usr/local/bin/{}.wasm", cmd);
        let local_exact = format!("/usr/local/bin/{}", cmd);
        if self.vfs.nodes.contains_key(&local_wasm) {
            return self.emit_wasi_execution(session_id, &local_wasm, args, stdin);
        }
        if let Some(node) = self.vfs.nodes.get(&local_exact) {
            if node.data.starts_with(b"\0asm") {
                return self.emit_wasi_execution(session_id, &local_exact, args, stdin);
            }
        }

        // 5. Coreutils & System commands
        if let Some(out) = try_exec_core(self, session_id, cmd, args, stdin, is_tty) {
            return out;
        }

        // 6. Kali Security & Cyber Range CLI suite
        if let Some(out) = try_exec_sec(self, session_id, cmd, args, stdin) {
            return out;
        }

        // 7. Dynamic user-installed scripts in `/usr/bin/<cmd>` (e.g. via `apt install <pkg>`)
        let usr_bin = format!("/usr/bin/{}", cmd);
        if let Some(node) = self.vfs.nodes.get(&usr_bin) {
            if node.data.starts_with(b"#!") && !node.data.windows(23).any(|w| w == b"built-in security binary") {
                let mut script_args = vec![usr_bin];
                script_args.extend_from_slice(args);
                return self.cmd_run_shell_script(session_id, &script_args, script_depth);
            }
        }

        CmdOutput::err(format!("zsh: command not found: {}\n", cmd), 127)
    }

    fn emit_wasi_execution(
        &self,
        session_id: &str,
        raw_path: &str,
        args: &[String],
        stdin: &str,
    ) -> CmdOutput {
        let resolved = if raw_path.starts_with('/') {
            normalize_path("/", raw_path, "/home/kali")
        } else if raw_path.contains('/') {
            self.resolve_user_path(session_id, raw_path)
        } else {
            let candidate = format!("/usr/local/bin/{}", raw_path);
            if self.vfs.nodes.contains_key(&candidate) {
                candidate
            } else {
                format!("/usr/local/bin/{}.wasm", raw_path)
            }
        };

        if !self.vfs.nodes.contains_key(&resolved) {
            return CmdOutput::err(
                format!("wasi: module '{}' not found in VFS\n", resolved),
                127,
            );
        }

        let sess = self.get_session(session_id);
        let mut out = CmdOutput::ok(String::new());
        out.actions.push(DesktopActionEvent::RunWasi {
            wasm_path: resolved,
            args: args.to_vec(),
            cwd: sess.cwd.clone(),
            env: sess.env.clone(),
            stdin: stdin.to_string(),
        });
        out
    }

    fn cmd_sudo(
        &mut self,
        session_id: &str,
        args: &[String],
        stdin: &str,
        is_tty: bool,
        script_depth: usize,
    ) -> CmdOutput {
        if args.is_empty() {
            return CmdOutput::err("usage: sudo <command> [args...] | sudo su\n".to_string(), 1);
        }
        if args[0] == "-l" {
            return CmdOutput::ok(
                "Matching Defaults entries for kali on kali:\n    env_reset, mail_badpass\n\n\
                 User kali may run the following commands on kali:\n    (ALL : ALL) NOPASSWD: ALL\n"
                    .to_string(),
            );
        }
        if args[0] == "su" || args[0] == "-i" || args[0] == "-s" {
            let target_args = if args[0] == "su" {
                &args[1..]
            } else {
                &[][..]
            };
            return self.cmd_su(session_id, target_args);
        }

        // Save current identity, elevate to root for command, then restore if identity wasn't explicitly changed
        let saved = {
            let s = self.get_session_mut(session_id);
            let prev = (s.user.clone(), s.uid, s.gid, s.user_stack.len());
            s.user = "root".to_string();
            s.uid = 0;
            s.gid = 0;
            s.env.insert("USER".to_string(), "root".to_string());
            prev
        };

        let out = self.dispatch_command(session_id, &args[0], &args[1..], stdin, is_tty, script_depth);

        {
            let s = self.get_session_mut(session_id);
            if s.user_stack.len() == saved.3 {
                s.user = saved.0.clone();
                s.uid = saved.1;
                s.gid = saved.2;
                s.env.insert("USER".to_string(), saved.0);
            }
        }
        out
    }

    fn cmd_su(&mut self, session_id: &str, args: &[String]) -> CmdOutput {
        let mut login_shell = false;
        let mut target_user = "root";
        for a in args {
            if a == "-" || a == "-l" {
                login_shell = true;
            } else if !a.starts_with('-') {
                target_user = a.as_str();
            }
        }

        let (new_user, new_uid, new_gid, new_home) = match target_user {
            "root" => ("root", 0u32, 0u32, "/root"),
            "kali" => ("kali", 1000u32, 1000u32, "/home/kali"),
            other => {
                return CmdOutput::err(format!("su: user {} does not exist\n", other), 1);
            }
        };

        let sess = self.get_session_mut(session_id);
        if sess.user != new_user {
            sess.user_stack.push((sess.user.clone(), sess.uid, sess.gid));
        }
        sess.user = new_user.to_string();
        sess.uid = new_uid;
        sess.gid = new_gid;
        sess.env.insert("USER".to_string(), new_user.to_string());
        sess.env.insert("HOME".to_string(), new_home.to_string());
        if login_shell {
            sess.prev_cwd = sess.cwd.clone();
            sess.cwd = new_home.to_string();
            sess.env.insert("PWD".to_string(), new_home.to_string());
        }
        CmdOutput::ok(String::new())
    }

    fn cmd_exit(&mut self, session_id: &str) -> CmdOutput {
        let sess = self.get_session_mut(session_id);
        if let Some((prev_user, prev_uid, prev_gid)) = sess.user_stack.pop() {
            let prev_home = if prev_uid == 0 { "/root" } else { "/home/kali" };
            sess.user = prev_user.clone();
            sess.uid = prev_uid;
            sess.gid = prev_gid;
            sess.env.insert("USER".to_string(), prev_user);
            sess.env.insert("HOME".to_string(), prev_home.to_string());
            if sess.cwd == "/root" && prev_uid != 0 {
                sess.cwd = "/home/kali".to_string();
                sess.env.insert("PWD".to_string(), "/home/kali".to_string());
            }
            return CmdOutput::ok("exit\n".to_string());
        }
        CmdOutput::ok("logout\n".to_string())
    }

    fn cmd_xargs(
        &mut self,
        session_id: &str,
        args: &[String],
        stdin: &str,
        is_tty: bool,
        script_depth: usize,
    ) -> CmdOutput {
        let mut full_argv: Vec<String> = if args.is_empty() {
            vec!["echo".to_string()]
        } else {
            args.to_vec()
        };
        for item in stdin.split_whitespace() {
            full_argv.push(item.to_string());
        }
        self.dispatch_command(
            session_id,
            &full_argv[0],
            &full_argv[1..],
            "",
            is_tty,
            script_depth,
        )
    }

    fn cmd_run_shell_script(
        &mut self,
        session_id: &str,
        args: &[String],
        script_depth: usize,
    ) -> CmdOutput {
        if script_depth >= 8 {
            return CmdOutput::err("sh: maximum script recursion depth (8) exceeded\n".to_string(), 1);
        }
        if args.is_empty() {
            return CmdOutput::err("Usage: sh <script.sh> [args...]\n".to_string(), 1);
        }
        if args[0] == "-c" {
            let Some(inline) = args.get(1) else {
                return CmdOutput::err("sh: -c: option requires an argument\n".to_string(), 2);
            };
            return self.eval_script_line(inline, session_id, &args[2..], script_depth + 1);
        }

        let resolved = self.resolve_user_path(session_id, &args[0]);
        let bytes = match self.read_file_bytes_internal(&resolved) {
            Ok(b) => b,
            Err(e) => return CmdOutput::err(format!("sh: {}\n", e), 127),
        };
        let content = String::from_utf8_lossy(&bytes).into_owned();

        let mut stdout = String::new();
        let mut stderr = String::new();
        let mut code = 0i32;
        let mut actions = Vec::new();
        let mut vfs_changed = None;

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let res = self.eval_script_line(trimmed, session_id, args, script_depth + 1);
            stdout.push_str(&res.stdout);
            stderr.push_str(&res.stderr);
            code = res.exit_code;
            actions.extend(res.actions);
            if res.vfs_changed.is_some() {
                vfs_changed = res.vfs_changed;
            }
        }

        CmdOutput {
            stdout,
            stderr,
            exit_code: code,
            actions,
            vfs_changed,
        }
    }

    fn parse_stage(
        &self,
        raw: &str,
        session_id: &str,
        pos_args: &[String],
    ) -> Result<ParsedStage, String> {
        let tokens = tokenize_stage(raw)?;
        let sess = self.get_session(session_id);
        let home = sess.home_dir();

        let mut inline_env = Vec::new();
        let mut argv = Vec::new();
        let mut stdin_file = None;
        let mut stdout_redirect = None;
        let mut stderr_redirect = None;
        let mut merge_stderr_to_stdout = false;

        let mut i = 0;
        while i < tokens.len() {
            let tok = &tokens[i];
            if !tok.quoted {
                match tok.raw.as_str() {
                    "2>&1" => {
                        merge_stderr_to_stdout = true;
                        i += 1;
                        continue;
                    }
                    "<" => {
                        let next = tokens
                            .get(i + 1)
                            .ok_or_else(|| "zsh: parse error near `<'".to_string())?;
                        stdin_file = Some(self.expand_vars(&next.raw, session_id, pos_args));
                        i += 2;
                        continue;
                    }
                    ">" | ">>" => {
                        let append = tok.raw == ">>";
                        let next = tokens
                            .get(i + 1)
                            .ok_or_else(|| "zsh: parse error near `>'".to_string())?;
                        stdout_redirect =
                            Some((self.expand_vars(&next.raw, session_id, pos_args), append));
                        i += 2;
                        continue;
                    }
                    "2>" | "2>>" => {
                        let append = tok.raw == "2>>";
                        let next = tokens
                            .get(i + 1)
                            .ok_or_else(|| "zsh: parse error near `2>'".to_string())?;
                        stderr_redirect =
                            Some((self.expand_vars(&next.raw, session_id, pos_args), append));
                        i += 2;
                        continue;
                    }
                    _ => {}
                }
            }

            let expanded = if tok.single_quoted {
                tok.raw.clone()
            } else {
                self.expand_vars(&tok.raw, session_id, pos_args)
            };

            // Leading KEY=VAL inline assignments
            if argv.is_empty() && !tok.quoted {
                if let Some((k, v)) = expanded.split_once('=') {
                    if !k.is_empty()
                        && k.chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_')
                        && !k.chars().next().unwrap().is_ascii_digit()
                    {
                        inline_env.push((k.to_string(), v.to_string()));
                        i += 1;
                        continue;
                    }
                }
            }

            if !tok.quoted {
                let tilde_exp = if expanded == "~" {
                    home.clone()
                } else if let Some(rest) = expanded.strip_prefix("~/") {
                    format!("{}/{}", home.trim_end_matches('/'), rest)
                } else {
                    expanded
                };

                if tilde_exp.contains('*') || tilde_exp.contains('?') {
                    let globbed = self.expand_glob(session_id, &tilde_exp);
                    if globbed.is_empty() {
                        argv.push(tilde_exp);
                    } else {
                        argv.extend(globbed);
                    }
                } else {
                    argv.push(tilde_exp);
                }
            } else {
                argv.push(expanded);
            }

            i += 1;
        }

        Ok(ParsedStage {
            inline_env,
            argv,
            stdin_file,
            stdout_redirect,
            stderr_redirect,
            merge_stderr_to_stdout,
        })
    }

    fn expand_vars(&self, input: &str, session_id: &str, pos_args: &[String]) -> String {
        let sess = self.get_session(session_id);
        let mut out = String::with_capacity(input.len());
        let chars: Vec<char> = input.chars().collect();
        let mut i = 0;

        while i < chars.len() {
            if chars[i] == '$' && i + 1 < chars.len() {
                let next = chars[i + 1];
                if next == '?' {
                    out.push_str(&sess.last_exit_code.to_string());
                    i += 2;
                    continue;
                }
                if next == '$' {
                    out.push_str("115");
                    i += 2;
                    continue;
                }
                if next == '@' || next == '*' {
                    if pos_args.len() > 1 {
                        out.push_str(&pos_args[1..].join(" "));
                    }
                    i += 2;
                    continue;
                }
                if next.is_ascii_digit() {
                    let idx = (next as u8 - b'0') as usize;
                    if let Some(val) = pos_args.get(idx) {
                        out.push_str(val);
                    }
                    i += 2;
                    continue;
                }
                if next == '{' {
                    if let Some(close_rel) = chars[i + 2..].iter().position(|&c| c == '}') {
                        let name: String = chars[i + 2..i + 2 + close_rel].iter().collect();
                        if let Some(val) = self.lookup_var(sess, &name) {
                            out.push_str(&val);
                        }
                        i += 3 + close_rel;
                        continue;
                    }
                }
                if next.is_ascii_alphabetic() || next == '_' {
                    let mut end = i + 1;
                    while end < chars.len()
                        && (chars[end].is_ascii_alphanumeric() || chars[end] == '_')
                    {
                        end += 1;
                    }
                    let name: String = chars[i + 1..end].iter().collect();
                    if let Some(val) = self.lookup_var(sess, &name) {
                        out.push_str(&val);
                    }
                    i = end;
                    continue;
                }
            }
            out.push(chars[i]);
            i += 1;
        }
        out
    }

    fn lookup_var(&self, sess: &ShellSession, key: &str) -> Option<String> {
        match key {
            "PWD" => Some(sess.cwd.clone()),
            "USER" => Some(sess.user.clone()),
            "UID" => Some(sess.uid.to_string()),
            "HOSTNAME" => Some("kali".to_string()),
            _ => sess.env.get(key).cloned(),
        }
    }

    fn expand_glob(&self, session_id: &str, pattern: &str) -> Vec<String> {
        // Don't glob CIDR/IP patterns like 10.13.37.* so `nmap 10.13.37.*` works naturally!
        if pattern.starts_with("10.13.37.") {
            return Vec::new();
        }

        let (disp_dir, list_dir_norm, file_pat) = if let Some(idx) = pattern.rfind('/') {
            let d = &pattern[..=idx];
            let p = &pattern[idx + 1..];
            (d.to_string(), self.resolve_user_path(session_id, d), p.to_string())
        } else {
            (String::new(), self.session_cwd(session_id), pattern.to_string())
        };

        let Ok(entries) = self.list_dir_entries(&list_dir_norm) else {
            return Vec::new();
        };

        let include_hidden = file_pat.starts_with('.');
        let mut out = Vec::new();
        for e in entries {
            if !include_hidden && e.name.starts_with('.') {
                continue;
            }
            if wildcard_match(&file_pat, &e.name) {
                out.push(format!("{}{}", disp_dir, e.name));
            }
        }
        out
    }
}

struct ParsedStage {
    inline_env: Vec<(String, String)>,
    argv: Vec<String>,
    stdin_file: Option<String>,
    stdout_redirect: Option<(String, bool)>,
    stderr_redirect: Option<(String, bool)>,
    merge_stderr_to_stdout: bool,
}

#[derive(Debug, Clone)]
struct StageToken {
    raw: String,
    quoted: bool,
    single_quoted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChainOp {
    Always,
    And,
    Or,
}

fn strip_unquoted_comment(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut in_single = false;
    let mut in_double = false;
    let mut out = String::with_capacity(line.len());
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' && !in_single && i + 1 < chars.len() {
            out.push(ch);
            out.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            out.push(ch);
        } else if ch == '"' && !in_single {
            in_double = !in_double;
            out.push(ch);
        } else if ch == '#' && !in_single && !in_double {
            let at_word_boundary = out.is_empty() || out.ends_with([' ', '\t', ';', '|', '&']);
            if at_word_boundary {
                break;
            }
            out.push(ch);
        } else {
            out.push(ch);
        }
        i += 1;
    }
    out
}

fn split_command_chain(line: &str) -> Vec<(ChainOp, String)> {
    let chars: Vec<char> = line.chars().collect();
    let mut in_single = false;
    let mut in_double = false;
    let mut result = Vec::new();
    let mut cur = String::new();
    let mut next_op = ChainOp::Always;
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' && !in_single && i + 1 < chars.len() {
            cur.push(ch);
            cur.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            cur.push(ch);
        } else if ch == '"' && !in_single {
            in_double = !in_double;
            cur.push(ch);
        } else if !in_single && !in_double {
            if ch == ';' {
                if !cur.trim().is_empty() {
                    result.push((next_op, cur.trim().to_string()));
                }
                cur.clear();
                next_op = ChainOp::Always;
                i += 1;
                continue;
            }
            if ch == '&' && i + 1 < chars.len() && chars[i + 1] == '&' {
                if !cur.trim().is_empty() {
                    result.push((next_op, cur.trim().to_string()));
                }
                cur.clear();
                next_op = ChainOp::And;
                i += 2;
                continue;
            }
            if ch == '|' && i + 1 < chars.len() && chars[i + 1] == '|' {
                if !cur.trim().is_empty() {
                    result.push((next_op, cur.trim().to_string()));
                }
                cur.clear();
                next_op = ChainOp::Or;
                i += 2;
                continue;
            }
            cur.push(ch);
        } else {
            cur.push(ch);
        }
        i += 1;
    }

    if !cur.trim().is_empty() {
        result.push((next_op, cur.trim().to_string()));
    }
    result
}

fn split_unquoted_pipes(segment: &str) -> Vec<String> {
    let chars: Vec<char> = segment.chars().collect();
    let mut in_single = false;
    let mut in_double = false;
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' && !in_single && i + 1 < chars.len() {
            cur.push(ch);
            cur.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            cur.push(ch);
        } else if ch == '"' && !in_single {
            in_double = !in_double;
            cur.push(ch);
        } else if ch == '|' && !in_single && !in_double {
            if !cur.trim().is_empty() {
                out.push(cur.trim().to_string());
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
        i += 1;
    }

    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn tokenize_stage(raw: &str) -> Result<Vec<StageToken>, String> {
    let chars: Vec<char> = raw.chars().collect();
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut has_token = false;
    let mut quoted = false;
    let mut single_quoted = true;
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;

    let flush = |tokens: &mut Vec<StageToken>,
                 cur: &mut String,
                 has_token: &mut bool,
                 quoted: &mut bool,
                 single_quoted: &mut bool| {
        if *has_token {
            tokens.push(StageToken {
                raw: std::mem::take(cur),
                quoted: *quoted,
                single_quoted: *quoted && *single_quoted,
            });
            *has_token = false;
            *quoted = false;
            *single_quoted = true;
        }
    };

    while i < chars.len() {
        let ch = chars[i];

        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            i += 1;
            continue;
        }

        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' && i + 1 < chars.len() && matches!(chars[i + 1], '"' | '\\' | '$') {
                cur.push(chars[i + 1]);
                i += 2;
                continue;
            } else {
                cur.push(ch);
            }
            i += 1;
            continue;
        }

        if ch.is_ascii_whitespace() {
            flush(&mut tokens, &mut cur, &mut has_token, &mut quoted, &mut single_quoted);
            i += 1;
            continue;
        }

        if ch == '\'' {
            in_single = true;
            has_token = true;
            quoted = true;
            i += 1;
            continue;
        }

        if ch == '"' {
            in_double = true;
            has_token = true;
            quoted = true;
            single_quoted = false;
            i += 1;
            continue;
        }

        if ch == '\\' && i + 1 < chars.len() {
            has_token = true;
            single_quoted = false;
            cur.push(chars[i + 1]);
            i += 2;
            continue;
        }

        // Redirection operators: 2>&1, 2>>, 2>, >>, >, <
        if !has_token && ch == '2' && i + 1 < chars.len() && chars[i + 1] == '>' {
            if i + 3 < chars.len() && chars[i + 2] == '&' && chars[i + 3] == '1' {
                tokens.push(StageToken {
                    raw: "2>&1".to_string(),
                    quoted: false,
                    single_quoted: false,
                });
                i += 4;
                continue;
            }
            if i + 2 < chars.len() && chars[i + 2] == '>' {
                tokens.push(StageToken {
                    raw: "2>>".to_string(),
                    quoted: false,
                    single_quoted: false,
                });
                i += 3;
                continue;
            }
            tokens.push(StageToken {
                raw: "2>".to_string(),
                quoted: false,
                single_quoted: false,
            });
            i += 2;
            continue;
        }

        if ch == '>' {
            flush(&mut tokens, &mut cur, &mut has_token, &mut quoted, &mut single_quoted);
            if i + 1 < chars.len() && chars[i + 1] == '>' {
                tokens.push(StageToken {
                    raw: ">>".to_string(),
                    quoted: false,
                    single_quoted: false,
                });
                i += 2;
            } else {
                tokens.push(StageToken {
                    raw: ">".to_string(),
                    quoted: false,
                    single_quoted: false,
                });
                i += 1;
            }
            continue;
        }

        if ch == '<' {
            flush(&mut tokens, &mut cur, &mut has_token, &mut quoted, &mut single_quoted);
            tokens.push(StageToken {
                raw: "<".to_string(),
                quoted: false,
                single_quoted: false,
            });
            i += 1;
            continue;
        }

        has_token = true;
        single_quoted = false;
        cur.push(ch);
        i += 1;
    }

    if in_single || in_double {
        return Err("zsh: unmatched quote in command line".to_string());
    }

    flush(&mut tokens, &mut cur, &mut has_token, &mut quoted, &mut single_quoted);
    Ok(tokens)
}

fn emulate_sample_elf(resolved_path: &str, args: &[String]) -> CmdOutput {
    let base = parent_and_name(resolved_path)
        .map(|(_, n)| n)
        .unwrap_or_default();

    match base.as_str() {
        "vault_auth.elf" => {
            let mut out = String::from("[vault_auth] Target endpoint: 10.13.37.99:31337\n");
            let Some(cand) = args.first() else {
                out.push_str("Usage: ./vault_auth.elf <ACCESS_TOKEN>\n");
                return CmdOutput {
                    stdout: out,
                    stderr: String::new(),
                    exit_code: 1,
                    actions: Vec::new(),
                    vfs_changed: None,
                };
            };
            if cand == "KALI-VAULT-7F9A-2026" {
                out.push_str("ACCESS GRANTED — Submit token via: nc 10.13.37.99 31337\n");
                CmdOutput::ok(out)
            } else {
                out.push_str("AUTH FAILED: Invalid vault token.\n");
                CmdOutput {
                    stdout: out,
                    stderr: String::new(),
                    exit_code: 2,
                    actions: Vec::new(),
                    vfs_changed: None,
                }
            }
        }
        "crackme_xor.elf" => {
            let mut out = String::from("=== KaliWasm CrackMe v1.0 (XOR-0x5A) ===\n");
            if args.first().map(|s| s.as_str()) == Some("FLAG{x0r_r3v3rs3_w4sm_2026}") {
                out.push_str("[+] Serial valid! You solved CrackMe #1.\n");
                CmdOutput::ok(out)
            } else {
                out.push_str("[-] Wrong serial. Hint: inspect check_serial() or ENC_FLAG in KaliRE.\n");
                CmdOutput {
                    stdout: out,
                    stderr: String::new(),
                    exit_code: 1,
                    actions: Vec::new(),
                    vfs_changed: None,
                }
            }
        }
        "vuln_stack.elf" => {
            let mut out = String::from("Legacy Stack Service (NX disabled, No Canary, No PIE)\n");
            if let Some(inp) = args.first() {
                if inp.len() >= 72 {
                    out.push_str(&format!("Echo: {}\n", &inp[..64]));
                    out.push_str("[!] Stack frame corrupted (saved RIP overwritten at offset +72)!\n");
                    out.push_str("[!] Ret2Win reached! Spawning privileged shell...\n");
                    return CmdOutput {
                        stdout: out,
                        stderr: "zsh: segmentation fault (core dumped)\n".to_string(),
                        exit_code: 139,
                        actions: Vec::new(),
                        vfs_changed: None,
                    };
                }
                out.push_str(&format!("Echo: {}\n", inp));
            }
            CmdOutput::ok(out)
        }
        _ => CmdOutput::err(
            format!(
                "zsh: cannot execute binary file '{}': Exec format error (ELF64 x86-64 on wasm32 — inspect with `kalire`, `readelf`, `checksec`, or `strings`)\n",
                resolved_path
            ),
            126,
        ),
    }
}

fn build_baseline_processes() -> Vec<ProcessInfo> {
    vec![
        ProcessInfo {
            pid: 1,
            ppid: 0,
            user: "root".to_string(),
            uid: 0,
            state: "S".to_string(),
            cpu_pct: 0.1,
            mem_kb: 4280,
            tty: "?".to_string(),
            start_time: "11:40".to_string(),
            command: "/sbin/init wasm-systemd".to_string(),
        },
        ProcessInfo {
            pid: 28,
            ppid: 1,
            user: "root".to_string(),
            uid: 0,
            state: "S".to_string(),
            cpu_pct: 0.0,
            mem_kb: 2140,
            tty: "?".to_string(),
            start_time: "11:40".to_string(),
            command: "/usr/sbin/udevd --wasm-vfs".to_string(),
        },
        ProcessInfo {
            pid: 42,
            ppid: 1,
            user: "kali".to_string(),
            uid: 1000,
            state: "S".to_string(),
            cpu_pct: 0.6,
            mem_kb: 18640,
            tty: "tty0".to_string(),
            start_time: "11:40".to_string(),
            command: "/usr/lib/xfce4/xfwm4".to_string(),
        },
        ProcessInfo {
            pid: 58,
            ppid: 1,
            user: "kali".to_string(),
            uid: 1000,
            state: "S".to_string(),
            cpu_pct: 0.4,
            mem_kb: 14920,
            tty: "tty0".to_string(),
            start_time: "11:40".to_string(),
            command: "/usr/bin/xfce4-panel".to_string(),
        },
        ProcessInfo {
            pid: 74,
            ppid: 1,
            user: "root".to_string(),
            uid: 0,
            state: "S".to_string(),
            cpu_pct: 0.2,
            mem_kb: 9420,
            tty: "?".to_string(),
            start_time: "11:40".to_string(),
            command: "/usr/sbin/NetworkManager --iface=eth0".to_string(),
        },
        ProcessInfo {
            pid: 102,
            ppid: 58,
            user: "kali".to_string(),
            uid: 1000,
            state: "S".to_string(),
            cpu_pct: 0.8,
            mem_kb: 22480,
            tty: "pts/0".to_string(),
            start_time: "11:41".to_string(),
            command: "/usr/bin/qterminal".to_string(),
        },
        ProcessInfo {
            pid: 115,
            ppid: 102,
            user: "kali".to_string(),
            uid: 1000,
            state: "S".to_string(),
            cpu_pct: 0.1,
            mem_kb: 6840,
            tty: "pts/0".to_string(),
            start_time: "11:41".to_string(),
            command: "/bin/zsh -i".to_string(),
        },
    ]
}

fn build_dmesg_log() -> Vec<String> {
    vec![
        "[    0.000000] Linux version 6.12.8-kali-wasm (builder@kali-wasm) (rustc wasm32-unknown-unknown) #1 SMP PREEMPT_DYNAMIC".to_string(),
        "[    0.001240] wasm-arch: Linear memory sandbox initialized (64KiB page granularity, SIMD128 enabled)".to_string(),
        "[    0.004810] vfs: Mounted root filesystem `kali-vfs` (rw, in-memory + IndexedDB snapshot sync)".to_string(),
        "[    0.008190] devtmpfs: initialized /dev/{null,zero,urandom,tty0,pts0}".to_string(),
        "[    0.012400] procfs: mounted dynamic /proc introspection hierarchy".to_string(),
        "[    0.019620] binfmt_wasi: registered WebAssembly WASI Preview1 binary handler (`\\0asm`)".to_string(),
        "[    0.023150] binfmt_elf64: registered ELF64 x86-64 static security analyzer (`\\x7fELF`)".to_string(),
        "[    0.031900] wasm_net_eth0: link UP — assigned 10.13.37.2/24 (MAC 02:42:0a:0d:25:02, gw 10.13.37.1)".to_string(),
        "[    0.038440] nf_packet_capture: live L2-L7 ring buffer active on eth0 (512 frame capacity)".to_string(),
        "[    0.045000] systemd[1]: Reached target Kali GNU/Linux Rolling 2026.4 Graphical Desktop (Xfce 4.18).".to_string(),
    ]
}

fn build_default_packages() -> Vec<(String, String, String)> {
    vec![
        ("kali-linux-headless".to_string(), "2026.4.1".to_string(), "Kali Linux offensive toolkit metapackage".to_string()),
        ("kali-desktop-xfce".to_string(), "2026.4.1".to_string(), "Kali Linux Xfce 4.18 dark desktop environment".to_string()),
        ("nmap".to_string(), "7.95+dfsg-2kali1".to_string(), "The Network Mapper & NSE vulnerability engine".to_string()),
        ("sqlmap".to_string(), "1.8.12-1kali1".to_string(), "Automatic SQL injection and database takeover tool".to_string()),
        ("metasploit-framework".to_string(), "6.4.38-0kali1".to_string(), "Framework for exploit development and execution".to_string()),
        ("john".to_string(), "1.9.0-Jumbo-1+kali4".to_string(), "Active password cracking security tool".to_string()),
        ("hashcat".to_string(), "6.2.6+ds1-1kali2".to_string(), "World's fastest CPU/Wasm password recovery utility".to_string()),
        ("hydra".to_string(), "9.5-1kali1".to_string(), "Very fast network logon cracker".to_string()),
        ("wireshark".to_string(), "4.4.2-1kali1".to_string(), "Network traffic analyzer (KaliShark Wasm)".to_string()),
        ("gobuster".to_string(), "3.6.0-1kali1".to_string(), "Directory/File, DNS and VHost busting tool".to_string()),
        ("nikto".to_string(), "1:2.5.0-1kali1".to_string(), "Web server security & CGI scanner".to_string()),
        ("binutils-x86-64-linux-gnu".to_string(), "2.43.1-5".to_string(), "GNU binary utilities (`readelf`, `strings`, `objdump`)".to_string()),
        ("checksec".to_string(), "2.7.1-1kali1".to_string(), "ELF binary mitigation verification script".to_string()),
        ("wasi-userland-core".to_string(), "1.0.0-wasm1".to_string(), "KaliWasm native wasm32-wasip1 userland suite".to_string()),
    ]
}
