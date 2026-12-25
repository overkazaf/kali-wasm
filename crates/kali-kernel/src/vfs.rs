//! POSIX Virtual Filesystem (VFS) with dynamic `/proc`, `/dev` character devices,
//! pre-populated Kali Linux Rolling 2026.4 filesystem, and base64 snapshot persistence.

use crate::crypto::{base64_decode, base64_encode, md5_hex, sha256_hex};
use crate::types::{ProcessInfo, VfsEntry, VfsNodeKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const KERNEL_PROC_VERSION: &str =
    "Linux version 6.12.8-kali-wasm (builder@kali-wasm) (rustc wasm32-unknown-unknown) #1 SMP PREEMPT_DYNAMIC";

#[derive(Debug, Clone)]
pub struct VfsNode {
    pub inode: u64,
    pub kind: VfsNodeKind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u64,
    pub data: Vec<u8>,
    pub symlink_target: Option<String>,
}

pub struct ProcContext<'a> {
    pub uptime_sec: u64,
    pub wasm_pages: usize,
    pub processes: &'a [ProcessInfo],
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub now_sec: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotNode {
    path: String,
    inode: u64,
    kind: VfsNodeKind,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    symlink_target: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VfsSnapshot {
    version: u32,
    next_inode: u64,
    nodes: Vec<SnapshotNode>,
}

pub struct Vfs {
    pub nodes: BTreeMap<String, VfsNode>,
    pub next_inode: u64,
    pub rng_state: u64,
}

pub fn uid_to_name(uid: u32) -> &'static str {
    match uid {
        0 => "root",
        33 => "www-data",
        1000 => "kali",
        _ => "user",
    }
}

pub fn gid_to_name(gid: u32) -> &'static str {
    match gid {
        0 => "root",
        33 => "www-data",
        42 => "shadow",
        1000 => "kali",
        _ => "users",
    }
}

pub fn format_mode(kind: VfsNodeKind, mode: u32) -> String {
    let prefix = match kind {
        VfsNodeKind::Dir => 'd',
        VfsNodeKind::Symlink => 'l',
        VfsNodeKind::Device => 'c',
        VfsNodeKind::File | VfsNodeKind::Proc => '-',
    };
    let mut s = String::with_capacity(10);
    s.push(prefix);
    let flags = [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ];
    for (mask, ch) in flags {
        s.push(if (mode & mask) != 0 { ch } else { '-' });
    }
    s
}

pub fn is_binary_payload(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    if data.starts_with(b"\x7fELF") || data.starts_with(b"\0asm") {
        return true;
    }
    let sample = &data[..data.len().min(4096)];
    if sample.contains(&0) {
        return true;
    }
    std::str::from_utf8(sample).is_err()
}

pub fn normalize_path(cwd: &str, input: &str, home: &str) -> String {
    let expanded = if input == "~" {
        home.to_string()
    } else if let Some(rest) = input.strip_prefix("~/") {
        format!("{}/{}", home.trim_end_matches('/'), rest)
    } else if input.starts_with('/') {
        input.to_string()
    } else if cwd == "/" {
        format!("/{}", input)
    } else {
        format!("{}/{}", cwd.trim_end_matches('/'), input)
    };

    let mut stack: Vec<&str> = Vec::new();
    for part in expanded.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            seg => stack.push(seg),
        }
    }
    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}

pub fn parent_and_name(path: &str) -> Option<(String, String)> {
    if path == "/" {
        return None;
    }
    let trimmed = path.trim_end_matches('/');
    if let Some(idx) = trimmed.rfind('/') {
        let parent = if idx == 0 {
            "/".to_string()
        } else {
            trimmed[..idx].to_string()
        };
        let name = trimmed[idx + 1..].to_string();
        Some((parent, name))
    } else {
        None
    }
}

impl Vfs {
    pub fn new(now_sec: u64) -> Self {
        let mut vfs = Self {
            nodes: BTreeMap::new(),
            next_inode: 1,
            rng_state: now_sec ^ 0x9e37_79b9_7f4a_7c15,
        };
        vfs.populate_defaults(now_sec);
        vfs
    }

    fn alloc_inode(&mut self) -> u64 {
        let ino = self.next_inode;
        self.next_inode += 1;
        ino
    }

    fn next_rand_u64(&mut self) -> u64 {
        let mut x = self.rng_state;
        if x == 0 {
            x = 0xdead_beef_cafe_1337;
        }
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn insert_dir(&mut self, path: &str, mode: u32, uid: u32, gid: u32, mtime: u64) {
        let ino = self.alloc_inode();
        self.nodes.insert(
            path.to_string(),
            VfsNode {
                inode: ino,
                kind: VfsNodeKind::Dir,
                mode,
                uid,
                gid,
                mtime,
                data: Vec::new(),
                symlink_target: None,
            },
        );
    }

    fn insert_file(&mut self, path: &str, content: &[u8], mode: u32, uid: u32, gid: u32, mtime: u64) {
        let ino = self.alloc_inode();
        self.nodes.insert(
            path.to_string(),
            VfsNode {
                inode: ino,
                kind: VfsNodeKind::File,
                mode,
                uid,
                gid,
                mtime,
                data: content.to_vec(),
                symlink_target: None,
            },
        );
    }

    fn insert_device(&mut self, path: &str, mode: u32, mtime: u64) {
        let ino = self.alloc_inode();
        self.nodes.insert(
            path.to_string(),
            VfsNode {
                inode: ino,
                kind: VfsNodeKind::Device,
                mode,
                uid: 0,
                gid: 0,
                mtime,
                data: Vec::new(),
                symlink_target: None,
            },
        );
    }

    fn populate_defaults(&mut self, now_sec: u64) {
        self.nodes.clear();
        self.next_inode = 1;

        let root_dirs = [
            ("/", 0o755, 0, 0),
            ("/bin", 0o755, 0, 0),
            ("/sbin", 0o755, 0, 0),
            ("/usr", 0o755, 0, 0),
            ("/usr/bin", 0o755, 0, 0),
            ("/usr/sbin", 0o755, 0, 0),
            ("/usr/local", 0o755, 0, 0),
            ("/usr/local/bin", 0o755, 0, 0),
            ("/usr/share", 0o755, 0, 0),
            ("/usr/share/wordlists", 0o755, 0, 0),
            ("/etc", 0o755, 0, 0),
            ("/etc/apt", 0o755, 0, 0),
            ("/home", 0o755, 0, 0),
            ("/home/kali", 0o755, 1000, 1000),
            ("/home/kali/Desktop", 0o755, 1000, 1000),
            ("/home/kali/scripts", 0o755, 1000, 1000),
            ("/home/kali/loot", 0o755, 1000, 1000),
            ("/home/kali/Documents", 0o755, 1000, 1000),
            ("/root", 0o700, 0, 0),
            ("/opt", 0o755, 0, 0),
            ("/opt/samples", 0o755, 0, 0),
            ("/var", 0o755, 0, 0),
            ("/var/log", 0o755, 0, 0),
            ("/tmp", 0o777, 0, 0),
            ("/proc", 0o555, 0, 0),
            ("/proc/net", 0o555, 0, 0),
            ("/dev", 0o755, 0, 0),
        ];

        for (p, mode, uid, gid) in root_dirs {
            self.insert_dir(p, mode, uid, gid, now_sec);
        }

        // Character devices in /dev
        for dev in ["/dev/null", "/dev/zero", "/dev/urandom"] {
            self.insert_device(dev, 0o666, now_sec);
        }
        for tty in ["/dev/tty0", "/dev/pts0"] {
            self.insert_device(tty, 0o620, now_sec);
        }

        // Core /etc files
        let os_release = "\
PRETTY_NAME=\"Kali GNU/Linux Rolling 2026.4\"
NAME=\"Kali GNU/Linux\"
VERSION_ID=\"2026.4\"
VERSION=\"2026.4 (Kali-Wasm)\"
VERSION_CODENAME=kali-rolling
ID=kali
ID_LIKE=debian
HOME_URL=\"https://www.kali.org/\"
SUPPORT_URL=\"https://forums.kali.org/\"
BUG_REPORT_URL=\"https://bugs.kali.org/\"
ANSI_COLOR=\"1;31\"
";
        self.insert_file("/etc/os-release", os_release.as_bytes(), 0o644, 0, 0, now_sec);
        self.insert_file("/etc/hostname", b"kali\n", 0o644, 0, 0, now_sec);

        let hosts = "\
127.0.0.1       localhost
127.0.1.1       kali
10.13.37.2      kali kali.corp.local
10.13.37.1      gw.corp.local
10.13.37.10     web01.corp.local
10.13.37.20     db01.corp.local
10.13.37.30     dc01.corp.local
10.13.37.99     vault.ctf.local
";
        self.insert_file("/etc/hosts", hosts.as_bytes(), 0o644, 0, 0, now_sec);

        let resolv = "\
# Dynamic resolv.conf generated by KaliWasm NetworkManager
nameserver 10.13.37.1
search corp.local ctf.local
";
        self.insert_file("/etc/resolv.conf", resolv.as_bytes(), 0o644, 0, 0, now_sec);

        let passwd = "\
root:x:0:0:root:/root:/bin/zsh
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
sshd:x:108:65534::/run/sshd:/usr/sbin/nologin
postgres:x:114:120:PostgreSQL administrator:/var/lib/postgresql:/bin/bash
kali:x:1000:1000:Kali Operator,,,:/home/kali:/bin/zsh
";
        self.insert_file("/etc/passwd", passwd.as_bytes(), 0o644, 0, 0, now_sec);

        let group = "\
root:x:0:
adm:x:4:kali
sudo:x:27:kali
www-data:x:33:
shadow:x:42:
wireshark:x:132:kali
kali:x:1000:
";
        self.insert_file("/etc/group", group.as_bytes(), 0o644, 0, 0, now_sec);

        let sources = "\
deb http://http.kali.org/kali kali-rolling main contrib non-free non-free-firmware
# deb-src http://http.kali.org/kali kali-rolling main contrib non-free non-free-firmware
";
        self.insert_file("/etc/apt/sources.list", sources.as_bytes(), 0o644, 0, 0, now_sec);

        // Minimal shell/tool stubs in /bin and /usr/bin so file browsing looks authentic
        for bin in ["/bin/sh", "/bin/bash", "/bin/zsh"] {
            self.insert_file(
                bin,
                b"#!/bin/wasm-kernel-shell\n# KaliWasm integrated POSIX shell binary\n",
                0o755,
                0,
                0,
                now_sec,
            );
        }
        for tool in [
            "nmap",
            "sqlmap",
            "nikto",
            "gobuster",
            "hydra",
            "john",
            "hashcat",
            "msfconsole",
            "tcpdump",
            "searchsploit",
            "whatweb",
            "checksec",
            "readelf",
            "kalifetch",
        ] {
            let p = format!("/usr/bin/{}", tool);
            let stub = format!("#!/bin/sh\n# KaliWasm built-in security binary: {}\n", tool);
            self.insert_file(&p, stub.as_bytes(), 0o755, 0, 0, now_sec);
        }

        // Wordlist: ~165 realistic penetration testing password candidates
        let rockyou = build_rockyou_wordlist();
        self.insert_file(
            "/usr/share/wordlists/rockyou.txt",
            rockyou.as_bytes(),
            0o644,
            0,
            0,
            now_sec,
        );

        // /home/kali/.zshrc
        let zshrc = "\
# KaliWasm Zsh Configuration
export PATH=\"/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin\"
export EDITOR=mousepad
alias ll='ls -la'
alias la='ls -a'
";
        self.insert_file("/home/kali/.zshrc", zshrc.as_bytes(), 0o644, 1000, 1000, now_sec);

        // /home/kali/Desktop/README-CYBER-RANGE.md
        let readme = build_cyber_range_readme();
        self.insert_file(
            "/home/kali/Desktop/README-CYBER-RANGE.md",
            readme.as_bytes(),
            0o644,
            1000,
            1000,
            now_sec,
        );

        // /home/kali/scripts/recon.sh
        let recon_script = "\
#!/bin/sh
# KaliWasm Automated Cyber Range Recon Script (10.13.37.0/24)
echo \"[*] Starting Cyber Range reconnaissance on 10.13.37.0/24...\"
arp-scan 10.13.37.0/24
echo \"\"
echo \"[*] Probing web01.corp.local (10.13.37.10)...\"
whatweb http://10.13.37.10
curl -s http://10.13.37.10/robots.txt
echo \"\"
echo \"[*] Running service scan against high-value hosts...\"
nmap -sV 10.13.37.10
nmap -sV 10.13.37.99
echo \"[+] Recon complete. Open KaliShark or Zenmap to inspect captured packets!\"
";
        self.insert_file(
            "/home/kali/scripts/recon.sh",
            recon_script.as_bytes(),
            0o755,
            1000,
            1000,
            now_sec,
        );

        // /home/kali/loot/hashes.txt — computed dynamically with genuine MD5 & SHA-256!
        let hashes_txt = format!(
            "# Captured Credential Hashes (Corp Range 10.13.37.0/24)\n\
             # Crack with: john /home/kali/loot/hashes.txt  OR  hashcat /home/kali/loot/hashes.txt\n\
             admin:{}\n\
             svc_db:{}\n\
             operator:{}\n\
             backup:{}\n",
            md5_hex(b"dragon2026"),
            md5_hex(b"letmein1337"),
            sha256_hex(b"kalilinux"),
            md5_hex(b"shadow99"),
        );
        self.insert_file(
            "/home/kali/loot/hashes.txt",
            hashes_txt.as_bytes(),
            0o644,
            1000,
            1000,
            now_sec,
        );

        // /root/root_notes.txt
        let root_note = "\
[KaliWasm Local Root Vault]
Local privilege escalation verified (uid=0).
Target range objective: unlock KaliVault daemon on 10.13.37.99:31337.
Check /opt/samples/vault_auth.elf using `strings`, `readelf`, `checksec`, or `kalire`!
";
        self.insert_file("/root/root_notes.txt", root_note.as_bytes(), 0o600, 0, 0, now_sec);

        // /var/log/auth.log
        let auth_log = "\
Dec 25 11:40:02 kali systemd-logind[31]: New session 1 of user kali.
Dec 25 11:40:04 kali polkitd[49]: Registered Authentication Agent for unix-session:1
Dec 25 11:41:18 kali sudo:     kali : TTY=pts/0 ; PWD=/home/kali ; USER=root ; COMMAND=/usr/bin/nmap -sS 10.13.37.0/24
Dec 25 11:41:18 kali sudo: pam_unix(sudo:session): session opened for user root(uid=0) by kali(uid=1000)
Dec 25 11:41:21 kali sudo: pam_unix(sudo:session): session closed for user root
Dec 25 11:42:09 kali sshd[188]: Accepted publickey for kali from 10.13.37.1 port 51922 ssh2: ED25519 SHA256:kWasm99xQp2L
";
        self.insert_file("/var/log/auth.log", auth_log.as_bytes(), 0o640, 0, 0, now_sec);
    }

    pub fn reset(&mut self, now_sec: u64) {
        self.populate_defaults(now_sec);
    }

    /// Resolve symlinks up to 8 hops
    pub fn resolve_symlinks(&self, norm_path: &str) -> String {
        let mut cur = norm_path.to_string();
        for _ in 0..8 {
            if let Some(node) = self.nodes.get(&cur) {
                if node.kind == VfsNodeKind::Symlink {
                    if let Some(target) = &node.symlink_target {
                        let parent = parent_and_name(&cur)
                            .map(|(p, _)| p)
                            .unwrap_or_else(|| "/".to_string());
                        cur = normalize_path(&parent, target, "/home/kali");
                        continue;
                    }
                }
            }
            break;
        }
        cur
    }

    fn synthesize_proc_file(&self, path: &str, ctx: &ProcContext<'_>) -> Option<String> {
        match path {
            "/proc/version" => Some(format!("{}\n", KERNEL_PROC_VERSION)),
            "/proc/uptime" => Some(format!("{}.42 {}.18\n", ctx.uptime_sec, ctx.uptime_sec * 2)),
            "/proc/cpuinfo" => Some(
                "processor\t: 0\n\
                 vendor_id\t: KaliWasmVirtualCPU\n\
                 cpu family\t: 6\n\
                 model\t\t: 142\n\
                 model name\t: WebAssembly wasm32-unknown-unknown Virtual Core @ 3.20GHz\n\
                 cpu MHz\t\t: 3200.000\n\
                 cache size\t: 8192 KB\n\
                 flags\t\t: wasm32 simd128 bulk_memory sign_ext mutable_globals\n\
                 bogomips\t: 6400.00\n"
                    .to_string(),
            ),
            "/proc/meminfo" => {
                let wasm_kb = (ctx.wasm_pages * 64).max(4096);
                let total_kb = 1048576usize; // 1 GiB virtual address budget
                let used_kb = wasm_kb + self.total_used_bytes() / 1024;
                let free_kb = total_kb.saturating_sub(used_kb);
                Some(format!(
                    "MemTotal:       {:8} kB\n\
                     MemFree:        {:8} kB\n\
                     MemAvailable:   {:8} kB\n\
                     Buffers:            4096 kB\n\
                     Cached:            16384 kB\n\
                     WasmLinearMem:  {:8} kB\n\
                     WasmPages:      {:8}\n",
                    total_kb, free_kb, free_kb + 16384, wasm_kb, ctx.wasm_pages
                ))
            }
            "/proc/mounts" => Some(
                "kali-vfs / wasmfs rw,relatime 0 0\n\
                 proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n\
                 devtmpfs /dev devtmpfs rw,nosuid 0 0\n\
                 tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n"
                    .to_string(),
            ),
            "/proc/net/arp" => Some(
                "IP address       HW type     Flags       HW address            Mask     Device\n\
                 10.13.37.1       0x1         0x2         00:1a:2b:13:37:01     *        eth0\n\
                 10.13.37.10      0x1         0x2         00:1a:2b:13:37:0a     *        eth0\n\
                 10.13.37.20      0x1         0x2         00:1a:2b:13:37:14     *        eth0\n\
                 10.13.37.30      0x1         0x2         00:1a:2b:13:37:1e     *        eth0\n\
                 10.13.37.99      0x1         0x2         00:1a:2b:13:37:63     *        eth0\n"
                    .to_string(),
            ),
            "/proc/net/dev" => Some(format!(
                "Inter-|   Receive                                                |  Transmit\n\
                 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n\
                 lo:    2048      16    0    0    0     0          0         0     2048      16    0    0    0     0       0          0\n\
                 eth0: {:8} {:7}    0    0    0     0          0         0 {:8} {:7}    0    0    0     0       0          0\n",
                ctx.rx_bytes, ctx.rx_packets, ctx.tx_bytes, ctx.tx_packets
            )),
            "/proc/net/tcp" => Some(
                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                    0: 02250D0A:CA60 01250D0A:0016 01 00000000:00000000 00:00000000 00000000  1000        0 10421\n\
                    1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10112\n"
                    .to_string(),
            ),
            _ => {
                if let Some(rest) = path.strip_prefix("/proc/") {
                    let parts: Vec<&str> = rest.split('/').collect();
                    if parts.len() == 2 {
                        if let Ok(pid) = parts[0].parse::<u32>() {
                            if let Some(proc_info) = ctx.processes.iter().find(|p| p.pid == pid) {
                                match parts[1] {
                                    "status" => {
                                        let name = proc_info
                                            .command
                                            .split_whitespace()
                                            .next()
                                            .unwrap_or(&proc_info.command)
                                            .rsplit('/')
                                            .next()
                                            .unwrap_or(&proc_info.command);
                                        return Some(format!(
                                            "Name:\t{}\n\
                                             State:\t{} (running/sleeping)\n\
                                             Pid:\t{}\n\
                                             PPid:\t{}\n\
                                             Uid:\t{}\t{}\t{}\t{}\n\
                                             VmRSS:\t{:8} kB\n\
                                             Threads:\t1\n",
                                            name,
                                            proc_info.state,
                                            proc_info.pid,
                                            proc_info.ppid,
                                            proc_info.uid,
                                            proc_info.uid,
                                            proc_info.uid,
                                            proc_info.uid,
                                            proc_info.mem_kb
                                        ));
                                    }
                                    "cmdline" => {
                                        return Some(format!("{}\n", proc_info.command));
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
                None
            }
        }
    }

    pub fn stat(&self, path: &str, ctx: &ProcContext<'_>) -> Option<VfsEntry> {
        let norm = normalize_path("/", path, "/home/kali");

        // Dynamic /proc virtual files & PID directories
        if let Some(content) = self.synthesize_proc_file(&norm, ctx) {
            let (_, name) = parent_and_name(&norm).unwrap_or(("/proc".to_string(), "proc".to_string()));
            return Some(VfsEntry {
                name,
                path: norm,
                kind: VfsNodeKind::Proc,
                size: content.len(),
                mode: 0o444,
                mode_str: format_mode(VfsNodeKind::Proc, 0o444),
                uid: 0,
                gid: 0,
                owner: "root".to_string(),
                group: "root".to_string(),
                inode: 90000,
                mtime: ctx.now_sec,
                is_binary: false,
                symlink_target: None,
            });
        }

        if let Some(rest) = norm.strip_prefix("/proc/") {
            if !rest.contains('/') {
                if let Ok(pid) = rest.parse::<u32>() {
                    if let Some(p) = ctx.processes.iter().find(|p| p.pid == pid) {
                        return Some(VfsEntry {
                            name: rest.to_string(),
                            path: norm,
                            kind: VfsNodeKind::Dir,
                            size: 0,
                            mode: 0o555,
                            mode_str: format_mode(VfsNodeKind::Dir, 0o555),
                            uid: p.uid,
                            gid: p.uid,
                            owner: p.user.clone(),
                            group: p.user.clone(),
                            inode: 91000 + pid as u64,
                            mtime: ctx.now_sec,
                            is_binary: false,
                            symlink_target: None,
                        });
                    }
                }
            }
        }

        let node = self.nodes.get(&norm)?;
        let name = if norm == "/" {
            "/".to_string()
        } else {
            parent_and_name(&norm).map(|(_, n)| n).unwrap_or_else(|| norm.clone())
        };
        Some(self.node_to_entry(name, norm, node))
    }

    fn node_to_entry(&self, name: String, path: String, node: &VfsNode) -> VfsEntry {
        VfsEntry {
            name,
            path,
            kind: node.kind,
            size: node.data.len(),
            mode: node.mode,
            mode_str: format_mode(node.kind, node.mode),
            uid: node.uid,
            gid: node.gid,
            owner: uid_to_name(node.uid).to_string(),
            group: gid_to_name(node.gid).to_string(),
            inode: node.inode,
            mtime: node.mtime,
            is_binary: is_binary_payload(&node.data),
            symlink_target: node.symlink_target.clone(),
        }
    }

    pub fn list_dir(&self, path: &str, ctx: &ProcContext<'_>) -> Result<Vec<VfsEntry>, String> {
        let norm = self.resolve_symlinks(&normalize_path("/", path, "/home/kali"));

        if norm == "/proc" {
            let mut entries = Vec::new();
            for name in ["version", "cpuinfo", "meminfo", "uptime", "mounts"] {
                let full = format!("/proc/{}", name);
                if let Some(e) = self.stat(&full, ctx) {
                    entries.push(e);
                }
            }
            if let Some(net_entry) = self.stat("/proc/net", ctx) {
                entries.push(net_entry);
            }
            for p in ctx.processes {
                let full = format!("/proc/{}", p.pid);
                if let Some(e) = self.stat(&full, ctx) {
                    entries.push(e);
                }
            }
            return Ok(entries);
        }

        if norm == "/proc/net" {
            let mut entries = Vec::new();
            for name in ["tcp", "arp", "dev"] {
                let full = format!("/proc/net/{}", name);
                if let Some(e) = self.stat(&full, ctx) {
                    entries.push(e);
                }
            }
            return Ok(entries);
        }

        if let Some(rest) = norm.strip_prefix("/proc/") {
            if !rest.contains('/') {
                if let Ok(pid) = rest.parse::<u32>() {
                    if ctx.processes.iter().any(|p| p.pid == pid) {
                        let mut entries = Vec::new();
                        for name in ["status", "cmdline"] {
                            let full = format!("/proc/{}/{}", pid, name);
                            if let Some(e) = self.stat(&full, ctx) {
                                entries.push(e);
                            }
                        }
                        return Ok(entries);
                    }
                }
            }
        }

        let dir_node = self
            .nodes
            .get(&norm)
            .ok_or_else(|| format!("{}: No such file or directory", path))?;
        if dir_node.kind != VfsNodeKind::Dir {
            return Err(format!("{}: Not a directory", path));
        }

        let prefix = if norm == "/" {
            "/".to_string()
        } else {
            format!("{}/", norm)
        };

        let mut entries = Vec::new();
        for (k, node) in &self.nodes {
            if k == &norm {
                continue;
            }
            if let Some(rest) = k.strip_prefix(&prefix) {
                if !rest.is_empty() && !rest.contains('/') {
                    entries.push(self.node_to_entry(rest.to_string(), k.clone(), node));
                }
            }
        }
        // Sort directories first or alphabetical? POSIX/coreutils alphabetical, Thunar sorts in UI if needed; let's sort alphabetically by name.
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    pub fn read_bytes(&mut self, path: &str, ctx: &ProcContext<'_>) -> Result<Vec<u8>, String> {
        let norm = self.resolve_symlinks(&normalize_path("/", path, "/home/kali"));

        if let Some(proc_text) = self.synthesize_proc_file(&norm, ctx) {
            return Ok(proc_text.into_bytes());
        }

        match norm.as_str() {
            "/dev/null" => return Ok(Vec::new()),
            "/dev/zero" => return Ok(vec![0u8; 64]),
            "/dev/urandom" => {
                let mut buf = Vec::with_capacity(64);
                for _ in 0..8 {
                    buf.extend_from_slice(&self.next_rand_u64().to_le_bytes());
                }
                return Ok(buf);
            }
            "/dev/tty0" | "/dev/pts0" => return Ok(Vec::new()),
            _ => {}
        }

        let node = self
            .nodes
            .get(&norm)
            .ok_or_else(|| format!("{}: No such file or directory", path))?;
        if node.kind == VfsNodeKind::Dir {
            return Err(format!("{}: Is a directory", path));
        }
        Ok(node.data.clone())
    }

    pub fn read_text(&mut self, path: &str, ctx: &ProcContext<'_>) -> Result<String, String> {
        let bytes = self.read_bytes(path, ctx)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    pub fn ensure_parent_dirs(&mut self, norm_file_path: &str, uid: u32, gid: u32, now_sec: u64) -> Result<(), String> {
        if let Some((parent, _)) = parent_and_name(norm_file_path) {
            self.mkdir_p(&parent, uid, gid, now_sec)?;
        }
        Ok(())
    }

    pub fn write_bytes(
        &mut self,
        path: &str,
        data: &[u8],
        mode: Option<u32>,
        uid: u32,
        gid: u32,
        now_sec: u64,
        append: bool,
    ) -> Result<String, String> {
        let norm = self.resolve_symlinks(&normalize_path("/", path, "/home/kali"));

        if norm.starts_with("/proc/") || norm == "/proc" {
            return Err(format!("{}: Permission denied (read-only procfs)", path));
        }
        if matches!(
            norm.as_str(),
            "/dev/null" | "/dev/zero" | "/dev/urandom" | "/dev/tty0" | "/dev/pts0"
        ) {
            return Ok(norm);
        }

        let (parent, _) =
            parent_and_name(&norm).ok_or_else(|| format!("{}: Is a directory", path))?;
        let parent_node = self
            .nodes
            .get(&parent)
            .ok_or_else(|| format!("{}: No such file or directory", path))?;
        if parent_node.kind != VfsNodeKind::Dir {
            return Err(format!("{}: Not a directory", parent));
        }

        if let Some(existing) = self.nodes.get_mut(&norm) {
            if existing.kind == VfsNodeKind::Dir {
                return Err(format!("{}: Is a directory", path));
            }
            if append {
                existing.data.extend_from_slice(data);
            } else {
                existing.data = data.to_vec();
            }
            if let Some(m) = mode {
                existing.mode = m;
            }
            existing.mtime = now_sec;
            return Ok(norm);
        }

        let ino = self.alloc_inode();
        self.nodes.insert(
            norm.clone(),
            VfsNode {
                inode: ino,
                kind: VfsNodeKind::File,
                mode: mode.unwrap_or(0o644),
                uid,
                gid,
                mtime: now_sec,
                data: data.to_vec(),
                symlink_target: None,
            },
        );
        Ok(norm)
    }

    pub fn mkdir(&mut self, path: &str, uid: u32, gid: u32, now_sec: u64) -> Result<String, String> {
        let norm = normalize_path("/", path, "/home/kali");
        if self.nodes.contains_key(&norm) {
            return Err(format!("{}: File exists", path));
        }
        let (parent, _) =
            parent_and_name(&norm).ok_or_else(|| format!("{}: File exists", path))?;
        let parent_node = self
            .nodes
            .get(&parent)
            .ok_or_else(|| format!("{}: No such file or directory", parent))?;
        if parent_node.kind != VfsNodeKind::Dir {
            return Err(format!("{}: Not a directory", parent));
        }
        self.insert_dir(&norm, 0o755, uid, gid, now_sec);
        Ok(norm)
    }

    pub fn mkdir_p(&mut self, path: &str, uid: u32, gid: u32, now_sec: u64) -> Result<String, String> {
        let norm = normalize_path("/", path, "/home/kali");
        if norm == "/" {
            return Ok(norm);
        }
        let mut cur = String::new();
        for seg in norm.trim_start_matches('/').split('/') {
            cur.push('/');
            cur.push_str(seg);
            if let Some(existing) = self.nodes.get(&cur) {
                if existing.kind != VfsNodeKind::Dir {
                    return Err(format!("{}: Not a directory", cur));
                }
            } else {
                self.insert_dir(&cur, 0o755, uid, gid, now_sec);
            }
        }
        Ok(norm)
    }

    pub fn symlink(&mut self, target: &str, link_path: &str, uid: u32, gid: u32, now_sec: u64) -> Result<String, String> {
        let norm = normalize_path("/", link_path, "/home/kali");
        if self.nodes.contains_key(&norm) {
            return Err(format!("{}: File exists", link_path));
        }
        let (parent, _) =
            parent_and_name(&norm).ok_or_else(|| format!("{}: Invalid link path", link_path))?;
        if !self.nodes.contains_key(&parent) {
            return Err(format!("{}: No such file or directory", parent));
        }
        let ino = self.alloc_inode();
        self.nodes.insert(
            norm.clone(),
            VfsNode {
                inode: ino,
                kind: VfsNodeKind::Symlink,
                mode: 0o777,
                uid,
                gid,
                mtime: now_sec,
                data: target.as_bytes().to_vec(),
                symlink_target: Some(target.to_string()),
            },
        );
        Ok(norm)
    }

    pub fn remove(&mut self, path: &str, recursive: bool) -> Result<String, String> {
        let norm = normalize_path("/", path, "/home/kali");
        if matches!(norm.as_str(), "/" | "/proc" | "/dev" | "/bin" | "/etc") {
            return Err(format!("{}: Cannot remove protected system mount", path));
        }
        let node = self
            .nodes
            .get(&norm)
            .ok_or_else(|| format!("{}: No such file or directory", path))?;

        if node.kind == VfsNodeKind::Dir {
            let prefix = format!("{}/", norm);
            let children: Vec<String> = self
                .nodes
                .keys()
                .filter(|k| k.starts_with(&prefix))
                .cloned()
                .collect();
            if !children.is_empty() && !recursive {
                return Err(format!("{}: Directory not empty", path));
            }
            for child in children {
                self.nodes.remove(&child);
            }
        }
        self.nodes.remove(&norm);
        Ok(norm)
    }

    pub fn rename(&mut self, old_path: &str, new_path: &str, now_sec: u64) -> Result<String, String> {
        let old_norm = normalize_path("/", old_path, "/home/kali");
        let mut new_norm = normalize_path("/", new_path, "/home/kali");

        if matches!(old_norm.as_str(), "/" | "/proc" | "/dev") {
            return Err(format!("{}: Cannot move system root/mount", old_path));
        }
        if !self.nodes.contains_key(&old_norm) {
            return Err(format!("{}: No such file or directory", old_path));
        }

        // If destination is an existing directory, move inside it
        if let Some(dst_node) = self.nodes.get(&new_norm) {
            if dst_node.kind == VfsNodeKind::Dir {
                if let Some((_, base)) = parent_and_name(&old_norm) {
                    new_norm = if new_norm == "/" {
                        format!("/{}", base)
                    } else {
                        format!("{}/{}", new_norm, base)
                    };
                }
            }
        }

        let (dst_parent, _) =
            parent_and_name(&new_norm).ok_or_else(|| "Invalid destination".to_string())?;
        if !self.nodes.contains_key(&dst_parent) {
            return Err(format!("{}: No such file or directory", dst_parent));
        }

        let prefix = format!("{}/", old_norm);
        let to_move: Vec<String> = self
            .nodes
            .keys()
            .filter(|k| *k == &old_norm || k.starts_with(&prefix))
            .cloned()
            .collect();

        let mut moved = Vec::with_capacity(to_move.len());
        for k in to_move {
            if let Some(mut node) = self.nodes.remove(&k) {
                node.mtime = now_sec;
                let updated_key = if k == old_norm {
                    new_norm.clone()
                } else {
                    format!("{}/{}", new_norm, &k[prefix.len()..])
                };
                moved.push((updated_key, node));
            }
        }
        for (k, node) in moved {
            self.nodes.insert(k, node);
        }
        Ok(new_norm)
    }

    pub fn copy(&mut self, src_path: &str, dst_path: &str, recursive: bool, now_sec: u64) -> Result<String, String> {
        let src_norm = self.resolve_symlinks(&normalize_path("/", src_path, "/home/kali"));
        let mut dst_norm = normalize_path("/", dst_path, "/home/kali");

        let src_node = self
            .nodes
            .get(&src_norm)
            .ok_or_else(|| format!("{}: No such file or directory", src_path))?
            .clone();

        if let Some(dst_existing) = self.nodes.get(&dst_norm) {
            if dst_existing.kind == VfsNodeKind::Dir {
                if let Some((_, base)) = parent_and_name(&src_norm) {
                    dst_norm = if dst_norm == "/" {
                        format!("/{}", base)
                    } else {
                        format!("{}/{}", dst_norm, base)
                    };
                }
            }
        }

        if src_node.kind == VfsNodeKind::Dir {
            if !recursive {
                return Err(format!("cp: -r not specified; omitting directory '{}'", src_path));
            }
            let prefix = format!("{}/", src_norm);
            let items: Vec<(String, VfsNode)> = self
                .nodes
                .iter()
                .filter(|(k, _)| *k == &src_norm || k.starts_with(&prefix))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for (k, mut v) in items {
                v.inode = self.alloc_inode();
                v.mtime = now_sec;
                let target_k = if k == src_norm {
                    dst_norm.clone()
                } else {
                    format!("{}/{}", dst_norm, &k[prefix.len()..])
                };
                self.nodes.insert(target_k, v);
            }
            return Ok(dst_norm);
        }

        let (dst_parent, _) =
            parent_and_name(&dst_norm).ok_or_else(|| "Invalid destination".to_string())?;
        if !self.nodes.contains_key(&dst_parent) {
            return Err(format!("{}: No such file or directory", dst_parent));
        }

        let ino = self.alloc_inode();
        let mut cloned = src_node;
        cloned.inode = ino;
        cloned.mtime = now_sec;
        self.nodes.insert(dst_norm.clone(), cloned);
        Ok(dst_norm)
    }

    pub fn chmod(&mut self, path: &str, mode: u32, now_sec: u64) -> Result<String, String> {
        let norm = self.resolve_symlinks(&normalize_path("/", path, "/home/kali"));
        let node = self
            .nodes
            .get_mut(&norm)
            .ok_or_else(|| format!("{}: No such file or directory", path))?;
        node.mode = mode & 0o7777;
        node.mtime = now_sec;
        Ok(norm)
    }

    pub fn chown(&mut self, path: &str, uid: u32, gid: u32, now_sec: u64) -> Result<String, String> {
        let norm = self.resolve_symlinks(&normalize_path("/", path, "/home/kali"));
        let node = self
            .nodes
            .get_mut(&norm)
            .ok_or_else(|| format!("{}: No such file or directory", path))?;
        node.uid = uid;
        node.gid = gid;
        node.mtime = now_sec;
        Ok(norm)
    }

    pub fn total_used_bytes(&self) -> usize {
        self.nodes.values().map(|n| n.data.len()).sum()
    }

    pub fn export_snapshot(&self) -> String {
        let mut snap_nodes = Vec::with_capacity(self.nodes.len());
        for (path, node) in &self.nodes {
            if path.starts_with("/proc/") || path == "/proc" || path.starts_with("/dev/") || path == "/dev" {
                continue;
            }
            let (text, data_b64) = if node.kind == VfsNodeKind::File {
                if !is_binary_payload(&node.data) {
                    (Some(String::from_utf8_lossy(&node.data).into_owned()), None)
                } else {
                    (None, Some(base64_encode(&node.data)))
                }
            } else {
                (None, None)
            };

            snap_nodes.push(SnapshotNode {
                path: path.clone(),
                inode: node.inode,
                kind: node.kind,
                mode: node.mode,
                uid: node.uid,
                gid: node.gid,
                mtime: node.mtime,
                text,
                data_b64,
                symlink_target: node.symlink_target.clone(),
            });
        }

        let snap = VfsSnapshot {
            version: 1,
            next_inode: self.next_inode,
            nodes: snap_nodes,
        };
        serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn import_snapshot(&mut self, json: &str, now_sec: u64) -> bool {
        let parsed: VfsSnapshot = match serde_json::from_str::<VfsSnapshot>(json) {
            Ok(s) if s.version == 1 && !s.nodes.is_empty() => s,
            _ => return false,
        };

        // Keep /proc and /dev virtual mounts intact
        self.nodes.retain(|k, _| {
            k == "/proc" || k.starts_with("/proc/") || k == "/dev" || k.starts_with("/dev/")
        });
        if !self.nodes.contains_key("/proc") {
            self.insert_dir("/proc", 0o555, 0, 0, now_sec);
            self.insert_dir("/proc/net", 0o555, 0, 0, now_sec);
        }
        if !self.nodes.contains_key("/dev") {
            self.insert_dir("/dev", 0o755, 0, 0, now_sec);
            for dev in ["/dev/null", "/dev/zero", "/dev/urandom"] {
                self.insert_device(dev, 0o666, now_sec);
            }
            for tty in ["/dev/tty0", "/dev/pts0"] {
                self.insert_device(tty, 0o620, now_sec);
            }
        }

        for sn in parsed.nodes {
            let data = if let Some(b64) = sn.data_b64 {
                base64_decode(&b64).unwrap_or_default()
            } else if let Some(txt) = sn.text {
                txt.into_bytes()
            } else if let Some(ref sym) = sn.symlink_target {
                sym.as_bytes().to_vec()
            } else {
                Vec::new()
            };

            self.nodes.insert(
                sn.path,
                VfsNode {
                    inode: sn.inode,
                    kind: sn.kind,
                    mode: sn.mode,
                    uid: sn.uid,
                    gid: sn.gid,
                    mtime: sn.mtime,
                    data,
                    symlink_target: sn.symlink_target,
                },
            );
        }

        self.next_inode = parsed.next_inode.max(
            self.nodes
                .values()
                .map(|n| n.inode)
                .max()
                .unwrap_or(1)
                + 1,
        );
        true
    }
}

fn build_rockyou_wordlist() -> String {
    let words = [
        "123456",
        "password",
        "12345678",
        "qwerty",
        "123456789",
        "12345",
        "1234",
        "111111",
        "1234567",
        "dragon",
        "123123",
        "baseball",
        "abc123",
        "football",
        "monkey",
        "letmein",
        "696969",
        "shadow",
        "master",
        "666666",
        "qwertyuiop",
        "123321",
        "mustang",
        "1234567890",
        "michael",
        "654321",
        "pussycat",
        "superman",
        "1qaz2wsx",
        "7777777",
        "welcome",
        "welcome1",
        "admin",
        "administrator",
        "changeme",
        "secret",
        "test123",
        "guest",
        "default",
        "backup",
        "root",
        "root123",
        "root1234",
        "toor",
        "kali",
        "kalilinux",
        "kali2026",
        "offsec",
        "pentest",
        "redteam",
        "blueteam",
        "infosec",
        "operator1",
        "corp123",
        "corp2026",
        "webadmin",
        "dbadmin",
        "postgres123",
        "redis123",
        "vagrant",
        "ubuntu",
        "debian",
        "openwrt",
        "p@ssw0rd",
        "P@ssw0rd!",
        "Passw0rd",
        "Password1",
        "Password123",
        "Admin@123",
        "admin123",
        "Welcome2026",
        "Summer2026",
        "Winter2026",
        "Spring2026",
        "Autumn2026",
        "Company123",
        "letmein123",
        "letmein1337",
        "elite1337",
        "h4ck3r",
        "cyberpunk",
        "cyber2077",
        "matrix99",
        "shadow99",
        "phantom1",
        "zerocool",
        "acidburn",
        "crashoverride",
        "gibson",
        "hal9000",
        "skynet",
        "wintermute",
        "neuromancer",
        "ghostshell",
        "blackhat",
        "whitehat",
        "greyhat",
        " wireshark",
        "metasploit",
        "burpsuite",
        "nmap1234",
        "dragon123",
        "dragon99",
        "dragon2025",
        "dragon2026",
        "phoenix88",
        "falcon01",
        "viper2026",
        "cobra123",
        "titan9000",
        "apollo11",
        "voyager1",
        "starlight",
        "sunshine",
        "princess",
        "charlie",
        "trustno1",
        "whatever",
        "freedom",
        "iloveyou",
        "starwars",
        "batman",
        "joker123",
        "ironman",
        "avengers",
        "pokemon",
        "pikachu",
        "minecraft",
        "fortnite",
        "valorant",
        "overwatch",
        "darksouls",
        "eldenring",
        "bloodborne",
        "sekiro99",
        "zelda123",
        "mario123",
        "sonic123",
        "pacman80",
        "arcade99",
        "quantum1",
        "wasm2026",
        "rustlang",
        "webassembly",
        "microkernel",
        "sandbox1",
        "vault123",
        "vault2026",
        "keymaster",
        "gatekeeper",
        "cerberus",
        "hydra999",
        "kraken01",
        "leviathan",
        "chimera7",
        "pegasus1",
        "valkyrie",
        "ragnarok",
        "mjolnir1",
        "odin2026",
        "loki1337",
        "zenith99",
        "horizon1",
        "omega999",
    ];
    let mut out = String::with_capacity(words.len() * 12);
    for w in words {
        out.push_str(w.trim());
        out.push('\n');
    }
    out
}

fn build_cyber_range_readme() -> String {
    "\
# KaliWasm OS — Architecture & Cyber Range CTF Guide

Welcome to **KaliWasm OS (2026.4 Rolling)** — a browser-native Linux & penetration testing environment powered by a **Rust WebAssembly Microkernel** (`kali_kernel.wasm`), a **Rust Binary Reverse-Engineering & Crypto Engine** (`kali_sec_wasm.wasm`), and **WASI Userland Binaries** (`/usr/local/bin/*.wasm`).

---

## 1. System Architecture

- **Microkernel (`kali_kernel.wasm`)**: Implements an in-memory POSIX Virtual Filesystem (VFS) with IndexedDB persistence, dynamic `/proc` & `/dev` nodes, multi-session POSIX shell (pipes, redirects, globs, scripts, `sudo`), pure-Rust MD5/SHA-256/HMAC crypto, and a virtualized `10.13.37.0/24` Cyber Range with live Layer-2/3/4/7 packet capture.
- **WASI Userland (`/usr/local/bin/*.wasm`)**: Genuine `wasm32-wasip1` binaries executed with isolated WASI syscalls (`wasi-sysinfo`, `wasi-hash`, `wasi-xor`, `wasi-ctf`). Run them directly in QTerminal!
- **ELF64 Reverse-Engineering Samples (`/opt/samples/`)**:
  - `/opt/samples/vault_auth.elf` — Hardened PIE binary (`Full RELRO`, `Canary`, `NX`) verifying the KaliVault master token.
  - `/opt/samples/crackme_xor.elf` — Single-byte XOR (`0x5A`) serial crackme challenge.
  - `/opt/samples/vuln_stack.elf` — Classic unhardened stack buffer overflow binary (`No Canary`, `NX disabled`, `No PIE`) with `win_shell()`.

---

## 2. Full Cyber Range CTF Kill-Chain (`10.13.37.0/24`)

Your attacker workstation is `10.13.37.2/24` (`eth0`). Capture the Master Vault Flag from `10.13.37.99`!

### Step 1: Network Discovery & Enumeration
```bash
arp-scan 10.13.37.0/24
nmap -sV --script=vuln 10.13.37.0/24
```
> Tip: Launch **KaliShark** (`kalishark`) or `tcpdump -i eth0 -n` to watch live packets as you scan!

### Step 2: Web Recon & SQL Injection on `web01.corp.local` (`10.13.37.10`)
```bash
whatweb http://10.13.37.10
curl -i http://10.13.37.10/robots.txt
gobuster dir -u http://10.13.37.10
sqlmap -u \"http://10.13.37.10/products?id=1\" --dump
```
Or exploit manually via `curl` or **KaliProxy** (`kaliproxy`):
```bash
curl \"http://10.13.37.10/products?id=1' UNION SELECT 1,2,3--\"
curl \"http://10.13.37.10/download?file=../../etc/passwd\"
```

### Step 3: Crack Dumped Password Hashes
Save or crack the MD5/SHA-256 hashes against `/usr/share/wordlists/rockyou.txt`:
```bash
john /home/kali/loot/hashes.txt
hashcat -m 0 /home/kali/loot/hashes.txt /usr/share/wordlists/rockyou.txt
```
Use the cracked `admin` password (`dragon2026`) to unlock `/admin`:
```bash
curl -X POST -d \"user=admin&pass=dragon2026\" http://10.13.37.10/admin
```

### Step 4: Reverse Engineer `/opt/samples/vault_auth.elf`
Inspect security mitigations, ELF sections, strings, or disassemble in **KaliRE**:
```bash
checksec /opt/samples/vault_auth.elf
readelf -h -S /opt/samples/vault_auth.elf
strings /opt/samples/vault_auth.elf | grep VAULT
kalire /opt/samples/vault_auth.elf
```

### Step 5: Unlock the Hardware Vault Daemon (`10.13.37.99:31337`)
Submit the extracted master token to `vault.ctf.local`:
```bash
echo KALI-VAULT-7F9A-2026 | nc 10.13.37.99 31337
```
"
    .to_string()
}
