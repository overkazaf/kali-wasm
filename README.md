# KaliWasm OS (`kali-wasm`)

> **Live Online OS (GitHub Pages): [https://overkazaf.github.io/kali-wasm/](https://overkazaf.github.io/kali-wasm/)**
>
> **Browser-Native Linux & Penetration Testing Operating System powered by Rust WebAssembly (`wasm32-unknown-unknown`) + WASI Preview 1 (`wasm32-wasip1`)**  
> Built with a custom Rust Wasm POSIX microkernel, persistent Linux Virtual Filesystem (`IndexedDB`), WASI userland syscall bridge, authentic **Kali Linux Xfce 4 Dark** desktop UI, live virtual Cyber Range (`10.13.37.0/24`), and an integrated Reverse Engineering & Offensive Security GUI/CLI suite.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                     KaliWasm Xfce 4.18 Dark Desktop Shell                       │
│   Whisker Menu (01-10) • 4 Virtual Workspaces • Window Manager • Undercover     │
├──────────────────────┬───────────────────────────┬──────────────────────────────┤
│   System Apps        │   Kali Security GUIs      │   Host Browser Bridge        │
│ • QTerminal (zsh)    │ • KaliRE (ELF64/Wasm RE)  │ • Drag & Drop Host Binaries  │
│ • Thunar VFS Files   │ • KaliShark (Wireshark)   │ • IndexedDB VFS Persistence  │
│ • Mousepad Editor    │ • Zenmap SVG Topology     │ • WASI Preview 1 Syscalls    │
│ • Task Manager       │ • KaliProxy + KaliCrypt   │ • CORS External HTTP Fetch   │
├──────────────────────┴───────────┬───────────────┴──────────────────────────────┤
│  kali_kernel.wasm (Rust Wasm32)  │  kali_sec_wasm.wasm + WASI Binaries (.wasm)  │
│ • POSIX VFS (/proc /dev /etc)    │ • ELF32/64 + Wasm Binary Parser & checksec   │
│ • Pipes, Redirects, Globs, Sudo  │ • Table-driven x86_64 Disassembler + Xrefs   │
│ • 45+ Linux Coreutils            │ • Pure-Rust MD5/SHA1/SHA256/SHA512/NTLM/RC4  │
│ • 10.13.37.0/24 Cyber Range LAN  │ • High-Speed Wasm Hash Cracker & XOR Bruter  │
│ • Live eth0 Packet Ring Buffer   │ • Standalone wasm32-wasip1 Userland Apps     │
└──────────────────────────────────┴──────────────────────────────────────────────┘
```

---

## Core Capabilities

### 1. Rust WebAssembly Linux Microkernel (`crates/kali-kernel`)
- **POSIX Virtual Filesystem**: In-memory inode tree with permissions (`chmod`/`chown`), `kali` (`uid=1000`) & `root` (`uid=0`), dynamic `/proc` (`version`, `cpuinfo`, `meminfo`, `uptime`, `mounts`, `net/tcp`, `net/arp`, `net/dev`), `/dev` (`null`, `zero`, `urandom`), and automatic **IndexedDB snapshot persistence**.
- **Shell & Coreutils**: Multi-session shell supporting pipes (`|`), redirections (`>`, `>>`, `<`), command chaining (`&&`, `||`, `;`), environment variables (`$VAR`, `export`), globbing (`*`), tab-completion, `.sh` script execution, and 45+ Linux coreutils (`ls`, `grep`, `find`, `sed`, `awk`, `xxd`, `strings`, `file`, `stat`, `md5sum`, `sha256sum`, `ps`, `top`, `kill`, `dmesg`, `sudo`, `apt`, `kalifetch`, etc.).
- **Built-in Virtual Cyber Range (`10.13.37.0/24`) & Live Packet Capture**:
  - Every network scan or exploit emits real structured Ethernet/IPv4/TCP/UDP/ARP/HTTP frames onto `eth0` (`10.13.37.2`), observable live in **`tcpdump`** and **`KaliShark` (Wireshark GUI)**.

| Host IP | Hostname | OS / Role | Exposed Services & Vulnerabilities |
| :--- | :--- | :--- | :--- |
| `10.13.37.1` | `gw.corp.local` | OpenWRT 23.05 Gateway | `22/ssh`, `53/dns`, `80/luci`, `161/snmp` |
| `10.13.37.10` | `web01.corp.local` | Debian 12 Web Portal | `80/nginx` (SQLi on `/products?id=1`, LFI on `/download?file=`, `/admin`, `/robots.txt`), `443/tls`, `8080/api` |
| `10.13.37.20` | `db01.corp.local` | Ubuntu 24.04 DB Node | `22/ssh` (password spray/brute), `5432/postgresql`, `6379/redis` (unauthenticated) |
| `10.13.37.30` | `dc01.corp.local` | Windows Server AD DC | `88/kerberos`, `135/msrpc`, `389/ldap`, `445/smb` (`MS17-010` check), `3389/rdp` |
| `10.13.37.99` | `vault.ctf.local` | KaliVault CTF Daemon | `22/ssh`, `31337/vault` (unlocks root flag using reverse-engineered token from `vault_auth.elf`) |

### 2. Binary Reverse Engineering, Crypto & WASI Engine (`crates/kali-sec-wasm` & `crates/wasi-bins`)
- **Real ELF64 & WebAssembly Parser (`KaliRE`)**:
  - Parses real GCC-compiled `x86_64` ELF64 binaries (`/opt/samples/vault_auth.elf`, `crackme_xor.elf`, `vuln_stack.elf`) and `.wasm` modules — or drag-and-drop **any ELF / Wasm binary from your host machine** straight onto the Kali desktop!
  - Genuine **`checksec`** inspection (`PT_GNU_STACK` NX check, `ET_DYN` PIE check, `__stack_chk_fail` stack canary detection, `PT_GNU_RELRO` + `DT_BIND_NOW` Full/Partial RELRO, `.symtab` strip check).
  - Table-driven **`x86_64` Disassembler** in Rust Wasm with RIP-relative `.rodata` string cross-reference annotations and symbol resolution.
  - Per-section **Shannon Entropy** analysis, Strings extractor, and synchronized 16-byte Hex + ASCII inspector.
- **Pure-Rust Wasm Cryptography & Hash Cracker (`KaliCrypt`)**:
  - Native Wasm `MD5`, `SHA-1`, `SHA-256`, `SHA-512`, `NTLM` (MD4/UTF-16LE), `HMAC-SHA256`, `RC4`, Multi-byte & Single-byte `XOR` brute-forcer with plaintext scoring, and `JWT` decoder/HMAC verifier.
- **WASI Preview 1 Userland (`wasm32-wasip1`)**:
  - Real standalone `.wasm` executables compiled to `wasm32-wasip1` (`wasi-sysinfo.wasm`, `wasi-hash.wasm`, `wasi-xor.wasm`, `wasi-ctf.wasm`) mounted in `/usr/local/bin/` and executed via a browser `wasi_snapshot_preview1` syscall layer connected directly to the kernel VFS.

### 3. Kali Linux Xfce 4 Dark Desktop UI
- **Kali Whisker Application Menu** organized by standard Kali categories (`01 - Information Gathering` through `10 - System & Utilities`) with instant fuzzy search.
- **Full Window Manager**: Multi-window z-stack, 8-way resize, left/right 50% edge-snapping, maximize, taskbar minimize, and **4 Virtual Workspaces**.
- **Kali Undercover Mode (`kali-undercover`)**: One-command or top-bar disguise toggle switching the desktop to an innocuous office theme and back.

---

## End-to-End Cyber Range Walkthrough

Try the full pentest & reverse-engineering kill chain right inside the browser:

```bash
# 1. Discover hosts & services across the virtual subnet (watch live packets in KaliShark!)
nmap -sV -A 10.13.37.0/24

# 2. Enumerate web directories & exploit SQL injection on web01
gobuster dir -u http://10.13.37.10
sqlmap -u "http://10.13.37.10/products?id=1" --dump

# 3. Crack dumped password hashes with Rust Wasm John / Hashcat (or KaliCrypt GUI)
john --wordlist=/usr/share/wordlists/rockyou.txt /home/kali/loot/hashes.txt

# 4. Inspect real x86_64 ELF64 binaries (or open KaliRE Binary Lab GUI)
file /opt/samples/vault_auth.elf
checksec /opt/samples/vault_auth.elf
checksec /opt/samples/vuln_stack.elf
strings /opt/samples/vault_auth.elf | grep KALI

# 5. Submit the reverse-engineered token to the CTF Vault daemon
echo KALI-VAULT-7F9A-2026 | nc 10.13.37.99 31337

# 6. Execute standalone WASI Preview 1 userland binaries against the Linux VFS
wasi-sysinfo
wasi-ctf
```

---

## Building from Source

### Prerequisites
- **Node.js** 20+ and `npm`
- **Rust** toolchain with WebAssembly targets:
  ```bash
  rustup target add wasm32-unknown-unknown wasm32-wasip1
  ```
- Optional: `gcc` (on Linux `x86_64`) to recompile ELF64 sample binaries in `public/samples/`

### Build & Run
```bash
# Install frontend dependencies
npm install

# Compile Rust Wasm kernel, Security Wasm engine, WASI binaries, and ELF samples
npm run build:wasm

# Start local Vite development server
npm run dev

# Build production static bundle into dist/
npm run build
```

### Run Rust Kernel & Disassembler Tests
```bash
cargo test --manifest-path crates/kali-kernel/Cargo.toml
cargo test --manifest-path crates/kali-sec-wasm/Cargo.toml
```

---

## License

MIT © [overkazaf](https://github.com/overkazaf)
