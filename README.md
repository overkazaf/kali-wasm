# KaliWasm OS v2.0 (`kali-wasm`)

> **Live Online OS (GitHub Pages): [https://overkazaf.github.io/kali-wasm/](https://overkazaf.github.io/kali-wasm/)**
>
> **Dual-Engine Browser Linux & Offensive Security OS**:
> 1. **Real Hardware `x86` Linux 6.8.12 Kernel (`v86` WebAssembly JIT)** executing genuine native `i686` Linux ELF binaries (`nmap`, `curl`, `nc`, `gobuster`, `redis-cli`, `checksec`, `readelf`, `busybox`, `wget`, `socat`, `lua`) with bidirectional **`Virtio-9P`** desktop file sharing.
> 2. **Instant-Boot Rust WebAssembly Microkernel (`wasm32-unknown-unknown`) + WASI Preview 1 (`wasm32-wasip1`)** + **ELF32/ELF64 `x86`/`x86_64` Reverse-Engineering & Cryptography Suite**.
> 3. **3-Mode Hot-Switchable Network Stack** (`In-Browser Wasm NAT + DoH + Multi-Tab L2 Mesh`, `Public WebSocket L2 Switch`, and **`kali-net-relay` Unrestricted Real TCP / UDP / ICMP Tunnel**).

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────────────────────────┐
│                         KaliWasm Xfce 4.18 Dark Desktop Shell                        │
│   Whisker Menu (01-10) • 4 Workspaces • KaliRE • KaliShark • Zenmap • Network Hub    │
├──────────────────────────────────────────┬───────────────────────────────────────────┤
│  Engine 1: v86 Wasm x86 Hardware VM      │  Engine 2: Rust Wasm Microkernel + WASI   │
│  • Real Linux 6.8.12 (i686) bzImage      │  • Instant <200ms POSIX VFS + IndexedDB   │
│  • Native i686 ELF Execution (Ring 0/3)  │  • ELF32/64 x86 & x86_64 Disassembler     │
│  • Real Kernel TCP/IP Stack + virtio-net │  • Pure-Rust MD5/NTLM/SHA/RC4/XOR/Hashcat │
│  • Live Virtio-9P Mount (/mnt <-> VFS)   │  • Standalone wasm32-wasip1 Binaries      │
├──────────────────────────────────────────┴───────────────────────────────────────────┤
│            Hot-Switchable Layer-2 / Layer-3 Virtual Switch & Packet Tap              │
│   (Every raw Ethernet frame on eth0 is decoded live into KaliShark Wireshark GUI!)   │
├──────────────────────────┬─────────────────────────┬─────────────────────────────────┤
│ Mode 1: Wasm NAT + DoH   │ Mode 2: Public WSS L2   │ Mode 3: kali-net-relay Sidecar  │
│ • Serverless GitHub Pages│ • wss://relay.widgetry  │ • Node.js (0-dep) & Rust daemon │
│ • Real Cloudflare DoH DNS│ • Zero-install outbound │ • Real OS TCP / UDP / ICMP      │
│ • BroadcastChannel L2 LAN│   Internet for Linux VM │ • Scan & hit real LAN / Docker  │
│ • 10.13.37.0/24 Range    │                         │   / Internet / CTF targets!     │
└──────────────────────────┴─────────────────────────┴─────────────────────────────────┘
```

---

## What Runs for Real?

| Subsystem | Execution Layer | Details |
| :--- | :--- | :--- |
| **Linux 6.8.12 Kernel (`x86 Linux 6.8 VM`)** | `v86.wasm` x86 CPU JIT | Genuine Ring-0 Linux 6.8.12 `i686` kernel booting `buildroot-bzimage68.bin` in ~3s with `ttyS0` PTY, VGA console, `virtio-net` (`eth0`), and `virtio-9p` (`/mnt`). |
| **Native `i686` Linux ELF Tools** | Native `x86` instructions inside Linux 6.8 | Static musl `i686` ELF binaries (`crates/kali-x86-tools`) executing real Linux `AF_INET` socket & file syscalls: `nmap`, `curl`, `nc`, `gobuster`, `redis-cli`, `checksec`, `readelf`, `kalifetch`, plus `#![no_std]` `int 0x80` ELF32 challenges `crackme_x86.elf` & `vault_auth_x86.elf`. Drag any 32-bit `x86` ELF onto the desktop and execute `/mnt/desktop/<file>`! |
| **3-Mode Real Networking** | Linux `eth0` L2 frames -> Router / Relay | **Mode 1 (Serverless)**: Real ARP/DHCP/TCP/UDP stack, real public DNS via Cloudflare DNS-over-HTTPS, multi-tab L2 Ethernet mesh, and `10.13.37.0/24` lab routing.<br>**Mode 2 (Public WSS)**: Zero-install L2 WebSocket bridge.<br>**Mode 3 (`kali-net-relay`)**: Real host OS TCP/UDP/ICMP sockets — genuine port scanning (`SYN+ACK` on open, `RST+ACK` on `ECONNREFUSED`), reverse/bind shells, LAN `192.168.x.x`, local Docker (`Vulhub`/`DVWA`), and remote CTF servers. |
| **ELF32/ELF64 & Wasm Disassembler (`KaliRE`)** | `kali_sec_wasm.wasm` (Rust Wasm32) | Byte-accurate ELF32/ELF64/Wasm parser, `checksec` (`PT_GNU_STACK`, `ET_DYN`, `PT_GNU_RELRO`, `DT_BIND_NOW`, `__stack_chk_fail`), Shannon entropy, and table-driven **32-bit `x86` + 64-bit `x86_64`** disassembler with `.rodata` string cross-references. |
| **Live L2 Packet Sniffer (`KaliShark`)** | `eth-dissector.ts` + `KaliShark` | Captures real raw Ethernet II / ARP / IPv4 / ICMP / DHCP / DNS / TCP / HTTP frames flowing across the Linux 6.8 `eth0` NIC in real time. |
| **Wasm Crypto & WASI Userland** | `kali_sec_wasm.wasm` + `wasm32-wasip1` | Pure-Rust NIST/RFC-verified MD5, MD4/NTLM, SHA-1/256/512, HMAC-SHA256, RC4, XOR brute-forcer, Wasm dictionary/rule hash cracker, and standalone WASI Preview 1 binaries. |

---

## Unlocking Unrestricted Real-World Networking (`kali-net-relay`)

On **GitHub Pages** (`https://overkazaf.github.io/kali-wasm/`), **Mode 1 (`Wasm NAT`)** and **Mode 2 (`Public WSS`)** work out of the box with zero setup.

To unlock **100% unrestricted TCP, UDP, and ICMP access** to real Internet hosts, remote CTF targets, your local `192.168.x.x` LAN, and local Docker containers (`127.0.0.1`), start the bundled **`kali-net-relay`** sidecar on your machine (zero external npm packages required):

```bash
# Option A: Zero-dependency Node.js 20+ single-file daemon
npm run relay
# (or directly: node tools/kali-net-relay/kali-net-relay.mjs --port 8787)

# Option B: Native high-performance Rust daemon
npm run relay:rust
```

Then:
- Either connect from **[https://overkazaf.github.io/kali-wasm/](https://overkazaf.github.io/kali-wasm/)** via **Network & Tunnel Hub → Mode 3 (`ws://127.0.0.1:8787/tunnel`)** (supported in Chromium browsers via Private Network Access headers),
- Or open **`http://127.0.0.1:8787/`** directly (works in all browsers including Safari/Firefox when `dist/` is built).

Inside **`x86 Linux 6.8 VM`** (or a **`+ x86 VM`** tab in `QTerminal`), run real native Linux commands against real targets:

```bash
# Real Linux 6.8 kernel & CPU info
uname -a && cat /proc/cpuinfo

# Execute native 32-bit x86 ELF binaries directly on the emulated CPU
/mnt/samples/crackme_x86.elf 'FLAG{x86_n4t1v3_r1ng0_k3rn3l_2026}'
checksec /mnt/samples/vault_auth_x86.elf

# Real DNS resolution & real TCP port scanning / banner grabbing
nslookup github.com
nmap -sV -p 22,80,443,8787 127.0.0.1
nmap -sV 10.13.37.10
curl -i http://example.com/
```

---

## Building from Source

```bash
# Install Rust targets (Wasm microkernel + WASI + native i686 static Linux ELF)
rustup target add wasm32-unknown-unknown wasm32-wasip1 i686-unknown-linux-musl

# Install frontend tooling & build everything
npm install
npm run build

# Run local dev server
npm run dev
```

---

## License

MIT © [overkazaf](https://github.com/overkazaf)
