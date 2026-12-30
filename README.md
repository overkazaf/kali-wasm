<div align="center">

# KaliWasm OS

**Browser-Native Linux 6.8 · Rust WebAssembly Microkernel · Local WebGPU AI Security Workbench**

[![Live Demo](https://img.shields.io/badge/Live_OS-Launch_in_Browser-2b7cff?style=flat-square&logo=googlechrome&logoColor=white)](https://overkazaf.github.io/kali-wasm/)
[![Linux Kernel](https://img.shields.io/badge/Linux_Kernel-6.8.12_i686_(v86_JIT)-f59e0b?style=flat-square&logo=linux&logoColor=white)](https://overkazaf.github.io/kali-wasm/)
[![Rust Wasm](https://img.shields.io/badge/Microkernel-Rust_Wasm32_%2B_WASI-dea584?style=flat-square&logo=rust&logoColor=black)](./crates/)
[![Local WebGPU AI](https://img.shields.io/badge/Local_AI-WebGPU_%2B_llama.cpp_GGUF-10b981?style=flat-square&logo=webgpu&logoColor=white)](./src/ai/)
[![License: MIT](https://img.shields.io/badge/License-MIT-94a3b8?style=flat-square)](https://github.com/overkazaf/kali-wasm)

**English** · [简体中文](./README.zh-CN.md) · [日本語](./README.ja.md) · [한국어](./README.ko.md)

[**🚀 Launch Live OS (`overkazaf.github.io/kali-wasm`)**](https://overkazaf.github.io/kali-wasm/) · [🎬 Live Demos](#-live-operation-demos) · [Visual Tour](#-visual-tour) · [Quick Start](#-60-second-quick-start) · [What's Real vs. Virtualized](#-engineering-transparency-native-vs-virtualized) · [Local WebGPU AI](#-in-browser-local-webgpu-ai-kaliai) · [Real Networking](#-3-mode-network-stack--unrestricted-relay)

<br />

<img src="./docs/screenshots/01-hero-desktop.png" alt="KaliWasm OS Xfce 4.18 Desktop Environment" width="100%" />

<sub><b>KaliWasm Xfce 4.18 Dark Desktop</b> — Whisker Menu (<code>01–10</code> security categories), 4 virtual workspaces, <code>kali-undercover</code> disguise mode, and <code>QTerminal</code> running at native WebAssembly speed.</sub>

</div>

---

## ✨ Why KaliWasm? (Tri-Engine Architecture at a Glance)

Most "browser OS" demos are either static terminal mockups or slow full-system emulators with no GPU intelligence. **KaliWasm OS v3.0** unifies **three real client-side execution engines** under a responsive Kali Linux Xfce 4.18 desktop—with **zero cloud servers** and **zero API keys**:

| Engine | Core Technology | Cold Boot | What It Powers |
| :--- | :--- | :---: | :--- |
| **⚡ Engine 1: Rust Wasm + WASI** | `wasm32-unknown-unknown` + `wasm32-wasip1` | **`< 100 ms`** | Instant POSIX VFS (with IndexedDB persistence), 75+ core & security CLI utilities, `ELF32/ELF64` `x86/x86_64` disassembler, `checksec`, and high-speed pure-Rust `Hashcat` crypto cracking |
| **🐧 Engine 2: Ring-0 `x86` Linux VM** | `v86` Wasm JIT + **`Linux 6.8.12 i686`** | **`~3.7 s`** | Genuine Ring-0 Linux kernel executing static `i686-linux-musl` ELF binaries (`nmap`, `curl`, `nc`, `redis-cli`, `readelf`, `busybox`), real `AF_INET` sockets, and live **`Virtio-9P` (`/mnt`)** file sharing |
| **🧠 Engine 3: Local WebGPU AI** | `WebLLM` (TVM WGSL) + `Wllama v4` (`llama.cpp`) | **On-Demand** | 100% in-browser GPU/SIMD LLM inference, drag-and-drop local `.gguf` support, 1-click `KaliRE` binary decompilation, streaming `ai` CLI, and **6 autonomous OS Agent tools** |

---

## 🎬 Live Operation Demos

Real interactive screencasts recorded directly from the running browser OS:

<details open>
  <summary><b>1. Desktop Boot, Whisker Menu (<code>01–10</code>), Live Cyber Range Recon &amp; <code>Kali-Undercover</code> Disguise</b></summary>
  <br />
  <img src="./docs/demos/01-desktop-terminal-undercover.gif" alt="KaliWasm Desktop Boot, Whisker Menu, QTerminal nmap Recon and Kali-Undercover Mode" width="100%" />
  <p><sub>Booting into Xfce 4.18, browsing Kali's <code>01–10</code> security tool categories, scanning <code>10.13.37.0/24</code> via <code>nmap -sV</code> in <code>QTerminal</code>, and toggling 1-click <b>Kali-Undercover</b> Windows desktop disguise mode.</sub></p>
</details>

<details open>
  <summary><b>2. Ring-0 <code>x86</code> Linux 6.8.12 VM Boot, Native <code>i686</code> ELF Execution &amp; Live <code>Virtio-9P</code> File Sync</b></summary>
  <br />
  <img src="./docs/demos/02-x86-vm-native-elf-9p.gif" alt="Real Ring-0 x86 Linux 6.8.12 VM executing native i686 ELF and syncing files via Virtio-9P" width="100%" />
  <p><sub>Booting real <code>Linux 6.8.12 i686</code> via <code>v86</code> Wasm JIT, writing a file on the Wasm desktop, syncing it instantaneously across kernels via <code>Virtio-9P</code> (<code>/mnt/desktop</code>), and running a native <code>i686</code> ELF32 binary.</sub></p>
</details>

<details open>
  <summary><b>3. <code>KaliRE</code> <code>ELF64 x86_64</code> Disassembly &amp; 1-Click Local In-Browser AI Decompilation (<code>KaliAI</code>)</b></summary>
  <br />
  <img src="./docs/demos/03-kalire-disasm-ai-audit.gif" alt="KaliRE ELF64 x86_64 Disassembly and 1-Click Local AI Decompilation" width="100%" />
  <p><sub>Auditing <code>/opt/samples/vault_auth.elf</code> sections, Shannon entropy, strings, and <code>verify_access_token</code> disassembly, then clicking <b>⚡ Explain with WebGPU AI</b> for live 100% on-device token streaming.</sub></p>
</details>

<details open>
  <summary><b>4. Live Layer-2 Packet Capture (<code>KaliShark</code>) &amp; 600,000+ H/s Pure-Rust Wasm Cracking (<code>KaliCrypt</code>)</b></summary>
  <br />
  <img src="./docs/demos/04-kalishark-kalicrypt-live.gif" alt="KaliShark live packet sniffer and KaliCrypt Rust Wasm hash cracker" width="100%" />
  <p><sub>Capturing live <code>eth0</code> recon frames, filtering TCP streams to inspect Ethernet/IPv4/TCP headers + hex bytes, and batch-cracking MD5/SHA-256 hashes in sub-millisecond pure-Rust WebAssembly.</sub></p>
</details>

---

## 📸 Visual Tour

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/screenshots/02-x86-linux-vm-network.png" alt="Real x86 Linux 6.8.12 VM and 3-Mode Network Hub" width="100%" />
      <p align="center"><b>Ring-0 <code>x86</code> Linux 6.8.12 VM &amp; 3-Mode Network Hub</b><br /><sub>Booting real <code>Linux 6.8.12</code> via Wasm JIT to run native <code>i686</code> ELF binaries alongside real-time <code>eth0</code> L2 frame telemetry.</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/screenshots/03-kalire-webgpu-ai.png" alt="KaliRE Binary Lab and KaliAI WebGPU Copilot" width="100%" />
      <p align="center"><b><code>KaliRE Binary Lab</code> + <code>KaliAI WebGPU</code> Decompiler</b><br /><sub>Inspecting <code>ELF64 x86_64</code> disassembly, <code>checksec</code> flags, and <code>.rodata</code> xrefs with 1-click on-device GPU LLM analysis.</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/screenshots/04-zenmap-topology.png" alt="Zenmap Cyber Range Topology and CVE Scanner" width="100%" />
      <p align="center"><b><code>Zenmap</code> Network Topology &amp; Service Discovery</b><br /><sub>Interactive SVG topology mapper visualizing live hosts, open ports, and service banners across <code>10.13.37.0/24</code>.</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/screenshots/05-kalishark-kalicrypt.png" alt="KaliShark Packet Sniffer and KaliCrypt Wasm Cracker" width="100%" />
      <p align="center"><b><code>KaliShark</code> L2 Sniffer &amp; <code>KaliCrypt</code> Hash Cracker</b><br /><sub>3-pane Ethernet/IPv4/TCP protocol dissector paired with pure-Rust Wasm MD5/NTLM/SHA-256 cracking at <code>625,000+ H/s</code>.</sub></p>
    </td>
  </tr>
</table>

---

## 🏗️ System Architecture

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                          KaliWasm Xfce 4.18 Dark Desktop Shell                         │
│   KaliAI WebGPU Copilot • KaliRE • KaliShark • Zenmap • x86 Linux VM • Network Hub     │
├───────────────────────────┬────────────────────────────┬───────────────────────────────┤
│  Engine 1: Local WebGPU   │  Engine 2: v86 x86 VM      │  Engine 3: Rust Wasm + WASI   │
│  LLM & Autonomous Agent   │  • Real Linux 6.8.12 i686  │  • Instant POSIX VFS + IDB    │
│  • WebLLM (TVM WGSL FP16) │  • Native i686 ELF Ring-3  │  • ELF32/64 x86/x64 Disasm    │
│  • Wllama v4 (llama.cpp   │  • Real Kernel AF_INET     │  • MD5/NTLM/SHA/RC4/XOR/JWT   │
│    WebGPU + Wasm SIMD)    │  • Live Virtio-9P (/mnt)   │  • Standalone WASI Binaries   │
│  • Drop any local .gguf!  │                            │                               │
│  • 6 Live OS Agent Tools  │                            │                               │
├───────────────────────────┴────────────────────────────┴───────────────────────────────┤
│             Hot-Switchable Layer-2 / Layer-3 Virtual Switch & Packet Tap               │
│   Mode 1: Wasm NAT + DoH + L2 Tab Mesh │ Mode 2: Public WSS │ Mode 3: kali-net-relay   │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 🔬 Engineering Transparency: Native vs. Virtualized

KaliWasm is built for security engineers who care about what is **genuinely executing** versus what is **sandboxed by the browser**:

| Subsystem | Implementation | Execution Fidelity |
| :--- | :--- | :--- |
| **`x86` Linux Kernel & ELF Userland** | `v86` Wasm JIT + `buildroot-bzimage68.bin` + static `i686-unknown-linux-musl` binaries (`kali-box`, `#![no_std]` `int 0x80` ELFs) | **100% Real Execution** — genuine Ring-0 Linux 6.8.12 syscalls, page tables, and `eth0` `virtio-net` driver |
| **Desktop ↔ VM Shared Filesystem** | Bidirectional **`Virtio-9P`** mount at `/mnt` inside Linux 6.8 synced with the Desktop Rust VFS & IndexedDB | **100% Real Execution** — files written in `QTerminal`/`Mousepad` appear live in `/mnt` inside the `x86` VM and vice versa |
| **Binary Analysis & Disassembly (`KaliRE`)** | Rust `kali_sec_wasm.wasm` (317 KB): ELF32/ELF64/Wasm header & section parser, `checksec`, Shannon entropy, table-driven `x86`/`x86_64` decoder | **100% Real Execution** — parses real bytes from `/opt/samples/*.elf` or any binary you upload/compile |
| **Cryptography & Hash Cracking (`KaliCrypt`)** | Pure-Rust Wasm MD5, NTLM, SHA-1/256/512, HMAC, RC4, XOR keystream estimator, and JWT HS256 cracker | **100% Real Execution** — computes real cryptographic digests in Wasm linear memory (`600k+ H/s`) |
| **WASI Preview 1 CLI Binaries** | Standalone `wasm32-wasip1` binaries (`wasi-sysinfo.wasm`, `wasi-hash.wasm`, `wasi-xor.wasm`, `wasi-ctf.wasm`) | **100% Real Execution** — runs through a custom TypeScript WASI Preview 1 syscall bridge (`fd_read`, `fd_write`, `args_get`) |
| **Local LLM Inference (`KaliAI`)** | `@mlc-ai/web-llm` (WGSL GPU compute shaders) + `@wllama/wllama` (`llama.cpp` Wasm SIMD / WebGPU) | **100% Real On-Device AI** — weights cached in Browser Cache / OPFS; runs completely offline after initial model download |
| **L2 Packet Capture & DNS-over-HTTPS** | Raw Ethernet frame tap on `virtio-net` + Cloudflare DoH (`1.1.1.1`) + `BroadcastChannel` multi-tab L2 switch | **Real L2 Frames & Real DNS** — `KaliShark` dissects actual Ethernet/ARP/IPv4/TCP/UDP bytes emitted by `eth0` |
| **Built-in `10.13.37.0/24` Cyber Range** | In-kernel Rust & user-space TCP/UDP service responders (`gw .1`, `web01 .10`, `db01 .20`, `dc01 .30`, `vault .99`) | **Sandboxed Virtual Lab** — deterministic offline practice targets bundled so GitHub Pages works immediately with zero backend |
| **External Raw TCP / UDP / ICMP Sockets** | Browser security forbids raw sockets directly from HTTPS pages; unlocked via **`kali-net-relay`** (Mode 3) | **100% Real Host Sockets via Relay** — running `npm run relay` bridges VM sockets directly to real LAN, Docker, and Internet hosts |

---

## 🚀 60-Second Quick Start

Open **[https://overkazaf.github.io/kali-wasm/](https://overkazaf.github.io/kali-wasm/)** in any modern browser (Chrome / Edge / Brave / Arc recommended for full WebGPU acceleration) and try these workflows immediately:

### 1. Instant Rust Wasm Shell & Binary Audit (`QTerminal`)
```bash
kalifetch
uname -a
checksec /opt/samples/vault_auth.elf
wasi-hash sha256 "kali-wasm-v3"
nmap -sV 10.13.37.0/24
```

### 2. Local WebGPU AI & Autonomous RE Agent (`QTerminal` or `KaliAI`)
```bash
# Inspect detected GPU adapter (FP16 / WGSL capabilities) & active model
ai --status
ai --models

# Ask your local GPU LLM to autonomously disassemble & audit an ELF binary
ai --tools "Disassemble /opt/samples/vault_auth.elf, summarize checksec protections, and trace the auth logic"
```
> **Tip:** You can also open **`KaliRE Binary Lab`**, load `/opt/samples/vault_auth.elf` or `/opt/samples/crackme_xor.elf`, and click **`⚡ Explain with WebGPU AI`** in the toolbar.

### 3. Real Ring-0 `x86` Linux 6.8.12 VM & `Virtio-9P` Sync
Open **`x86 Linux 6.8 VM`** from the desktop or Whisker Menu (boots in ~3.7 seconds) and run native `i686` Linux binaries:
```bash
uname -a
/usr/local/bin/crackme_x86.elf
nmap -sV 10.13.37.10
echo "Synced from Ring-0 Linux 6.8!" > /mnt/hello_from_x86.txt
```
Then run `cat /root/hello_from_x86.txt` (or check `/mnt`) in the desktop `QTerminal` / `Thunar` file manager to see live bidirectional `Virtio-9P` sharing in action.

---

## 🧠 In-Browser Local WebGPU AI (`KaliAI`)

`KaliAI` runs quantized Large Language Models **100% locally inside your browser tab**—no OpenAI/Anthropic keys, no telemetry, and zero server cost:

| Runtime Backend | Acceleration Path | Supported Models & Custom Weights | Best For |
| :--- | :--- | :--- | :--- |
| **Engine A: `WebLLM`** (`@mlc-ai/web-llm` v0.2.89) | Apache TVM WGSL GPU Compute Shaders (`shader-f16` auto-detected with seamless `q4f32_1` fallback) in a dedicated Web Worker | 12 curated presets (`SmolLM2-360M`, `Qwen2.5-Coder-0.5B/1.5B/3B`, `Qwen3-0.6B/1.7B`, `DeepSeek-R1-Distill-Qwen-7B`) cached in Cache Storage / IndexedDB | **Peak GPU throughput** (`40–110+ tok/s` on Apple Silicon M1–M5, NVIDIA RTX, AMD Radeon) |
| **Engine B: `Wllama v4`** (`@wllama/wllama` v4.1.0 / `llama.cpp`) | Self-hosted `wllama.wasm` (9.7 MB) with WebGPU hybrid offload + 128-bit Wasm SIMD CPU execution | HuggingFace `.gguf` models cached in OPFS **+ Drag-and-Drop any local `.gguf` file from your disk** | **Universal fallback** (works even without WebGPU) & running custom fine-tuned `.gguf` models |

### Autonomous OS Agent Tools
When **`OS Agent Tools`** is toggled on (or via `ai --tools`), the local model can inspect and operate the live operating system through 6 structured tools:
- `disassemble_binary` — Runs ELF/Wasm header audit, `checksec`, string xrefs, and `x86`/`x86_64` disassembly
- `exec_wasm_shell` — Executes commands inside the Rust Wasm microkernel shell
- `exec_x86_vm` — Sends commands over `ttyS0` to the running `Linux 6.8.12` hardware VM and captures stdout
- `inspect_packets` — Reads recent Layer-2/3/4 frames captured on the virtual Ethernet tap
- `read_vfs_file` / `write_vfs_file` — Reads reports, scripts, or notes directly from/to the POSIX VFS

---

## 🌐 3-Mode Network Stack & Unrestricted Relay

Switch networking backends live without rebooting via **`Network & Tunnel Hub`**:

| Mode | Works on GitHub Pages? | Capabilities |
| :--- | :---: | :--- |
| **Mode 1: `Wasm NAT` (Default)** | **Yes (Zero Setup)** | User-space ARP/DHCP/ICMP/TCP/UDP stack, real DNS via Cloudflare DoH, `BroadcastChannel` multi-tab L2 Ethernet mesh (open two tabs and ping between VMs!), plus built-in `10.13.37.0/24` Cyber Range |
| **Mode 2: `Public WSS`** | **Yes (Zero Setup)** | Bridges `eth0` onto a public WebSocket Layer-2 virtual switch (`wss://relay.widgetry.org/`) |
| **Mode 3: `kali-net-relay`** | **Local Sidecar (`localhost:8787`)** | Multiplexed real host OS TCP, UDP, and ICMP socket tunnel—connects your browser VM directly to `192.168.x.x` LAN hosts, local Docker containers (`10.0.2.2` / `host.kali.internal` → `127.0.0.1`), and external targets |

### Starting `kali-net-relay` (Mode 3)
```bash
# Option A: Zero-dependency Node.js 20+ single-file relay
npm run relay

# Option B: Native high-performance Rust relay binary
npm run relay:rust
```
Then select **Mode 3 (`ws://localhost:8787/tunnel`)** inside **Network & Tunnel Hub**.

---

## 🛠️ Build from Source & Project Structure

### Prerequisites & Local Build
```bash
# 1. Install Rust cross-compilation targets (Wasm microkernel, WASI userland, i686 Linux musl)
rustup target add wasm32-unknown-unknown wasm32-wasip1 i686-unknown-linux-musl

# 2. Install frontend & WebGPU runtime dependencies
npm install

# 3. Start local Vite dev server (http://localhost:5173)
npm run dev

# 4. Compile all Rust/Wasm/x86 targets, typecheck, bundle production dist/, and run E2E checks
npm run build
npm run test:e2e
```

### Repository Layout
```text
kali-wasm/
├── crates/
│   ├── kali-kernel/        # Rust Wasm microkernel (POSIX VFS, shell, 75+ core & security CLI tools)
│   ├── kali-sec-wasm/      # ELF32/64 & Wasm parser, checksec, x86/x86_64 disassembler, Rust crypto engine
│   ├── kali-x86-tools/     # Native static i686-linux-musl multi-call binary (kali-box) & #![no_std] ELFs
│   └── wasi-bins/          # Standalone wasm32-wasip1 CLI binaries (sysinfo, hash, xor, ctf)
├── src/
│   ├── ai/                 # Dual-engine WebLLM (WGSL) + Wllama v4 (GGUF) runtime & 6 OS Agent tools
│   ├── vm/                 # v86 Linux 6.8.12 controller, 3-mode L2/L3 network router & frame dissector
│   ├── wasm/               # Wasm microkernel client, security engine bridge & WASI Preview 1 runtime
│   ├── desktop/            # Kali Xfce 4.18 window manager, Whisker Menu, workspaces & Undercover mode
│   └── apps/               # QTerminal, Thunar, Mousepad, KaliAI, KaliRE, KaliShark, Zenmap, KaliCrypt, VM Hub
├── tools/
│   └── kali-net-relay/     # Zero-dependency Node.js & native Rust TCP/UDP/ICMP WebSocket tunnel daemons
├── public/                 # Compiled .wasm binaries, Linux 6.8.12 bzImage, i686 ELFs & sample binaries
└── docs/
    ├── demos/              # Interactive live GIF screencasts of common KaliWasm OS workflows
    └── screenshots/        # High-resolution static captures of the live KaliWasm OS environment
```

---

## 📄 License

Released under the [MIT License](https://opensource.org/licenses/MIT) © [overkazaf](https://github.com/overkazaf).

> **Disclaimer:** KaliWasm OS and its bundled sample binaries and virtual `10.13.37.0/24` Cyber Range are designed strictly for security education, reverse-engineering research, CTF training, and authorized diagnostics.
