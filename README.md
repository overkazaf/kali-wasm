# KaliWasm OS v3.0 (`kali-wasm`)

> **Live Online OS (GitHub Pages): [https://overkazaf.github.io/kali-wasm/](https://overkazaf.github.io/kali-wasm/)**
>
> **Tri-Engine Browser Linux, Reverse-Engineering & Local WebGPU AI Operating System**:
> 1. **In-Browser Local WebGPU LLM & Autonomous RE Agent (`KaliAI`)**: Dual-engine client-side GPU inference powered by **WebLLM (`@mlc-ai/web-llm` TVM WGSL Compute Shaders)** + **Wllama v4 (`llama.cpp` WebGPU Hybrid + 128-bit Wasm SIMD GGUF Engine)** — zero API keys, zero cloud inference servers, 100% on-device GPU execution with direct OS tool-calling (`disassemble_binary`, `exec_wasm_shell`, `exec_x86_vm`, `inspect_packets`, `read_vfs_file`, `write_vfs_file`) and drag-and-drop local `.gguf` model loading.
> 2. **Real Hardware `x86` Linux 6.8.12 Kernel (`v86` WebAssembly JIT)** executing native `i686` Linux ELF binaries (`nmap`, `curl`, `nc`, `redis-cli`, `checksec`, `readelf`, `busybox`, `wget`, `socat`, `lua`) with bidirectional **`Virtio-9P`** desktop file sharing.
> 3. **Instant-Boot Rust WebAssembly Microkernel (`wasm32-unknown-unknown`) + WASI Preview 1 (`wasm32-wasip1`) + 3-Mode Real Network Stack** (`In-Browser Wasm NAT + DoH + Multi-Tab L2 Mesh`, `Public WebSocket L2 Switch`, and **`kali-net-relay` Unrestricted Real TCP / UDP / ICMP Tunnel**).

---

## Architecture

```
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

## In-Browser Local WebGPU LLM Engine (`KaliAI` v3.0)

`KaliAI` runs quantized Large Language Models **100% locally inside the browser tab** utilizing the client machine's GPU via **W3C WebGPU (`navigator.gpu`)**:

| Runtime Backend | Acceleration Path | Model Format & Caching | Best Use Case |
| :--- | :--- | :--- | :--- |
| **Engine A: `WebLLM` (`@mlc-ai/web-llm` v0.2.89)** | Apache TVM pre-compiled WGSL GPU Compute Shaders (`shader-f16` auto-detected; seamless fallback to `q4f32_1` on FP32-only GPUs) inside a dedicated Web Worker | MLC 4-bit weights (`SmolLM2-360M`, `Qwen2.5-Coder-0.5B/1.5B/3B`, `Qwen3-0.6B/1.7B`, `DeepSeek-R1-Distill-Qwen-7B`) cached persistently in Browser Cache Storage / IndexedDB | Maximum native WebGPU decode speed (40–110+ tok/s on Apple Silicon M1–M5, NVIDIA RTX, AMD Radeon) |
| **Engine B: `Wllama v4` (`@wllama/wllama` v4.1.0 / `llama.cpp`)** | Self-hosted `wllama.wasm` (`llama.cpp` WebGPU `n_gpu_layers` hybrid offload + 128-bit Relaxed Wasm SIMD CPU fallback) | **Any standard `.gguf` model** from HuggingFace (`SmolLM2-135M/360M`, `Qwen2.5-Coder-0.5B/1.5B`, `Qwen3-0.6B`) cached in OPFS — **or drag-and-drop any local `.gguf` file from disk!** | Universal compatibility (works even on VMs/browsers without WebGPU) & running custom distilled `.gguf` models locally |

### Deep OS Integrations
- **Autonomous OS & RE Tool-Calling**: Toggle **`OS Agent Tools`** in `KaliAI` (or pass `ai --tools "..."` in `QTerminal`) so the local model can autonomously invoke `disassemble_binary`, `exec_wasm_shell`, `exec_x86_vm`, `inspect_packets`, `read_vfs_file`, and `write_vfs_file`.
- **1-Click GPU Decompiler in `KaliRE Binary Lab`**: Open any ELF32/ELF64/Wasm binary in `KaliRE` and click **`Explain with WebGPU AI`** to send `checksec` flags, symbols, `.rodata` strings, and `x86`/`x86_64` disassembly straight to your local GPU LLM.
- **Streaming `ai` CLI inside `QTerminal`**:
  ```bash
  ai --status
  ai --models
  ai "解释 ELF checksec 中 NX、PIE 与 Full RELRO 的防护原理"
  ai --tools "反汇编分析 /opt/samples/vault_auth.elf 并找出认证 token"
  ```

---

## Unlocking Unrestricted Real-World Networking (`kali-net-relay`)

On **GitHub Pages** (`https://overkazaf.github.io/kali-wasm/`), **Mode 1 (`Wasm NAT`)** and **Mode 2 (`Public WSS`)** work out of the box with zero setup.

To unlock **100% unrestricted TCP, UDP, and ICMP access** to real Internet hosts, remote CTF targets, your local `192.168.x.x` LAN, and local Docker containers (`127.0.0.1`), start the bundled **`kali-net-relay`** sidecar on your machine:

```bash
# Option A: Zero-dependency Node.js 20+ single-file daemon
npm run relay

# Option B: Native high-performance Rust daemon
npm run relay:rust
```

Then connect **Network & Tunnel Hub → Mode 3 (`ws://localhost:8787/tunnel`)** (or open `http://localhost:8787/`). Inside **`x86 Linux 6.8 VM`**, `10.0.2.2` / `host.kali.internal` maps to your host machine's `127.0.0.1`, while LAN/Internet IPs connect directly over real host OS sockets.

---

## Building & Testing from Source

```bash
rustup target add wasm32-unknown-unknown wasm32-wasip1 i686-unknown-linux-musl
npm install
npm run build
npm run test:e2e
```

---

## License

MIT © [overkazaf](https://github.com/overkazaf)
