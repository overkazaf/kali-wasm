<div align="center">

# KaliWasm OS

**浏览器原生 Linux 6.8 · Rust WebAssembly 微内核 · 本地 WebGPU 大模型安全工作台**

[![在线体验](https://img.shields.io/badge/Live_OS-浏览器即开即用-2b7cff?style=flat-square&logo=googlechrome&logoColor=white)](https://overkazaf.github.io/kali-wasm/)
[![Linux 内核](https://img.shields.io/badge/Linux_Kernel-6.8.12_i686_(v86_JIT)-f59e0b?style=flat-square&logo=linux&logoColor=white)](https://overkazaf.github.io/kali-wasm/)
[![Rust Wasm](https://img.shields.io/badge/Microkernel-Rust_Wasm32_%2B_WASI-dea584?style=flat-square&logo=rust&logoColor=black)](./crates/)
[![本地 WebGPU AI](https://img.shields.io/badge/Local_AI-WebGPU_%2B_llama.cpp_GGUF-10b981?style=flat-square&logo=webgpu&logoColor=white)](./src/ai/)
[![开源协议: MIT](https://img.shields.io/badge/License-MIT-94a3b8?style=flat-square)](https://github.com/overkazaf/kali-wasm)

[English](./README.md) · **简体中文** · [日本語](./README.ja.md) · [한국어](./README.ko.md)

[**🚀 立即在线启动 (`overkazaf.github.io/kali-wasm`)**](https://overkazaf.github.io/kali-wasm/) · [🎬 实机操作录屏](#-实机操作录屏演示) · [界面实拍](#-界面实拍与核心工具) · [60 秒上手](#-60-秒快速上手) · [原生执行 vs 沙箱对比](#-工程透明度哪些是真实原生执行) · [本地 WebGPU 大模型](#-浏览器本地-webgpu-大模型-kaliai) · [真实网络隧道](#-三模网络栈与全端口真实网络-kali-net-relay)

<br />

<img src="./docs/screenshots/01-hero-desktop.png" alt="KaliWasm OS Xfce 4.18 桌面环境" width="100%" />

<sub><b>KaliWasm Xfce 4.18 暗色桌面环境</b> — 完整还原 Whisker 菜单（<code>01–10</code> 十大安全工具分类）、4 个虚拟工作区、<code>kali-undercover</code> 伪装模式与毫秒级响应的 <code>QTerminal</code> 终端。</sub>

</div>

---

## ✨ 为什么做 KaliWasm？（三引擎架构一览）

市面上大多数“网页版操作系统”要么只是静态命令模拟，要么是沉重卡顿的纯软件模拟器。**KaliWasm OS v3.0** 在统一的 Kali Linux Xfce 4.18 桌面下融合了 **三大纯前端真实计算引擎**——**零云端推理服务器、零 API Key、零后端费用**：

| 核心引擎 | 底层技术栈 | 冷启动耗时 | 负责能力 |
| :--- | :--- | :---: | :--- |
| **⚡ 引擎一：Rust Wasm + WASI 微内核** | `wasm32-unknown-unknown` + `wasm32-wasip1` | **`< 100 ms`** | 瞬时启动的 POSIX 虚拟文件系统（支持 IndexedDB 持久化）、75+ 系统与安全 CLI 工具、`ELF32/ELF64` `x86/x86_64` 反汇编器、`checksec` 以及纯 Rust 高速 `Hashcat` 哈希破解引擎 |
| **🐧 引擎二：Ring-0 `x86` Linux 6.8 虚拟机** | `v86` Wasm JIT + **`Linux 6.8.12 i686`** | **`~3.7 s`** | 真实引导 Ring-0 Linux 6.8 内核，直接运行静态编译的 `i686-linux-musl` 原生 ELF 程序（`nmap`、`curl`、`nc`、`redis-cli`、`readelf`、`busybox`），具备内核 `AF_INET` 协议栈与 **`Virtio-9P` (`/mnt`)** 双向实时文件共享 |
| **🧠 引擎三：本地 WebGPU 大模型 Agent** | `WebLLM` (TVM WGSL) + `Wllama v4` (`llama.cpp`) | **按需加载** | 100% 浏览器本地显卡/SIMD 推理，支持直接拖拽本地 `.gguf` 模型文件、`KaliRE` 一键 AI 反编译分析、`QTerminal` 流式 `ai` 命令，以及 **6 个自主操作系统 Agent 工具** |

---

## 🎬 实机操作录屏演示

以下四段交互动图均由浏览器真实运行环境实机录制：

<details open>
  <summary><b>1. 系统引导、Whisker 十大安全菜单、终端靶场扫描与 <code>Kali-Undercover</code> 一键伪装模式</b></summary>
  <br />
  <img src="./docs/demos/01-desktop-terminal-undercover.gif" alt="KaliWasm 系统引导、Whisker 菜单、QTerminal 扫描与 Kali-Undercover 伪装模式演示" width="100%" />
  <p><sub>从 GRUB 引导进入 Xfce 4.18 暗色桌面，切换浏览 <code>01–10</code> 安全工具分类，在 <code>QTerminal</code> 执行 <code>nmap -sV 10.13.37.0/24</code> 扫描靶场，并一键切换 <b>Kali-Undercover</b> 办公桌面伪装模式。</sub></p>
</details>

<details open>
  <summary><b>2. Ring-0 <code>x86</code> Linux 6.8.12 虚拟机引导、原生 <code>i686</code> ELF 执行与 <code>Virtio-9P</code> 跨内核实时同步</b></summary>
  <br />
  <img src="./docs/demos/02-x86-vm-native-elf-9p.gif" alt="Ring-0 x86 Linux 6.8.12 虚拟机运行原生 ELF 与 Virtio-9P 跨内核文件同步演示" width="100%" />
  <p><sub>左右分屏：在右侧 Wasm 桌面终端写入文件，点击 <code>Virtio-9P</code> 同步后，立即在左侧真实 <code>Linux 6.8.12 i686</code> 内核中读取共享文件 <code>/mnt/desktop/bridge.txt</code> 并运行原生 <code>i686</code> ELF 程序。</sub></p>
</details>

<details open>
  <summary><b>3. <code>KaliRE</code> <code>ELF64 x86_64</code> 二进制反汇编与一键调用本地大模型流式逆向解读 (<code>KaliAI</code>)</b></summary>
  <br />
  <img src="./docs/demos/03-kalire-disasm-ai-audit.gif" alt="KaliRE ELF64 反汇编与一键本地大模型逆向解读演示" width="100%" />
  <p><sub>在 <code>KaliRE</code> 中审计 <code>/opt/samples/vault_auth.elf</code> 的节头信息熵、字符串表与 <code>verify_access_token</code> 函数汇编，点击 <b>⚡ Explain with WebGPU AI</b> 触发 100% 浏览器本地大模型实时流式输出分析步骤。</sub></p>
</details>

<details open>
  <summary><b>4. <code>KaliShark</code> 实时二层以太网抓包过滤与 <code>KaliCrypt</code> 纯 Rust Wasm 极速哈希爆破</b></summary>
  <br />
  <img src="./docs/demos/04-kalishark-kalicrypt-live.gif" alt="KaliShark 抓包过滤与 KaliCrypt Wasm 哈希爆破演示" width="100%" />
  <p><sub>在 <code>KaliShark</code> 触发实时探测流量并按 <code>tcp</code> 过滤剖析 Ethernet/IPv4/TCP 协议树与十六进制报文，随后在右侧 <code>KaliCrypt</code> 批量加载哈希并以 <code>600,000+ H/s</code> 亚毫秒级爆破还原明文密码。</sub></p>
</details>

---

## 📸 界面实拍与核心工具

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/screenshots/02-x86-linux-vm-network.png" alt="Ring-0 x86 Linux 6.8.12 硬件虚拟机与三模网络中枢" width="100%" />
      <p align="center"><b>Ring-0 <code>x86</code> Linux 6.8.12 虚拟机 &amp; 三模网络中枢</b><br /><sub>通过 Wasm JIT 引导真实 <code>Linux 6.8.12</code> 内核运行原生 <code>i686</code> ELF 程序，右侧实时监控 <code>eth0</code> 二层以太网帧收发状态。</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/screenshots/03-kalire-webgpu-ai.png" alt="KaliRE 二进制逆向实验室与 KaliAI WebGPU 本地大模型" width="100%" />
      <p align="center"><b><code>KaliRE</code> 逆向实验室 + <code>KaliAI WebGPU</code> 智能反编译</b><br /><sub>解析 <code>ELF64 x86_64</code> 汇编指令、<code>checksec</code> 防护标志与 <code>.rodata</code> 字符串引用，一键调用本机 GPU 大模型解读控制流。</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/screenshots/04-zenmap-topology.png" alt="Zenmap 靶场网络拓扑与服务探测" width="100%" />
      <p align="center"><b><code>Zenmap</code> 交互式网络拓扑与漏洞测绘</b><br /><sub>基于 SVG 动态绘制 <code>10.13.37.0/24</code> 靶场存活主机、开放端口、服务指纹与高危 CVE 标记。</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/screenshots/05-kalishark-kalicrypt.png" alt="KaliShark 抓包分析器与 KaliCrypt Wasm 密码破解" width="100%" />
      <p align="center"><b><code>KaliShark</code> 二层抓包分析 &amp; <code>KaliCrypt</code> 高速哈希破解</b><br /><sub>三栏式 Ethernet/IPv4/TCP 协议树与十六进制报文解析，配合纯 Rust Wasm 密码引擎实现 <code>625,000+ H/s</code> 本地极速爆破。</sub></p>
    </td>
  </tr>
</table>

---

## 🏗️ 系统架构图

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                          KaliWasm Xfce 4.18 暗色桌面环境 (Desktop Shell)               │
│   KaliAI WebGPU Copilot • KaliRE • KaliShark • Zenmap • x86 Linux VM • Network Hub     │
├───────────────────────────┬────────────────────────────┬───────────────────────────────┤
│  引擎 1: 本地 WebGPU AI   │  引擎 2: v86 x86 硬件虚拟机│  引擎 3: Rust Wasm + WASI     │
│  大模型与自主逆向 Agent   │  • 真实 Linux 6.8.12 i686  │  • 瞬时 POSIX VFS + IDB 持久化│
│  • WebLLM (TVM WGSL FP16) │  • 原生 i686 ELF 用户态    │  • ELF32/64 x86/x64 反汇编器  │
│  • Wllama v4 (llama.cpp   │  • 内核原生 AF_INET 协议栈 │  • MD5/NTLM/SHA/RC4/XOR/JWT   │
│    WebGPU + Wasm SIMD)    │  • Virtio-9P (/mnt) 热共享 │  • 独立 WASI Preview 1 程序   │
│  • 支持拖拽本地 .gguf！   │                            │                               │
│  • 6 个实时 OS Agent 工具 │                            │                               │
├───────────────────────────┴────────────────────────────┴───────────────────────────────┤
│                     可热切换二层 / 三层虚拟交换机与抓包分流器 (Packet Tap)             │
│   模式 1: Wasm NAT + DoH + 多标签页二层组网 │ 模式 2: 公共 WSS │ 模式 3: kali-net-relay│
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 🔬 工程透明度：哪些是真实原生执行？

安全研究工具最忌“把 Mock 包装成真功能”。下表清晰列出 KaliWasm 各子系统的真实运行边界：

| 子系统 | 技术实现 | 真实度说明 |
| :--- | :--- | :--- |
| **`x86` Linux 内核与原生 ELF 程序** | `v86` Wasm JIT + `buildroot-bzimage68.bin` + 静态 `i686-unknown-linux-musl` 二进制（`kali-box` 及 `#![no_std]` `int 0x80` ELF） | **100% 真实硬件级仿真** — 完整的 Ring-0 Linux 6.8.12 系统调用、页表管理与 `virtio-net` `eth0` 网卡驱动 |
| **桌面 ↔ 虚拟机跨内核文件共享** | Linux 6.8 内挂载双向 **`Virtio-9P`** (`/mnt`)，与桌面 Rust VFS 及 IndexedDB 实时同步 | **100% 真实协议互通** — 在桌面终端或编辑器修改文件，虚拟机 `/mnt` 内立即可见，反之亦然 |
| **二进制解析与反汇编 (`KaliRE`)** | Rust 编译的 `kali_sec_wasm.wasm` (317 KB)：真实解析 ELF32/ELF64/Wasm 节头、`checksec`、信息熵与表驱动 `x86`/`x86_64` 指令解码 | **100% 真实字节级解析** — 对 `/opt/samples/*.elf` 或用户上传/生成的任意 ELF 二进制进行真实机器码反汇编 |
| **密码学与哈希爆破 (`KaliCrypt`)** | 纯 Rust Wasm 实现 MD5、NTLM、SHA-1/256/512、HMAC、RC4、XOR 密钥流估计与 JWT HS256 签名爆破 | **100% 真实密码学运算** — 在 Wasm 线性内存中执行真实哈希摘要计算（实测 `600k+ H/s`） |
| **WASI Preview 1 独立工具链** | 独立编译的 `wasm32-wasip1` 程序（`wasi-sysinfo.wasm`、`wasi-hash.wasm`、`wasi-xor.wasm`、`wasi-ctf.wasm`） | **100% 标准 WASI 运行** — 通过自研 TypeScript WASI Preview 1 系统调用层执行真实字节码 |
| **本地大模型推理 (`KaliAI`)** | `@mlc-ai/web-llm` (WGSL GPU 计算着色器) + `@wllama/wllama` (`llama.cpp` Wasm SIMD / WebGPU) | **100% 本机算力推理** — 模型权重持久化缓存于浏览器 Cache / OPFS，下载一次后断网亦可离线运行 |
| **二层以太网抓包与 DoH 域名解析** | 监听 `virtio-net` 原始以太网帧 + Cloudflare DoH (`1.1.1.1`) + `BroadcastChannel` 跨标签页二层交换 | **真实二层帧与真实 DNS** — `KaliShark` 解析的是 `eth0` 发出的真实 Ethernet/ARP/IPv4/TCP/UDP 原始字节流 |
| **内置 `10.13.37.0/24` 演练靶场** | 内置 5 台靶机协议状态机（`gw .1`、`web01 .10`、`db01 .20`、`dc01 .30`、`vault .99`） | **纯前端沙箱虚拟靶场** — 专为 GitHub Pages 免部署开箱演练设计，无需启动任何后端即可完整走通渗透与 CTF 流程 |
| **访问公网 / 局域网任意原始端口** | 浏览器安全沙箱禁止网页直接发起原始 TCP/UDP/ICMP Socket；通过 **`kali-net-relay`**（模式 3）解锁 | **配合本地 Relay 实现 100% 真实发包** — 一行命令启动 `npm run relay` 后，即可直连真实局域网、本机 Docker 与公网目标 |

---

## 🚀 60 秒快速上手

直接用现代浏览器打开 **[https://overkazaf.github.io/kali-wasm/](https://overkazaf.github.io/kali-wasm/)**（推荐使用 Chrome / Edge / Brave / Arc 以获得完整 WebGPU 硬件加速），即可立即体验以下三条工作流：

### 1. 瞬时 Rust Wasm 终端与二进制审计 (`QTerminal`)
```bash
kalifetch
uname -a
checksec /opt/samples/vault_auth.elf
wasi-hash sha256 "kali-wasm-v3"
nmap -sV 10.13.37.0/24
```

### 2. 终端流式调用本地 WebGPU 大模型与自主逆向 Agent
```bash
# 查看当前浏览器检测到的 GPU 适配器（FP16 / WGSL 特性）与模型状态
ai --status
ai --models

# 开启 --tools 让本地 GPU 模型自主调用反汇编器审计 ELF 程序
ai --tools "反汇编分析 /opt/samples/vault_auth.elf，总结 checksec 防护情况并梳理认证校验逻辑"
```
> **小贴士：** 你也可以打开桌面上的 **`KaliRE Binary Lab`**，加载 `/opt/samples/vault_auth.elf` 或 `/opt/samples/crackme_xor.elf`，点击顶部工具栏的 **`⚡ Explain with WebGPU AI`** 一键生成逆向分析报告。

### 3. 启动真实 `x86` Linux 6.8.12 硬件虚拟机与 `Virtio-9P` 文件互通
在桌面或左上角 Whisker 菜单中打开 **`x86 Linux 6.8 VM`**（约 3.7 秒完成内核引导），直接运行原生 `i686` Linux 程序：
```bash
uname -a
/usr/local/bin/crackme_x86.elf
nmap -sV 10.13.37.10
echo "Synced from Ring-0 Linux 6.8!" > /mnt/hello_from_x86.txt
```
随后回到桌面 `QTerminal` 或 `Thunar` 文件管理器查看共享目录，即可看到虚拟机通过 `Virtio-9P` 实时写入的文件。

---

## 🧠 浏览器本地 WebGPU 大模型 (`KaliAI`)

`KaliAI` 利用 **W3C WebGPU (`navigator.gpu`)** 直接调用你电脑的显卡算力，在浏览器标签页内 **100% 本地运行量化大语言模型**：

| 推理后端 | 硬件加速路径 | 模型格式与自定义模型支持 | 适用场景 |
| :--- | :--- | :--- | :--- |
| **引擎 A：`WebLLM`** (`@mlc-ai/web-llm` v0.2.89) | Web Worker 内运行 Apache TVM 预编译 WGSL GPU 计算着色器（自动检测 `shader-f16`，仅支持 FP32 的显卡无缝回退至 `q4f32_1`） | 内置 12 款精选模型（`SmolLM2-360M`、`Qwen2.5-Coder-0.5B/1.5B/3B`、`Qwen3-0.6B/1.7B`、`DeepSeek-R1-Distill-Qwen-7B`），持久化缓存于 Cache Storage / IndexedDB | **极致原生 GPU 吞吐**（Apple Silicon M1–M5、NVIDIA RTX、AMD Radeon 实测可达 `40–110+ tok/s`） |
| **引擎 B：`Wllama v4`** (`@wllama/wllama` v4.1.0 / `llama.cpp`) | 自托管 `wllama.wasm` (9.7 MB)，支持 WebGPU 混合卸载 + 128-bit Wasm SIMD 纯 CPU 加速回退 | 支持 HuggingFace 标准 `.gguf` 模型（OPFS 缓存），**并支持直接从电脑硬盘拖拽任意 `.gguf` 模型文件加载运行！** | **全平台通用兼容**（无 WebGPU 的虚拟机/旧浏览器亦可用）及加载私有微调 `.gguf` 模型 |

### 6 大操作系统自主 Agent 工具
在 `KaliAI` 界面开启 **`OS Agent Tools`**（或终端使用 `ai --tools`）后，本地模型可自主调用以下系统能力完成多步分析：
- `disassemble_binary` — 对 VFS 中的 ELF/Wasm 二进制执行节头审计、`checksec`、字符串提取与 `x86`/`x86_64` 反汇编
- `exec_wasm_shell` — 在 Rust Wasm 微内核终端执行诊断或文本处理命令
- `exec_x86_vm` — 通过 `ttyS0` 向运行中的 `Linux 6.8.12` 虚拟机下发原生命令并捕获输出
- `inspect_packets` — 读取虚拟网卡最近捕获的二/三/四层网络数据包摘要
- `read_vfs_file` / `write_vfs_file` — 直接读写虚拟文件系统中的源码、脚本与逆向笔记

---

## 🌐 三模网络栈与全端口真实网络 (`kali-net-relay`)

通过桌面 **`Network & Tunnel Hub`** 可在不重启虚拟机的情况下热切换三种网络模式：

| 网络模式 | GitHub Pages 直接可用？ | 网络能力说明 |
| :--- | :---: | :--- |
| **模式 1：`Wasm NAT`（默认）** | **是（零配置）** | 纯前端用户态 ARP/DHCP/ICMP/TCP/UDP 协议栈、Cloudflare DoH 真实域名解析、`BroadcastChannel` 多浏览器标签页二层组网（开两个标签页即可互相 Ping 通！），并内置 `10.13.37.0/24` 演练靶场 |
| **模式 2：`Public WSS`** | **是（零配置）** | 将虚拟机 `eth0` 桥接至公共 WebSocket 二层虚拟交换机 (`wss://relay.widgetry.org/`) |
| **模式 3：`kali-net-relay`（本地隧道）** | **需本机启动轻量守护进程** | 多路复用宿主操作系统真实 TCP / UDP / ICMP Socket——让浏览器内的 Linux 虚拟机直接访问 `192.168.x.x` 真实局域网、本机 Docker 容器（`10.0.2.2` / `host.kali.internal` 映射宿主机 `127.0.0.1`）以及公网主机 |

### 一行命令开启全端口真实网络（模式 3）
```bash
# 方式 A：零第三方依赖的 Node.js 20+ 单文件守护进程
npm run relay

# 方式 B：原生高性能 Rust 编译版守护进程
npm run relay:rust
```
启动后在桌面 **Network & Tunnel Hub** 切换至 **Mode 3 (`ws://localhost:8787/tunnel`)** 即可建立连接。

---

## 🛠️ 本地构建与目录结构

### 从源码编译与运行
```bash
# 1. 安装 Rust 交叉编译目标（Wasm 微内核、WASI 工具链、i686 静态 Linux musl）
rustup target add wasm32-unknown-unknown wasm32-wasip1 i686-unknown-linux-musl

# 2. 安装前端与本地大模型运行时依赖
npm install

# 3. 启动本地开发服务器 (http://localhost:5173)
npm run dev

# 4. 全量编译 Rust/Wasm/x86 产物、类型检查、打包 dist/ 并运行端到端校验测试
npm run build
npm run test:e2e
```

### 项目目录结构
```text
kali-wasm/
├── crates/
│   ├── kali-kernel/        # Rust Wasm 微内核（POSIX VFS、Shell 解释器、75+ 系统与安全 CLI 工具）
│   ├── kali-sec-wasm/      # ELF32/64 与 Wasm 解析器、checksec、x86/x86_64 反汇编器、Rust 密码学爆破引擎
│   ├── kali-x86-tools/     # 原生静态编译 i686-linux-musl 多合一工具 (kali-box) 与 #![no_std] ELF 样本
│   └── wasi-bins/          # 独立 wasm32-wasip1 标准命令行程序 (sysinfo, hash, xor, ctf)
├── src/
│   ├── ai/                 # WebLLM (WGSL) + Wllama v4 (GGUF) 双推理引擎封装与 6 个 OS Agent 工具
│   ├── vm/                 # v86 Linux 6.8.12 控制器、三模二/三层网络路由器与以太网帧解析器
│   ├── wasm/               # Wasm 微内核客户端、安全引擎桥接层与 WASI Preview 1 运行时
│   ├── desktop/            # Kali Xfce 4.18 窗口管理器、Whisker 菜单、多工作区与 Undercover 伪装模式
│   └── apps/               # QTerminal, Thunar, Mousepad, KaliAI, KaliRE, KaliShark, Zenmap, KaliCrypt, VM 中枢
├── tools/
│   └── kali-net-relay/     # 零依赖 Node.js 版与原生 Rust 版 TCP/UDP/ICMP WebSocket 隧道守护进程
├── public/                 # 预编译 .wasm 核心模块、Linux 6.8.12 内核镜像、i686 ELF 与逆向分析样本
└── docs/
    ├── demos/              # 常见交互操作实机录屏动图 (.gif)
    └── screenshots/        # KaliWasm OS 运行环境高清实拍截图 (.png)
```

---

## 📄 开源协议

本项目基于 [MIT License](https://opensource.org/licenses/MIT) 协议开源 © [overkazaf](https://github.com/overkazaf)。

> **免责声明：** KaliWasm OS 及其内置二进制样本与虚拟 `10.13.37.0/24` 演练靶场仅用于网络安全教学、逆向工程研究、CTF 训练与经合法授权的系统诊断。
