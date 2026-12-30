<div align="center">

# KaliWasm OS

**브라우저 네이티브 Linux 6.8 · Rust WebAssembly 마이크로커널 · 로컬 WebGPU AI 보안 워크벤치**

[![Live Demo](https://img.shields.io/badge/Live_OS-Launch_in_Browser-2b7cff?style=flat-square&logo=googlechrome&logoColor=white)](https://overkazaf.github.io/kali-wasm/)
[![Linux Kernel](https://img.shields.io/badge/Linux_Kernel-6.8.12_i686_(v86_JIT)-f59e0b?style=flat-square&logo=linux&logoColor=white)](https://overkazaf.github.io/kali-wasm/)
[![Rust Wasm](https://img.shields.io/badge/Microkernel-Rust_Wasm32_%2B_WASI-dea584?style=flat-square&logo=rust&logoColor=black)](./crates/)
[![Local WebGPU AI](https://img.shields.io/badge/Local_AI-WebGPU_%2B_llama.cpp_GGUF-10b981?style=flat-square&logo=webgpu&logoColor=white)](./src/ai/)
[![License: MIT](https://img.shields.io/badge/License-MIT-94a3b8?style=flat-square)](https://github.com/overkazaf/kali-wasm)

[English](./README.md) · [简体中文](./README.zh-CN.md) · [日本語](./README.ja.md) · **한국어**

[**🚀 라이브 OS 실행 (`overkazaf.github.io/kali-wasm`)**](https://overkazaf.github.io/kali-wasm/) · [🎬 실시간 동작 데모](#-실시간-동작-데모) · [비주얼 투어](#-비주얼-투어) · [60초 빠른 시작](#-60초-빠른-시작) · [실제 실행 vs 가상화](#-엔지니어링-투명성-실제-실행-vs-가상화-범위) · [로컬 WebGPU AI](#-브라우저-내장-로컬-webgpu-ai-kaliai) · [3모드 네트워크](#-3모드-네트워크-스택-및-호스트-소켓-릴레이)

<br />

<img src="./docs/screenshots/01-hero-desktop.png" alt="KaliWasm OS Xfce 4.18 Desktop Environment" width="100%" />

<sub><b>KaliWasm Xfce 4.18 다크 데스크톱</b> — Whisker 메뉴(<code>01–10</code> 보안 카테고리), 4개 가상 워크스페이스, <code>kali-undercover</code> 위장 모드, 네이티브 WebAssembly 속도로 동작하는 <code>QTerminal</code>을 제공합니다.</sub>

</div>

---

## ✨ 왜 KaliWasm인가? (트라이 엔진 아키텍처 한눈에 보기)

기존의 많은 "브라우저 OS" 데모는 정적인 터미널 목업에 그치거나, GPU 지능 없이 느리게 구동되는 에뮬레이터에 머물러 있습니다. **KaliWasm OS v3.0**은 **클라우드 서버 제로(Zero Cloud Server)**, **API 키 제로(Zero API Key)** 원칙 아래 **3개의 실제 클라이언트 사이드 실행 엔진**을 쾌적한 Kali Linux Xfce 4.18 데스크톱 환경으로 통합했습니다.

| 엔진 | 핵심 기술 | 콜드 부팅 | 주요 담당 워크로드 |
| :--- | :--- | :---: | :--- |
| **⚡ Engine 1: Rust Wasm + WASI** | `wasm32-unknown-unknown` + `wasm32-wasip1` | **`< 100 ms`** | IndexedDB 영속성을 지원하는 즉각적인 POSIX VFS, 75종 이상의 코어 및 보안 CLI 유틸리티, `ELF32/ELF64` `x86/x86_64` 디스어셈블러, `checksec`, 순수 Rust 기반 고속 `Hashcat` 암호 크래킹 |
| **🐧 Engine 2: Ring-0 `x86` Linux 6.8.12 VM (v86 JIT)** | `v86` Wasm JIT + **`Linux 6.8.12 i686`** | **`~3.7 s`** | 정적 빌드된 `i686-linux-musl` ELF 바이너리(`nmap`, `curl`, `nc`, `redis-cli`, `readelf`, `busybox`)를 직접 구동하는 실제 Ring-0 Linux 커널, 실제 커널 `AF_INET` 소켓, 실시간 **`Virtio-9P` (`/mnt`)** 양방향 파일 공유 |
| **🧠 Engine 3: 로컬 WebGPU AI** | `WebLLM` (TVM WGSL) + `Wllama v4` (`llama.cpp` GGUF) | **온디맨드** | 100% 브라우저 내장 GPU/SIMD LLM 추론, 로컬 `.gguf` 모델 드래그 앤 드롭 로드, `KaliRE` 원클릭 바이너리 디컴파일, 스트리밍 `ai` CLI 및 **6종 자율 OS 에이전트 툴** |

---

## 🎬 실시간 동작 데모

실제 브라우저에서 구동 중인 라이브 OS 화면을 직접 녹화한 인터랙티브 스크린캐스트입니다.

<details open>
  <summary><b>1. 데스크톱 부팅, Whisker 메뉴(<code>01–10</code>), 실시간 사이버 레인지 정찰 &amp; <code>Kali-Undercover</code> 위장 모드</b></summary>
  <br />
  <img src="./docs/demos/01-desktop-terminal-undercover.gif" alt="KaliWasm Desktop Boot, Whisker Menu, QTerminal nmap Recon and Kali-Undercover Mode" width="100%" />
  <p><sub>Xfce 4.18 데스크톱 부팅 후 Kali의 <code>01–10</code> 보안 도구 카테고리를 탐색하고, <code>QTerminal</code>에서 <code>nmap -sV</code>로 <code>10.13.37.0/24</code> 대역을 스캔한 뒤 원클릭 <b>Kali-Undercover</b> Windows 데스크톱 위장 모드를 전환합니다.</sub></p>
</details>

<details open>
  <summary><b>2. Ring-0 <code>x86</code> Linux 6.8.12 VM 부팅, 네이티브 <code>i686</code> ELF 실행 &amp; 실시간 <code>Virtio-9P</code> 파일 동기화</b></summary>
  <br />
  <img src="./docs/demos/02-x86-vm-native-elf-9p.gif" alt="Real Ring-0 x86 Linux 6.8.12 VM executing native i686 ELF and syncing files via Virtio-9P" width="100%" />
  <p><sub><code>v86</code> Wasm JIT로 실제 <code>Linux 6.8.12 i686</code> 커널을 부팅하고, Wasm 데스크톱에서 작성한 파일을 <code>Virtio-9P</code>(<code>/mnt/desktop</code>)로 커널 간 즉시 동기화한 뒤 네이티브 <code>i686</code> ELF32 바이너리를 실행합니다.</sub></p>
</details>

<details open>
  <summary><b>3. <code>KaliRE</code> <code>ELF64 x86_64</code> 디스어셈블리 &amp; 원클릭 브라우저 내장 로컬 AI 디컴파일 (<code>KaliAI</code>)</b></summary>
  <br />
  <img src="./docs/demos/03-kalire-disasm-ai-audit.gif" alt="KaliRE ELF64 x86_64 Disassembly and 1-Click Local AI Decompilation" width="100%" />
  <p><sub><code>/opt/samples/vault_auth.elf</code>의 섹션, 섀넌 엔트로피, 문자열 및 <code>verify_access_token</code> 디스어셈블리를 감사한 뒤, <b>⚡ Explain with WebGPU AI</b> 클릭 한 번으로 100% 온디바이스 실시간 토큰 스트리밍 분석을 수행합니다.</sub></p>
</details>

<details open>
  <summary><b>4. 실시간 Layer-2 패킷 캡처 (<code>KaliShark</code>) &amp; 초당 600,000+ H/s 순수 Rust Wasm 해시 크래킹 (<code>KaliCrypt</code>)</b></summary>
  <br />
  <img src="./docs/demos/04-kalishark-kalicrypt-live.gif" alt="KaliShark live packet sniffer and KaliCrypt Rust Wasm hash cracker" width="100%" />
  <p><sub>실시간 <code>eth0</code> 정찰 프레임을 캡처하고 TCP 스트림을 필터링하여 Ethernet/IPv4/TCP 헤더 및 헥스 바이트를 해부한 뒤, 순수 Rust WebAssembly 엔진으로 밀리초 미만에 MD5/SHA-256 해시를 배치 크래킹합니다.</sub></p>
</details>

---

## 📸 비주얼 투어

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/screenshots/02-x86-linux-vm-network.png" alt="Real x86 Linux 6.8.12 VM and 3-Mode Network Hub" width="100%" />
      <p align="center"><b>Ring-0 <code>x86</code> Linux 6.8.12 VM &amp; 3모드 네트워크 허브</b><br /><sub>Wasm JIT로 실제 <code>Linux 6.8.12</code> 커널을 부팅하여 네이티브 <code>i686</code> ELF 바이너리를 실행하고 실시간 <code>eth0</code> L2 프레임 텔레메트리를 모니터링합니다.</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/screenshots/03-kalire-webgpu-ai.png" alt="KaliRE Binary Lab and KaliAI WebGPU Copilot" width="100%" />
      <p align="center"><b><code>KaliRE Binary Lab</code> + <code>KaliAI WebGPU</code> 디컴파일러</b><br /><sub><code>ELF64 x86_64</code> 디스어셈블리, <code>checksec</code> 보호 기법, <code>.rodata</code> 상호참조(xref)를 원클릭 온디바이스 GPU LLM으로 즉시 분석합니다.</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/screenshots/04-zenmap-topology.png" alt="Zenmap Cyber Range Topology and CVE Scanner" width="100%" />
      <p align="center"><b><code>Zenmap</code> 네트워크 토폴로지 &amp; 서비스 탐색</b><br /><sub>인터랙티브 SVG 토폴로지 맵을 통해 <code>10.13.37.0/24</code> 대역의 활성 호스트, 오픈 포트, 서비스 배너를 시각화합니다.</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/screenshots/05-kalishark-kalicrypt.png" alt="KaliShark Packet Sniffer and KaliCrypt Wasm Cracker" width="100%" />
      <p align="center"><b><code>KaliShark</code> L2 패킷 스니퍼 &amp; <code>KaliCrypt</code> 해시 크래커</b><br /><sub>3단 패널 Ethernet/IPv4/TCP 프로토콜 분석기와 초당 <code>625,000+ H/s</code> 성능의 순수 Rust Wasm MD5/NTLM/SHA-256 크래커를 함께 제공합니다.</sub></p>
    </td>
  </tr>
</table>

---

## 🏗️ 시스템 아키텍처

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                  KaliWasm Xfce 4.18 다크 데스크톱 셸 (Desktop Shell)                   │
│   KaliAI WebGPU Copilot • KaliRE • KaliShark • Zenmap • x86 Linux VM • Network Hub     │
├───────────────────────────┬────────────────────────────┬───────────────────────────────┤
│  Engine 1: 로컬 WebGPU AI │  Engine 2: v86 x86 VM      │  Engine 3: Rust Wasm + WASI   │
│  온디바이스 LLM 에이전트  │  - 실제 Linux 6.8.12 i686  │  - 초고속 POSIX VFS + IDB     │
│  - WebLLM (TVM WGSL FP16) │  - 네이티브 i686 ELF 실행  │  - ELF32/64 x86/x64 디스어셈  │
│  - Wllama v4 (llama.cpp   │  - 커널 AF_INET 네트워크   │  - MD5/NTLM/SHA/RC4/XOR/JWT   │
│    WebGPU + Wasm SIMD)    │  - 실시간 Virtio-9P (/mnt) │  - 독립형 WASI CLI 바이너리   │
│  - 로컬 .gguf 드래그&드롭 │                            │                               │
│  - 6종 실시간 OS 에이전트 │                            │                               │
├───────────────────────────┴────────────────────────────┴───────────────────────────────┤
│                 무중단 핫스왑 Layer-2 / Layer-3 가상 스위치 및 패킷 탭                 │
│   Mode 1: Wasm NAT + DoH + L2 탭 메시  │ Mode 2: Public WSS │ Mode 3: kali-net-relay   │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 🔬 엔지니어링 투명성: 실제 실행 vs 가상화 범위

KaliWasm은 보안 및 시스템 엔지니어가 가장 중요하게 여기는 **실제 바이너리·커널 실행 영역**과 **브라우저 샌드박스에 의해 격리된 가상화 영역**을 명확히 구분하여 설계했습니다.

| 서브시스템 | 구현 방식 | 실행 충실도 (Execution Fidelity) |
| :--- | :--- | :--- |
| **`x86` Linux 커널 & ELF 유저랜드** | `v86` Wasm JIT + `buildroot-bzimage68.bin` + 정적 `i686-unknown-linux-musl` 바이너리 (`kali-box`, `#![no_std]` `int 0x80` ELF) | **100% 실제 실행** — 실제 Ring-0 Linux 6.8.12 시스템 콜, 페이지 테이블 및 `eth0` `virtio-net` 드라이버 구동 |
| **데스크톱 ↔ VM 공유 파일시스템** | Linux 6.8 내부 `/mnt`의 양방향 **`Virtio-9P`** 마운트를 데스크톱 Rust VFS 및 IndexedDB와 실시간 연동 | **100% 실제 실행** — `QTerminal`/`Mousepad`에서 작성한 파일이 `x86` VM의 `/mnt`에 즉시 나타나며 역방향 동기화도 실시간 동작 |
| **바이너리 분석 및 디스어셈블리 (`KaliRE`)** | Rust `kali_sec_wasm.wasm` (317 KB): ELF32/ELF64/Wasm 헤더 및 섹션 파서, `checksec`, 섀넌 엔트로피, 테이블 기반 `x86`/`x86_64` 디코더 | **100% 실제 실행** — `/opt/samples/*.elf` 또는 사용자가 업로드·컴파일한 임의 바이너리의 실제 바이트를 직접 파싱 |
| **암호학 및 해시 크래킹 (`KaliCrypt`)** | 순수 Rust Wasm 기반 MD5, NTLM, SHA-1/256/512, HMAC, RC4, XOR 키스트림 추정기, JWT HS256 크래커 | **100% 실제 실행** — Wasm 선형 메모리 상에서 실제 암호학적 다이제스트 연산 수행 (`600k+ H/s`) |
| **WASI Preview 1 CLI 바이너리** | 독립형 `wasm32-wasip1` 바이너리 (`wasi-sysinfo.wasm`, `wasi-hash.wasm`, `wasi-xor.wasm`, `wasi-ctf.wasm`) | **100% 실제 실행** — 자체 구현한 TypeScript WASI Preview 1 시스콜 브리지(`fd_read`, `fd_write`, `args_get`)를 통해 구동 |
| **로컬 LLM 추론 (`KaliAI`)** | `@mlc-ai/web-llm` (WGSL GPU 컴퓨트 셰이더) + `@wllama/wllama` (`llama.cpp` Wasm SIMD / WebGPU) | **100% 실제 온디바이스 AI** — 모델 가중치를 브라우저 Cache / OPFS에 저장하며, 최초 다운로드 이후 완전한 오프라인 실행 지원 |
| **L2 패킷 캡처 & DNS-over-HTTPS** | `virtio-net` 로우 이더넷 프레임 탭(Tap) + Cloudflare DoH (`1.1.1.1`) + `BroadcastChannel` 멀티 탭 L2 스위치 | **실제 L2 프레임 & 실제 DNS** — `KaliShark`가 `eth0`에서 송수신되는 실제 Ethernet/ARP/IPv4/TCP/UDP 패킷 바이트를 분석 |
| **내장 `10.13.37.0/24` 사이버 레인지** | 커널 내장 Rust 및 유저스페이스 TCP/UDP 서비스 응답기 (`gw .1`, `web01 .10`, `db01 .20`, `dc01 .30`, `vault .99`) | **샌드박스 가상 실습 랩** — 별도 백엔드 없이 GitHub Pages 접속 즉시 실습 가능하도록 번들링된 결정론적 오프라인 타깃 대역 |
| **외부 Raw TCP / UDP / ICMP 소켓** | 브라우저 보안 정책상 HTTPS 페이지의 직접 Raw 소켓 생성은 제한되며, **`kali-net-relay`** (Mode 3)로 확장 | **릴레이 경유 100% 실제 호스트 소켓** — `npm run relay` 실행 시 VM 소켓을 실제 LAN, Docker 및 외부 인터넷 호스트로 직접 브리징 |

---

## 🚀 60초 빠른 시작

최신 브라우저(WebGPU 전체 가속을 위해 Chrome / Edge / Brave / Arc 권장)에서 **[https://overkazaf.github.io/kali-wasm/](https://overkazaf.github.io/kali-wasm/)** 을 열고 아래 워크플로를 즉시 실행해 보세요.

### 1. 초고속 Rust Wasm 셸 및 ELF 바이너리 보안 진단 (`QTerminal`)
```bash
kalifetch
uname -a
checksec /opt/samples/vault_auth.elf
wasi-hash sha256 "kali-wasm-v3"
nmap -sV 10.13.37.0/24
```

### 2. 로컬 WebGPU AI 및 자율 리버싱 에이전트 (`QTerminal` 또는 `KaliAI`)
```bash
# 감지된 GPU 어댑터(FP16 / WGSL 지원 여부) 및 활성 모델 상태 확인
ai --status
ai --models

# 로컬 GPU LLM이 스스로 ELF 바이너리를 디스어셈블하고 보안 메커니즘을 분석하도록 지시
ai --tools "Disassemble /opt/samples/vault_auth.elf, summarize checksec protections, and trace the auth logic"
```
> **팁:** 데스크톱에서 **`KaliRE Binary Lab`**을 열고 `/opt/samples/vault_auth.elf` 또는 `/opt/samples/crackme_xor.elf`를 불러온 뒤, 툴바의 **`⚡ Explain with WebGPU AI`** 버튼을 클릭해도 원클릭 AI 리버싱 분석을 실행할 수 있습니다.

### 3. 실제 Ring-0 `x86` Linux 6.8.12 VM 및 `Virtio-9P` 실시간 공유
데스크톱이나 Whisker 메뉴에서 **`x86 Linux 6.8 VM`**을 실행(약 3.7초 내 부팅)한 뒤 네이티브 `i686` Linux 바이너리를 구동해 보세요.
```bash
uname -a
/usr/local/bin/crackme_x86.elf
nmap -sV 10.13.37.10
echo "Synced from Ring-0 Linux 6.8!" > /mnt/hello_from_x86.txt
```
이후 데스크톱의 `QTerminal`에서 `cat /root/hello_from_x86.txt`를 실행하거나 `Thunar` 파일 관리자(`/mnt` 또는 `/root`)를 확인하면 양방향 `Virtio-9P` 실시간 파일 공유를 바로 확인할 수 있습니다.

---

## 🧠 브라우저 내장 로컬 WebGPU AI (`KaliAI`)

`KaliAI`는 양자화된 대규모 언어 모델(LLM)을 **100% 브라우저 탭 내부 로컬 자원**만으로 구동합니다. OpenAI/Anthropic API 키나 외부 텔레메트리 전송이 전혀 없으며 서버 비용도 발생하지 않습니다.

| 런타임 백엔드 | 하드웨어 가속 경로 | 지원 모델 및 커스텀 가중치 | 최적 활용 시나리오 |
| :--- | :--- | :--- | :--- |
| **Engine A: `WebLLM`** (`@mlc-ai/web-llm` v0.2.89) | 전용 Web Worker 기반 Apache TVM WGSL GPU 컴퓨트 셰이더 (`shader-f16` 자동 감지 및 `q4f32_1` 자동 폴백) | Cache Storage / IndexedDB에 캐싱되는 12종 엄선 프리셋 (`SmolLM2-360M`, `Qwen2.5-Coder-0.5B/1.5B/3B`, `Qwen3-0.6B/1.7B`, `DeepSeek-R1-Distill-Qwen-7B`) | **최대 GPU 추론 처리량** (Apple Silicon M1–M5, NVIDIA RTX, AMD Radeon 환경에서 `40–110+ tok/s`) |
| **Engine B: `Wllama v4`** (`@wllama/wllama` v4.1.0 / `llama.cpp`) | 자체 호스팅 `wllama.wasm` (9.7 MB) 기반 WebGPU 하이브리드 오프로드 + 128비트 Wasm SIMD CPU 연산 | OPFS에 캐싱되는 HuggingFace `.gguf` 모델 **+ 로컬 디스크의 임의 `.gguf` 파일 드래그 앤 드롭 로드** | **범용 호환 폴백** (WebGPU 미지원 환경 포함) 및 커스텀 파인튜닝 `.gguf` 모델 실행 |

### 자율 OS 에이전트 툴 (6종)
**`OS Agent Tools`** 토글을 활성화하거나 `ai --tools` 플래그를 사용하면, 로컬 LLM이 6가지 구조화된 시스템 툴을 호출하여 라이브 OS를 직접 점검하고 제어합니다.
- `disassemble_binary` — ELF/Wasm 헤더 감사, `checksec`, 문자열 상호참조(xref) 및 `x86`/`x86_64` 디스어셈블리 수행
- `exec_wasm_shell` — Rust Wasm 마이크로커널 셸 내부 명령어 실행
- `exec_x86_vm` — 구동 중인 `Linux 6.8.12` 하드웨어 VM의 `ttyS0` 직렬 콘솔로 명령을 전송하고 표준 출력을 수집
- `inspect_packets` — 가상 이더넷 탭에서 최근 캡처된 Layer-2/3/4 패킷 프레임 조회
- `read_vfs_file` / `write_vfs_file` — POSIX VFS에서 분석 보고서, 스크립트 및 노트를 직접 읽기/쓰기

---

## 🌐 3모드 네트워크 스택 및 호스트 소켓 릴레이

재부팅 없이 **`Network & Tunnel Hub`**에서 실시간으로 네트워크 백엔드를 전환할 수 있습니다.

| 네트워크 모드 | GitHub Pages 즉시 동작 | 주요 기능 및 연결 범위 |
| :--- | :---: | :--- |
| **Mode 1: `Wasm NAT` (기본값)** | **지원 (설정 불필요)** | 유저스페이스 ARP/DHCP/ICMP/TCP/UDP 스택, Cloudflare DoH 기반 실제 DNS 해석, `BroadcastChannel` 멀티 탭 L2 이더넷 메시(두 탭을 열어 VM 간 `ping` 통신 가능), 내장 `10.13.37.0/24` 사이버 레인지 |
| **Mode 2: `Public WSS`** | **지원 (설정 불필요)** | `eth0` 인터페이스를 공용 WebSocket Layer-2 가상 스위치(`wss://relay.widgetry.org/`)에 브리징 |
| **Mode 3: `kali-net-relay`** | **로컬 사이드카 (`localhost:8787`)** | 멀티플렉싱된 실제 호스트 OS TCP, UDP, ICMP 소켓 터널 — 브라우저 VM을 `192.168.x.x` 사설 LAN 호스트, 로컬 Docker 컨테이너(`10.0.2.2` / `host.kali.internal` → `127.0.0.1`) 및 외부 호스트에 직접 연결 |

### `kali-net-relay` 실행하기 (Mode 3)
```bash
# 옵션 A: 외부 의존성 없는 단일 파일 Node.js 20+ 릴레이 데몬
npm run relay

# 옵션 B: 네이티브 고성능 Rust 릴레이 바이너리
npm run relay:rust
```
데몬 실행 후 데스크톱의 **Network & Tunnel Hub**에서 **Mode 3 (`ws://localhost:8787/tunnel`)** 을 선택하면 즉시 연결됩니다.

---

## 🛠️ 소스 빌드 및 프로젝트 구조

### 사전 요구 사항 및 로컬 빌드
```bash
# 1. Rust 크로스 컴파일 타깃 설치 (Wasm 마이크로커널, WASI 유저랜드, i686 Linux musl)
rustup target add wasm32-unknown-unknown wasm32-wasip1 i686-unknown-linux-musl

# 2. 프런트엔드 및 WebGPU 런타임 의존성 설치
npm install

# 3. 로컬 Vite 개발 서버 실행 (http://localhost:5173)
npm run dev

# 4. 모든 Rust/Wasm/x86 타깃 컴파일, 타입 체크, 프로덕션 dist/ 번들링 및 E2E 검증
npm run build
npm run test:e2e
```

### 저장소 디렉터리 구조
```text
kali-wasm/
├── crates/
│   ├── kali-kernel/        # Rust Wasm 마이크로커널 (POSIX VFS, 셸, 75종 이상의 코어 및 보안 CLI 도구)
│   ├── kali-sec-wasm/      # ELF32/64 & Wasm 파서, checksec, x86/x86_64 디스어셈블러, Rust 암호화 엔진
│   ├── kali-x86-tools/     # 네이티브 정적 i686-linux-musl 멀티콜 바이너리(kali-box) 및 #![no_std] ELF
│   └── wasi-bins/          # 독립형 wasm32-wasip1 CLI 바이너리 (sysinfo, hash, xor, ctf)
├── src/
│   ├── ai/                 # 듀얼 엔진 WebLLM(WGSL) + Wllama v4(GGUF) 런타임 및 6종 OS 에이전트 툴
│   ├── vm/                 # v86 Linux 6.8.12 컨트롤러, 3모드 L2/L3 네트워크 라우터 및 프레임 분석기
│   ├── wasm/               # Wasm 마이크로커널 클라이언트, 보안 엔진 브리지 및 WASI Preview 1 런타임
│   ├── desktop/            # Kali Xfce 4.18 윈도우 매니저, Whisker 메뉴, 워크스페이스 및 Undercover 모드
│   └── apps/               # QTerminal, Thunar, Mousepad, KaliAI, KaliRE, KaliShark, Zenmap, KaliCrypt, VM Hub
├── tools/
│   └── kali-net-relay/     # 무의존성 Node.js 및 네이티브 Rust 기반 TCP/UDP/ICMP WebSocket 터널 데몬
├── public/                 # 컴파일된 .wasm 바이너리, Linux 6.8.12 bzImage, i686 ELF 및 실습 샘플 바이너리
└── docs/
    ├── demos/              # 실시간 라이브 OS 구동 인터랙티브 GIF 스크린캐스트
    └── screenshots/        # 라이브 KaliWasm OS 구동 환경 고해상도 정적 스크린샷
```

---

## 📄 라이선스

본 프로젝트는 [MIT License](https://opensource.org/licenses/MIT) © [overkazaf](https://github.com/overkazaf)에 따라 배포됩니다.

> **면책 조항 (Disclaimer):** KaliWasm OS와 번들링된 실습용 샘플 바이너리 및 가상 `10.13.37.0/24` 사이버 레인지는 오직 보안 교육, 리버스 엔지니어링 연구, CTF 훈련 및 정당하게 인가된 시스템 진단 목적으로만 설계되었습니다.
