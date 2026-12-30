<div align="center">

# KaliWasm OS

**ブラウザネイティブ Linux 6.8 · Rust WebAssembly マイクロカーネル · ローカル WebGPU AI セキュリティワークベンチ**

[![Live Demo](https://img.shields.io/badge/Live_OS-Launch_in_Browser-2b7cff?style=flat-square&logo=googlechrome&logoColor=white)](https://overkazaf.github.io/kali-wasm/)
[![Linux Kernel](https://img.shields.io/badge/Linux_Kernel-6.8.12_i686_(v86_JIT)-f59e0b?style=flat-square&logo=linux&logoColor=white)](https://overkazaf.github.io/kali-wasm/)
[![Rust Wasm](https://img.shields.io/badge/Microkernel-Rust_Wasm32_%2B_WASI-dea584?style=flat-square&logo=rust&logoColor=black)](./crates/)
[![Local WebGPU AI](https://img.shields.io/badge/Local_AI-WebGPU_%2B_llama.cpp_GGUF-10b981?style=flat-square&logo=webgpu&logoColor=white)](./src/ai/)
[![License: MIT](https://img.shields.io/badge/License-MIT-94a3b8?style=flat-square)](https://github.com/overkazaf/kali-wasm)

[English](./README.md) · [简体中文](./README.zh-CN.md) · **日本語** · [한국어](./README.ko.md)

[**🚀 Live OS を起動 (`overkazaf.github.io/kali-wasm`)**](https://overkazaf.github.io/kali-wasm/) · [🎬 ライブ操作デモ](#-ライブ操作デモ) · [ビジュアルツアー](#-ビジュアルツアー) · [クイックスタート](#-60秒クイックスタート) · [ネイティブ実行 vs 仮想化](#-技術的透明性-実機ネイティブ実行-vs-ブラウザ仮想化) · [ローカル WebGPU AI](#-ブラウザ内ローカル-webgpu-ai-kaliai) · [ネットワークスタック](#-3モード-ネットワークスタック--ホストリレー)

<br />

<img src="./docs/screenshots/01-hero-desktop.png" alt="KaliWasm OS Xfce 4.18 Desktop Environment" width="100%" />

<sub><b>KaliWasm Xfce 4.18 ダークデスクトップ</b> — Whisker Menu（<code>01–10</code> セキュリティカテゴリ）、4つの仮想ワークスペース、<code>kali-undercover</code> 偽装モード、WebAssembly ネイティブ速度で動作する <code>QTerminal</code>。</sub>

</div>

---

## ✨ なぜ KaliWasm なのか？（トライエンジン・アーキテクチャ）

従来の「ブラウザ OS」の多くは、単なる静的なターミナル風モックアップか、GPU 推論機能を持たない低速なフルシステムエミュレータに留まっていました。**KaliWasm OS v3.0** は、軽快な Kali Linux Xfce 4.18 デスクトップ環境の下に **3つの実動クライアントサイド実行エンジン** を統合しています。**クラウドサーバー不要・API キー不要**で、すべてがブラウザタブ内で完結します。

| エンジン | コア技術 | コールドブート | 主な役割・提供機能 |
| :--- | :--- | :---: | :--- |
| **⚡ Engine 1: `Rust Wasm + WASI`** | `wasm32-unknown-unknown` + `wasm32-wasip1` | **`< 100 ms`** | 即時起動の POSIX VFS（IndexedDB 永続化対応）、75種以上のコア＆セキュリティ CLI ユーティリティ、`ELF32/ELF64` `x86/x86_64` 逆アセンブラ、`checksec`、高速 Pure-Rust 製 `Hashcat` 暗号クラッカー |
| **🐧 Engine 2: `Ring-0 x86 Linux 6.8.12 VM (v86 JIT)`** | `v86` Wasm JIT + **`Linux 6.8.12 i686`** | **`~3.7 s`** | 本物の Ring-0 Linux カーネル上で静的リンク済み `i686-linux-musl` ELF バイナリ（`nmap`、`curl`、`nc`、`redis-cli`、`readelf`、`busybox`）を実行。実カーネル `AF_INET` ソケットおよび **`Virtio-9P` (`/mnt`)** リアルタイムファイル共有に対応 |
| **🧠 Engine 3: ローカル WebGPU AI** | `WebLLM` (TVM WGSL) + `Wllama v4` (`llama.cpp` GGUF) | **オンデマンド** | 100% ブラウザ内 GPU/SIMD LLM 推論、ローカル `.gguf` ファイルのドラッグ＆ドロップ読み込み、`KaliRE` ワンクリック逆コンパイル解析、ストリーミング `ai` CLI、および **6種の自律型 OS エージェントツール** |

---

## 🎬 ライブ操作デモ

稼働中のブラウザ OS から直接録画したインタラクティブな実機操作スクリーンキャストです。

<details open>
  <summary><b>1. デスクトップ起動、Whisker Menu（<code>01–10</code>）、サイバーレンジ調査 &amp; <code>Kali-Undercover</code> 偽装モード</b></summary>
  <br />
  <img src="./docs/demos/01-desktop-terminal-undercover.gif" alt="KaliWasm Desktop Boot, Whisker Menu, QTerminal nmap Recon and Kali-Undercover Mode" width="100%" />
  <p><sub>Xfce 4.18 デスクトップへのブート、Kali の <code>01–10</code> セキュリティツールカテゴリの閲覧、<code>QTerminal</code> での <code>nmap -sV</code> による <code>10.13.37.0/24</code> スキャン、およびワンクリックで Windows 風デスクトップへ切り替える <b>Kali-Undercover</b> 偽装モードの動作。</sub></p>
</details>

<details open>
  <summary><b>2. Ring-0 <code>x86</code> Linux 6.8.12 VM 起動、ネイティブ <code>i686</code> ELF 実行 &amp; <code>Virtio-9P</code> リアルタイムファイル同期</b></summary>
  <br />
  <img src="./docs/demos/02-x86-vm-native-elf-9p.gif" alt="Real Ring-0 x86 Linux 6.8.12 VM executing native i686 ELF and syncing files via Virtio-9P" width="100%" />
  <p><sub><code>v86</code> Wasm JIT 上で本物の <code>Linux 6.8.12 i686</code> を起動し、Wasm デスクトップ側で作成したファイルを <code>Virtio-9P</code>（<code>/mnt/desktop</code>）経由でカーネル間へ瞬時に同期したうえで、ネイティブ <code>i686</code> ELF32 バイナリを実行。</sub></p>
</details>

<details open>
  <summary><b>3. <code>KaliRE</code> <code>ELF64 x86_64</code> 逆アセンブル &amp; ワンクリック・ブラウザ内ローカル AI 逆コンパイル（<code>KaliAI</code>）</b></summary>
  <br />
  <img src="./docs/demos/03-kalire-disasm-ai-audit.gif" alt="KaliRE ELF64 x86_64 Disassembly and 1-Click Local AI Decompilation" width="100%" />
  <p><sub><code>/opt/samples/vault_auth.elf</code> のセクション構造、シャノンエントロピー、文字列、および <code>verify_access_token</code> 関数の逆アセンブル結果を検査し、<b>⚡ Explain with WebGPU AI</b> のクリックで 100% オンデバイスのリアルタイム推論ストリーミングを実行。</sub></p>
</details>

<details open>
  <summary><b>4. ライブ Layer-2 パケットキャプチャ（<code>KaliShark</code>）&amp; 600,000+ H/s Pure-Rust Wasm ハッシュ解析（<code>KaliCrypt</code>）</b></summary>
  <br />
  <img src="./docs/demos/04-kalishark-kalicrypt-live.gif" alt="KaliShark live packet sniffer and KaliCrypt Rust Wasm hash cracker" width="100%" />
  <p><sub><code>eth0</code> を流れるスキャンフレームをライブキャプチャして TCP ストリームをフィルタリングし、Ethernet/IPv4/TCP ヘッダと 16進ダンプを検査するとともに、Pure-Rust WebAssembly で MD5/SHA-256 ハッシュをミリ秒未満で一括クラック。</sub></p>
</details>

---

## 📸 ビジュアルツアー

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/screenshots/02-x86-linux-vm-network.png" alt="Real x86 Linux 6.8.12 VM and 3-Mode Network Hub" width="100%" />
      <p align="center"><b>Ring-0 <code>x86</code> Linux 6.8.12 VM &amp; 3モード Network Hub</b><br /><sub>Wasm JIT 上で本物の <code>Linux 6.8.12</code> をブートし、<code>eth0</code> L2 フレームのリアルタイム統計を監視しながらネイティブ <code>i686</code> ELF バイナリを実行。</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/screenshots/03-kalire-webgpu-ai.png" alt="KaliRE Binary Lab and KaliAI WebGPU Copilot" width="100%" />
      <p align="center"><b><code>KaliRE Binary Lab</code> + <code>KaliAI WebGPU</code> デコンパイラ</b><br /><sub><code>ELF64 x86_64</code> 逆アセンブル結果、<code>checksec</code> 保護フラグ、<code>.rodata</code> 相互参照をオンデバイス GPU LLM でワンクリック解析。</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/screenshots/04-zenmap-topology.png" alt="Zenmap Cyber Range Topology and CVE Scanner" width="100%" />
      <p align="center"><b><code>Zenmap</code> ネットワークトポロジ &amp; サービス探索</b><br /><sub>インタラクティブ SVG トポロジマップにより、<code>10.13.37.0/24</code> 内の稼働ホスト、開放ポート、サービスバナーを視覚化。</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/screenshots/05-kalishark-kalicrypt.png" alt="KaliShark Packet Sniffer and KaliCrypt Wasm Cracker" width="100%" />
      <p align="center"><b><code>KaliShark</code> L2 パケットスニファ &amp; <code>KaliCrypt</code> ハッシュクラッカー</b><br /><sub>3ペイン構成の Ethernet/IPv4/TCP プロトコルディセクタと、<code>625,000+ H/s</code> で動作する Pure-Rust Wasm 製 MD5/NTLM/SHA-256 クラッカー。</sub></p>
    </td>
  </tr>
</table>

---

## 🏗️ システムアーキテクチャ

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

- **上位デスクトップ層**: Kali Xfce 4.18 ウィンドウマネージャが GUI アプリ群・ターミナル・VFS を統合管理。
- **中間トライエンジン層**: ローカル WebGPU AI（`WebLLM` / `Wllama v4`）、Ring-0 ハードウェア仮想化 VM（`Linux 6.8.12`）、および Rust Wasm マイクロカーネル（`WASI Preview 1` 対応）が `Virtio-9P` 共有ファイルシステムとシリアルコンソールを介して密結合で連携。
- **下位ネットワーク層**: ホットスイッチ対応の L2/L3 仮想スイッチ＆パケットタップが `eth0` フレームを中継・解析。

---

## 🔬 技術的透明性: 実機ネイティブ実行 vs ブラウザ仮想化

KaliWasm は、**何が実際にバイナリ・カーネルレベルで実行されているか**、そして**何がブラウザのセキュリティ境界内で仮想化・サンドボックス化されているか**を正確に把握したいセキュリティエンジニア・システムエンジニア向けに設計されています。

| サブシステム | 実装方式 | 実行の忠実度（Fidelity） |
| :--- | :--- | :--- |
| **`x86` Linux カーネル & ELF ユーザランド** | `v86` Wasm JIT + `buildroot-bzimage68.bin` + 静的 `i686-unknown-linux-musl` バイナリ（`kali-box`、`#![no_std]` `int 0x80` ELF 群） | **100% 実実行** — 本物の Ring-0 Linux 6.8.12 システムコール、ページテーブル、`eth0` `virtio-net` ドライバが稼働 |
| **デスクトップ ↔ VM 共有ファイルシステム** | Linux 6.8 内の `/mnt` にマウントされた双方向 **`Virtio-9P`** をデスクトップ側の Rust VFS & IndexedDB と同期 | **100% 実実行** — `QTerminal` や `Mousepad` で書き込んだファイルが `x86` VM 内の `/mnt` にリアルタイム反映（逆方向も同様） |
| **バイナリ解析 & 逆アセンブル (`KaliRE`)** | Rust 製 `kali_sec_wasm.wasm`（317 KB）: ELF32/ELF64/Wasm ヘッダ・セクションパーサ、`checksec`、シャノンエントロピー計算、テーブル駆動 `x86`/`x86_64` デコーダ | **100% 実バイナリ解析** — `/opt/samples/*.elf` やアップロード・コンパイルした任意のバイナリの実バイト列を直接デコード |
| **暗号演算 & ハッシュ解析 (`KaliCrypt`)** | Pure-Rust Wasm による MD5、NTLM、SHA-1/256/512、HMAC、RC4、XOR キーストリーム推定、JWT HS256 クラッカー | **100% 実暗号演算** — Wasm 線形メモリ上で本物の暗号ハッシュ・ダイジェストを高速計算（`600k+ H/s`） |
| **WASI Preview 1 CLI バイナリ** | スタンドアロン `wasm32-wasip1` バイナリ（`wasi-sysinfo.wasm`、`wasi-hash.wasm`、`wasi-xor.wasm`、`wasi-ctf.wasm`） | **100% 実 WASI 実行** — カスタム TypeScript 製 WASI Preview 1 システムコールブリッジ（`fd_read`、`fd_write`、`args_get`）経由で動作 |
| **ローカル LLM 推論 (`KaliAI`)** | `@mlc-ai/web-llm`（WGSL GPU コンピュートシェーダ）+ `@wllama/wllama`（`llama.cpp` Wasm SIMD / WebGPU） | **100% オンデバイス AI 推論** — モデル重みはブラウザの Cache Storage / OPFS に保存され、初回ダウンロード後は完全オフラインで推論可能 |
| **L2 パケットキャプチャ & DNS-over-HTTPS** | `virtio-net` 上の生 Ethernet フレームタップ + Cloudflare DoH（`1.1.1.1`）+ `BroadcastChannel` マルチタブ L2 スイッチ | **実 L2 フレーム & 実 DNS 解決** — `eth0` が送受信する実際の Ethernet/ARP/IPv4/TCP/UDP バイト列を `KaliShark` がパケット解析 |
| **内蔵 `10.13.37.0/24` サイバーレンジ** | Rust カーネル内およびユーザ空間の TCP/UDP サービスレスポンダ（`gw .1`、`web01 .10`、`db01 .20`、`dc01 .30`、`vault .99`） | **サンドボックス仮想ラボ** — バックエンド不要で GitHub Pages 上から即座に検証・演習できる決定論的オフラインターゲット環境 |
| **外部への生 TCP / UDP / ICMP ソケット** | ブラウザのセキュリティ仕様により HTTPS ページからの直接 Raw ソケット送出は不可。**`kali-net-relay`**（Mode 3）で解放 | **リレー経由で 100% 実ホストソケット通信** — `npm run relay` 起動により、VM のソケットを実 LAN・Docker・外部インターネットホストへ直接ブリッジ |

---

## 🚀 60秒クイックスタート

モダンブラウザ（フル WebGPU アクセラレーションを利用するため Chrome / Edge / Brave / Arc を推奨）で **[https://overkazaf.github.io/kali-wasm/](https://overkazaf.github.io/kali-wasm/)** を開き、以下のワークフローをすぐにお試しいただけます。

### 1. 即時起動の Rust Wasm シェル & バイナリ監査 (`QTerminal`)
```bash
kalifetch
uname -a
checksec /opt/samples/vault_auth.elf
wasi-hash sha256 "kali-wasm-v3"
nmap -sV 10.13.37.0/24
```

### 2. ローカル WebGPU AI & 自律型リバースエンジニアリング・エージェント (`QTerminal` または `KaliAI`)
```bash
# 検出された GPU アダプタ（FP16 / WGSL 対応状況）とアクティブなモデルを確認
ai --status
ai --models

# ローカル GPU LLM に ELF バイナリの自律逆アセンブルと保護機構の監査を指示
ai --tools "Disassemble /opt/samples/vault_auth.elf, summarize checksec protections, and trace the auth logic"
```
> **ヒント:** デスクトップから **`KaliRE Binary Lab`** を開き、`/opt/samples/vault_auth.elf` や `/opt/samples/crackme_xor.elf` を読み込んでツールバーの **`⚡ Explain with WebGPU AI`** をクリックすることでも、ワンクリックで逆アセンブル解析を実行できます。

### 3. 本物の Ring-0 `x86` Linux 6.8.12 VM & `Virtio-9P` 双方向同期
デスクトップまたは Whisker Menu から **`x86 Linux 6.8 VM`** を起動し（約3.7秒でブート完了）、ネイティブ `i686` Linux バイナリを実行します。
```bash
uname -a
/usr/local/bin/crackme_x86.elf
nmap -sV 10.13.37.10
echo "Synced from Ring-0 Linux 6.8!" > /mnt/hello_from_x86.txt
```
その後、デスクトップ側の `QTerminal` で `cat /root/hello_from_x86.txt` を実行するか `Thunar` ファイルマネージャ（または `/mnt`）を確認すると、`Virtio-9P` によるリアルタイム双方向ファイル共有を確認できます。

---

## 🧠 ブラウザ内ローカル WebGPU AI (`KaliAI`)

`KaliAI` は量子化された大規模言語モデル（LLM）を **ブラウザタブ内で 100% ローカル実行**します。OpenAI / Anthropic 等の API キーは不要で、テレメトリ送信やサーバーコストも一切発生しません。

| 推論ランタイム | アクセラレーション経路 | 対応モデル & カスタム重み | 最適な用途 |
| :--- | :--- | :--- | :--- |
| **Engine A: `WebLLM`** (`@mlc-ai/web-llm` v0.2.89) | 専用 Web Worker 内の Apache TVM WGSL GPU コンピュートシェーダ（`shader-f16` 自動検出・未対応時は `q4f32_1` へ自動フォールバック） | Cache Storage / IndexedDB にキャッシュされる 12種の厳選プリセット（`SmolLM2-360M`、`Qwen2.5-Coder-0.5B/1.5B/3B`、`Qwen3-0.6B/1.7B`、`DeepSeek-R1-Distill-Qwen-7B`） | **ピーク GPU スループット重視**（Apple Silicon M1–M5、NVIDIA RTX、AMD Radeon 等で `40–110+ tok/s`） |
| **Engine B: `Wllama v4`** (`@wllama/wllama` v4.1.0 / `llama.cpp`) | セルフホスト型 `wllama.wasm`（9.7 MB）による WebGPU ハイブリッドオフロード + 128-bit Wasm SIMD CPU 実行 | OPFS にキャッシュされる HuggingFace `.gguf` モデル **＋ ローカルディスク上の任意の `.gguf` ファイルをドラッグ＆ドロップで直接ロード** | **汎用フォールバック**（WebGPU 非対応環境でも動作）および独自ファインチューニング済み `.gguf` モデルの実行 |

### 自律型 OS エージェントツール（6種）
**`OS Agent Tools`** を有効化（または `ai --tools` を実行）すると、ローカル LLM が以下の 6つの構造化ツールを呼び出して稼働中の OS を自律的に調査・操作します。
- `disassemble_binary` — ELF/Wasm ヘッダ監査、`checksec`、文字列相互参照（xrefs）、`x86`/`x86_64` 逆アセンブルを実行
- `exec_wasm_shell` — Rust Wasm マイクロカーネルシェル内で診断・解析コマンドを実行
- `exec_x86_vm` — 稼働中の `Linux 6.8.12` ハードウェア VM へ `ttyS0` 経由でコマンドを送信し標準出力を取得
- `inspect_packets` — 仮想 Ethernet タップ上でキャプチャされた直近の Layer-2/3/4 フレームを検査
- `read_vfs_file` — POSIX VFS からレポート、設定ファイル、スクリプトを直接読み取り
- `write_vfs_file` — 解析レポートやスクリプト、メモを POSIX VFS へ直接書き込み

---

## 🌐 3モード ネットワークスタック & ホストリレー

**`Network & Tunnel Hub`** から、OS を再起動することなくネットワークバックエンドをライブ切り替えできます。

| モード | GitHub Pages 単体動作 | 機能・特徴 |
| :--- | :---: | :--- |
| **Mode 1: `Wasm NAT`（デフォルト）** | **対応（設定不要）** | ユーザ空間 ARP/DHCP/ICMP/TCP/UDP スタック、Cloudflare DoH による実 DNS 解決、`BroadcastChannel` マルチタブ L2 Ethernet メッシュ（2つのタブを開いて VM 間で `ping` 通信が可能！）、および内蔵 `10.13.37.0/24` サイバーレンジ |
| **Mode 2: `Public WSS`** | **対応（設定不要）** | `eth0` をパブリック WebSocket Layer-2 仮想スイッチ（`wss://relay.widgetry.org/`）へブリッジ接続 |
| **Mode 3: `kali-net-relay`** | **ローカルサイドカー (`localhost:8787`)** | ホスト OS の実 TCP・UDP・ICMP ソケットを多重化トンネル接続。ブラウザ内 VM から `192.168.x.x` の実 LAN ホスト、ローカル Docker コンテナ（`10.0.2.2` / `host.kali.internal` → `127.0.0.1`）、外部ホストへ直接通信可能 |

### `kali-net-relay` の起動方法（Mode 3）
```bash
# 方法 A: 外部依存ゼロの Node.js 20+ シングルファイルリレー
npm run relay

# 方法 B: ネイティブ実装の高性能 Rust リレーバイナリ
npm run relay:rust
```
起動後、デスクトップの **Network & Tunnel Hub** 内で **Mode 3 (`ws://localhost:8787/tunnel`)** を選択してください。

---

## 🛠️ ソースからのビルド & リポジトリ構成

### 前提条件 & ローカルビルド手順
```bash
# 1. Rust クロスコンパイルターゲットの追加（Wasm マイクロカーネル、WASI ユーザランド、i686 Linux musl）
rustup target add wasm32-unknown-unknown wasm32-wasip1 i686-unknown-linux-musl

# 2. フロントエンド & WebGPU ランタイム依存パッケージのインストール
npm install

# 3. ローカル Vite 開発サーバーの起動 (http://localhost:5173)
npm run dev

# 4. 全 Rust/Wasm/x86 ターゲットのビルド、型チェック、本番用 dist/ バンドル生成、E2E テスト実行
npm run build
npm run test:e2e
```

### リポジトリ構成
```text
kali-wasm/
├── crates/
│   ├── kali-kernel/        # Rust Wasm マイクロカーネル (POSIX VFS、シェル、75種以上のコア & セキュリティ CLI)
│   ├── kali-sec-wasm/      # ELF32/64 & Wasm パーサ、checksec、x86/x86_64 逆アセンブラ、Rust 暗号エンジン
│   ├── kali-x86-tools/     # ネイティブ静的 i686-linux-musl マルチコールバイナリ (kali-box) & #![no_std] ELF 群
│   └── wasi-bins/          # スタンドアロン wasm32-wasip1 CLI バイナリ (sysinfo, hash, xor, ctf)
├── src/
│   ├── ai/                 # デュアルエンジン WebLLM (WGSL) + Wllama v4 (GGUF) ランタイム & 6種の OS エージェントツール
│   ├── vm/                 # v86 Linux 6.8.12 コントローラ、3モード L2/L3 ルータ & フレームディセクタ
│   ├── wasm/               # Wasm マイクロカーネルクライアント、セキュリティエンジンブリッジ & WASI Preview 1 ランタイム
│   ├── desktop/            # Kali Xfce 4.18 ウィンドウマネージャ、Whisker Menu、ワークスペース & Undercover モード
│   └── apps/               # QTerminal, Thunar, Mousepad, KaliAI, KaliRE, KaliShark, Zenmap, KaliCrypt, VM Hub
├── tools/
│   └── kali-net-relay/     # 依存ゼロの Node.js 版 & ネイティブ Rust 版 TCP/UDP/ICMP WebSocket トンネルデーモン
├── public/                 # コンパイル済み .wasm バイナリ、Linux 6.8.12 bzImage、i686 ELF & 解析用サンプルバイナリ
└── docs/
    ├── demos/              # 実機操作を録画したアニメーション GIF ライブスクリーンキャスト
    └── screenshots/        # KaliWasm OS 実稼働環境の高解像度スクリーンショット
```

---

## 📄 ライセンス

[MIT License](https://opensource.org/licenses/MIT) © [overkazaf](https://github.com/overkazaf) のもとで公開されています。

> **免責事項（Disclaimer）:** KaliWasm OS、同梱されているサンプルバイナリ、および仮想 `10.13.37.0/24` サイバーレンジは、セキュリティ教育、リバースエンジニアリング研究、CTF トレーニング、および正当な権限に基づくシステム診断のみを目的として設計されています。
