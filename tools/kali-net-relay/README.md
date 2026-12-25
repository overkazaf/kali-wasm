# `kali-net-relay` — Cross-Platform Unrestricted L3/L4 Network Tunnel Daemon

`kali-net-relay` bridges the KaliWasm OS in-browser Linux 6.8 virtual machine to real host OS sockets over a multiplexed RFC 6455 WebSocket tunnel (`ws://127.0.0.1:8787/tunnel`), unlocking **unrestricted real TCP, UDP, and ICMP network access** to:

- Public Internet hosts (`curl`, `wget`, `nc`, `nmap`, `dig`, `whois`, TLS/HTTPS)
- Local LAN targets (`192.168.x.x`, `10.x.x.x`, `172.16.x.x`)
- Localhost lab containers (`127.0.0.1` Docker / Vulhub / DVWA / Juice Shop)

Two 100% wire-compatible, **zero-dependency** implementations are included:

1. **Node.js 20/22+ Single-File Relay** (`kali-net-relay.mjs`) — pure Node standard library, zero `npm install`.
2. **Rust Native Relay** (`Cargo.toml` + `src/main.rs`) — pure Rust `std`, zero external crates, ~530 KB stripped native binary.

---

## Quick Start

### Option A: Zero-Dependency Node.js (20/22+)

```bash
node tools/kali-net-relay/kali-net-relay.mjs
```

### Option B: Standalone Native Rust Binary

```bash
cargo build --manifest-path tools/kali-net-relay/Cargo.toml --release
./tools/kali-net-relay/target/release/kali-net-relay
```

By default, the daemon listens on `http://127.0.0.1:8787`:

- **Hosted Mode (Chrome / Edge / Brave):** Open `https://overkazaf.github.io/kali-wasm/` — Chrome Private Network Access (`Access-Control-Allow-Private-Network: true`) allows KaliWasm OS to detect `http://127.0.0.1:8787/health` and upgrade `ws://127.0.0.1:8787/tunnel` automatically.
- **Direct Local UI Mode (Safari / Firefox / Offline):** Build the frontend (`npm run build` -> `dist/`) and open `http://127.0.0.1:8787/` directly in any browser. The relay serves `../../dist` with `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: credentialless`, and `application/wasm` MIME types.

---

## CLI Options & Environment Variables

| Flag | Env Fallback | Default | Description |
| :--- | :--- | :--- | :--- |
| `--host <addr>`, `-H` | `HOST` | `127.0.0.1` | Address to bind HTTP & WebSocket listener |
| `--port <port>`, `-p` | `PORT` | `8787` | TCP port to listen on |
| `--allow-lan` | — | Enabled on `127.0.0.1` | Allow private, LAN, and loopback target addresses |
| `--block-private` | — | Disabled on `127.0.0.1` | Block RFC 1918, loopback, CGNAT, and link-local IPs (recommended for public relays) |
| `--token <secret>` | `KALI_RELAY_TOKEN` | *(none)* | Require `?token=<secret>` (or `Authorization: Bearer <secret>`) on WebSocket upgrade |
| `--static-dir <path>` | — | `../../dist` | Directory for static KaliWasm OS UI hosting |
| `-h`, `--help` | — | — | Print usage information |
| `-V`, `--version` | — | — | Print relay version and engine |

### Public Relay Example

If deploying `kali-net-relay` on a shared or public server, enable private IP blocking and token authentication:

```bash
./tools/kali-net-relay/target/release/kali-net-relay \
  --host 0.0.0.0 \
  --port 8787 \
  --block-private \
  --token "replace-with-strong-secret"
```

---

## HTTP & WebSocket Protocol Specification

### 1. HTTP Health & PNA Preflight

All HTTP responses (including `OPTIONS` preflight) include:

```http
Access-Control-Allow-Origin: *
Access-Control-Allow-Methods: GET, POST, OPTIONS
Access-Control-Allow-Headers: *
Access-Control-Allow-Private-Network: true
```

`GET /health` returns `200 OK` (`application/json`):

```json
{
  "ok": true,
  "service": "kali-net-relay",
  "version": "1.0.0",
  "engine": "rust",
  "capabilities": ["tcp", "udp", "icmp", "pna", "static-ui"]
}
```

### 2. Multiplexed WebSocket Tunnel (`ws://127.0.0.1:8787/tunnel` or `/`)

Upon RFC 6455 upgrade, the relay immediately sends:

```json
{"type":"hello","version":"1.0.0","engine":"node","capabilities":["tcp","udp","icmp","pna"]}
```

#### TCP Streams
- **Client -> Relay (`tcp_open`):**
  `{"type":"tcp_open","flowId":1,"host":"1.1.1.1","port":80,"timeoutMs":3500}`
- **Relay -> Client (`tcp_opened`):**
  `{"type":"tcp_opened","flowId":1,"localAddr":"127.0.0.1:51422"}`
- **Bidirectional Data (`tcp_data`, chunks <= 16,384 bytes):**
  `{"type":"tcp_data","flowId":1,"dataB64":"R0VUIC8gSFRUUC8xLjENCg0K"}`
- **Relay -> Client Connect Failure (`tcp_error`):**
  `{"type":"tcp_error","flowId":1,"code":"refused"|"timeout"|"unreachable","message":"Connection refused"}`
- **Client -> Relay Close (`tcp_close`):**
  `{"type":"tcp_close","flowId":1}`
- **Relay -> Client Remote Close/Reset (`tcp_closed`):**
  `{"type":"tcp_closed","flowId":1,"rst":false}`

#### UDP Datagrams
- **Client -> Relay (`udp_send`):**
  `{"type":"udp_send","srcPort":54123,"host":"1.1.1.1","port":53,"dataB64":"..."}`
  *(Reuses an ephemeral host `UdpSocket` per `srcPort` with 60-second idle cleanup.)*
- **Relay -> Client (`udp_recv`):**
  `{"type":"udp_recv","srcPort":54123,"host":"1.1.1.1","port":53,"dataB64":"..."}`

#### ICMP Echo Probe
- **Client -> Relay (`icmp_ping`):**
  `{"type":"icmp_ping","id":1,"seq":1,"host":"1.1.1.1"}`
  *(Validates `host` against `^[a-zA-Z0-9._-]+$` without invoking a shell; executes system `ping` for real RTT & TTL and falls back to timed TCP probes on ports `80`/`443`/`22` when unprivileged ICMP is restricted.)*
- **Relay -> Client (`icmp_pong`):**
  `{"type":"icmp_pong","id":1,"seq":1,"host":"1.1.1.1","rttMs":11.42,"ttl":57,"alive":true}`
