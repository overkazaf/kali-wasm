//! kali-net-relay — Pure-Rust Zero-Dependency Cross-Platform Multiplexed WebSocket L3/L4 Tunnel Daemon
//! Provides real TCP, UDP, and ICMP network access + Chrome PNA + static UI hosting for KaliWasm OS.

use std::collections::HashMap;
use std::env;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
    UdpSocket,
};
use std::path::{Component, Path, PathBuf};
use std::process::{self, Command};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const VERSION: &str = "1.0.0";
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
const MAX_WS_PAYLOAD: usize = 16 * 1024 * 1024; // 16 MiB
const TCP_CHUNK_MAX: usize = 16384;
const UDP_IDLE_MS: u64 = 60_000;

#[derive(Clone, Debug)]
struct Config {
    host: String,
    port: u16,
    allow_lan: bool,
    token: String,
    static_dir: PathBuf,
}

fn print_help() {
    println!(
        "kali-net-relay v{VERSION} (engine: rust)
Cross-platform multiplexed WebSocket L3/L4 TCP/UDP/ICMP network tunnel for KaliWasm OS

Usage:
  kali-net-relay [options]

Options:
  --host <addr>         Bind address (default: HOST env or 127.0.0.1)
  --port <port>         Bind port (default: PORT env or 8787)
  --allow-lan           Allow private/LAN/loopback targets (default when bound to 127.0.0.1)
  --block-private       Block private/LAN/loopback targets (for public relay deployments)
  --token <secret>      Require ?token=<secret> on WebSocket /tunnel upgrade
  --static-dir <path>   Static directory to serve (default: ../../dist)
  -h, --help            Show this help
  -V, --version         Show version"
    );
}

fn detect_default_static_dir() -> PathBuf {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd.join("../../dist"));
        candidates.push(cwd.join("dist"));
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            candidates.push(exe_dir.join("../../dist"));
            candidates.push(exe_dir.join("../../../../dist"));
            candidates.push(exe_dir.join("dist"));
        }
    }
    for cand in &candidates {
        if cand.is_dir() {
            return cand.clone();
        }
    }
    PathBuf::from("../../dist")
}

fn parse_args() -> Config {
    let mut host = env::var("HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let mut port: u16 = env::var("PORT")
        .ok()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(8787);
    let mut allow_lan_flag = false;
    let mut block_private_flag = false;
    let mut token = env::var("KALI_RELAY_TOKEN").unwrap_or_default();
    let mut static_dir: Option<PathBuf> = None;

    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "-h" || arg == "--help" {
            print_help();
            process::exit(0);
        } else if arg == "-V" || arg == "--version" {
            println!("kali-net-relay {VERSION} (rust)");
            process::exit(0);
        } else if (arg == "--host" || arg == "-H") && i + 1 < args.len() {
            i += 1;
            host = args[i].clone();
        } else if let Some(val) = arg.strip_prefix("--host=") {
            host = val.to_string();
        } else if (arg == "--port" || arg == "-p") && i + 1 < args.len() {
            i += 1;
            port = args[i].parse::<u16>().unwrap_or_else(|_| {
                eprintln!("Invalid port: {}", args[i]);
                process::exit(1);
            });
        } else if let Some(val) = arg.strip_prefix("--port=") {
            port = val.parse::<u16>().unwrap_or_else(|_| {
                eprintln!("Invalid port: {val}");
                process::exit(1);
            });
        } else if arg == "--allow-lan" {
            allow_lan_flag = true;
        } else if arg == "--block-private" {
            block_private_flag = true;
        } else if arg == "--token" && i + 1 < args.len() {
            i += 1;
            token = args[i].clone();
        } else if let Some(val) = arg.strip_prefix("--token=") {
            token = val.to_string();
        } else if arg == "--static-dir" && i + 1 < args.len() {
            i += 1;
            static_dir = Some(PathBuf::from(&args[i]));
        } else if let Some(val) = arg.strip_prefix("--static-dir=") {
            static_dir = Some(PathBuf::from(val));
        }
        i += 1;
    }

    if port == 0 {
        eprintln!("Invalid port: 0");
        process::exit(1);
    }

    let is_loopback_bind = host == "127.0.0.1" || host == "localhost" || host == "::1";
    let allow_lan = if block_private_flag {
        false
    } else {
        allow_lan_flag || is_loopback_bind
    };

    Config {
        host,
        port,
        allow_lan,
        token,
        static_dir: static_dir.unwrap_or_else(detect_default_static_dir),
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

// ============================================================================
// Pure-Rust FIPS 180-4 SHA-1 & RFC 4648 Base64 (Zero External Crates)
// ============================================================================

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let j = i * 4;
            *word = u32::from_be_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;

        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

const B64_CHARS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(input: &[u8]) -> String {
    let mut out = Vec::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(B64_CHARS[((n >> 18) & 0x3F) as usize]);
        out.push(B64_CHARS[((n >> 12) & 0x3F) as usize]);
        out.push(B64_CHARS[((n >> 6) & 0x3F) as usize]);
        out.push(B64_CHARS[(n & 0x3F) as usize]);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(B64_CHARS[((n >> 18) & 0x3F) as usize]);
        out.push(B64_CHARS[((n >> 12) & 0x3F) as usize]);
        out.push(b'=');
        out.push(b'=');
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(B64_CHARS[((n >> 18) & 0x3F) as usize]);
        out.push(B64_CHARS[((n >> 12) & 0x3F) as usize]);
        out.push(B64_CHARS[((n >> 6) & 0x3F) as usize]);
        out.push(b'=');
    }
    // SAFETY: B64_CHARS and '=' are strictly ASCII.
    String::from_utf8(out).unwrap_or_default()
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

fn b64_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    let filtered: Vec<u8> = input
        .bytes()
        .filter(|&b| !b.is_ascii_whitespace() && b != b'=')
        .collect();
    if filtered.len() % 4 == 1 {
        return Err("Invalid base64 length");
    }
    let mut out = Vec::with_capacity((filtered.len() * 3) / 4 + 3);
    let mut i = 0;
    while i + 4 <= filtered.len() {
        let a = b64_val(filtered[i]).ok_or("Invalid base64 byte")? as u32;
        let b = b64_val(filtered[i + 1]).ok_or("Invalid base64 byte")? as u32;
        let c = b64_val(filtered[i + 2]).ok_or("Invalid base64 byte")? as u32;
        let d = b64_val(filtered[i + 3]).ok_or("Invalid base64 byte")? as u32;
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
        out.push((n & 0xFF) as u8);
        i += 4;
    }
    let rem = filtered.len() - i;
    if rem == 2 {
        let a = b64_val(filtered[i]).ok_or("Invalid base64 byte")? as u32;
        let b = b64_val(filtered[i + 1]).ok_or("Invalid base64 byte")? as u32;
        let n = (a << 18) | (b << 12);
        out.push(((n >> 16) & 0xFF) as u8);
    } else if rem == 3 {
        let a = b64_val(filtered[i]).ok_or("Invalid base64 byte")? as u32;
        let b = b64_val(filtered[i + 1]).ok_or("Invalid base64 byte")? as u32;
        let c = b64_val(filtered[i + 2]).ok_or("Invalid base64 byte")? as u32;
        let n = (a << 18) | (b << 12) | (c << 6);
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
    }
    Ok(out)
}

fn compute_ws_accept(sec_ws_key: &str) -> String {
    let mut combined = String::with_capacity(sec_ws_key.len() + WS_GUID.len());
    combined.push_str(sec_ws_key.trim());
    combined.push_str(WS_GUID);
    b64_encode(&sha1(combined.as_bytes()))
}

// ============================================================================
// Pure-Rust RFC 8259 JSON Parser & Escaper
// ============================================================================

#[derive(Debug, Clone)]
#[allow(dead_code)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    fn get(&self, key: &str) -> Option<&JsonValue> {
        if let JsonValue::Object(pairs) = self {
            for (k, v) in pairs {
                if k == key {
                    return Some(v);
                }
            }
        }
        None
    }

    fn get_str(&self, key: &str) -> Option<&str> {
        match self.get(key) {
            Some(JsonValue::Str(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    fn get_u64(&self, key: &str) -> Option<u64> {
        match self.get(key) {
            Some(JsonValue::Number(n)) if *n >= 0.0 && n.is_finite() => Some(*n as u64),
            _ => None,
        }
    }

    fn get_i64(&self, key: &str) -> Option<i64> {
        match self.get(key) {
            Some(JsonValue::Number(n)) if n.is_finite() => Some(*n as i64),
            _ => None,
        }
    }

    fn get_u16(&self, key: &str) -> Option<u16> {
        self.get_u64(key).and_then(|v| u16::try_from(v).ok())
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, &'static str> {
        self.skip_ws();
        match self.peek().ok_or("Unexpected EOF")? {
            b'"' => self.parse_string().map(JsonValue::Str),
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b't' => {
                if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") {
                    self.pos += 4;
                    Ok(JsonValue::Bool(true))
                } else {
                    Err("Invalid literal")
                }
            }
            b'f' => {
                if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") {
                    self.pos += 5;
                    Ok(JsonValue::Bool(false))
                } else {
                    Err("Invalid literal")
                }
            }
            b'n' => {
                if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") {
                    self.pos += 4;
                    Ok(JsonValue::Null)
                } else {
                    Err("Invalid literal")
                }
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err("Unexpected token"),
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, &'static str> {
        if self.pos + 4 > self.bytes.len() {
            return Err("Incomplete unicode escape");
        }
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.bytes[self.pos];
            self.pos += 1;
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err("Invalid hex in unicode escape"),
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        if self.peek() != Some(b'"') {
            return Err("Expected '\"'");
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            } else if b == b'\\' {
                self.pos += 1;
                let esc = *self.bytes.get(self.pos).ok_or("Unterminated escape")?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.bytes.get(self.pos..self.pos + 2) == Some(b"\\u") {
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if (0xDC00..=0xDFFF).contains(&low) {
                                    let cp = 0x10000
                                        + (((code - 0xD800) as u32) << 10)
                                        + ((low - 0xDC00) as u32);
                                    if let Some(ch) = char::from_u32(cp) {
                                        out.push(ch);
                                    }
                                } else {
                                    return Err("Invalid UTF-16 surrogate pair");
                                }
                            } else {
                                return Err("Missing low surrogate");
                            }
                        } else if let Some(ch) = char::from_u32(code as u32) {
                            out.push(ch);
                        } else {
                            return Err("Invalid unicode scalar");
                        }
                    }
                    _ => return Err("Unknown escape"),
                }
            } else {
                // Consume valid UTF-8 chunk up to next '"' or '\\'
                let start = self.pos;
                while self.pos < self.bytes.len() {
                    let c = self.bytes[self.pos];
                    if c == b'"' || c == b'\\' {
                        break;
                    }
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "Invalid UTF-8")?;
                out.push_str(s);
            }
        }
        Err("Unterminated string")
    }

    fn parse_number(&mut self) -> Result<JsonValue, &'static str> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "Invalid number")?;
        let num = s.parse::<f64>().map_err(|_| "Invalid number")?;
        Ok(JsonValue::Number(num))
    }

    fn parse_array(&mut self) -> Result<JsonValue, &'static str> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err("Expected ',' or ']'"),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, &'static str> {
        self.pos += 1; // '{'
        let mut pairs = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(pairs));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("Expected ':'");
            }
            self.pos += 1;
            let val = self.parse_value()?;
            pairs.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(pairs));
                }
                _ => return Err("Expected ',' or '}'"),
            }
        }
    }
}

fn parse_json(src: &str) -> Result<JsonValue, &'static str> {
    let mut p = JsonParser::new(src);
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("Trailing characters after JSON value");
    }
    Ok(val)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

// ============================================================================
// Network Policy & Target Host Resolution
// ============================================================================

fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 0
        || a == 10
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 100 && (64..=127).contains(&b))
        || a >= 224
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_ipv4(mapped);
            }
            let segs = v6.segments();
            v6 == Ipv6Addr::LOCALHOST
                || v6 == Ipv6Addr::UNSPECIFIED
                || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (segs[0] & 0xff00) == 0xff00 // ff00::/8 multicast
        }
    }
}

fn resolve_target_addr(host: &str, port: u16, allow_lan: bool) -> io::Result<SocketAddr> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(io::Error::new(ErrorKind::InvalidInput, "Invalid host"));
    }

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if !allow_lan && is_private_ip(ip) {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "Private network access blocked by relay policy",
            ));
        }
        return Ok(SocketAddr::new(ip, port));
    }

    let addrs: Vec<SocketAddr> = (trimmed, port).to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(ErrorKind::NotFound, "Host not found"));
    }

    if !allow_lan {
        for addr in &addrs {
            if is_private_ip(addr.ip()) {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "Private network access blocked by relay policy",
                ));
            }
        }
    }

    if let Some(v4) = addrs.iter().find(|a| a.is_ipv4()) {
        Ok(*v4)
    } else {
        Ok(addrs[0])
    }
}

// ============================================================================
// HTTP Request Buffering, Static File Server & WebSocket Framing
// ============================================================================

struct StreamReader {
    stream: TcpStream,
    buf: Vec<u8>,
    pos: usize,
}

impl StreamReader {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            buf: Vec::with_capacity(8192),
            pos: 0,
        }
    }

    fn read_http_headers(&mut self) -> io::Result<Vec<u8>> {
        let mut temp = [0u8; 4096];
        loop {
            if let Some(end_idx) = find_double_crlf(&self.buf[self.pos..]) {
                let header_end = self.pos + end_idx;
                let headers = self.buf[self.pos..header_end].to_vec();
                self.pos = header_end + 4;
                if self.pos == self.buf.len() {
                    self.buf.clear();
                    self.pos = 0;
                }
                return Ok(headers);
            }
            if self.buf.len() - self.pos > MAX_HTTP_HEADER_BYTES {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "HTTP headers too large",
                ));
            }
            let n = self.stream.read(&mut temp)?;
            if n == 0 {
                return Err(io::Error::new(ErrorKind::UnexpectedEof, "EOF"));
            }
            self.buf.extend_from_slice(&temp[..n]);
        }
    }

    fn read_exact_bytes(&mut self, len: usize) -> io::Result<Vec<u8>> {
        let mut out = vec![0u8; len];
        let mut copied = 0;
        if self.pos < self.buf.len() {
            let avail = (self.buf.len() - self.pos).min(len);
            out[..avail].copy_from_slice(&self.buf[self.pos..self.pos + avail]);
            self.pos += avail;
            copied += avail;
            if self.pos == self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            }
        }
        if copied < len {
            self.stream.read_exact(&mut out[copied..])?;
        }
        Ok(out)
    }
}

fn find_double_crlf(haystack: &[u8]) -> Option<usize> {
    haystack.windows(4).position(|w| w == b"\r\n\r\n")
}

struct HttpRequest {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
}

fn parse_http_request(raw: &[u8]) -> Option<HttpRequest> {
    let text = std::str::from_utf8(raw).ok()?;
    let mut lines = text.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_uppercase();
    let target = parts.next()?;

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    Some(HttpRequest {
        method,
        path,
        query,
        headers,
    })
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(s: &str, plus_as_space: bool) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn get_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if let Some(dk) = percent_decode(k, true) {
            if dk == key {
                return percent_decode(v, true);
            }
        }
    }
    None
}

fn mime_type_for_path(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "wasm" => "application/wasm",
        "json" | "map" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        "txt" => "text/plain; charset=utf-8",
        "bin" | "elf" => "application/octet-stream",
        _ => "application/octet-stream",
    }
}

const CORS_PNA_HEADERS: &str = "\
Access-Control-Allow-Origin: *\r\n\
Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
Access-Control-Allow-Headers: *\r\n\
Access-Control-Allow-Private-Network: true\r\n\
Cross-Origin-Resource-Policy: cross-origin\r\n";

fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    extra_headers: &str,
    body: &[u8],
    head_only: bool,
) {
    let header = format!(
        "HTTP/1.1 {status}\r\n\
         {CORS_PNA_HEADERS}\
         {extra_headers}\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    if !head_only && !body.is_empty() {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
}

fn serve_static_file(stream: &mut TcpStream, req: &HttpRequest, static_dir: &Path) {
    let head_only = req.method == "HEAD";
    let canonical_root = match fs::canonicalize(static_dir) {
        Ok(p) if p.is_dir() => p,
        _ => {
            let body = b"{\"ok\":false,\"error\":\"Static UI directory (../../dist) not found\"}";
            write_http_response(
                stream,
                "404 Not Found",
                "application/json; charset=utf-8",
                "",
                body,
                head_only,
            );
            return;
        }
    };

    let decoded = match percent_decode(&req.path, false) {
        Some(d) if !d.contains('\0') => d,
        _ => {
            write_http_response(
                stream,
                "400 Bad Request",
                "text/plain; charset=utf-8",
                "",
                b"Bad Request",
                head_only,
            );
            return;
        }
    };

    let rel = decoded.trim_start_matches('/');
    let rel_path = Path::new(if rel.is_empty() { "index.html" } else { rel });
    for comp in rel_path.components() {
        if !matches!(comp, Component::Normal(_) | Component::CurDir) {
            write_http_response(
                stream,
                "403 Forbidden",
                "text/plain; charset=utf-8",
                "",
                b"Forbidden",
                head_only,
            );
            return;
        }
    }

    let mut candidate = canonical_root.join(rel_path);
    if candidate.is_dir() {
        candidate = candidate.join("index.html");
    }

    let canonical_file = match fs::canonicalize(&candidate) {
        Ok(p) if p.starts_with(&canonical_root) && p.is_file() => p,
        _ => {
            write_http_response(
                stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                "",
                b"Not Found",
                head_only,
            );
            return;
        }
    };

    let mut file = match File::open(&canonical_file) {
        Ok(f) => f,
        Err(_) => {
            write_http_response(
                stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                "",
                b"Not Found",
                head_only,
            );
            return;
        }
    };

    let file_len = match file.metadata() {
        Ok(m) => m.len(),
        Err(_) => 0,
    };

    let content_type = mime_type_for_path(&canonical_file);
    let is_html = content_type.starts_with("text/html");
    let cache_ctrl = if is_html {
        "no-cache"
    } else {
        "public, max-age=300"
    };

    let header = format!(
        "HTTP/1.1 200 OK\r\n\
         {CORS_PNA_HEADERS}\
         Cross-Origin-Opener-Policy: same-origin\r\n\
         Cross-Origin-Embedder-Policy: credentialless\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {file_len}\r\n\
         Cache-Control: {cache_ctrl}\r\n\
         Connection: close\r\n\r\n"
    );
    if stream.write_all(header.as_bytes()).is_err() {
        return;
    }
    if !head_only {
        let _ = io::copy(&mut file, stream);
    }
    let _ = stream.flush();
}

fn encode_ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut frame = Vec::with_capacity(10 + len);
    frame.push(0x80 | (opcode & 0x0F));
    if len < 126 {
        frame.push(len as u8);
    } else if len <= 0xFFFF {
        frame.push(126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    frame
}

// ============================================================================
// ICMP Ping + Timed TCP Fallback Probe
// ============================================================================

fn is_safe_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn parse_ping_metrics(output: &str) -> (Option<f64>, u32) {
    let lower = output.to_ascii_lowercase();

    let ttl = lower
        .find("ttl=")
        .and_then(|idx| {
            let rest = &lower[idx + 4..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse::<u32>().ok()
        })
        .unwrap_or(64);

    if lower.contains("time<1ms") || lower.contains("time<1 ms") {
        return (Some(0.5), ttl);
    }

    let rtt = lower.find("time=").and_then(|idx| {
        let rest = lower[idx + 5..].trim_start();
        let num_str: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        num_str.parse::<f64>().ok()
    });

    (rtt, ttl)
}

struct PingOutcome {
    alive: bool,
    rtt_ms: f64,
    ttl: u32,
}

fn run_system_ping(ip_str: &str) -> (bool, f64, u32, bool) {
    let mut cmd = Command::new("ping");
    if cfg!(target_os = "windows") {
        cmd.args(["-n", "1", "-w", "1000", ip_str]);
    } else if cfg!(target_os = "macos") {
        cmd.args(["-n", "-c", "1", "-W", "1000", ip_str]);
    } else {
        cmd.args(["-n", "-c", "1", "-W", "1", ip_str]);
    }

    let start = Instant::now();
    match cmd.output() {
        Ok(out) => {
            let elapsed_ms = (start.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let combined = format!("{stdout}\n{stderr}");

            if out.status.success() {
                let (parsed_rtt, ttl) = parse_ping_metrics(&combined);
                let rtt = parsed_rtt.unwrap_or(elapsed_ms);
                return (true, rtt, ttl, false);
            }

            let lower = combined.to_ascii_lowercase();
            let restricted = lower.contains("operation not permitted")
                || lower.contains("permission denied")
                || lower.contains("lacking privilege")
                || lower.contains("socket type not supported")
                || lower.contains("cap_net_raw")
                || lower.contains("socket:");
            (false, 0.0, 0, restricted)
        }
        Err(_) => (false, 0.0, 0, true),
    }
}

fn tcp_probe_port(ip: IpAddr, port: u16, timeout_ms: u64, count_refused_alive: bool) -> Option<f64> {
    let addr = SocketAddr::new(ip, port);
    let start = Instant::now();
    match TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms)) {
        Ok(stream) => {
            let rtt = (start.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;
            let _ = stream.shutdown(Shutdown::Both);
            Some(rtt)
        }
        Err(err) if count_refused_alive && err.kind() == ErrorKind::ConnectionRefused => {
            let rtt = (start.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;
            Some(rtt)
        }
        Err(_) => None,
    }
}

fn perform_icmp_ping(host: &str, allow_lan: bool) -> PingOutcome {
    if !is_safe_host(host) {
        return PingOutcome {
            alive: false,
            rtt_ms: 0.0,
            ttl: 0,
        };
    }

    let resolved = match resolve_target_addr(host, 80, allow_lan) {
        Ok(a) => a.ip(),
        Err(_) => {
            return PingOutcome {
                alive: false,
                rtt_ms: 0.0,
                ttl: 0,
            };
        }
    };

    let ip_str = resolved.to_string();
    let (ok, rtt_ms, ttl, restricted) = run_system_ping(&ip_str);
    if ok {
        return PingOutcome {
            alive: true,
            rtt_ms,
            ttl,
        };
    }

    // Fallback: concurrent timed TCP probes on ports 80 / 443 / 22
    let ports = [80u16, 443u16, 22u16];
    let mut handles = Vec::with_capacity(ports.len());
    for port in ports {
        handles.push(thread::spawn(move || {
            tcp_probe_port(resolved, port, 800, restricted)
        }));
    }

    let mut best_rtt: Option<f64> = None;
    for h in handles {
        if let Ok(Some(rtt)) = h.join() {
            best_rtt = Some(match best_rtt {
                Some(cur) if cur <= rtt => cur,
                _ => rtt,
            });
        }
    }

    if let Some(rtt) = best_rtt {
        PingOutcome {
            alive: true,
            rtt_ms: rtt,
            ttl: 64,
        }
    } else {
        PingOutcome {
            alive: false,
            rtt_ms: 0.0,
            ttl: 0,
        }
    }
}

// ============================================================================
// Multiplexed L3/L4 WebSocket Tunnel Session
// ============================================================================

struct TcpFlowInner {
    stream: Option<TcpStream>,
    pending: Vec<Vec<u8>>,
    closed: bool,
}

struct UdpSocketEntry {
    sock: UdpSocket,
    last_active_ms: Arc<AtomicU64>,
    closed: Arc<AtomicBool>,
}

struct SessionState {
    closed: AtomicBool,
    ws_writer: Mutex<TcpStream>,
    tcp_flows: Mutex<HashMap<u64, Arc<Mutex<TcpFlowInner>>>>,
    udp_flows: Mutex<HashMap<(u16, bool), Arc<UdpSocketEntry>>>, // (srcPort, is_ipv6)
    config: Config,
}

impl SessionState {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn send_ws_frame(&self, opcode: u8, payload: &[u8]) {
        if self.is_closed() {
            return;
        }
        let frame = encode_ws_frame(opcode, payload);
        if let Ok(mut w) = self.ws_writer.lock() {
            let _ = w.write_all(&frame);
            let _ = w.flush();
        }
    }

    fn send_json(&self, json: &str) {
        self.send_ws_frame(0x01, json.as_bytes());
    }

    fn cleanup_all(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }

        if let Ok(mut map) = self.tcp_flows.lock() {
            for (_, flow) in map.drain() {
                if let Ok(mut inner) = flow.lock() {
                    inner.closed = true;
                    inner.pending.clear();
                    if let Some(ref s) = inner.stream {
                        let _ = s.shutdown(Shutdown::Both);
                    }
                }
            }
        }

        if let Ok(mut umap) = self.udp_flows.lock() {
            for (_, entry) in umap.drain() {
                entry.closed.store(true, Ordering::Release);
            }
        }

        if let Ok(w) = self.ws_writer.lock() {
            let _ = w.shutdown(Shutdown::Both);
        }
    }
}

fn map_tcp_connect_error(err: &io::Error) -> (&'static str, String) {
    match err.kind() {
        ErrorKind::ConnectionRefused => ("refused", "Connection refused".to_string()),
        ErrorKind::TimedOut => ("timeout", "Connection timed out".to_string()),
        _ => ("unreachable", err.to_string()),
    }
}

fn handle_tcp_open(session: &Arc<SessionState>, msg: &JsonValue) {
    let flow_id = match msg.get_u64("flowId") {
        Some(id) => id,
        None => return,
    };
    let host = msg.get_str("host").unwrap_or("").to_string();
    let port = msg.get_u16("port").unwrap_or(0);
    let timeout_ms = msg
        .get_u64("timeoutMs")
        .unwrap_or(3500)
        .clamp(100, 30_000);

    if host.is_empty() || port == 0 {
        session.send_json(&format!(
            "{{\"type\":\"tcp_error\",\"flowId\":{flow_id},\"code\":\"unreachable\",\"message\":\"Invalid tcp_open parameters\"}}"
        ));
        return;
    }

    let flow = Arc::new(Mutex::new(TcpFlowInner {
        stream: None,
        pending: Vec::new(),
        closed: false,
    }));

    if let Ok(mut map) = session.tcp_flows.lock() {
        if let Some(old) = map.insert(flow_id, Arc::clone(&flow)) {
            if let Ok(mut old_inner) = old.lock() {
                old_inner.closed = true;
                old_inner.pending.clear();
                if let Some(ref s) = old_inner.stream {
                    let _ = s.shutdown(Shutdown::Both);
                }
            }
        }
    }

    let sess = Arc::clone(session);
    thread::spawn(move || {
        let remove_if_same = || {
            if let Ok(mut map) = sess.tcp_flows.lock() {
                if let Some(cur) = map.get(&flow_id) {
                    if Arc::ptr_eq(cur, &flow) {
                        map.remove(&flow_id);
                    }
                }
            }
        };

        let target_addr = match resolve_target_addr(&host, port, sess.config.allow_lan) {
            Ok(addr) => addr,
            Err(err) => {
                let should_send = if let Ok(mut inner) = flow.lock() {
                    if inner.closed || sess.is_closed() {
                        false
                    } else {
                        inner.closed = true;
                        true
                    }
                } else {
                    false
                };
                remove_if_same();
                if should_send {
                    let (code, reason) = map_tcp_connect_error(&err);
                    sess.send_json(&format!(
                        "{{\"type\":\"tcp_error\",\"flowId\":{flow_id},\"code\":\"{code}\",\"message\":\"{}\"}}",
                        json_escape(&reason)
                    ));
                }
                return;
            }
        };

        if sess.is_closed() {
            remove_if_same();
            return;
        }

        let mut reader_stream =
            match TcpStream::connect_timeout(&target_addr, Duration::from_millis(timeout_ms)) {
                Ok(s) => s,
                Err(err) => {
                    let should_send = if let Ok(mut inner) = flow.lock() {
                        if inner.closed || sess.is_closed() {
                            false
                        } else {
                            inner.closed = true;
                            true
                        }
                    } else {
                        false
                    };
                    remove_if_same();
                    if should_send {
                        let (code, reason) = map_tcp_connect_error(&err);
                        sess.send_json(&format!(
                            "{{\"type\":\"tcp_error\",\"flowId\":{flow_id},\"code\":\"{code}\",\"message\":\"{}\"}}",
                            json_escape(&reason)
                        ));
                    }
                    return;
                }
            };

        let _ = reader_stream.set_nodelay(true);
        let local_addr = reader_stream
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "0.0.0.0:0".to_string());

        let mut writer_stream = match reader_stream.try_clone() {
            Ok(s) => s,
            Err(_) => {
                let _ = reader_stream.shutdown(Shutdown::Both);
                remove_if_same();
                return;
            }
        };

        // Atomically transition flow to open and flush any queued pending writes
        {
            let mut inner = match flow.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            if inner.closed || sess.is_closed() {
                let _ = reader_stream.shutdown(Shutdown::Both);
                drop(inner);
                remove_if_same();
                return;
            }

            sess.send_json(&format!(
                "{{\"type\":\"tcp_opened\",\"flowId\":{flow_id},\"localAddr\":\"{}\"}}",
                json_escape(&local_addr)
            ));

            let pending_chunks = std::mem::take(&mut inner.pending);
            for chunk in pending_chunks {
                if writer_stream.write_all(&chunk).is_err() {
                    inner.closed = true;
                    let _ = reader_stream.shutdown(Shutdown::Both);
                    drop(inner);
                    remove_if_same();
                    sess.send_json(&format!(
                        "{{\"type\":\"tcp_closed\",\"flowId\":{flow_id},\"rst\":true}}"
                    ));
                    return;
                }
            }
            let _ = writer_stream.flush();
            inner.stream = Some(writer_stream);
        }

        // Read incoming chunks (<= 16384 bytes) and stream as tcp_data
        let mut buf = vec![0u8; TCP_CHUNK_MAX];
        let rst = loop {
            match reader_stream.read(&mut buf) {
                Ok(0) => break false,
                Ok(n) => {
                    if sess.is_closed() {
                        return;
                    }
                    let b64 = b64_encode(&buf[..n]);
                    sess.send_json(&format!(
                        "{{\"type\":\"tcp_data\",\"flowId\":{flow_id},\"dataB64\":\"{b64}\"}}"
                    ));
                }
                Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break true,
            }
        };

        let should_notify = if let Ok(mut inner) = flow.lock() {
            if inner.closed || sess.is_closed() {
                false
            } else {
                inner.closed = true;
                true
            }
        } else {
            false
        };

        let _ = reader_stream.shutdown(Shutdown::Both);
        remove_if_same();

        if should_notify {
            sess.send_json(&format!(
                "{{\"type\":\"tcp_closed\",\"flowId\":{flow_id},\"rst\":{rst}}}"
            ));
        }
    });
}

fn handle_tcp_data(session: &Arc<SessionState>, msg: &JsonValue) {
    let flow_id = match msg.get_u64("flowId") {
        Some(id) => id,
        None => return,
    };
    let data_b64 = match msg.get_str("dataB64") {
        Some(s) => s,
        None => return,
    };
    let decoded = match b64_decode(data_b64) {
        Ok(b) if !b.is_empty() => b,
        _ => return,
    };

    let flow = {
        let map = match session.tcp_flows.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        map.get(&flow_id).cloned()
    };

    if let Some(flow) = flow {
        let mut write_failed = false;
        if let Ok(mut inner) = flow.lock() {
            if inner.closed {
                return;
            }
            if let Some(ref mut s) = inner.stream {
                if s.write_all(&decoded).is_err() || s.flush().is_err() {
                    let _ = s.shutdown(Shutdown::Both);
                    write_failed = true;
                }
            } else {
                inner.pending.push(decoded);
            }
            if write_failed {
                inner.closed = true;
            }
        }
        if write_failed {
            if let Ok(mut map) = session.tcp_flows.lock() {
                if let Some(cur) = map.get(&flow_id) {
                    if Arc::ptr_eq(cur, &flow) {
                        map.remove(&flow_id);
                    }
                }
            }
            session.send_json(&format!(
                "{{\"type\":\"tcp_closed\",\"flowId\":{flow_id},\"rst\":true}}"
            ));
        }
    }
}

fn handle_tcp_close(session: &Arc<SessionState>, msg: &JsonValue) {
    let flow_id = match msg.get_u64("flowId") {
        Some(id) => id,
        None => return,
    };
    let removed = session
        .tcp_flows
        .lock()
        .ok()
        .and_then(|mut map| map.remove(&flow_id));

    if let Some(flow) = removed {
        if let Ok(mut inner) = flow.lock() {
            inner.closed = true;
            inner.pending.clear();
            if let Some(ref s) = inner.stream {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    }
}

fn get_or_create_udp_entry(
    session: &Arc<SessionState>,
    src_port: u16,
    is_ipv6: bool,
) -> Option<Arc<UdpSocketEntry>> {
    let key = (src_port, is_ipv6);
    if let Ok(map) = session.udp_flows.lock() {
        if let Some(existing) = map.get(&key) {
            if !existing.closed.load(Ordering::Acquire) {
                existing
                    .last_active_ms
                    .store(now_epoch_ms(), Ordering::Relaxed);
                return Some(Arc::clone(existing));
            }
        }
    }

    let bind_addr = if is_ipv6 { "[::]:0" } else { "0.0.0.0:0" };
    let sock = UdpSocket::bind(bind_addr).ok()?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
    let rx_sock = sock.try_clone().ok()?;

    let entry = Arc::new(UdpSocketEntry {
        sock,
        last_active_ms: Arc::new(AtomicU64::new(now_epoch_ms())),
        closed: Arc::new(AtomicBool::new(false)),
    });

    if let Ok(mut map) = session.udp_flows.lock() {
        if let Some(existing) = map.get(&key) {
            if !existing.closed.load(Ordering::Acquire) {
                existing
                    .last_active_ms
                    .store(now_epoch_ms(), Ordering::Relaxed);
                return Some(Arc::clone(existing));
            }
        }
        map.insert(key, Arc::clone(&entry));
    }

    let sess = Arc::clone(session);
    let entry_ref = Arc::clone(&entry);
    thread::spawn(move || {
        let mut buf = vec![0u8; 65535];
        loop {
            if sess.is_closed() || entry_ref.closed.load(Ordering::Acquire) {
                break;
            }
            match rx_sock.recv_from(&mut buf) {
                Ok((n, src_addr)) => {
                    if sess.is_closed() || entry_ref.closed.load(Ordering::Acquire) {
                        break;
                    }
                    entry_ref
                        .last_active_ms
                        .store(now_epoch_ms(), Ordering::Relaxed);

                    let remote_ip = match src_addr.ip() {
                        IpAddr::V4(v4) => v4.to_string(),
                        IpAddr::V6(v6) => {
                            if let Some(mapped) = v6.to_ipv4_mapped() {
                                mapped.to_string()
                            } else {
                                v6.to_string()
                            }
                        }
                    };
                    let remote_port = src_addr.port();
                    let b64 = b64_encode(&buf[..n]);
                    sess.send_json(&format!(
                        "{{\"type\":\"udp_recv\",\"srcPort\":{src_port},\"host\":\"{}\",\"port\":{remote_port},\"dataB64\":\"{b64}\"}}",
                        json_escape(&remote_ip)
                    ));
                }
                Err(ref e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut =>
                {
                    let idle =
                        now_epoch_ms().saturating_sub(entry_ref.last_active_ms.load(Ordering::Relaxed));
                    if idle > UDP_IDLE_MS {
                        entry_ref.closed.store(true, Ordering::Release);
                        if let Ok(mut map) = sess.udp_flows.lock() {
                            if let Some(cur) = map.get(&key) {
                                if Arc::ptr_eq(cur, &entry_ref) {
                                    map.remove(&key);
                                }
                            }
                        }
                        break;
                    }
                }
                Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    });

    Some(entry)
}

fn handle_udp_send(session: &Arc<SessionState>, msg: &JsonValue) {
    let src_port = match msg.get_u16("srcPort") {
        Some(p) if p > 0 => p,
        _ => return,
    };
    let host = msg.get_str("host").unwrap_or("").to_string();
    let port = match msg.get_u16("port") {
        Some(p) if p > 0 => p,
        _ => return,
    };
    let data_b64 = match msg.get_str("dataB64") {
        Some(s) => s,
        None => return,
    };
    let payload = match b64_decode(data_b64) {
        Ok(b) => b,
        Err(_) => return,
    };

    let sess = Arc::clone(session);
    thread::spawn(move || {
        let target = match resolve_target_addr(&host, port, sess.config.allow_lan) {
            Ok(a) => a,
            Err(_) => return,
        };
        if sess.is_closed() {
            return;
        }
        if let Some(entry) = get_or_create_udp_entry(&sess, src_port, target.is_ipv6()) {
            let _ = entry.sock.send_to(&payload, target);
        }
    });
}

fn handle_icmp_ping(session: &Arc<SessionState>, msg: &JsonValue) {
    let id = msg.get_i64("id").unwrap_or(0);
    let seq = msg.get_i64("seq").unwrap_or(0);
    let host = msg.get_str("host").unwrap_or("").to_string();

    let sess = Arc::clone(session);
    thread::spawn(move || {
        let outcome = perform_icmp_ping(&host, sess.config.allow_lan);
        if sess.is_closed() {
            return;
        }
        sess.send_json(&format!(
            "{{\"type\":\"icmp_pong\",\"id\":{id},\"seq\":{seq},\"host\":\"{}\",\"rttMs\":{},\"ttl\":{},\"alive\":{}}}",
            json_escape(&host),
            outcome.rtt_ms,
            outcome.ttl,
            outcome.alive
        ));
    });
}

fn dispatch_json_message(session: &Arc<SessionState>, text: &str) {
    let msg = match parse_json(text) {
        Ok(v) => v,
        Err(_) => return,
    };
    let msg_type = match msg.get_str("type") {
        Some(t) => t,
        None => return,
    };
    match msg_type {
        "tcp_open" => handle_tcp_open(session, &msg),
        "tcp_data" => handle_tcp_data(session, &msg),
        "tcp_close" => handle_tcp_close(session, &msg),
        "udp_send" => handle_udp_send(session, &msg),
        "icmp_ping" => handle_icmp_ping(session, &msg),
        _ => {}
    }
}

fn run_websocket_loop(mut reader: StreamReader, writer_stream: TcpStream, config: Config) {
    let _ = reader.stream.set_read_timeout(None);
    let _ = reader.stream.set_nodelay(true);
    let _ = writer_stream.set_nodelay(true);

    let session = Arc::new(SessionState {
        closed: AtomicBool::new(false),
        ws_writer: Mutex::new(writer_stream),
        tcp_flows: Mutex::new(HashMap::new()),
        udp_flows: Mutex::new(HashMap::new()),
        config,
    });

    // Send immediate hello greeting upon WebSocket open
    session.send_json(&format!(
        "{{\"type\":\"hello\",\"version\":\"{VERSION}\",\"engine\":\"rust\",\"capabilities\":[\"tcp\",\"udp\",\"icmp\",\"pna\"]}}"
    ));

    let mut frag_opcode: u8 = 0;
    let mut frag_buf: Vec<u8> = Vec::new();

    while !session.is_closed() {
        let hdr = match reader.read_exact_bytes(2) {
            Ok(h) => h,
            Err(_) => break,
        };

        let fin = (hdr[0] & 0x80) != 0;
        let opcode = hdr[0] & 0x0F;
        let masked = (hdr[1] & 0x80) != 0;
        let len7 = (hdr[1] & 0x7F) as usize;

        let payload_len: usize = if len7 < 126 {
            len7
        } else if len7 == 126 {
            match reader.read_exact_bytes(2) {
                Ok(ext) => u16::from_be_bytes([ext[0], ext[1]]) as usize,
                Err(_) => break,
            }
        } else {
            let ext = match reader.read_exact_bytes(8) {
                Ok(ext) => ext,
                Err(_) => break,
            };
            let len64 = u64::from_be_bytes([
                ext[0], ext[1], ext[2], ext[3], ext[4], ext[5], ext[6], ext[7],
            ]);
            if len64 > MAX_WS_PAYLOAD as u64 {
                session.send_ws_frame(0x08, &1009u16.to_be_bytes());
                break;
            }
            len64 as usize
        };

        if payload_len > MAX_WS_PAYLOAD {
            session.send_ws_frame(0x08, &1009u16.to_be_bytes());
            break;
        }

        let mask_key = if masked {
            match reader.read_exact_bytes(4) {
                Ok(m) => Some([m[0], m[1], m[2], m[3]]),
                Err(_) => break,
            }
        } else {
            None
        };

        let mut payload = match reader.read_exact_bytes(payload_len) {
            Ok(p) => p,
            Err(_) => break,
        };

        if let Some(mask) = mask_key {
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[i & 3];
            }
        }

        // Control frames (may be interleaved during fragmentation)
        if opcode == 0x08 {
            let echo = if payload.len() >= 2 {
                &payload[..2]
            } else {
                &[][..]
            };
            session.send_ws_frame(0x08, echo);
            break;
        } else if opcode == 0x09 {
            session.send_ws_frame(0x0A, &payload);
            continue;
        } else if opcode == 0x0A {
            continue;
        }

        // Data frames (0x01 text, 0x02 binary, 0x00 continuation)
        if opcode == 0x01 || opcode == 0x02 {
            if fin {
                if opcode == 0x01 {
                    if let Ok(text) = std::str::from_utf8(&payload) {
                        dispatch_json_message(&session, text);
                    }
                }
            } else {
                frag_opcode = opcode;
                frag_buf.clear();
                frag_buf.extend_from_slice(&payload);
            }
        } else if opcode == 0x00 {
            if frag_opcode == 0 || frag_buf.len() + payload.len() > MAX_WS_PAYLOAD {
                break;
            }
            frag_buf.extend_from_slice(&payload);
            if fin {
                if frag_opcode == 0x01 {
                    if let Ok(text) = std::str::from_utf8(&frag_buf) {
                        dispatch_json_message(&session, text);
                    }
                }
                frag_opcode = 0;
                frag_buf.clear();
            }
        } else {
            break;
        }
    }

    session.cleanup_all();
}

fn handle_client(stream: TcpStream, config: Config) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_nodelay(true);

    let mut reader = StreamReader::new(stream);
    let raw_headers = match reader.read_http_headers() {
        Ok(h) => h,
        Err(_) => return,
    };

    let req = match parse_http_request(&raw_headers) {
        Some(r) => r,
        None => {
            write_http_response(
                &mut reader.stream,
                "400 Bad Request",
                "text/plain; charset=utf-8",
                "",
                b"Bad Request",
                false,
            );
            return;
        }
    };

    // Check WebSocket Upgrade first
    let is_ws_upgrade = req
        .headers
        .get("upgrade")
        .map(|u| u.to_ascii_lowercase().contains("websocket"))
        .unwrap_or(false);

    if is_ws_upgrade {
        if req.path != "/tunnel" && req.path != "/" && req.path != "/tunnel/" {
            write_http_response(
                &mut reader.stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                "",
                b"Not Found",
                false,
            );
            return;
        }

        if !config.token.is_empty() {
            let query_tok = get_query_param(&req.query, "token").unwrap_or_default();
            let bearer_tok = req
                .headers
                .get("authorization")
                .and_then(|h| h.strip_prefix("Bearer "))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();

            if query_tok != config.token && bearer_tok != config.token {
                write_http_response(
                    &mut reader.stream,
                    "401 Unauthorized",
                    "application/json",
                    "",
                    b"{\"ok\":false,\"error\":\"Unauthorized\"}",
                    false,
                );
                return;
            }
        }

        let ws_key = match req.headers.get("sec-websocket-key") {
            Some(k) if !k.trim().is_empty() => k.trim(),
            _ => {
                write_http_response(
                    &mut reader.stream,
                    "400 Bad Request",
                    "text/plain; charset=utf-8",
                    "",
                    b"Missing Sec-WebSocket-Key",
                    false,
                );
                return;
            }
        };

        let accept_key = compute_ws_accept(ws_key);
        let handshake = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept_key}\r\n\
             Access-Control-Allow-Origin: *\r\n\
             Access-Control-Allow-Private-Network: true\r\n\r\n"
        );

        let writer_stream = match reader.stream.try_clone() {
            Ok(s) => s,
            Err(_) => return,
        };

        if reader.stream.write_all(handshake.as_bytes()).is_err()
            || reader.stream.flush().is_err()
        {
            return;
        }

        run_websocket_loop(reader, writer_stream, config);
        return;
    }

    // Standard HTTP requests
    if req.method == "OPTIONS" {
        let resp = format!(
            "HTTP/1.1 204 No Content\r\n\
             {CORS_PNA_HEADERS}\
             Content-Length: 0\r\n\
             Connection: close\r\n\r\n"
        );
        let _ = reader.stream.write_all(resp.as_bytes());
        let _ = reader.stream.flush();
        return;
    }

    if (req.method == "GET" || req.method == "HEAD") && req.path == "/health" {
        let body = format!(
            "{{\"ok\":true,\"service\":\"kali-net-relay\",\"version\":\"{VERSION}\",\"engine\":\"rust\",\"capabilities\":[\"tcp\",\"udp\",\"icmp\",\"pna\",\"static-ui\"]}}"
        );
        write_http_response(
            &mut reader.stream,
            "200 OK",
            "application/json",
            "",
            body.as_bytes(),
            req.method == "HEAD",
        );
        return;
    }

    if req.method == "GET" || req.method == "HEAD" {
        serve_static_file(&mut reader.stream, &req, &config.static_dir);
        return;
    }

    write_http_response(
        &mut reader.stream,
        "405 Method Not Allowed",
        "application/json",
        "",
        b"{\"ok\":false,\"error\":\"Method Not Allowed\"}",
        false,
    );
}

fn main() {
    let config = parse_args();
    let bind_target = format!("{}:{}", config.host, config.port);
    let listener = TcpListener::bind(&bind_target).unwrap_or_else(|err| {
        eprintln!("[kali-net-relay] Failed to bind {bind_target}: {err}");
        process::exit(1);
    });

    let static_exists = config.static_dir.is_dir();
    println!(
        "[kali-net-relay] v{VERSION} (rust) listening on http://{}:{}",
        config.host, config.port
    );
    println!(
        "[kali-net-relay] WebSocket tunnel: ws://{}:{}/tunnel (LAN/private: {}, auth: {}, static-ui: {})",
        config.host,
        config.port,
        if config.allow_lan { "allowed" } else { "blocked" },
        if config.token.is_empty() { "open" } else { "token" },
        if static_exists {
            config.static_dir.display().to_string()
        } else {
            "not built".to_string()
        }
    );

    for incoming in listener.incoming() {
        if let Ok(stream) = incoming {
            let cfg = config.clone();
            thread::spawn(move || {
                handle_client(stream, cfg);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc6455_ws_accept_vector() {
        let accept = compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ==");
        assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn test_base64_roundtrip() {
        for sample in [
            &b""[..],
            b"a",
            b"ab",
            b"abc",
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            &[0u8, 1, 2, 253, 254, 255],
        ] {
            let enc = b64_encode(sample);
            let dec = b64_decode(&enc).expect("valid b64");
            assert_eq!(dec, sample);
        }
    }

    #[test]
    fn test_json_parser() {
        let raw = r#"{"type":"tcp_open","flowId":42,"host":"127.0.0.1","port":8080,"timeoutMs":3500}"#;
        let val = parse_json(raw).expect("valid json");
        assert_eq!(val.get_str("type"), Some("tcp_open"));
        assert_eq!(val.get_u64("flowId"), Some(42));
        assert_eq!(val.get_str("host"), Some("127.0.0.1"));
        assert_eq!(val.get_u16("port"), Some(8080));
        assert_eq!(val.get_u64("timeoutMs"), Some(3500));
    }

    #[test]
    fn test_ping_parser() {
        let linux_out = "64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.178 ms";
        let (rtt, ttl) = parse_ping_metrics(linux_out);
        assert_eq!(rtt, Some(0.178));
        assert_eq!(ttl, 64);

        let win_out = "Reply from 127.0.0.1: bytes=32 time<1ms TTL=128";
        let (rtt2, ttl2) = parse_ping_metrics(win_out);
        assert_eq!(rtt2, Some(0.5));
        assert_eq!(ttl2, 128);
    }

    #[test]
    fn test_private_ip_classification() {
        assert!(is_private_ip("127.0.0.1".parse().unwrap()));
        assert!(is_private_ip("10.0.0.5".parse().unwrap()));
        assert!(is_private_ip("172.16.10.1".parse().unwrap()));
        assert!(is_private_ip("192.168.1.1".parse().unwrap()));
        assert!(is_private_ip("::1".parse().unwrap()));
        assert!(!is_private_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_private_ip("8.8.8.8".parse().unwrap()));
    }
}
