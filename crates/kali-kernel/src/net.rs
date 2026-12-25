//! Virtual Cyber Range (`10.13.37.0/24`), Live Packet Capture Ring Buffer,
//! Virtual HTTP Server (`web01.corp.local` / `gw.corp.local`), and Service Daemons.

use crate::crypto::{base64_decode, make_hs256_jwt, md5_hex, sha256_hex};
use crate::types::{
    CyberHostInfo, CyberPortInfo, NetPacket, PacketLayer, PacketLayerField, PacketProtocol,
    ScanNetworkResult, VirtualHttpRequest, VirtualHttpResponse,
};
use std::collections::BTreeMap;

pub const LOCAL_IP: &str = "10.13.37.2";
pub const LOCAL_MAC: &str = "02:42:0a:0d:25:02";
const MAX_RING_PACKETS: usize = 512;

pub struct CyberRange {
    pub hosts: Vec<CyberHostInfo>,
    pub packets: Vec<NetPacket>,
    pub next_packet_id: u64,
    pub sim_time_sec: f64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

impl CyberRange {
    pub fn new() -> Self {
        let mut cr = Self {
            hosts: build_cyber_hosts(),
            packets: Vec::with_capacity(128),
            next_packet_id: 1,
            sim_time_sec: 0.0,
            rx_packets: 0,
            tx_packets: 0,
            rx_bytes: 0,
            tx_bytes: 0,
        };
        cr.seed_boot_packets();
        cr
    }

    pub fn advance_clock(&mut self, elapsed_sec: f64) {
        if elapsed_sec > self.sim_time_sec {
            self.sim_time_sec = elapsed_sec;
        }
    }

    fn seed_boot_packets(&mut self) {
        // 6 realistic background packets on eth0 boot
        self.emit_packet(
            LOCAL_IP,
            "10.13.37.1",
            0,
            0,
            PacketProtocol::ARP,
            "Who has 10.13.37.1? Tell 10.13.37.2",
            b"ARP-REQ 10.13.37.1",
        );
        self.emit_packet(
            "10.13.37.1",
            LOCAL_IP,
            0,
            0,
            PacketProtocol::ARP,
            "10.13.37.1 is at 00:1a:2b:13:37:01",
            b"ARP-REP 00:1a:2b:13:37:01",
        );
        self.emit_packet(
            LOCAL_IP,
            "10.13.37.1",
            54112,
            53,
            PacketProtocol::DNS,
            "Standard query 0x4a21 A web01.corp.local",
            b"\x4a\x21\x01\x00\x00\x01\x00\x00web01.corp.local",
        );
        self.emit_packet(
            "10.13.37.1",
            LOCAL_IP,
            53,
            54112,
            PacketProtocol::DNS,
            "Standard query response 0x4a21 A web01.corp.local A 10.13.37.10",
            b"\x4a\x21\x81\x80\x00\x01\x00\x01web01.corp.local\x0a\x0d\x25\x0a",
        );
        self.emit_packet(
            LOCAL_IP,
            "10.13.37.10",
            49200,
            80,
            PacketProtocol::TCP,
            "49200 -> 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460",
            b"",
        );
        self.emit_packet(
            "10.13.37.10",
            LOCAL_IP,
            80,
            49200,
            PacketProtocol::TCP,
            "80 -> 49200 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460",
            b"",
        );
    }

    pub fn mac_for_ip(&self, ip: &str) -> &'static str {
        match ip {
            "10.13.37.2" | "127.0.0.1" => LOCAL_MAC,
            "10.13.37.1" => "00:1a:2b:13:37:01",
            "10.13.37.10" => "00:1a:2b:13:37:0a",
            "10.13.37.20" => "00:1a:2b:13:37:14",
            "10.13.37.30" => "00:1a:2b:13:37:1e",
            "10.13.37.99" => "00:1a:2b:13:37:63",
            "255.255.255.255" => "ff:ff:ff:ff:ff:ff",
            _ => "00:1a:2b:00:00:ff",
        }
    }

    pub fn resolve_host_to_ip(&self, host_or_ip: &str) -> Option<String> {
        let h = host_or_ip.trim().to_ascii_lowercase();
        match h.as_str() {
            "localhost" | "127.0.0.1" => Some("127.0.0.1".to_string()),
            "kali" | "kali.corp.local" | "10.13.37.2" => Some("10.13.37.2".to_string()),
            _ => {
                for item in &self.hosts {
                    if item.ip == h || item.hostname.eq_ignore_ascii_case(&h) {
                        return Some(item.ip.clone());
                    }
                    // Also allow short hostname e.g. "web01"
                    if let Some(short) = item.hostname.split('.').next() {
                        if short.eq_ignore_ascii_case(&h) {
                            return Some(item.ip.clone());
                        }
                    }
                }
                if is_ipv4_literal(&h) {
                    Some(h)
                } else {
                    None
                }
            }
        }
    }

    pub fn find_host(&self, host_or_ip: &str) -> Option<CyberHostInfo> {
        let ip = self.resolve_host_to_ip(host_or_ip)?;
        if ip == "10.13.37.2" || ip == "127.0.0.1" {
            return Some(local_host_info(&ip));
        }
        self.hosts.iter().find(|h| h.ip == ip).cloned()
    }

    pub fn resolve_target_spec(&self, target: &str) -> Vec<CyberHostInfo> {
        let t = target.trim();
        if t == "10.13.37.0/24" || t == "10.13.37.*" || t == "10.13.37.1-254" || t == "localnet" {
            return self.hosts.clone();
        }
        if let Some((base, prefix)) = t.split_once('/') {
            if base.starts_with("10.13.37.") && prefix == "24" {
                return self.hosts.clone();
            }
        }
        if let Some(h) = self.find_host(t) {
            return vec![h];
        }
        Vec::new()
    }

    pub fn emit_packet(
        &mut self,
        src_ip: &str,
        dst_ip: &str,
        src_port: u16,
        dst_port: u16,
        protocol: PacketProtocol,
        info: &str,
        payload: &[u8],
    ) -> u64 {
        let id = self.next_packet_id;
        self.next_packet_id += 1;
        self.sim_time_sec += 0.0007;
        let ts = (self.sim_time_sec * 1_000_000.0).round() / 1_000_000.0;

        let src_mac = self.mac_for_ip(src_ip);
        let dst_mac = if protocol == PacketProtocol::ARP && info.starts_with("Who has") {
            "ff:ff:ff:ff:ff:ff"
        } else {
            self.mac_for_ip(dst_ip)
        };

        let raw_frame = build_wire_frame(
            src_mac,
            dst_mac,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            payload,
        );
        let frame_len = raw_frame.len();
        let hex_bytes = raw_frame
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(" ");

        if src_ip == LOCAL_IP {
            self.tx_packets += 1;
            self.tx_bytes += frame_len as u64;
        } else {
            self.rx_packets += 1;
            self.rx_bytes += frame_len as u64;
        }

        let layers = build_packet_layers(
            id,
            frame_len,
            src_mac,
            dst_mac,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            info,
            payload,
        );

        let pkt = NetPacket {
            id,
            timestamp: ts,
            src_ip: src_ip.to_string(),
            dst_ip: dst_ip.to_string(),
            src_port,
            dst_port,
            protocol,
            length: frame_len,
            info: info.to_string(),
            hex_bytes,
            layers,
        };

        if self.packets.len() >= MAX_RING_PACKETS {
            self.packets.remove(0);
        }
        self.packets.push(pkt);
        id
    }

    pub fn get_packets(&self, since_id: Option<u64>) -> Vec<NetPacket> {
        match since_id {
            Some(min_id) => self
                .packets
                .iter()
                .filter(|p| p.id > min_id)
                .cloned()
                .collect(),
            None => self.packets.clone(),
        }
    }

    pub fn clear_packets(&mut self) {
        self.packets.clear();
    }

    /// Scan target via profile (used by Zenmap `scanNetwork` RPC and `nmap` CLI)
    pub fn scan_network(&mut self, target: &str, profile: &str) -> ScanNetworkResult {
        let prof = profile.to_ascii_lowercase();
        let mut flags: Vec<String> = Vec::new();
        if prof.contains("vuln") {
            flags.push("-sV".to_string());
            flags.push("--script=vuln".to_string());
        } else if prof.contains("intense") || prof.contains("-a") || prof.contains("aggressive") {
            flags.push("-A".to_string());
        } else if prof.contains("ping") || prof.contains("-sn") {
            flags.push("-sn".to_string());
        } else if prof.contains("quick") {
            flags.push("-sS".to_string());
        } else {
            flags.push("-sV".to_string());
        }
        flags.push(target.to_string());

        let hosts = self.resolve_target_spec(target);
        let output = self.format_nmap_scan(&flags);
        ScanNetworkResult { output, hosts }
    }

    pub fn format_nmap_scan(&mut self, args: &[String]) -> String {
        let mut show_version = false;
        let mut show_scripts = false;
        let mut show_vuln = false;
        let mut show_os = false;
        let mut ping_only = false;
        let mut port_filter: Option<Vec<u16>> = None;
        let mut targets: Vec<String> = Vec::new();

        let mut i = 0;
        while i < args.len() {
            let a = args[i].as_str();
            match a {
                "-sV" => show_version = true,
                "-sC" => show_scripts = true,
                "-O" => show_os = true,
                "-A" => {
                    show_version = true;
                    show_scripts = true;
                    show_os = true;
                }
                "-sn" => ping_only = true,
                "-sS" | "-sT" | "-Pn" | "-n" | "-v" | "-vv" | "-p-" | "-T4" => {}
                "-p" => {
                    if i + 1 < args.len() {
                        i += 1;
                        port_filter = parse_port_spec(&args[i]);
                    }
                }
                "--script" => {
                    if i + 1 < args.len() {
                        i += 1;
                        if args[i].contains("vuln") {
                            show_vuln = true;
                        }
                        show_scripts = true;
                    }
                }
                _ if a.starts_with("--script=") => {
                    if a.contains("vuln") {
                        show_vuln = true;
                    }
                    show_scripts = true;
                }
                _ if a.starts_with("-p") && a.len() > 2 => {
                    port_filter = parse_port_spec(&a[2..]);
                }
                _ if a.starts_with('-') => {
                    if a.contains('V') {
                        show_version = true;
                    }
                    if a.contains('A') {
                        show_version = true;
                        show_scripts = true;
                        show_os = true;
                    }
                    if a.contains('O') {
                        show_os = true;
                    }
                }
                _ => targets.push(a.to_string()),
            }
            i += 1;
        }

        if targets.is_empty() {
            return "Nmap 7.95 ( https://nmap.org )\nUsage: nmap [Scan Type(s)] [Options] {target specification}\nExample: nmap -sV --script=vuln 10.13.37.0/24\n".to_string();
        }

        let mut matched_hosts: Vec<CyberHostInfo> = Vec::new();
        for t in &targets {
            for h in self.resolve_target_spec(t) {
                if !matched_hosts.iter().any(|existing| existing.ip == h.ip) {
                    matched_hosts.push(h);
                }
            }
        }

        let mut out = String::from("Starting Nmap 7.95 ( https://nmap.org ) at 2026-12-25 11:48 UTC\n");

        if matched_hosts.is_empty() {
            // Emit ARP probe for unreachable host
            self.emit_packet(
                LOCAL_IP,
                &targets[0],
                0,
                0,
                PacketProtocol::ARP,
                &format!("Who has {}? Tell {}", targets[0], LOCAL_IP),
                b"ARP-MISS",
            );
            out.push_str(&format!(
                "Note: Host {} seems down. If it is really up, try -Pn.\nNmap done: 1 IP address (0 hosts up) scanned in 0.42 seconds\n",
                targets[0]
            ));
            return out;
        }

        for host in &matched_hosts {
            // Emit ARP + SYN probe packets
            if host.ip != LOCAL_IP && host.ip != "127.0.0.1" {
                self.emit_packet(
                    LOCAL_IP,
                    &host.ip,
                    0,
                    0,
                    PacketProtocol::ARP,
                    &format!("Who has {}? Tell {}", host.ip, LOCAL_IP),
                    b"ARP",
                );
                self.emit_packet(
                    &host.ip,
                    LOCAL_IP,
                    0,
                    0,
                    PacketProtocol::ARP,
                    &format!("{} is at {}", host.ip, host.mac),
                    b"ARP-OK",
                );
            }

            out.push_str(&format!(
                "\nNmap scan report for {} ({})\n",
                host.hostname, host.ip
            ));
            out.push_str(&format!("Host is up ({:.4}s latency).\n", host.latency_ms / 1000.0));

            if !ping_only {
                let ports: Vec<&CyberPortInfo> = host
                    .ports
                    .iter()
                    .filter(|p| {
                        port_filter
                            .as_ref()
                            .map(|list| list.contains(&p.port))
                            .unwrap_or(true)
                    })
                    .collect();

                if ports.is_empty() {
                    out.push_str("All 1000 scanned ports are in ignored states (closed).\n");
                } else {
                    out.push_str(&format!(
                        "Not shown: {} closed tcp ports (reset)\n",
                        1000usize.saturating_sub(ports.len())
                    ));
                    if show_version {
                        out.push_str("PORT      STATE SERVICE        VERSION\n");
                    } else {
                        out.push_str("PORT      STATE SERVICE\n");
                    }
                    for p in ports {
                        let proto_pkt = if p.proto == "udp" {
                            PacketProtocol::UDP
                        } else {
                            PacketProtocol::TCP
                        };
                        self.emit_packet(
                            LOCAL_IP,
                            &host.ip,
                            48100 + (p.port % 1000),
                            p.port,
                            proto_pkt,
                            &format!(
                                "{} -> {} [SYN] Seq=0 Win=1024 Len=0",
                                48100 + (p.port % 1000),
                                p.port
                            ),
                            b"",
                        );
                        self.emit_packet(
                            &host.ip,
                            LOCAL_IP,
                            p.port,
                            48100 + (p.port % 1000),
                            proto_pkt,
                            &format!(
                                "{} -> {} [SYN, ACK] Service={} ({})",
                                p.port,
                                48100 + (p.port % 1000),
                                p.service,
                                p.version
                            ),
                            p.version.as_bytes(),
                        );

                        let port_proto = format!("{}/{}", p.port, p.proto);
                        if show_version {
                            out.push_str(&format!(
                                "{:<9} {:<5} {:<14} {}\n",
                                port_proto, p.state, p.service, p.version
                            ));
                        } else {
                            out.push_str(&format!(
                                "{:<9} {:<5} {}\n",
                                port_proto, p.state, p.service
                            ));
                        }

                        if show_scripts {
                            if let Some(banner) = &p.banner {
                                out.push_str(&format!("|_  banner: {}\n", banner));
                            }
                            if host.ip == "10.13.37.10" && p.port == 80 {
                                out.push_str("|_  http-title: Corp Portal - VulnShop Enterprise\n");
                                out.push_str("|   http-robots.txt: 3 disallowed entries\n");
                                out.push_str("|_  /admin /backup/vault_auth.elf /api/debug\n");
                            }
                            if host.ip == "10.13.37.20" && p.port == 6379 {
                                out.push_str("|_  redis-info: Redis 7.2.4 (unauthenticated CONFIG GET enabled)\n");
                            }
                            if host.ip == "10.13.37.30" && p.port == 445 {
                                out.push_str("|_  smb2-security-mode: 2.1: Message signing enabled but not required\n");
                            }
                        }

                        if show_vuln {
                            if let Some(cve) = &p.cve {
                                out.push_str(&format!("|   VULNERABLE: {}\n", cve));
                                if host.ip == "10.13.37.10" && p.port == 80 {
                                    out.push_str("|     State: VULNERABLE (Exploitable)\n");
                                    out.push_str("|     Description: Unsanitized SQL parameter in /products?id= and path traversal in /download?file=\n");
                                }
                                if host.ip == "10.13.37.20" && p.port == 6379 {
                                    out.push_str("|     State: VULNERABLE — Anonymous Redis command execution (`CONFIG GET *`)\n");
                                }
                            }
                        }
                    }
                }

                if show_os {
                    out.push_str(&format!("OS details: {}\n", host.os));
                }
            }

            if host.ip != LOCAL_IP && host.ip != "127.0.0.1" {
                out.push_str(&format!("MAC Address: {} ({})\n", host.mac.to_ascii_uppercase(), host.vendor));
            }
        }

        let elapsed = 0.28 + (matched_hosts.len() as f64) * 0.34;
        out.push_str(&format!(
            "\nNmap done: {} IP address{} ({} host{} up) scanned in {:.2} seconds\n",
            matched_hosts.len(),
            if matched_hosts.len() == 1 { "" } else { "es" },
            matched_hosts.len(),
            if matched_hosts.len() == 1 { "" } else { "s" },
            elapsed
        ));
        out
    }

    /// Check if a URL targets our internal virtual Cyber Range
    pub fn is_internal_url(&self, url: &str) -> bool {
        let Some(parsed) = parse_url(url) else {
            return false;
        };
        if parsed.host.starts_with("10.13.37.")
            || parsed.host.ends_with(".local")
            || parsed.host == "localhost"
            || parsed.host == "127.0.0.1"
            || parsed.host == "kali"
        {
            return true;
        }
        self.resolve_host_to_ip(&parsed.host).is_some()
    }

    /// Virtual HTTP engine serving `10.13.37.10` (`web01.corp.local`), `10.13.37.1` (`gw.corp.local`), etc.
    pub fn handle_http(&mut self, req: &VirtualHttpRequest) -> VirtualHttpResponse {
        let method = req.method.trim().to_ascii_uppercase();
        let parsed = match parse_url(&req.url) {
            Some(u) => u,
            None => {
                return build_http_response(
                    400,
                    "Bad Request",
                    "text/plain",
                    "400 Bad Request: Malformed URL\n",
                    0.4,
                );
            }
        };

        let Some(dst_ip) = self.resolve_host_to_ip(&parsed.host) else {
            return build_http_response(
                502,
                "Bad Gateway",
                "text/plain",
                &format!("Could not resolve host: {}\n", parsed.host),
                1.2,
            );
        };

        let dst_port = parsed.port;
        let full_path = if parsed.query.is_empty() {
            parsed.path.clone()
        } else {
            format!("{}?{}", parsed.path, parsed.query)
        };
        let req_line = format!("{} {} HTTP/1.1\r\nHost: {}\r\n\r\n", method, full_path, parsed.host);

        let decoded_query = url_decode(&parsed.query);
        let decoded_body = req.body.as_deref().map(url_decode).unwrap_or_default();
        let is_sqli_attempt = contains_sqli(&decoded_query) || contains_sqli(&decoded_body);

        let pkt_proto = if is_sqli_attempt {
            PacketProtocol::SQLI
        } else {
            PacketProtocol::HTTP
        };
        let req_info = if is_sqli_attempt {
            format!("[SQLi Alert] {} {} HTTP/1.1 (Host: {})", method, full_path, parsed.host)
        } else {
            format!("{} {} HTTP/1.1 (Host: {})", method, full_path, parsed.host)
        };
        self.emit_packet(
            LOCAL_IP,
            &dst_ip,
            51420,
            dst_port,
            pkt_proto,
            &req_info,
            req_line.as_bytes(),
        );

        let resp = match dst_ip.as_str() {
            "10.13.37.1" if dst_port == 80 => serve_gateway_http(&parsed.path),
            "10.13.37.10" if matches!(dst_port, 80 | 443 | 8080) => {
                serve_web01_http(&method, dst_port, &parsed.path, &decoded_query, &req.headers, req.body.as_deref())
            }
            _ => build_http_response(
                503,
                "Service Unavailable",
                "text/plain",
                &format!("Connection refused: {}:{} has no HTTP listener.\n", dst_ip, dst_port),
                1.5,
            ),
        };

        self.emit_packet(
            &dst_ip,
            LOCAL_IP,
            dst_port,
            51420,
            PacketProtocol::HTTP,
            &format!("HTTP/1.1 {} {} ({} bytes)", resp.status, resp.status_text, resp.body.len()),
            resp.raw_http.as_bytes(),
        );
        resp
    }

    /// Virtual TCP/Daemon interaction for `nc` / `netcat`
    pub fn handle_netcat(&mut self, host: &str, port: u16, payload: &str) -> Result<(String, i32), String> {
        let Some(dst_ip) = self.resolve_host_to_ip(host) else {
            return Err(format!("nc: {}: Name or service not known", host));
        };
        let Some(host_info) = self.find_host(&dst_ip) else {
            return Err(format!("nc: connect to {} port {} (tcp) failed: No route to host", dst_ip, port));
        };
        let Some(port_info) = host_info.ports.iter().find(|p| p.port == port && p.proto == "tcp") else {
            self.emit_packet(
                LOCAL_IP,
                &dst_ip,
                53100,
                port,
                PacketProtocol::TCP,
                &format!("53100 -> {} [SYN] (Connection refused / RST)", port),
                b"",
            );
            return Err(format!(
                "nc: connect to {} port {} (tcp) failed: Connection refused",
                dst_ip, port
            ));
        };

        let trimmed = payload.trim();

        // Special Daemon #1: 10.13.37.99:31337 KaliVault Hardware Auth Daemon
        if dst_ip == "10.13.37.99" && port == 31337 {
            self.emit_packet(
                LOCAL_IP,
                &dst_ip,
                53337,
                31337,
                PacketProtocol::VAULT,
                if trimmed.is_empty() {
                    "KaliVault Connect [Banner Probe]"
                } else {
                    "KaliVault Auth Token Submission"
                },
                trimmed.as_bytes(),
            );

            if trimmed.is_empty() {
                let banner = "\
=== KaliVault Hardware Security Daemon v2.6 (vault.ctf.local:31337) ===
[*] Enclave Status: LOCKED
[!] Submit access token via stdin or argument (hint: inspect verify_access_token() in vault_auth.elf):
TOKEN> ";
                self.emit_packet(
                    &dst_ip,
                    LOCAL_IP,
                    31337,
                    53337,
                    PacketProtocol::VAULT,
                    "KaliVault Challenge Prompt",
                    banner.as_bytes(),
                );
                return Ok((format!("{}\n", banner), 0));
            }

            if trimmed == "KALI-VAULT-7F9A-2026" || trimmed.contains("KALI-VAULT-7F9A-2026") {
                let ok_msg = "\
=== KaliVault Hardware Security Daemon v2.6 (vault.ctf.local:31337) ===
[*] Verifying token against HSM enclave...
[+] VAULT UNLOCKED! Master Flag: FLAG{k4l1_w4sm_r00t_v4ult_pwn3d_2026}
";
                self.emit_packet(
                    &dst_ip,
                    LOCAL_IP,
                    31337,
                    53337,
                    PacketProtocol::VAULT,
                    "KaliVault UNLOCKED — Master Flag Issued",
                    ok_msg.as_bytes(),
                );
                return Ok((ok_msg.to_string(), 0));
            } else {
                let fail_msg = "\
=== KaliVault Hardware Security Daemon v2.6 (vault.ctf.local:31337) ===
[-] ACCESS DENIED: Invalid vault token. Incident logged.
";
                self.emit_packet(
                    &dst_ip,
                    LOCAL_IP,
                    31337,
                    53337,
                    PacketProtocol::VAULT,
                    "KaliVault ACCESS DENIED",
                    fail_msg.as_bytes(),
                );
                return Ok((fail_msg.to_string(), 1));
            }
        }

        // Special Daemon #2: 10.13.37.20:6379 Unauthenticated Redis 7.2
        if dst_ip == "10.13.37.20" && port == 6379 {
            let cmd = if trimmed.is_empty() { "INFO" } else { trimmed };
            self.emit_packet(
                LOCAL_IP,
                &dst_ip,
                53790,
                6379,
                PacketProtocol::REDIS,
                &format!("Redis RESP Command: {}", cmd),
                cmd.as_bytes(),
            );
            let upper = cmd.to_ascii_uppercase();
            let reply = if upper.contains("CONFIG GET") {
                "1) \"dir\"\n\
                 2) \"/var/lib/redis\"\n\
                 3) \"dbfilename\"\n\
                 4) \"dump.rdb\"\n\
                 5) \"requirepass\"\n\
                 6) \"\"\n\
                 7) \"master_vault_endpoint\"\n\
                 8) \"10.13.37.99:31337 (vault.ctf.local — verify binary in /opt/samples/vault_auth.elf)\"\n"
            } else if upper.contains("KEYS") {
                "1) \"session:admin\"\n2) \"vault:endpoint\"\n3) \"db:svc_account\"\n"
            } else if upper.contains("PING") {
                "+PONG\n"
            } else {
                "# Server\n\
                 redis_version:7.2.4\n\
                 os:Linux 6.8.0-ubuntu x86_64\n\
                 tcp_port:6379\n\
                 # Keyspace\n\
                 db0:keys=3,expires=0,avg_ttl=0\n"
            };
            self.emit_packet(
                &dst_ip,
                LOCAL_IP,
                6379,
                53790,
                PacketProtocol::REDIS,
                "Redis RESP Bulk Reply",
                reply.as_bytes(),
            );
            return Ok((reply.to_string(), 0));
        }

        // HTTP over raw netcat
        if (dst_ip == "10.13.37.10" || dst_ip == "10.13.37.1") && matches!(port, 80 | 8080) && !trimmed.is_empty() {
            let first_line = trimmed.lines().next().unwrap_or("GET / HTTP/1.1");
            let parts: Vec<&str> = first_line.split_whitespace().collect();
            let m = parts.first().copied().unwrap_or("GET");
            let p = parts.get(1).copied().unwrap_or("/");
            let resp = self.handle_http(&VirtualHttpRequest {
                method: m.to_string(),
                url: format!("http://{}:{}{}", dst_ip, port, p),
                headers: BTreeMap::new(),
                body: None,
            });
            return Ok((resp.raw_http, 0));
        }

        // Generic SSH / TCP banner
        let proto = if port == 22 {
            PacketProtocol::SSH
        } else if port == 445 {
            PacketProtocol::SMB
        } else {
            PacketProtocol::TCP
        };
        let banner = port_info
            .banner
            .clone()
            .unwrap_or_else(|| format!("{} ({})", port_info.version, port_info.service));
        self.emit_packet(
            LOCAL_IP,
            &dst_ip,
            53120,
            port,
            proto,
            &format!("53120 -> {} [SYN, ACK] Banner Grab", port),
            banner.as_bytes(),
        );
        Ok((format!("{}\n", banner), 0))
    }
}

struct ParsedUrl {
    host: String,
    port: u16,
    path: String,
    query: String,
}

fn parse_url(raw: &str) -> Option<ParsedUrl> {
    let trimmed = raw.trim();
    let (scheme, after_scheme) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        ("http", trimmed)
    };

    let (authority, path_and_query) = match after_scheme.find('/') {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => (after_scheme, "/"),
    };
    if authority.is_empty() {
        return None;
    }

    // Strip optional userinfo@
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, port) = if let Some((h, p_str)) = host_port.split_once(':') {
        let p = p_str.parse::<u16>().unwrap_or(default_port);
        (h.to_string(), p)
    } else {
        (host_port.to_string(), default_port)
    };

    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (path_and_query.to_string(), String::new()),
    };

    Some(ParsedUrl {
        host,
        port,
        path: if path.is_empty() { "/".to_string() } else { path },
        query,
    })
}

pub fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn contains_sqli(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains('\'')
        || lower.contains("union")
        || lower.contains("or 1=1")
        || lower.contains("or true")
        || lower.contains("1=1--")
}

fn serve_gateway_http(path: &str) -> VirtualHttpResponse {
    if path == "/" || path == "/cgi-bin/luci" {
        let body = "\
<!DOCTYPE html>
<html>
<head><title>gw.corp.local - LuCI - Lua Configuration Interface</title></head>
<body>
  <h1>OpenWRT 23.05.3 — Edge Gateway (10.13.37.1)</h1>
  <p>Authorization Required. Internal VLAN 1337 routing active for corp.local &amp; ctf.local.</p>
</body>
</html>
";
        build_http_response(200, "OK", "text/html; charset=utf-8", body, 0.9)
    } else {
        build_http_response(404, "Not Found", "text/plain", "404 Not Found (uhttpd)\n", 0.6)
    }
}

fn serve_web01_http(
    method: &str,
    port: u16,
    path: &str,
    decoded_query: &str,
    headers: &BTreeMap<String, String>,
    body_opt: Option<&str>,
) -> VirtualHttpResponse {
    if port == 8080 || path == "/api/debug" {
        let json = "\
{
  \"service\": \"VulnShop Enterprise API\",
  \"version\": \"2026.4-dev\",
  \"cveNotice\": \"CVE-2026-1337\",
  \"endpoints\": [
    \"/products?id=1\",
    \"/download?file=brochure.txt\",
    \"/admin\",
    \"/backup/vault_auth.elf\"
  ],
  \"cacheBackend\": \"redis://db01.corp.local:6379\",
  \"dbBackend\": \"postgresql://svc_db@db01.corp.local:5432/vulnshop\"
}
";
        return build_http_response(200, "OK", "application/json", json, 1.4);
    }

    match path {
        "/" | "/index.php" | "/index.html" => {
            let html = "\
<!DOCTYPE html>
<html lang=\"en\">
<head><title>Corp Portal - VulnShop Enterprise</title></head>
<body>
  <h1>Corp Portal &mdash; VulnShop Appliance Catalog</h1>
  <p>Welcome to the internal corporate procurement portal (web01.corp.local).</p>
  <ul>
    <li><a href=\"/products?id=1\">View Hardware Catalog (/products?id=1)</a></li>
    <li><a href=\"/download?file=brochure.txt\">Download Product Brochure (/download?file=brochure.txt)</a></li>
    <li><a href=\"/admin\">Administrator Console (/admin)</a></li>
  </ul>
  <!-- Internal Note: Dev Swagger API running on port 8080 -->
</body>
</html>
";
            build_http_response(200, "OK", "text/html; charset=utf-8", html, 1.2)
        }
        "/robots.txt" => {
            let txt = "\
User-agent: *
Disallow: /admin
Disallow: /backup/vault_auth.elf
Disallow: /api/debug
";
            build_http_response(200, "OK", "text/plain; charset=utf-8", txt, 0.8)
        }
        "/products" | "/products.php" => {
            let lower_q = decoded_query.to_ascii_lowercase();
            if lower_q.contains('\'') || lower_q.contains("union") || lower_q.contains("or 1=1") {
                let admin_hash = md5_hex(b"dragon2026");
                let svc_hash = md5_hex(b"letmein1337");
                let op_hash = sha256_hex(b"kalilinux");
                let dump = format!(
                    "<!-- SQL Query: SELECT id, name, description FROM products WHERE id = {} -->\n\
                     [SQLi Dump: vulnshop.users]\n\
                     id | username | password_hash\n\
                     ---+----------+-----------------------------------------------------------------\n\
                     1 | admin | {}\n\
                     2 | svc_db | {}\n\
                     3 | operator | {}\n",
                    decoded_query, admin_hash, svc_hash, op_hash
                );
                build_http_response(200, "OK", "text/plain; charset=utf-8", &dump, 2.4)
            } else {
                let id_val = decoded_query
                    .strip_prefix("id=")
                    .unwrap_or(if decoded_query.is_empty() { "1" } else { decoded_query });
                let html = format!(
                    "<html><body><h2>VulnShop Product #{}</h2>\
                     <p>Model: KaliVault HSM Hardware Security Gateway v2.6</p>\
                     <p>Status: Deployed on <code>vault.ctf.local</code></p>\
                     </body></html>\n",
                    id_val
                );
                build_http_response(200, "OK", "text/html; charset=utf-8", &html, 1.3)
            }
        }
        "/download" | "/download.php" => {
            let file_param = decoded_query
                .strip_prefix("file=")
                .unwrap_or(decoded_query);
            if (file_param.contains("../") || file_param.starts_with('/'))
                && file_param.contains("etc/passwd")
            {
                let passwd = "\
root:x:0:0:root:/root:/bin/bash
www-data:x:33:33:www-data:/var/www/vulnshop:/usr/sbin/nologin
svc_db:x:1001:1001:Database Sync Account:/home/svc_db:/bin/bash
admin:x:1002:1002:Corp Portal Admin:/home/admin:/bin/bash
";
                build_http_response(200, "OK", "text/plain; charset=utf-8", passwd, 1.6)
            } else if file_param.contains("config.php") {
                let cfg = "\
<?php
// VulnShop Production Configuration (web01.corp.local)
$db_host = 'db01.corp.local';
$db_port = 5432;
$db_user = 'svc_db';
$redis_cache = 'db01.corp.local:6379'; // Unauthenticated internal cache
$vault_daemon = '10.13.37.99:31337';
?>
";
                build_http_response(200, "OK", "text/plain; charset=utf-8", cfg, 1.5)
            } else if file_param == "brochure.txt" || file_param.is_empty() {
                let txt = "\
=== KaliVault HSM Enterprise Brochure ===
Zero-trust hardware authentication appliance deployed across corp.local.
Contact admin@corp.local for technical onboarding.
";
                build_http_response(200, "OK", "text/plain; charset=utf-8", txt, 1.0)
            } else {
                build_http_response(
                    404,
                    "Not Found",
                    "text/plain",
                    &format!("download.php: Failed to open stream '{}': No such file\n", file_param),
                    1.1,
                )
            }
        }
        "/admin" | "/admin/" | "/admin/login" => {
            let auth_hdr = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .map(|(_, v)| v.as_str())
                .unwrap_or("");
            let decoded_basic = if let Some(b64) = auth_hdr.strip_prefix("Basic ") {
                base64_decode(b64.trim())
                    .ok()
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_default()
            } else {
                String::new()
            };

            let raw_body = body_opt.map(url_decode).unwrap_or_default();
            let combined = format!("{} {} {} {}", auth_hdr, decoded_basic, raw_body, decoded_query);
            let combined_lower = combined.to_ascii_lowercase();

            let authorized = combined.contains("dragon2026")
                || (combined_lower.contains('\'')
                    && (combined_lower.contains("1=1") || combined_lower.contains("'1'='1'")));

            if authorized {
                let jwt = make_hs256_jwt(
                    r#"{"alg":"HS256","typ":"JWT"}"#,
                    r#"{"sub":"admin","role":"vault_operator","vault":"10.13.37.99:31337","sample":"/opt/samples/vault_auth.elf","iat":1766660000}"#,
                    b"dragon2026",
                );
                let secret_page = format!(
                    "<!DOCTYPE html>\n\
                     <html><head><title>Corp Admin Console [AUTHENTICATED]</title></head>\n\
                     <body>\n\
                       <h2>[+] Welcome, Administrator (admin@corp.local)</h2>\n\
                       <p><strong>Internal Security Note:</strong> Vault binary backed up at /opt/samples/vault_auth.elf — reverse engineer verify_access_token() and submit token to 10.13.37.99:31337</p>\n\
                       <p><strong>Session JWT (HS256):</strong> <code>{}</code></p>\n\
                     </body></html>\n",
                    jwt
                );
                build_http_response(200, "OK", "text/html; charset=utf-8", &secret_page, 1.8)
            } else if method == "POST" || !auth_hdr.is_empty() {
                let fail_html = "\
<!DOCTYPE html>
<html><head><title>401 Unauthorized - Admin Login</title></head>
<body>
  <h2>[-] Authentication Failed: Invalid credentials</h2>
  <form method=\"POST\" action=\"/admin\">
    <input name=\"user\" placeholder=\"Username\" />
    <input name=\"pass\" type=\"password\" placeholder=\"Password\" />
    <button type=\"submit\">Sign In</button>
  </form>
</body></html>
";
                build_http_response(401, "Unauthorized", "text/html; charset=utf-8", fail_html, 1.5)
            } else {
                let form_html = "\
<!DOCTYPE html>
<html><head><title>Corp Admin Login</title></head>
<body>
  <h2>Corp Portal Administrator Login</h2>
  <form method=\"POST\" action=\"/admin\">
    <input name=\"user\" placeholder=\"Username\" />
    <input name=\"pass\" type=\"password\" placeholder=\"Password\" />
    <button type=\"submit\">Sign In</button>
  </form>
</body></html>
";
                build_http_response(200, "OK", "text/html; charset=utf-8", form_html, 1.1)
            }
        }
        "/backup/vault_auth.elf" | "/backup" | "/backup/" => {
            let meta = "\
[200 OK — Artifact Mirror Metadata]
Binary: vault_auth.elf (ELF 64-bit LSB PIE executable, x86-64)
Local VFS Mirror: /opt/samples/vault_auth.elf
Symbols: main, verify_access_token
Hint: Run `strings /opt/samples/vault_auth.elf`, `checksec /opt/samples/vault_auth.elf`, or open in `kalire`!
";
            build_http_response(200, "OK", "text/plain; charset=utf-8", meta, 1.2)
        }
        _ => build_http_response(
            404,
            "Not Found",
            "text/html; charset=utf-8",
            "<html><body><h1>404 Not Found</h1><hr><p>nginx/1.24.0 (Debian)</p></body></html>\n",
            0.9,
        ),
    }
}

fn build_http_response(
    status: u16,
    status_text: &str,
    content_type: &str,
    body: &str,
    elapsed_ms: f64,
) -> VirtualHttpResponse {
    let mut headers = BTreeMap::new();
    headers.insert("Server".to_string(), "nginx/1.24.0 (Debian)".to_string());
    headers.insert("Content-Type".to_string(), content_type.to_string());
    headers.insert("Content-Length".to_string(), body.len().to_string());
    headers.insert("Connection".to_string(), "close".to_string());
    headers.insert("X-Powered-By".to_string(), "PHP/8.2.18".to_string());

    let mut raw = format!("HTTP/1.1 {} {}\r\n", status, status_text);
    for (k, v) in &headers {
        raw.push_str(&format!("{}: {}\r\n", k, v));
    }
    raw.push_str("\r\n");
    raw.push_str(body);

    VirtualHttpResponse {
        status,
        status_text: status_text.to_string(),
        headers,
        body: body.to_string(),
        raw_http: raw,
        elapsed_ms,
    }
}

fn parse_mac_bytes(mac: &str) -> [u8; 6] {
    let mut out = [0u8; 6];
    for (i, part) in mac.split(':').take(6).enumerate() {
        out[i] = u8::from_str_radix(part, 16).unwrap_or(0);
    }
    out
}

fn parse_ip_bytes(ip: &str) -> [u8; 4] {
    let mut out = [10, 13, 37, 2];
    for (i, part) in ip.split('.').take(4).enumerate() {
        out[i] = part.parse::<u8>().unwrap_or(0);
    }
    out
}

fn is_ipv4_literal(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}

fn parse_port_spec(spec: &str) -> Option<Vec<u16>> {
    if spec.trim() == "-" {
        return None;
    }
    let mut ports = Vec::new();
    for item in spec.split(',') {
        let item = item.trim();
        if let Some((a, b)) = item.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.parse::<u16>(), b.parse::<u16>()) {
                for p in start..=end.min(start.saturating_add(2048)) {
                    ports.push(p);
                }
            }
        } else if let Ok(p) = item.parse::<u16>() {
            ports.push(p);
        }
    }
    if ports.is_empty() {
        None
    } else {
        Some(ports)
    }
}

fn build_wire_frame(
    src_mac: &str,
    dst_mac: &str,
    src_ip: &str,
    dst_ip: &str,
    src_port: u16,
    dst_port: u16,
    protocol: PacketProtocol,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(96);
    frame.extend_from_slice(&parse_mac_bytes(dst_mac));
    frame.extend_from_slice(&parse_mac_bytes(src_mac));

    if protocol == PacketProtocol::ARP {
        // EtherType 0x0806 (ARP)
        frame.extend_from_slice(&[0x08, 0x06]);
        frame.extend_from_slice(&[0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01]);
        frame.extend_from_slice(&parse_mac_bytes(src_mac));
        frame.extend_from_slice(&parse_ip_bytes(src_ip));
        frame.extend_from_slice(&parse_mac_bytes(dst_mac));
        frame.extend_from_slice(&parse_ip_bytes(dst_ip));
        return frame;
    }

    // EtherType 0x0800 (IPv4)
    frame.extend_from_slice(&[0x08, 0x00]);
    let clipped_payload = &payload[..payload.len().min(96)];
    let ip_proto: u8 = match protocol {
        PacketProtocol::ICMP => 1,
        PacketProtocol::UDP | PacketProtocol::DNS => 17,
        _ => 6,
    };
    let l4_len = match ip_proto {
        1 => 8,
        17 => 8,
        _ => 20,
    };
    let total_ip_len = (20 + l4_len + clipped_payload.len()) as u16;
    frame.extend_from_slice(&[0x45, 0x00]);
    frame.extend_from_slice(&total_ip_len.to_be_bytes());
    frame.extend_from_slice(&[0x13, 0x37, 0x40, 0x00, 0x40, ip_proto, 0x00, 0x00]);
    frame.extend_from_slice(&parse_ip_bytes(src_ip));
    frame.extend_from_slice(&parse_ip_bytes(dst_ip));

    match ip_proto {
        1 => {
            // ICMP Echo
            frame.extend_from_slice(&[0x08, 0x00, 0xf7, 0xff, 0x00, 0x01, 0x00, 0x01]);
        }
        17 => {
            // UDP header
            frame.extend_from_slice(&src_port.to_be_bytes());
            frame.extend_from_slice(&dst_port.to_be_bytes());
            let udp_len = (8 + clipped_payload.len()) as u16;
            frame.extend_from_slice(&udp_len.to_be_bytes());
            frame.extend_from_slice(&[0x00, 0x00]);
        }
        _ => {
            // TCP header (20 bytes)
            frame.extend_from_slice(&src_port.to_be_bytes());
            frame.extend_from_slice(&dst_port.to_be_bytes());
            frame.extend_from_slice(&1u32.to_be_bytes()); // seq
            frame.extend_from_slice(&1u32.to_be_bytes()); // ack
            let tcp_flags: u8 = if clipped_payload.is_empty() { 0x02 } else { 0x18 }; // SYN or PSH+ACK
            frame.extend_from_slice(&[0x50, tcp_flags, 0xfa, 0xf0, 0x00, 0x00, 0x00, 0x00]);
        }
    }
    frame.extend_from_slice(clipped_payload);
    frame
}

#[allow(clippy::too_many_arguments)]
fn build_packet_layers(
    id: u64,
    frame_len: usize,
    src_mac: &str,
    dst_mac: &str,
    src_ip: &str,
    dst_ip: &str,
    src_port: u16,
    dst_port: u16,
    protocol: PacketProtocol,
    info: &str,
    payload: &[u8],
) -> Vec<PacketLayer> {
    let mut layers = Vec::with_capacity(5);
    layers.push(PacketLayer {
        name: "Frame".to_string(),
        summary: format!(
            "Frame {}: {} bytes on wire ({} bits), interface eth0",
            id,
            frame_len,
            frame_len * 8
        ),
        fields: vec![
            PacketLayerField {
                label: "Interface".to_string(),
                value: "eth0 (KaliWasm Virtual Switch)".to_string(),
            },
            PacketLayerField {
                label: "Frame Number".to_string(),
                value: id.to_string(),
            },
            PacketLayerField {
                label: "Frame Length".to_string(),
                value: format!("{} bytes", frame_len),
            },
            PacketLayerField {
                label: "Protocol".to_string(),
                value: protocol.as_str().to_string(),
            },
        ],
    });

    let eth_type = if protocol == PacketProtocol::ARP {
        "ARP (0x0806)"
    } else {
        "IPv4 (0x0800)"
    };
    layers.push(PacketLayer {
        name: "Ethernet II".to_string(),
        summary: format!("Ethernet II, Src: {}, Dst: {}", src_mac, dst_mac),
        fields: vec![
            PacketLayerField {
                label: "Destination".to_string(),
                value: dst_mac.to_string(),
            },
            PacketLayerField {
                label: "Source".to_string(),
                value: src_mac.to_string(),
            },
            PacketLayerField {
                label: "Type".to_string(),
                value: eth_type.to_string(),
            },
        ],
    });

    if protocol == PacketProtocol::ARP {
        layers.push(PacketLayer {
            name: "Address Resolution Protocol".to_string(),
            summary: info.to_string(),
            fields: vec![
                PacketLayerField {
                    label: "Sender MAC".to_string(),
                    value: src_mac.to_string(),
                },
                PacketLayerField {
                    label: "Sender IP".to_string(),
                    value: src_ip.to_string(),
                },
                PacketLayerField {
                    label: "Target IP".to_string(),
                    value: dst_ip.to_string(),
                },
            ],
        });
        return layers;
    }

    layers.push(PacketLayer {
        name: "Internet Protocol Version 4".to_string(),
        summary: format!("Internet Protocol Version 4, Src: {}, Dst: {}", src_ip, dst_ip),
        fields: vec![
            PacketLayerField {
                label: "Version".to_string(),
                value: "4".to_string(),
            },
            PacketLayerField {
                label: "TTL".to_string(),
                value: "64".to_string(),
            },
            PacketLayerField {
                label: "Source Address".to_string(),
                value: src_ip.to_string(),
            },
            PacketLayerField {
                label: "Destination Address".to_string(),
                value: dst_ip.to_string(),
            },
        ],
    });

    match protocol {
        PacketProtocol::ICMP => {
            layers.push(PacketLayer {
                name: "Internet Control Message Protocol".to_string(),
                summary: info.to_string(),
                fields: vec![PacketLayerField {
                    label: "Summary".to_string(),
                    value: info.to_string(),
                }],
            });
        }
        PacketProtocol::UDP | PacketProtocol::DNS => {
            layers.push(PacketLayer {
                name: "User Datagram Protocol".to_string(),
                summary: format!("User Datagram Protocol, Src Port: {}, Dst Port: {}", src_port, dst_port),
                fields: vec![
                    PacketLayerField {
                        label: "Source Port".to_string(),
                        value: src_port.to_string(),
                    },
                    PacketLayerField {
                        label: "Destination Port".to_string(),
                        value: dst_port.to_string(),
                    },
                ],
            });
            if protocol == PacketProtocol::DNS {
                layers.push(PacketLayer {
                    name: "Domain Name System".to_string(),
                    summary: info.to_string(),
                    fields: vec![PacketLayerField {
                        label: "Query/Answer".to_string(),
                        value: info.to_string(),
                    }],
                });
            }
        }
        _ => {
            layers.push(PacketLayer {
                name: "Transmission Control Protocol".to_string(),
                summary: format!(
                    "Transmission Control Protocol, Src Port: {}, Dst Port: {}",
                    src_port, dst_port
                ),
                fields: vec![
                    PacketLayerField {
                        label: "Source Port".to_string(),
                        value: src_port.to_string(),
                    },
                    PacketLayerField {
                        label: "Destination Port".to_string(),
                        value: dst_port.to_string(),
                    },
                    PacketLayerField {
                        label: "Window".to_string(),
                        value: "64240".to_string(),
                    },
                ],
            });

            if protocol != PacketProtocol::TCP || !payload.is_empty() {
                let preview = String::from_utf8_lossy(&payload[..payload.len().min(120)])
                    .replace(['\r', '\n'], " ");
                layers.push(PacketLayer {
                    name: format!("{} Application Layer", protocol.as_str()),
                    summary: info.to_string(),
                    fields: vec![
                        PacketLayerField {
                            label: "Info".to_string(),
                            value: info.to_string(),
                        },
                        PacketLayerField {
                            label: "Payload Preview".to_string(),
                            value: preview,
                        },
                    ],
                });
            }
        }
    }

    layers
}

fn local_host_info(ip: &str) -> CyberHostInfo {
    CyberHostInfo {
        ip: ip.to_string(),
        hostname: "kali.corp.local".to_string(),
        mac: LOCAL_MAC.to_string(),
        vendor: "KaliWasm Virtual NIC".to_string(),
        os: "Kali GNU/Linux Rolling 2026.4 (Linux 6.12.8-kali-wasm)".to_string(),
        role: "local".to_string(),
        latency_ms: 0.05,
        ports: Vec::new(),
    }
}

fn build_cyber_hosts() -> Vec<CyberHostInfo> {
    vec![
        CyberHostInfo {
            ip: "10.13.37.1".to_string(),
            hostname: "gw.corp.local".to_string(),
            mac: "00:1a:2b:13:37:01".to_string(),
            vendor: "Netgate Technologies".to_string(),
            os: "OpenWRT 23.05 (Linux 5.15)".to_string(),
            role: "gateway".to_string(),
            latency_ms: 0.8,
            ports: vec![
                CyberPortInfo {
                    port: 22,
                    proto: "tcp".to_string(),
                    state: "open".to_string(),
                    service: "ssh".to_string(),
                    version: "Dropbear sshd 2022.83".to_string(),
                    banner: Some("SSH-2.0-dropbear_2022.83".to_string()),
                    cve: None,
                },
                CyberPortInfo {
                    port: 53,
                    proto: "udp".to_string(),
                    state: "open".to_string(),
                    service: "domain".to_string(),
                    version: "dnsmasq 2.89".to_string(),
                    banner: None,
                    cve: None,
                },
                CyberPortInfo {
                    port: 80,
                    proto: "tcp".to_string(),
                    state: "open".to_string(),
                    service: "http".to_string(),
                    version: "uhttpd (OpenWRT LuCI Admin)".to_string(),
                    banner: Some("LuCI - Lua Configuration Interface".to_string()),
                    cve: None,
                },
                CyberPortInfo {
                    port: 161,
                    proto: "udp".to_string(),
                    state: "open".to_string(),
                    service: "snmp".to_string(),
                    version: "net-snmp 5.9 (public)".to_string(),
                    banner: None,
                    cve: None,
                },
            ],
        },
        CyberHostInfo {
            ip: "10.13.37.10".to_string(),
            hostname: "web01.corp.local".to_string(),
            mac: "00:1a:2b:13:37:0a".to_string(),
            vendor: "VMware Virtual NIC".to_string(),
            os: "Debian GNU/Linux 12 (bookworm)".to_string(),
            role: "web".to_string(),
            latency_ms: 1.4,
            ports: vec![
                CyberPortInfo {
                    port: 80,
                    proto: "tcp".to_string(),
                    state: "open".to_string(),
                    service: "http".to_string(),
                    version: "nginx 1.24.0 (PHP-FPM 8.2 VulnShop)".to_string(),
                    banner: Some("Corp Portal - VulnShop Enterprise".to_string()),
                    cve: Some("CVE-2026-1337 (VulnShop SQLi & LFI)".to_string()),
                },
                CyberPortInfo {
                    port: 443,
                    proto: "tcp".to_string(),
                    state: "open".to_string(),
                    service: "https".to_string(),
                    version: "nginx 1.24.0 (TLSv1.3)".to_string(),
                    banner: None,
                    cve: Some("CVE-2026-1337 (VulnShop SQLi & LFI)".to_string()),
                },
                CyberPortInfo {
                    port: 8080,
                    proto: "tcp".to_string(),
                    state: "open".to_string(),
                    service: "http-proxy".to_string(),
                    version: "Swagger Dev API 3.1".to_string(),
                    banner: Some("VulnShop Dev Swagger Spec".to_string()),
                    cve: None,
                },
            ],
        },
        CyberHostInfo {
            ip: "10.13.37.20".to_string(),
            hostname: "db01.corp.local".to_string(),
            mac: "00:1a:2b:13:37:14".to_string(),
            vendor: "VMware Virtual NIC".to_string(),
            os: "Ubuntu 24.04 LTS (Linux 6.8)".to_string(),
            role: "database".to_string(),
            latency_ms: 1.9,
            ports: vec![
                CyberPortInfo {
                    port: 22,
                    proto: "tcp".to_string(),
                    state: "open".to_string(),
                    service: "ssh".to_string(),
                    version: "OpenSSH 9.6p1 Ubuntu 3ubuntu13".to_string(),
                    banner: Some("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13".to_string()),
                    cve: None,
                },
                CyberPortInfo {
                    port: 5432,
                    proto: "tcp".to_string(),
                    state: "open".to_string(),
                    service: "postgresql".to_string(),
                    version: "PostgreSQL DB 16.2".to_string(),
                    banner: None,
                    cve: None,
                },
                CyberPortInfo {
                    port: 6379,
                    proto: "tcp".to_string(),
                    state: "open".to_string(),
                    service: "redis".to_string(),
                    version: "Redis key-value store 7.2.4 (unauthenticated)".to_string(),
                    banner: Some("Redis 7.2.4 — NOAUTH disabled (CONFIG GET * permitted)".to_string()),
                    cve: Some("CWE-306 (Unauthenticated Redis CONFIG GET)".to_string()),
                },
            ],
        },
        CyberHostInfo {
            ip: "10.13.37.30".to_string(),
            hostname: "dc01.corp.local".to_string(),
            mac: "00:1a:2b:13:37:1e".to_string(),
            vendor: "Microsoft Hyper-V".to_string(),
            os: "Windows Server 2022 Standard (AD Domain: CORP.LOCAL)".to_string(),
            role: "domain-controller".to_string(),
            latency_ms: 2.3,
            ports: vec![
                CyberPortInfo {
                    port: 88,
                    proto: "tcp".to_string(),
                    state: "open".to_string(),
                    service: "kerberos-sec".to_string(),
                    version: "Microsoft Windows Kerberos".to_string(),
                    banner: None,
                    cve: None,
                },
                CyberPortInfo {
                    port: 135,
                    proto: "tcp".to_string(),
                    state: "open".to_string(),
                    service: "msrpc".to_string(),
                    version: "Microsoft Windows RPC".to_string(),
                    banner: None,
                    cve: None,
                },
                CyberPortInfo {
                    port: 389,
                    proto: "tcp".to_string(),
                    state: "open".to_string(),
                    service: "ldap".to_string(),
                    version: "Microsoft Windows Active Directory LDAP (CORP.LOCAL)".to_string(),
                    banner: None,
                    cve: None,
                },
                CyberPortInfo {
                    port: 445,
                    proto: "tcp".to_string(),
                    state: "open".to_string(),
                    service: "microsoft-ds".to_string(),
                    version: "Windows Server 2022 SMBv2/v3".to_string(),
                    banner: Some("SMBv2/v3 CORP\\DC01$ (signing: not required)".to_string()),
                    cve: None,
                },
                CyberPortInfo {
                    port: 3389,
                    proto: "tcp".to_string(),
                    state: "open".to_string(),
                    service: "ms-wbt-server".to_string(),
                    version: "Microsoft Terminal Services (RDP)".to_string(),
                    banner: None,
                    cve: None,
                },
            ],
        },
        CyberHostInfo {
            ip: "10.13.37.99".to_string(),
            hostname: "vault.ctf.local".to_string(),
            mac: "00:1a:2b:13:37:63".to_string(),
            vendor: "KaliSec HSM Enclave".to_string(),
            os: "Hardened Kali Vault Appliance (Linux 6.12)".to_string(),
            role: "ctf-vault".to_string(),
            latency_ms: 1.1,
            ports: vec![
                CyberPortInfo {
                    port: 22,
                    proto: "tcp".to_string(),
                    state: "open".to_string(),
                    service: "ssh".to_string(),
                    version: "OpenSSH 9.8p1 (pubkey-only)".to_string(),
                    banner: Some("SSH-2.0-OpenSSH_9.8p1 KaliVault-HSM".to_string()),
                    cve: None,
                },
                CyberPortInfo {
                    port: 31337,
                    proto: "tcp".to_string(),
                    state: "open".to_string(),
                    service: "kalivault".to_string(),
                    version: "KaliVault Auth Daemon v2.6".to_string(),
                    banner: Some("KaliVault Hardware Security Daemon — Submit Master Token".to_string()),
                    cve: None,
                },
            ],
        },
    ]
}
