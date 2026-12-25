//! Kali Linux Penetration Testing & Network Security CLI Suite:
//! nmap, arp-scan, ping, dig, whois, whatweb, nikto, gobuster, sqlmap, curl, wget,
//! nc/netcat, ssh, redis-cli, hydra, john, hashcat, searchsploit, msfconsole, tcpdump, readelf, checksec.

use crate::crypto::{base64_encode, md5_hex, sha256_hex};
use crate::elf;
use crate::net::LOCAL_IP;
use crate::shell::{CmdOutput, Kernel};
use crate::types::{DesktopActionEvent, PacketProtocol, VirtualHttpRequest};
use std::collections::BTreeMap;

pub fn try_exec_sec(
    kernel: &mut Kernel,
    session_id: &str,
    cmd: &str,
    args: &[String],
    stdin: &str,
) -> Option<CmdOutput> {
    match cmd {
        "nmap" => Some(CmdOutput::ok(kernel.net.format_nmap_scan(args))),
        "arp-scan" => Some(cmd_arp_scan(kernel, args)),
        "ping" => Some(cmd_ping(kernel, args)),
        "whois" => Some(cmd_whois(args)),
        "dig" | "nslookup" | "host" => Some(cmd_dig(kernel, cmd, args)),
        "whatweb" => Some(cmd_whatweb(kernel, args)),
        "nikto" => Some(cmd_nikto(kernel, args)),
        "gobuster" | "dirb" | "ffuf" => Some(cmd_gobuster(kernel, args)),
        "sqlmap" => Some(cmd_sqlmap(kernel, args)),
        "curl" => Some(cmd_curl(kernel, session_id, args)),
        "wget" => Some(cmd_wget(kernel, session_id, args)),
        "nc" | "netcat" | "ncat" => Some(cmd_nc(kernel, args, stdin)),
        "redis-cli" => Some(cmd_redis_cli(kernel, args, stdin)),
        "ssh" => Some(cmd_ssh(kernel, args)),
        "hydra" => Some(cmd_hydra(kernel, session_id, args)),
        "john" => Some(cmd_john(kernel, session_id, args)),
        "hashcat" => Some(cmd_hashcat(kernel, session_id, args)),
        "searchsploit" => Some(cmd_searchsploit(args)),
        "msfconsole" => Some(cmd_msfconsole(kernel, args)),
        "tcpdump" => Some(cmd_tcpdump(kernel, args)),
        "readelf" => Some(cmd_readelf(kernel, session_id, args)),
        "checksec" => Some(cmd_checksec(kernel, session_id, args)),
        _ => None,
    }
}

fn cmd_arp_scan(kernel: &mut Kernel, _args: &[String]) -> CmdOutput {
    let mut out = String::from(
        "Interface: eth0, type: EN10MB, MAC: 02:42:0a:0d:25:02, IPv4: 10.13.37.2\n\
         Starting arp-scan 1.10.0 with 256 hosts (https://github.com/royhills/arp-scan)\n",
    );
    let hosts = kernel.net.hosts.clone();
    for h in &hosts {
        kernel.net.emit_packet(
            LOCAL_IP,
            &h.ip,
            0,
            0,
            PacketProtocol::ARP,
            &format!("Who has {}? Tell {}", h.ip, LOCAL_IP),
            b"ARP-SCAN-REQ",
        );
        kernel.net.emit_packet(
            &h.ip,
            LOCAL_IP,
            0,
            0,
            PacketProtocol::ARP,
            &format!("{} is at {}", h.ip, h.mac),
            b"ARP-SCAN-REP",
        );
        out.push_str(&format!("{:<15}\t{}\t{}\n", h.ip, h.mac, h.vendor));
    }
    out.push_str(&format!(
        "\n{} packets received by filter, 0 packets dropped by kernel\n\
         Ending arp-scan 1.10.0: 256 hosts scanned in 0.842 seconds. {} responded\n",
        hosts.len(),
        hosts.len()
    ));
    CmdOutput::ok(out)
}

fn cmd_ping(kernel: &mut Kernel, args: &[String]) -> CmdOutput {
    let mut count = 4usize;
    let mut target: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-c" && i + 1 < args.len() {
            i += 1;
            count = args[i].parse::<usize>().unwrap_or(4).clamp(1, 16);
        } else if !args[i].starts_with('-') {
            target = Some(args[i].clone());
        }
        i += 1;
    }

    let Some(raw_target) = target else {
        return CmdOutput::err("ping: usage error: Destination address required\n".to_string(), 1);
    };
    let Some(host) = kernel.net.find_host(&raw_target) else {
        if let Some(ip) = kernel.net.resolve_host_to_ip(&raw_target) {
            kernel.net.emit_packet(
                LOCAL_IP,
                &ip,
                0,
                0,
                PacketProtocol::ICMP,
                "Echo (ping) request id=0x1337, seq=1 (Host unreachable)",
                b"KaliWasmPing",
            );
            return CmdOutput::err(
                format!(
                    "PING {} ({}) 56(84) bytes of data.\nFrom 10.13.37.2 icmp_seq=1 Destination Host Unreachable\n\
                     --- {} ping statistics ---\n1 packets transmitted, 0 received, +1 errors, 100% packet loss\n",
                    raw_target, ip, raw_target
                ),
                1,
            );
        }
        return CmdOutput::err(format!("ping: {}: Name or service not known\n", raw_target), 2);
    };

    let mut out = format!("PING {} ({}) 56(84) bytes of data.\n", raw_target, host.ip);
    for seq in 1..=count {
        kernel.net.emit_packet(
            LOCAL_IP,
            &host.ip,
            0,
            0,
            PacketProtocol::ICMP,
            &format!("Echo (ping) request  id=0x1337, seq={}/256, ttl=64", seq),
            b"KaliWasmICMPPayload0123456789",
        );
        kernel.net.emit_packet(
            &host.ip,
            LOCAL_IP,
            0,
            0,
            PacketProtocol::ICMP,
            &format!("Echo (ping) reply    id=0x1337, seq={}/256, ttl=64", seq),
            b"KaliWasmICMPPayload0123456789",
        );
        let rtt = host.latency_ms + (seq as f64 * 0.07);
        out.push_str(&format!(
            "64 bytes from {} ({}): icmp_seq={} ttl=64 time={:.2} ms\n",
            host.hostname, host.ip, seq, rtt
        ));
    }
    out.push_str(&format!(
        "\n--- {} ping statistics ---\n\
         {} packets transmitted, {} received, 0% packet loss, time {}ms\n\
         rtt min/avg/max/mdev = {:.3}/{:.3}/{:.3}/0.042 ms\n",
        raw_target,
        count,
        count,
        count.saturating_sub(1) * 1000,
        host.latency_ms,
        host.latency_ms + 0.14,
        host.latency_ms + 0.28
    ));
    CmdOutput::ok(out)
}

fn cmd_whois(args: &[String]) -> CmdOutput {
    let Some(q) = args.first() else {
        return CmdOutput::err("Usage: whois <domain|ip>\n".to_string(), 1);
    };
    CmdOutput::ok(format!(
        "% KaliWasm Internal Cyber Range WHOIS Server\n\
         Domain / Netblock: {}\n\
         Organization:      Corp.Local Enterprise & KaliVault Security Lab\n\
         CIDR Range:        10.13.37.0/24\n\
         Name Server:       gw.corp.local (10.13.37.1)\n\
         Admin Contact:     admin@corp.local\n\
         Security Note:     Authorized CTF penetration testing subnet\n",
        q
    ))
}

fn cmd_dig(kernel: &mut Kernel, _cmd: &str, args: &[String]) -> CmdOutput {
    let mut reverse = false;
    let mut query = "web01.corp.local".to_string();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-x" && i + 1 < args.len() {
            reverse = true;
            i += 1;
            query = args[i].clone();
        } else if !args[i].starts_with('-') && !args[i].starts_with('@') {
            query = args[i].clone();
        }
        i += 1;
    }

    kernel.net.emit_packet(
        LOCAL_IP,
        "10.13.37.1",
        52410,
        53,
        PacketProtocol::DNS,
        &format!("Standard query 0x7c11 {}", query),
        query.as_bytes(),
    );

    let answer = if reverse {
        kernel
            .net
            .find_host(&query)
            .map(|h| format!("{:<24} 300 IN PTR {}.", query, h.hostname))
    } else {
        kernel
            .net
            .find_host(&query)
            .map(|h| format!("{:<24} 300 IN A   {}", h.hostname, h.ip))
    };

    let status = if answer.is_some() { "NOERROR" } else { "NXDOMAIN" };
    let ans_line = answer.unwrap_or_else(|| format!("; {} — no record in corp.local DNS", query));

    kernel.net.emit_packet(
        "10.13.37.1",
        LOCAL_IP,
        53,
        52410,
        PacketProtocol::DNS,
        &format!("Standard query response 0x7c11 {} ({})", query, status),
        ans_line.as_bytes(),
    );

    CmdOutput::ok(format!(
        "; <<>> DiG 9.18.28-1~kali1 <<>> {}\n\
         ;; Got answer:\n\
         ;; ->>HEADER<<- opcode: QUERY, status: {}, id: 31761\n\
         ;; QUESTION SECTION:\n\
         ;{:<24} IN A\n\n\
         ;; ANSWER SECTION:\n\
         {}\n\n\
         ;; Query time: 1 msec\n\
         ;; SERVER: 10.13.37.1#53(10.13.37.1) (UDP)\n",
        query, status, query, ans_line
    ))
}

fn cmd_whatweb(kernel: &mut Kernel, args: &[String]) -> CmdOutput {
    let target = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .cloned()
        .unwrap_or_else(|| "http://10.13.37.10".to_string());
    let url = if target.starts_with("http://") || target.starts_with("https://") {
        target
    } else {
        format!("http://{}", target)
    };

    let resp = kernel.net.handle_http(&VirtualHttpRequest {
        method: "GET".to_string(),
        url: url.clone(),
        headers: BTreeMap::new(),
        body: None,
    });

    let title = extract_html_title(&resp.body).unwrap_or_else(|| "Untitled".to_string());
    let server = resp
        .headers
        .get("Server")
        .cloned()
        .unwrap_or_else(|| "nginx/1.24.0".to_string());

    CmdOutput::ok(format!(
        "{} [{} {}] Country[RESERVED][ZZ], HTTPServer[{}], IP[10.13.37.10], PHP[8.2.18], Title[{}], X-Powered-By[PHP/8.2.18]\n",
        url, resp.status, resp.status_text, server, title
    ))
}

fn extract_html_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title>")? + 7;
    let end = lower[start..].find("</title>")? + start;
    Some(html[start..end].trim().to_string())
}

fn cmd_nikto(kernel: &mut Kernel, args: &[String]) -> CmdOutput {
    let mut target = "http://10.13.37.10".to_string();
    let mut i = 0;
    while i < args.len() {
        if (args[i] == "-h" || args[i] == "-host") && i + 1 < args.len() {
            i += 1;
            target = args[i].clone();
        } else if !args[i].starts_with('-') {
            target = args[i].clone();
        }
        i += 1;
    }
    if !target.starts_with("http") {
        target = format!("http://{}", target);
    }
    let base = target.trim_end_matches('/');

    for probe in ["/", "/robots.txt", "/admin", "/products?id=1'", "/download?file=../../etc/passwd"] {
        let _ = kernel.net.handle_http(&VirtualHttpRequest {
            method: "GET".to_string(),
            url: format!("{}{}", base, probe),
            headers: BTreeMap::new(),
            body: None,
        });
    }

    CmdOutput::ok(format!(
        "- Nikto v2.5.0\n\
         ---------------------------------------------------------------------------\n\
         + Target URL:          {}\n\
         + Target Hostname:     web01.corp.local (10.13.37.10)\n\
         + Target Port:         80\n\
         + Server:              nginx/1.24.0 (Debian)\n\
         + /: Retrieved x-powered-by header: PHP/8.2.18.\n\
         + /robots.txt: Contains 3 entries which should be manually viewed (/admin, /backup/vault_auth.elf, /api/debug).\n\
         + /products?id=1': CVE-2026-1337: SQL Injection detected — exposes vulnshop.users credential hashes!\n\
         + /download?file=../../etc/passwd: CVE-2026-1337: Local File Inclusion (LFI) allows arbitrary file read!\n\
         + /admin: Administrator login portal found.\n\
         + /backup/vault_auth.elf: Backup ELF64 binary reference exposed (mirrored in /opt/samples/vault_auth.elf).\n\
         + 78 requests: 0 error(s) and 6 item(s) reported on remote host\n",
        base
    ))
}

fn cmd_gobuster(kernel: &mut Kernel, args: &[String]) -> CmdOutput {
    let mut url = "http://10.13.37.10".to_string();
    let mut i = 0;
    while i < args.len() {
        if (args[i] == "-u" || args[i] == "--url") && i + 1 < args.len() {
            i += 1;
            url = args[i].clone();
        } else if args[i].starts_with("http://") || args[i].starts_with("https://") {
            url = args[i].clone();
        }
        i += 1;
    }
    let base = url.trim_end_matches('/');

    let paths = [
        "/index.php",
        "/robots.txt",
        "/products",
        "/download",
        "/admin",
        "/backup/vault_auth.elf",
        "/api/debug",
    ];

    let mut results = String::new();
    for p in paths {
        let resp = kernel.net.handle_http(&VirtualHttpRequest {
            method: "GET".to_string(),
            url: format!("{}{}", base, p),
            headers: BTreeMap::new(),
            body: None,
        });
        if resp.status < 404 {
            results.push_str(&format!(
                "{:<24} (Status: {}) [Size: {}]\n",
                p,
                resp.status,
                resp.body.len()
            ));
        }
    }

    CmdOutput::ok(format!(
        "===============================================================\n\
         Gobuster v3.6 (KaliWasm Edition)\n\
         ===============================================================\n\
         [+] Url:                     {}\n\
         [+] Method:                  GET\n\
         [+] Threads:                 10\n\
         [+] Wordlist:                /usr/share/wordlists/dirb/common.txt\n\
         ===============================================================\n\
         {}\
         ===============================================================\n\
         Finished\n",
        base, results
    ))
}

fn cmd_sqlmap(kernel: &mut Kernel, args: &[String]) -> CmdOutput {
    let mut url: Option<String> = None;
    let mut show_dbs = false;
    let mut do_dump = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-u" | "--url" if i + 1 < args.len() => {
                i += 1;
                url = Some(args[i].clone());
            }
            "--dbs" => show_dbs = true,
            "--dump" | "--dump-all" => do_dump = true,
            a if a.starts_with("--url=") => {
                url = Some(a.trim_start_matches("--url=").to_string());
            }
            _ => {}
        }
        i += 1;
    }

    let Some(target_url) = url else {
        return CmdOutput::err(
            "Usage: sqlmap -u \"http://10.13.37.10/products?id=1\" [--dbs] [--dump]\n".to_string(),
            1,
        );
    };

    // Actually execute SQLi request against virtual HTTP server so packets + real hashes flow!
    let sqli_url = if target_url.contains('?') {
        format!("{}' UNION SELECT 1,2,3--", target_url)
    } else {
        format!("{}/products?id=1' UNION SELECT 1,2,3--", target_url.trim_end_matches('/'))
    };

    let resp = kernel.net.handle_http(&VirtualHttpRequest {
        method: "GET".to_string(),
        url: sqli_url,
        headers: BTreeMap::new(),
        body: None,
    });

    if !resp.body.contains("[SQLi Dump: vulnshop.users]") {
        return CmdOutput::ok(format!(
            "        ___\n       __H__\n ___ ___[.]_____ ___ ___  {{1.8.12#kali}}\n\
             [!] Target '{}' did not exhibit injectable SQL parameters.\n",
            target_url
        ));
    }

    let admin_md5 = md5_hex(b"dragon2026");
    let svc_md5 = md5_hex(b"letmein1337");
    let op_sha = sha256_hex(b"kalilinux");

    let mut out = format!(
        "        ___\n       __H__\n ___ ___[\"]_____ ___ ___  {{1.8.12#kali-wasm}}\n|_ -| . [']     | .'| . |\n|___|_  [.]_|_|_|__,|  _|\n      |_|V...       |_|   https://sqlmap.org\n\n\
         [*] starting @ 11:48:15 /2026-12-25/\n\
         [INFO] testing connection to the target URL '{}'\n\
         [INFO] GET parameter 'id' appears to be 'PostgreSQL/MySQL UNION query' injectable!\n\
         [INFO] target URL appears to be UNION injectable with 3 columns (CVE-2026-1337)\n",
        target_url
    );

    if show_dbs || !do_dump {
        out.push_str(
            "\navailable databases [2]:\n\
             [*] information_schema\n\
             [*] vulnshop\n",
        );
    }

    if do_dump || !show_dbs {
        out.push_str(&format!(
            "\nDatabase: vulnshop\nTable: users\n[3 entries]\n\
             +----+----------+------------------------------------------------------------------+\n\
             | id | username | password_hash                                                    |\n\
             +----+----------+------------------------------------------------------------------+\n\
             | 1  | admin    | {:<64} |\n\
             | 2  | svc_db   | {:<64} |\n\
             | 3  | operator | {:<64} |\n\
             +----+----------+------------------------------------------------------------------+\n\
             [INFO] table 'vulnshop.users' dumped. Crack hashes with `john` or `hashcat`!\n",
            admin_md5, svc_md5, op_sha
        ));
    }

    CmdOutput::ok(out)
}

fn cmd_curl(kernel: &mut Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    let mut include_headers = false;
    let mut head_only = false;
    let mut method: Option<String> = None;
    let mut body: Option<String> = None;
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut out_file: Option<String> = None;
    let mut url: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-i" | "--include" | "-v" => include_headers = true,
            "-I" | "--head" => {
                include_headers = true;
                head_only = true;
                method = Some("HEAD".to_string());
            }
            "-s" | "-S" | "-sS" | "-L" | "-k" => {}
            "-X" | "--request" if i + 1 < args.len() => {
                i += 1;
                method = Some(args[i].clone());
            }
            "-d" | "--data" | "--data-raw" if i + 1 < args.len() => {
                i += 1;
                body = Some(args[i].clone());
                if method.is_none() {
                    method = Some("POST".to_string());
                }
            }
            "-H" | "--header" if i + 1 < args.len() => {
                i += 1;
                if let Some((k, v)) = args[i].split_once(':') {
                    headers.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
            "-u" | "--user" if i + 1 < args.len() => {
                i += 1;
                let token = base64_encode(args[i].as_bytes());
                headers.insert("Authorization".to_string(), format!("Basic {}", token));
            }
            "-o" | "--output" if i + 1 < args.len() => {
                i += 1;
                out_file = Some(args[i].clone());
            }
            a if !a.starts_with('-') => {
                url = Some(a.to_string());
            }
            _ => {}
        }
        i += 1;
    }

    let Some(raw_url) = url else {
        return CmdOutput::err("curl: try 'curl --help' for more information\n".to_string(), 2);
    };
    let final_url = if raw_url.starts_with("http://") || raw_url.starts_with("https://") {
        raw_url
    } else {
        format!("http://{}", raw_url)
    };
    let final_method = method.unwrap_or_else(|| "GET".to_string());

    if kernel.net.is_internal_url(&final_url) {
        let resp = kernel.net.handle_http(&VirtualHttpRequest {
            method: final_method,
            url: final_url,
            headers,
            body,
        });

        if let Some(target_file) = out_file {
            let resolved = kernel.resolve_user_path(session_id, &target_file);
            let sess = kernel.get_session(session_id).clone();
            return match kernel.vfs.write_bytes(
                &resolved,
                resp.body.as_bytes(),
                None,
                sess.uid,
                sess.gid,
                kernel.now_unix_sec,
                false,
            ) {
                Ok(p) => CmdOutput {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: 0,
                    actions: Vec::new(),
                    vfs_changed: Some(p),
                },
                Err(e) => CmdOutput::err(format!("curl: {}\n", e), 23),
            };
        }

        let rendered = if head_only {
            resp.raw_http
                .split("\r\n\r\n")
                .next()
                .unwrap_or(&resp.raw_http)
                .replace("\r\n", "\n")
                + "\n"
        } else if include_headers {
            resp.raw_http.replace("\r\n", "\n")
        } else {
            resp.body
        };
        return CmdOutput::ok(rendered);
    }

    // External URL: delegate to browser `fetch()` via DesktopActionEvent::FetchExternal
    let mut out = CmdOutput::ok(String::new());
    out.actions.push(DesktopActionEvent::FetchExternal {
        url: final_url,
        method: final_method,
        headers,
        body,
    });
    out
}

fn cmd_wget(kernel: &mut Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    let mut out_target: Option<String> = None;
    let mut url: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-O" && i + 1 < args.len() {
            i += 1;
            out_target = Some(args[i].clone());
        } else if args[i] == "-qO-" {
            out_target = Some("-".to_string());
        } else if !args[i].starts_with('-') {
            url = Some(args[i].clone());
        }
        i += 1;
    }
    let Some(u) = url else {
        return CmdOutput::err("wget: missing URL\n".to_string(), 1);
    };
    if out_target.as_deref() == Some("-") {
        return cmd_curl(kernel, session_id, &[u]);
    }
    let fname = out_target.unwrap_or_else(|| {
        u.rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("index.html")
            .split('?')
            .next()
            .unwrap_or("index.html")
            .to_string()
    });
    let mut res = cmd_curl(kernel, session_id, &["-o".to_string(), fname.clone(), u.clone()]);
    if res.exit_code == 0 && res.actions.is_empty() {
        res.stdout = format!("'{}' saved.\n", fname);
    }
    res
}

fn cmd_nc(kernel: &mut Kernel, args: &[String], stdin: &str) -> CmdOutput {
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if (a == "-w" || a == "-p") && i + 1 < args.len() {
            i += 2;
            continue;
        }
        if !a.starts_with('-') {
            positional.push(a.clone());
        }
        i += 1;
    }

    if positional.len() < 2 {
        return CmdOutput::err("Usage: nc [-v] <host> <port> [payload]\n".to_string(), 1);
    }

    let host = &positional[0];
    let Ok(port) = positional[1].parse::<u16>() else {
        return CmdOutput::err(format!("nc: invalid port number '{}'\n", positional[1]), 1);
    };

    let payload = if positional.len() > 2 {
        positional[2..].join(" ")
    } else {
        stdin.to_string()
    };

    match kernel.net.handle_netcat(host, port, &payload) {
        Ok((stdout, code)) => CmdOutput {
            stdout,
            stderr: String::new(),
            exit_code: code,
            actions: Vec::new(),
            vfs_changed: None,
        },
        Err(e) => CmdOutput::err(format!("{}\n", e), 1),
    }
}

fn cmd_redis_cli(kernel: &mut Kernel, args: &[String], stdin: &str) -> CmdOutput {
    let mut host = "10.13.37.20".to_string();
    let mut port = 6379u16;
    let mut cmd_parts = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" if i + 1 < args.len() => {
                i += 1;
                host = args[i].clone();
            }
            "-p" if i + 1 < args.len() => {
                i += 1;
                port = args[i].parse::<u16>().unwrap_or(6379);
            }
            other => cmd_parts.push(other.to_string()),
        }
        i += 1;
    }
    let payload = if cmd_parts.is_empty() {
        stdin.to_string()
    } else {
        cmd_parts.join(" ")
    };
    match kernel.net.handle_netcat(&host, port, &payload) {
        Ok((stdout, code)) => CmdOutput {
            stdout,
            stderr: String::new(),
            exit_code: code,
            actions: Vec::new(),
            vfs_changed: None,
        },
        Err(e) => CmdOutput::err(format!("{}\n", e), 1),
    }
}

fn cmd_ssh(kernel: &mut Kernel, args: &[String]) -> CmdOutput {
    let target = args.iter().find(|a| !a.starts_with('-'));
    let Some(t) = target else {
        return CmdOutput::err("usage: ssh user@hostname [password]\n".to_string(), 255);
    };
    let (user, host) = t.split_once('@').unwrap_or(("kali", t.as_str()));
    let Some(ip) = kernel.net.resolve_host_to_ip(host) else {
        return CmdOutput::err(format!("ssh: Could not resolve hostname {}: Name or service not known\n", host), 255);
    };

    kernel.net.emit_packet(
        LOCAL_IP,
        &ip,
        52922,
        22,
        PacketProtocol::SSH,
        &format!("SSH-2.0 Client Handshake ({}@{})", user, ip),
        b"SSH-2.0-OpenSSH_9.8_KaliWasm",
    );

    let pass_hint = args.last().map(|s| s.as_str()).unwrap_or("");
    if ip == "10.13.37.20"
        && ((user == "svc_db" && pass_hint == "letmein1337")
            || (user == "admin" && pass_hint == "dragon2026"))
    {
        return CmdOutput::ok(format!(
            "Welcome to Ubuntu 24.04.1 LTS (db01.corp.local — 10.13.37.20)\n\
             [{}@db01 ~]$ cat /etc/vault_dispatch.conf\n\
             VAULT_DAEMON=10.13.37.99:31337\n\
             AUTH_BINARY=/opt/samples/vault_auth.elf\n\
             NOTE=\"Reverse engineer verify_access_token() to retrieve master token\"\n\
             Connection to {} closed.\n",
            user, ip
        ));
    }

    CmdOutput::err(
        format!(
            "{}@{}: Permission denied (publickey,password). Hint: brute-force with `hydra -l {} -P /usr/share/wordlists/rockyou.txt ssh://{}` or pass cracked password as trailing arg.\n",
            user, ip, user, ip
        ),
        255,
    )
}

fn cmd_hydra(kernel: &mut Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    let mut login = "svc_db".to_string();
    let mut wordlist_path = "/usr/share/wordlists/rockyou.txt".to_string();
    let mut single_pass: Option<String> = None;
    let mut positional = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-l" | "-L" if i + 1 < args.len() => {
                i += 1;
                login = args[i].clone();
            }
            "-P" if i + 1 < args.len() => {
                i += 1;
                wordlist_path = args[i].clone();
            }
            "-p" if i + 1 < args.len() => {
                i += 1;
                single_pass = Some(args[i].clone());
            }
            "-t" | "-s" if i + 1 < args.len() => {
                i += 1;
            }
            a if !a.starts_with('-') => positional.push(a.to_string()),
            _ => {}
        }
        i += 1;
    }

    if positional.is_empty() {
        return CmdOutput::err(
            "Hydra v9.5 — Usage: hydra -l <user> -P /usr/share/wordlists/rockyou.txt ssh://10.13.37.20\n"
                .to_string(),
            1,
        );
    }

    let target_spec = &positional[0];
    let (service, host_part) = if let Some((proto, rest)) = target_spec.split_once("://") {
        (proto.to_string(), rest.split('/').next().unwrap_or(rest).to_string())
    } else {
        let svc = positional.get(1).cloned().unwrap_or_else(|| "ssh".to_string());
        (svc, target_spec.clone())
    };

    let Some(dst_ip) = kernel.net.resolve_host_to_ip(&host_part) else {
        return CmdOutput::err(format!("[ERROR] Could not resolve target '{}'\n", host_part), 1);
    };

    let candidates: Vec<String> = if let Some(p) = single_pass {
        vec![p]
    } else {
        let resolved = kernel.resolve_user_path(session_id, &wordlist_path);
        match kernel.read_file_bytes_internal(&resolved) {
            Ok(bytes) => String::from_utf8_lossy(&bytes)
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect(),
            Err(e) => return CmdOutput::err(format!("[ERROR] Wordlist error: {}\n", e), 1),
        }
    };

    let is_http = service.contains("http");
    let port = if is_http { 80 } else { 22 };
    let pkt_proto = if is_http {
        PacketProtocol::HTTP
    } else {
        PacketProtocol::SSH
    };

    // Genuine wordlist iteration against target credentials
    let expected_pw: Option<&str> = match (dst_ip.as_str(), is_http, login.as_str()) {
        ("10.13.37.20", false, "svc_db") => Some("letmein1337"),
        ("10.13.37.20", false, "admin") => Some("dragon2026"),
        ("10.13.37.10", true, "admin") => Some("dragon2026"),
        _ => None,
    };

    let mut tested = 0usize;
    let mut found_pw: Option<String> = None;
    for cand in &candidates {
        tested += 1;
        if expected_pw == Some(cand.as_str()) {
            found_pw = Some(cand.clone());
            break;
        }
    }

    kernel.net.emit_packet(
        LOCAL_IP,
        &dst_ip,
        54200,
        port,
        pkt_proto,
        &format!("Hydra {} brute-force ({} attempts, login={})", service, tested, login),
        login.as_bytes(),
    );

    let mut out = format!(
        "Hydra v9.5 (c) 2026 by van Hauser/THC & David Maciejak - KaliWasm Build\n\
         [DATA] max 16 tasks per 1 server, overall 16 tasks, {} login tries\n\
         [DATA] attacking {}://{}:{}/\n",
        candidates.len(),
        service,
        dst_ip,
        port
    );

    if let Some(pw) = found_pw {
        kernel.net.emit_packet(
            &dst_ip,
            LOCAL_IP,
            port,
            54200,
            pkt_proto,
            &format!("Auth SUCCESS [login: {}]", login),
            b"AUTH_OK",
        );
        out.push_str(&format!(
            "[{}][{}] host: {}   login: {}   password: {}\n\
             1 of 1 target successfully completed, 1 valid password found (tested {} candidates)\n",
            port, service, dst_ip, login, pw, tested
        ));
    } else {
        out.push_str(&format!(
            "1 of 1 target completed, 0 valid passwords found (tested {} candidates)\n",
            tested
        ));
    }

    CmdOutput::ok(out)
}

struct HashTarget {
    label: String,
    hash_hex: String,
    is_sha256: bool,
}

fn extract_hashes_from_text(text: &str) -> Vec<HashTarget> {
    let mut targets = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // Format 1: user:hash
        if let Some((user, rest)) = line.split_once(':') {
            let candidate = rest.split(':').next().unwrap_or(rest).trim().to_ascii_lowercase();
            if is_hex_len(&candidate, 32) {
                targets.push(HashTarget {
                    label: user.trim().to_string(),
                    hash_hex: candidate,
                    is_sha256: false,
                });
                continue;
            } else if is_hex_len(&candidate, 64) {
                targets.push(HashTarget {
                    label: user.trim().to_string(),
                    hash_hex: candidate,
                    is_sha256: true,
                });
                continue;
            }
        }

        // Format 2: pipe-delimited SQLi dump row: `1 | admin | f631e33a...`
        if line.contains('|') {
            let cols: Vec<&str> = line.split('|').map(|c| c.trim()).collect();
            for col in &cols {
                let low = col.to_ascii_lowercase();
                if is_hex_len(&low, 32) || is_hex_len(&low, 64) {
                    let lbl = cols.get(1).copied().unwrap_or("hash").to_string();
                    let is_sha = low.len() == 64;
                    targets.push(HashTarget {
                        label: lbl,
                        hash_hex: low,
                        is_sha256: is_sha,
                    });
                    break;
                }
            }
            continue;
        }

        // Format 3: bare hex digest
        let token = line.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
        if is_hex_len(&token, 32) {
            targets.push(HashTarget {
                label: "raw-md5".to_string(),
                hash_hex: token,
                is_sha256: false,
            });
        } else if is_hex_len(&token, 64) {
            targets.push(HashTarget {
                label: "raw-sha256".to_string(),
                hash_hex: token,
                is_sha256: true,
            });
        }
    }
    targets
}

fn is_hex_len(s: &str, expected: usize) -> bool {
    s.len() == expected && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn crack_targets_against_wordlist(targets: &[HashTarget], wordlist: &[String]) -> (Vec<(HashTarget, Option<String>)>, usize) {
    let need_md5 = targets.iter().any(|t| !t.is_sha256);
    let need_sha = targets.iter().any(|t| t.is_sha256);

    let mut found: Vec<Option<String>> = vec![None; targets.len()];
    let mut attempts = 0usize;

    for word in wordlist {
        if found.iter().all(|f| f.is_some()) {
            break;
        }
        attempts += 1;
        let md5_val = if need_md5 {
            Some(md5_hex(word.as_bytes()))
        } else {
            None
        };
        let sha_val = if need_sha {
            Some(sha256_hex(word.as_bytes()))
        } else {
            None
        };

        for (idx, t) in targets.iter().enumerate() {
            if found[idx].is_some() {
                continue;
            }
            if t.is_sha256 {
                if sha_val.as_deref() == Some(t.hash_hex.as_str()) {
                    found[idx] = Some(word.clone());
                }
            } else if md5_val.as_deref() == Some(t.hash_hex.as_str()) {
                found[idx] = Some(word.clone());
            }
        }
    }

    let paired = targets
        .iter()
        .enumerate()
        .map(|(i, t)| {
            (
                HashTarget {
                    label: t.label.clone(),
                    hash_hex: t.hash_hex.clone(),
                    is_sha256: t.is_sha256,
                },
                found[i].clone(),
            )
        })
        .collect();

    (paired, attempts)
}

fn load_wordlist(kernel: &mut Kernel, session_id: &str, path: &str) -> Result<Vec<String>, String> {
    let resolved = kernel.resolve_user_path(session_id, path);
    let bytes = kernel.read_file_bytes_internal(&resolved)?;
    Ok(String::from_utf8_lossy(&bytes)
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

fn cmd_john(kernel: &mut Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    let mut wordlist_path = "/usr/share/wordlists/rockyou.txt".to_string();
    let mut files = Vec::new();

    for a in args {
        if let Some(w) = a.strip_prefix("--wordlist=") {
            wordlist_path = w.to_string();
        } else if a == "--show" || a.starts_with("--format=") {
            // Supported seamlessly
        } else if !a.starts_with('-') {
            files.push(a.clone());
        }
    }

    if files.is_empty() {
        return CmdOutput::err(
            "John the Ripper 1.9.0-jumbo-1 (wasm32)\nUsage: john [--wordlist=/usr/share/wordlists/rockyou.txt] <hashfile>\n"
                .to_string(),
            1,
        );
    }

    let wordlist = match load_wordlist(kernel, session_id, &wordlist_path) {
        Ok(w) => w,
        Err(e) => return CmdOutput::err(format!("john: wordlist error: {}\n", e), 1),
    };

    let mut targets = Vec::new();
    for f in &files {
        if is_hex_len(f, 32) || is_hex_len(f, 64) {
            targets.extend(extract_hashes_from_text(f));
        } else {
            let resolved = kernel.resolve_user_path(session_id, f);
            match kernel.read_file_bytes_internal(&resolved) {
                Ok(b) => targets.extend(extract_hashes_from_text(&String::from_utf8_lossy(&b))),
                Err(e) => return CmdOutput::err(format!("john: {}\n", e), 1),
            }
        }
    }

    if targets.is_empty() {
        return CmdOutput::err("No password hashes loaded (see FAQ)\n".to_string(), 1);
    }

    let (results, attempts) = crack_targets_against_wordlist(&targets, &wordlist);
    let mut out = format!(
        "Using default input encoding: UTF-8\n\
         Loaded {} password hash{} (Raw-MD5 / Raw-SHA256 [Pure-Rust Wasm32])\n\
         Wordlist: {} ({} candidates)\n",
        results.len(),
        if results.len() == 1 { "" } else { "es" },
        wordlist_path,
        wordlist.len()
    );

    let mut cracked_count = 0usize;
    for (t, plain_opt) in &results {
        if let Some(plain) = plain_opt {
            cracked_count += 1;
            out.push_str(&format!("{:<16} ({})\n", plain, t.label));
        }
    }

    out.push_str(&format!(
        "{}g 0:00:00:00 DONE ({} candidates tested) 100.0% ({}/{} cracked)\n",
        cracked_count,
        attempts,
        cracked_count,
        results.len()
    ));
    CmdOutput::ok(out)
}

fn cmd_hashcat(kernel: &mut Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if (a == "-m" || a == "-a") && i + 1 < args.len() {
            i += 2;
            continue;
        }
        if !a.starts_with('-') {
            positional.push(a.to_string());
        }
        i += 1;
    }

    if positional.is_empty() {
        return CmdOutput::err(
            "hashcat (v6.2.6-wasm) — Usage: hashcat [-m 0|-m 1400] <hashfile|hash> [wordlist]\n"
                .to_string(),
            1,
        );
    }

    let target_arg = &positional[0];
    let wordlist_path = positional
        .get(1)
        .cloned()
        .unwrap_or_else(|| "/usr/share/wordlists/rockyou.txt".to_string());

    let wordlist = match load_wordlist(kernel, session_id, &wordlist_path) {
        Ok(w) => w,
        Err(e) => return CmdOutput::err(format!("hashcat: {}\n", e), 1),
    };

    let targets = if is_hex_len(target_arg, 32) || is_hex_len(target_arg, 64) {
        extract_hashes_from_text(target_arg)
    } else {
        let resolved = kernel.resolve_user_path(session_id, target_arg);
        match kernel.read_file_bytes_internal(&resolved) {
            Ok(b) => extract_hashes_from_text(&String::from_utf8_lossy(&b)),
            Err(e) => return CmdOutput::err(format!("hashcat: {}\n", e), 1),
        }
    };

    if targets.is_empty() {
        return CmdOutput::err("hashcat: No hashes loaded.\n".to_string(), 1);
    }

    let (results, attempts) = crack_targets_against_wordlist(&targets, &wordlist);
    let mut out = String::from("hashcat (v6.2.6-kali-wasm) starting in Wasm32 SIMD mode\n\n");
    let mut cracked = 0usize;
    for (t, plain_opt) in &results {
        if let Some(plain) = plain_opt {
            cracked += 1;
            out.push_str(&format!("{}:{}\n", t.hash_hex, plain));
        }
    }
    out.push_str(&format!(
        "\nSession..........: hashcat-wasm\n\
         Status...........: {}\n\
         Recovered........: {}/{} ({:.1}%) Digests\n\
         Progress.........: {}/{}\n",
        if cracked > 0 { "Cracked" } else { "Exhausted" },
        cracked,
        results.len(),
        (cracked as f64 / results.len() as f64) * 100.0,
        attempts,
        wordlist.len()
    ));
    CmdOutput::ok(out)
}

fn cmd_searchsploit(args: &[String]) -> CmdOutput {
    let query = args.join(" ").to_ascii_lowercase();
    let catalog = [
        ("VulnShop Enterprise 2026.4 - 'id' SQL Injection & 'file' LFI (CVE-2026-1337)", "php/webapps/52026.py"),
        ("Redis 7.x Unauthenticated CONFIG GET / Info Disclosure", "linux/remote/51409.rb"),
        ("Nginx 1.24 / PHP-FPM Misconfigured Alias Path Traversal", "linux/webapps/50811.txt"),
        ("OpenSSH 9.6p1 Username Enumeration / Timing Analysis", "linux/remote/51902.py"),
        ("Windows Server 2022 SMBv2 Unsigned Relay Attack", "windows/remote/50988.py"),
        ("OpenWRT LuCI uhttpd Authenticated RCE", "hardware/webapps/49712.sh"),
        ("KaliVault HSM Auth Daemon - Binary Token Extraction Walkthrough", "linux/local/52100.md"),
    ];

    let mut out = String::from(
        "----------------------------------------------------------------------- ---------------------------------\n\
         \x20Exploit Title                                                         |  Path\n\
         ----------------------------------------------------------------------- ---------------------------------\n",
    );
    let mut hits = 0;
    for (title, path) in catalog {
        if query.is_empty()
            || query
                .split_whitespace()
                .all(|term| title.to_ascii_lowercase().contains(term) || path.to_ascii_lowercase().contains(term))
        {
            hits += 1;
            out.push_str(&format!(" {:<69} | {}\n", title, path));
        }
    }
    if hits == 0 {
        out.push_str(" Exploit: No Results\n");
    }
    out.push_str("----------------------------------------------------------------------- ---------------------------------\n");
    CmdOutput::ok(out)
}

fn cmd_msfconsole(kernel: &mut Kernel, args: &[String]) -> CmdOutput {
    let mut script: Option<String> = None;
    let mut quiet = false;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-q" {
            quiet = true;
        } else if args[i] == "-x" && i + 1 < args.len() {
            i += 1;
            script = Some(args[i].clone());
        }
        i += 1;
    }

    let mut out = String::new();
    if !quiet {
        out.push_str(
            "       =[ metasploit v6.4.38-dev-kali-wasm                ]\n\
             + -- --=[ 2462 exploits - 1268 auxiliary - 431 post       ]\n\
             + -- --=[ 1468 payloads - 49 encoders - 11 nops           ]\n\n",
        );
    }

    let Some(cmds) = script else {
        out.push_str(
            "Tip: In non-interactive shell pipelines, execute Metasploit modules via `-x`:\n  \
             msfconsole -q -x \"use auxiliary/scanner/redis/redis_server; set RHOSTS 10.13.37.20; run\"\n  \
             msfconsole -q -x \"use exploit/unix/webapp/vulnshop_sqli; set RHOSTS 10.13.37.10; run\"\n",
        );
        return CmdOutput::ok(out);
    };

    let mut active_module = "auxiliary/scanner/redis/redis_server".to_string();
    let mut rhosts = "10.13.37.20".to_string();

    for raw_step in cmds.split(';') {
        let step = raw_step.trim();
        if step.is_empty() {
            continue;
        }
        let parts: Vec<&str> = step.split_whitespace().collect();
        match parts[0].to_ascii_lowercase().as_str() {
            "help" | "?" => {
                out.push_str("Core Commands: search, use <module>, set RHOSTS <ip>, options, run, exploit, exit\n");
            }
            "search" => {
                let term = parts.get(1).copied().unwrap_or("");
                out.push_str(&format!(
                    "Matching Modules for '{}':\n  \
                     0  auxiliary/scanner/redis/redis_server      normal  Redis Server Command Scanner\n  \
                     1  exploit/unix/webapp/vulnshop_sqli         excellent  VulnShop CVE-2026-1337 SQLi Credential Dumper\n  \
                     2  auxiliary/scanner/smb/smb_version         normal  SMB Version Detection\n",
                    term
                ));
            }
            "use" if parts.len() > 1 => {
                active_module = parts[1].to_string();
                out.push_str(&format!("[*] Using configured module {}\n", active_module));
            }
            "set" if parts.len() >= 3 => {
                let key = parts[1].to_ascii_uppercase();
                let val = parts[2];
                if key == "RHOSTS" || key == "RHOST" {
                    rhosts = val.to_string();
                }
                out.push_str(&format!("{} => {}\n", key, val));
            }
            "options" | "show" => {
                out.push_str(&format!(
                    "Module options ({}):\n   Name    Current Setting  Required\n   ----    ---------------  --------\n   RHOSTS  {:<15}  yes\n",
                    active_module, rhosts
                ));
            }
            "run" | "exploit" => {
                if active_module.contains("redis") {
                    let res = kernel.net.handle_netcat(&rhosts, 6379, "CONFIG GET *");
                    match res {
                        Ok((reply, _)) => {
                            out.push_str(&format!(
                                "[+] {}:6379 - Found Unauthenticated Redis 7.2.4!\n{}\n[*] Auxiliary module execution completed\n",
                                rhosts,
                                reply.trim()
                            ));
                        }
                        Err(e) => out.push_str(&format!("[-] {}\n", e)),
                    }
                } else if active_module.contains("vulnshop") || active_module.contains("sqli") {
                    let sqli_out = cmd_sqlmap(
                        kernel,
                        &[
                            "-u".to_string(),
                            format!("http://{}/products?id=1", rhosts),
                            "--dump".to_string(),
                        ],
                    );
                    out.push_str(&sqli_out.stdout);
                } else if active_module.contains("smb") {
                    kernel.net.emit_packet(
                        LOCAL_IP,
                        &rhosts,
                        51445,
                        445,
                        PacketProtocol::SMB,
                        "SMB2 Negotiate Protocol Request",
                        b"\xfeSMB",
                    );
                    out.push_str(&format!(
                        "[+] {}:445 - Host is running Windows Server 2022 Standard (Domain: CORP.LOCAL, SMB signing: optional)\n[*] Scanned 1 of 1 hosts (100% complete)\n",
                        rhosts
                    ));
                } else {
                    let scan = kernel.net.scan_network(&rhosts, "quick");
                    out.push_str(&scan.output);
                }
            }
            "exit" | "quit" => break,
            _ => out.push_str(&format!("[*] Executed: {}\n", step)),
        }
    }

    CmdOutput::ok(out)
}

fn cmd_tcpdump(kernel: &Kernel, args: &[String]) -> CmdOutput {
    let mut max_count = 25usize;
    let mut show_hex = false;
    let mut filter_terms: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-i" if i + 1 < args.len() => i += 1,
            "-c" if i + 1 < args.len() => {
                i += 1;
                max_count = args[i].parse::<usize>().unwrap_or(25);
            }
            "-X" | "-xx" | "-XX" => show_hex = true,
            "-n" | "-nn" | "-v" | "-vv" => {}
            a if !a.starts_with('-') => filter_terms.push(a.to_ascii_lowercase()),
            _ => {}
        }
        i += 1;
    }

    let mut out = String::from(
        "tcpdump: verbose output suppressed, use -v for full protocol decode\n\
         listening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes\n",
    );

    let filtered: Vec<_> = kernel
        .net
        .packets
        .iter()
        .filter(|p| {
            if filter_terms.is_empty() {
                return true;
            }
            let summary = format!(
                "{} {} {} {} {} {}",
                p.protocol.as_str(),
                p.src_ip,
                p.dst_ip,
                p.src_port,
                p.dst_port,
                p.info
            )
            .to_ascii_lowercase();
            filter_terms
                .iter()
                .filter(|t| *t != "host" && *t != "port" && *t != "and")
                .all(|t| summary.contains(t))
        })
        .collect();

    let start = filtered.len().saturating_sub(max_count);
    let shown = &filtered[start..];
    for p in shown {
        let src = if p.src_port > 0 {
            format!("{}.{}", p.src_ip, p.src_port)
        } else {
            p.src_ip.clone()
        };
        let dst = if p.dst_port > 0 {
            format!("{}.{}", p.dst_ip, p.dst_port)
        } else {
            p.dst_ip.clone()
        };
        out.push_str(&format!(
            "{:08.4} {} {} > {}: {} (len {})\n",
            p.timestamp,
            p.protocol.as_str(),
            src,
            dst,
            p.info,
            p.length
        ));
        if show_hex {
            out.push_str(&format!("        0x0000:  {}\n", p.hex_bytes));
        }
    }

    out.push_str(&format!(
        "{} packets captured ({} total in ring buffer)\n",
        shown.len(),
        kernel.net.packets.len()
    ));
    CmdOutput::ok(out)
}

fn cmd_readelf(kernel: &mut Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    let mut show_h = false;
    let mut show_s = false;
    let mut target: Option<String> = None;

    for a in args {
        if a.starts_with('-') {
            if a.contains('h') || a.contains('a') {
                show_h = true;
            }
            if a.contains('S') || a.contains('a') {
                show_s = true;
            }
        } else {
            target = Some(a.clone());
        }
    }
    if !show_h && !show_s {
        show_h = true;
    }

    let Some(file) = target else {
        return CmdOutput::err("Usage: readelf [-h] [-S] [-a] <elf-file>\n".to_string(), 1);
    };
    let resolved = kernel.resolve_user_path(session_id, &file);
    let bytes = match kernel.read_file_bytes_internal(&resolved) {
        Ok(b) => b,
        Err(e) => return CmdOutput::err(format!("readelf: {}\n", e), 1),
    };
    match elf::run_readelf(&file, &bytes, show_h, show_s) {
        Ok(s) => CmdOutput::ok(s),
        Err(e) => CmdOutput::err(format!("{}\n", e), 1),
    }
}

fn cmd_checksec(kernel: &mut Kernel, session_id: &str, args: &[String]) -> CmdOutput {
    let mut target: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if let Some(f) = args[i].strip_prefix("--file=") {
            target = Some(f.to_string());
        } else if args[i] == "--file" && i + 1 < args.len() {
            i += 1;
            target = Some(args[i].clone());
        } else if !args[i].starts_with('-') {
            target = Some(args[i].clone());
        }
        i += 1;
    }

    let Some(file) = target else {
        return CmdOutput::err("Usage: checksec [--file=]<elf-binary>\n".to_string(), 1);
    };
    let resolved = kernel.resolve_user_path(session_id, &file);
    let bytes = match kernel.read_file_bytes_internal(&resolved) {
        Ok(b) => b,
        Err(e) => return CmdOutput::err(format!("checksec: {}\n", e), 1),
    };
    match elf::run_checksec(&file, &bytes) {
        Ok(s) => CmdOutput::ok(s),
        Err(e) => CmdOutput::err(format!("{}\n", e), 1),
    }
}
