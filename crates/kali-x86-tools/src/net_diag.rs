use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn resolve_first(host: &str, port: u16) -> Result<SocketAddr, String> {
    (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {}:{}: {}", host, port, e))?
        .next()
        .ok_or_else(|| format!("No address found for {}:{}", host, port))
}

fn default_service_name(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "domain",
        80 => "http",
        88 => "kerberos-sec",
        110 => "pop3",
        135 => "msrpc",
        139 => "netbios-ssn",
        143 => "imap",
        389 => "ldap",
        443 => "https",
        445 => "microsoft-ds",
        3306 => "mysql",
        3389 => "ms-wbt-server",
        5432 => "postgresql",
        6379 => "redis",
        8080 => "http-proxy",
        8443 => "https-alt",
        8787 => "kali-relay",
        31337 => "kalivault",
        _ => "unknown",
    }
}

fn parse_ports(spec: &str) -> Vec<u16> {
    let mut out = Vec::new();
    for part in spec.split(',') {
        let p = part.trim();
        if let Some((a, b)) = p.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.parse::<u16>(), b.parse::<u16>()) {
                for port in start..=end.min(start.saturating_add(1024)) {
                    out.push(port);
                }
            }
        } else if let Ok(port) = p.parse::<u16>() {
            out.push(port);
        }
    }
    if out.is_empty() {
        vec![22, 53, 80, 88, 135, 389, 443, 445, 3306, 3389, 5432, 6379, 8080, 8787, 31337]
    } else {
        out
    }
}

fn expand_targets(target: &str) -> Vec<String> {
    if let Some((base_ip, prefix)) = target.split_once('/') {
        if prefix == "24" {
            let octets: Vec<&str> = base_ip.split('.').collect();
            if octets.len() == 4 {
                let prefix3 = format!("{}.{}.{}", octets[0], octets[1], octets[2]);
                return [1, 2, 10, 15, 20, 30, 50, 80, 99, 100, 254]
                    .iter()
                    .map(|h| format!("{}.{}", prefix3, h))
                    .collect();
            }
        }
    }
    vec![target.to_string()]
}

fn probe_banner(addr: SocketAddr, host: &str, grab_version: bool) -> Option<String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(1200)).ok()?;
    if !grab_version {
        return Some(String::new());
    }
    let _ = stream.set_read_timeout(Some(Duration::from_millis(550)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(550)));

    let mut buf = [0u8; 512];
    if matches!(addr.port(), 80 | 8080 | 8787 | 443) {
        let req = format!(
            "HEAD / HTTP/1.0\r\nHost: {}\r\nUser-Agent: KaliWasm-Diag/2.0\r\nConnection: close\r\n\r\n",
            host
        );
        let _ = stream.write_all(req.as_bytes());
    } else if addr.port() == 6379 {
        let _ = stream.write_all(b"*1\r\n$4\r\nPING\r\n");
    }

    let n = stream.read(&mut buf).unwrap_or(0);
    if n == 0 && !matches!(addr.port(), 80 | 8080 | 8787 | 6379) {
        let _ = stream.write_all(b"\r\n");
        let n2 = stream.read(&mut buf).unwrap_or(0);
        if n2 == 0 {
            return Some(String::new());
        }
        return Some(summarize_banner(&buf[..n2]));
    }
    Some(summarize_banner(&buf[..n]))
}

fn summarize_banner(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    if text.starts_with("HTTP/") {
        let status = text.lines().next().unwrap_or("").trim();
        let server = text
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("server:"))
            .and_then(|l| l.split_once(':').map(|(_, v)| v.trim()))
            .unwrap_or("");
        if !server.is_empty() {
            return format!("{} ({})", server, status);
        }
        return status.to_string();
    }
    text.lines()
        .next()
        .unwrap_or("")
        .trim()
        .chars()
        .take(64)
        .collect()
}

pub fn cmd_nmap(args: &[String]) -> i32 {
    let started = Instant::now();
    let mut ports_spec = String::new();
    let mut grab_version = false;
    let mut targets = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-p" {
            if let Some(next) = args.get(i + 1) {
                ports_spec = next.clone();
                i += 2;
                continue;
            }
        } else if let Some(rest) = a.strip_prefix("-p") {
            if !rest.is_empty() && rest != "-" {
                ports_spec = rest.to_string();
            }
        } else if a == "-sV" || a == "-A" {
            grab_version = true;
        } else if !a.starts_with('-') {
            targets.push(a.clone());
        }
        i += 1;
    }

    if targets.is_empty() {
        println!("Usage: nmap [-sV] [-p ports] <target-ip-or-host>");
        return 1;
    }

    let ports = parse_ports(&ports_spec);
    println!("Starting KaliWasm Native x86 Port Scanner 2.0 (Linux Kernel AF_INET)...");

    let mut hosts_up = 0usize;
    let mut all_hosts = Vec::new();
    for t in &targets {
        all_hosts.extend(expand_targets(t));
    }

    for host in &all_hosts {
        let Ok(first_addr) = resolve_first(host, ports[0]) else {
            continue;
        };
        let ip = first_addr.ip();

        let queue = Arc::new(Mutex::new(ports.clone()));
        let found = Arc::new(Mutex::new(Vec::<(u16, String)>::new()));
        let workers = ports.len().min(8).max(1);
        let mut handles = Vec::with_capacity(workers);

        for _ in 0..workers {
            let q = Arc::clone(&queue);
            let f = Arc::clone(&found);
            let h = host.clone();
            handles.push(thread::spawn(move || loop {
                let port = {
                    let mut lock = q.lock().unwrap();
                    lock.pop()
                };
                let Some(p) = port else { break };
                let sa = SocketAddr::new(ip, p);
                if let Some(banner) = probe_banner(sa, &h, grab_version) {
                    f.lock().unwrap().push((p, banner));
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }

        let mut results = found.lock().unwrap().clone();
        if results.is_empty() && all_hosts.len() > 1 {
            continue;
        }
        hosts_up += 1;
        results.sort_by_key(|(p, _)| *p);

        println!("\nNmap scan report for {} ({})", host, ip);
        println!("Host is up.");
        println!("PORT      STATE  SERVICE        VERSION");
        if results.is_empty() {
            println!("(All {} scanned TCP ports on {} are closed or filtered)", ports.len(), host);
        } else {
            for (port, banner) in results {
                let proto_port = format!("{}/tcp", port);
                println!(
                    "{:<9} open   {:<14} {}",
                    proto_port,
                    default_service_name(port),
                    banner
                );
            }
        }
    }

    println!(
        "\nNmap done: {} IP address(es) ({} host(s) up) scanned in {:.2} seconds",
        all_hosts.len(),
        hosts_up,
        started.elapsed().as_secs_f64()
    );
    0
}

pub fn cmd_curl(args: &[String]) -> i32 {
    let mut include_headers = false;
    let mut method = "GET".to_string();
    let mut headers: Vec<String> = Vec::new();
    let mut body: Option<String> = None;
    let mut url_arg: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-i" | "-v" => include_headers = true,
            "-I" => {
                include_headers = true;
                method = "HEAD".to_string();
            }
            "-X" => {
                if let Some(m) = args.get(i + 1) {
                    method = m.clone();
                    i += 1;
                }
            }
            "-H" => {
                if let Some(h) = args.get(i + 1) {
                    headers.push(h.clone());
                    i += 1;
                }
            }
            "-d" | "--data" => {
                if let Some(d) = args.get(i + 1) {
                    body = Some(d.clone());
                    if method == "GET" {
                        method = "POST".to_string();
                    }
                    i += 1;
                }
            }
            s if !s.starts_with('-') => url_arg = Some(s.to_string()),
            _ => {}
        }
        i += 1;
    }

    let Some(raw_url) = url_arg else {
        eprintln!("Usage: curl [-i] [-X METHOD] [-H 'Header: Val'] [-d body] <http://host[:port]/path>");
        return 1;
    };

    if raw_url.starts_with("https://") {
        if let Ok(status) = Command::new("/usr/bin/wget").args(["-qO-", &raw_url]).status() {
            if status.success() {
                return 0;
            }
        }
    }

    let stripped = raw_url
        .strip_prefix("http://")
        .or_else(|| raw_url.strip_prefix("https://"))
        .unwrap_or(&raw_url);
    let (host_port, path) = match stripped.split_once('/') {
        Some((hp, rest)) => (hp, format!("/{}", rest)),
        None => (stripped, "/".to_string()),
    };
    let (host, port) = match host_port.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().unwrap_or(80)),
        None => (host_port, 80),
    };

    let addr = match resolve_first(host, port) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("curl: (6) {}", e);
            return 6;
        }
    };

    let mut stream = match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("curl: (7) Failed to connect to {} port {}: {}", host, port, e);
            return 7;
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(6)));

    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: curl/8.6.0-kali-x86\r\nAccept: */*\r\nConnection: close\r\n",
        method, path, host_port
    );
    for h in &headers {
        req.push_str(h);
        req.push_str("\r\n");
    }
    if let Some(ref b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    if let Some(ref b) = body {
        req.push_str(b);
    }

    if let Err(e) = stream.write_all(req.as_bytes()) {
        eprintln!("curl: write error: {}", e);
        return 1;
    }

    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    if include_headers {
        let _ = io::stdout().write_all(&resp);
    } else if let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
        let _ = io::stdout().write_all(&resp[pos + 4..]);
    } else {
        let _ = io::stdout().write_all(&resp);
    }
    let _ = io::stdout().flush();
    0
}

pub fn cmd_nc(args: &[String]) -> i32 {
    let mut listen = false;
    let mut zero_io = false;
    let mut udp = false;
    let mut listen_port: Option<u16> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-l" => listen = true,
            "-z" => zero_io = true,
            "-u" => udp = true,
            "-p" => {
                if let Some(p) = args.get(i + 1) {
                    listen_port = p.parse().ok();
                    i += 1;
                }
            }
            "-v" | "-n" => {}
            "-w" => {
                i += 1;
            }
            s if !s.starts_with('-') => positional.push(s.to_string()),
            _ => {}
        }
        i += 1;
    }

    if listen {
        let port = listen_port
            .or_else(|| positional.first().and_then(|p| p.parse().ok()))
            .unwrap_or(4444);
        let listener = match TcpListener::bind(("0.0.0.0", port)) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("nc: bind 0.0.0.0:{} failed: {}", port, e);
                return 1;
            }
        };
        eprintln!("Listening on 0.0.0.0:{} ...", port);
        let Ok((stream, peer)) = listener.accept() else {
            return 1;
        };
        eprintln!("Connection received on {}", peer);
        return relay_tcp_stdio(stream);
    }

    if positional.len() < 2 {
        eprintln!("Usage: nc [-l -p port] [-z] [-u] <host> <port>");
        return 1;
    }
    let host = &positional[0];
    let port: u16 = match positional[1].parse() {
        Ok(p) => p,
        Err(_) => {
            eprintln!("nc: invalid port: {}", positional[1]);
            return 1;
        }
    };

    let addr = match resolve_first(host, port) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("nc: {}", e);
            return 1;
        }
    };

    if udp {
        let sock = match UdpSocket::bind("0.0.0.0:0") {
            Ok(s) => s,
            Err(e) => {
                eprintln!("nc: udp bind: {}", e);
                return 1;
            }
        };
        let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
        let mut input = Vec::new();
        let _ = io::stdin().read_to_end(&mut input);
        let _ = sock.send_to(&input, addr);
        let mut buf = [0u8; 4096];
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            let _ = io::stdout().write_all(&buf[..n]);
        }
        return 0;
    }

    match TcpStream::connect_timeout(&addr, Duration::from_secs(4)) {
        Ok(stream) => {
            if zero_io {
                println!("Connection to {} {} port [tcp/*] succeeded!", host, port);
                return 0;
            }
            relay_tcp_stdio(stream)
        }
        Err(e) => {
            eprintln!("nc: connect to {} port {} (tcp) failed: {}", host, port, e);
            1
        }
    }
}

fn relay_tcp_stdio(mut stream: TcpStream) -> i32 {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(2500)));
    let mut reader = match stream.try_clone() {
        Ok(r) => r,
        Err(_) => return 1,
    };

    let writer_handle = thread::spawn(move || {
        let mut stdin = io::stdin();
        let mut buf = [0u8; 2048];
        while let Ok(n) = stdin.read(&mut buf) {
            if n == 0 {
                break;
            }
            if stream.write_all(&buf[..n]).is_err() {
                break;
            }
            let _ = stream.flush();
        }
        let _ = stream.shutdown(Shutdown::Write);
    });

    let mut out = io::stdout();
    let mut rbuf = [0u8; 2048];
    loop {
        match reader.read(&mut rbuf) {
            Ok(0) => break,
            Ok(n) => {
                let _ = out.write_all(&rbuf[..n]);
                let _ = out.flush();
            }
            Err(_) => break,
        }
    }
    let _ = writer_handle.join();
    0
}

pub fn cmd_redis_cli(args: &[String]) -> i32 {
    let mut host = "127.0.0.1".to_string();
    let mut port: u16 = 6379;
    let mut cmd_parts: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" => {
                if let Some(h) = args.get(i + 1) {
                    host = h.clone();
                    i += 1;
                }
            }
            "-p" => {
                if let Some(p) = args.get(i + 1) {
                    port = p.parse().unwrap_or(6379);
                    i += 1;
                }
            }
            other => cmd_parts.push(other.to_string()),
        }
        i += 1;
    }
    if cmd_parts.is_empty() {
        cmd_parts.push("PING".to_string());
    }

    let addr = match resolve_first(&host, port) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Could not connect to Redis at {}:{}: {}", host, port, e);
            return 1;
        }
    };
    let mut stream = match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Could not connect to Redis at {}:{}: {}", host, port, e);
            return 1;
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));

    let mut resp_frame = format!("*{}\r\n", cmd_parts.len());
    for part in &cmd_parts {
        resp_frame.push_str(&format!("${}\r\n{}\r\n", part.len(), part));
    }
    let _ = stream.write_all(resp_frame.as_bytes());

    let mut reply = [0u8; 4096];
    let n = stream.read(&mut reply).unwrap_or(0);
    print!("{}", String::from_utf8_lossy(&reply[..n]));
    0
}
