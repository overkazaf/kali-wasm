use std::env;
use std::fs;

fn parse_os_release_field(content: &str, key: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(key) {
            if let Some(val) = rest.strip_prefix('=') {
                return Some(val.trim_matches('"').trim_matches('\'').to_string());
            }
        }
    }
    None
}

fn main() {
    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("║       KaliWasm WASI Preview 1 Userland System Probe          ║");
    println!("╚══════════════════════════════════════════════════════════════╝");
    println!("  ABI Target : wasm32-wasip1 (wasi_snapshot_preview1)");

    if let Ok(pwd) = env::var("PWD").and_then(|v| if v.is_empty() { Err(env::VarError::NotPresent) } else { Ok(v) }) {
        println!("  Working Dir: {}", pwd);
    } else if let Ok(cwd) = env::current_dir() {
        println!("  Working Dir: {}", cwd.display());
    } else {
        println!("  Working Dir: /");
    }

    println!("\n[VFS /proc/version]");
    match fs::read_to_string("/proc/version") {
        Ok(ver) => println!("  {}", ver.trim()),
        Err(err) => println!("  <unavailable: {}>", err),
    }

    println!("\n[VFS /etc/os-release]");
    match fs::read_to_string("/etc/os-release") {
        Ok(os_rel) => {
            if let Some(pretty) = parse_os_release_field(&os_rel, "PRETTY_NAME") {
                println!("  Distro     : {}", pretty);
            }
            if let Some(id) = parse_os_release_field(&os_rel, "ID") {
                println!("  ID         : {}", id);
            }
            if let Some(ver) = parse_os_release_field(&os_rel, "VERSION") {
                println!("  Version    : {}", ver);
            }
            if parse_os_release_field(&os_rel, "PRETTY_NAME").is_none() {
                for line in os_rel.lines().take(6) {
                    if !line.trim().is_empty() {
                        println!("  {}", line.trim());
                    }
                }
            }
        }
        Err(err) => println!("  <unavailable: {}>", err),
    }

    let args: Vec<String> = env::args().collect();
    println!("\n[CLI Arguments ({})]", args.len());
    for (idx, arg) in args.iter().enumerate() {
        println!("  argv[{}] = {:?}", idx, arg);
    }

    let mut vars: Vec<(String, String)> = env::vars().collect();
    vars.sort_by(|a, b| a.0.cmp(&b.0));
    println!("\n[Environment Variables ({})]", vars.len());
    for (k, v) in vars {
        println!("  {}={}", k, v);
    }
}
