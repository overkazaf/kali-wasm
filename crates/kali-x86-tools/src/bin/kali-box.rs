#[path = "../elf_diag.rs"]
mod elf_diag;
#[path = "../net_diag.rs"]
mod net_diag;

use std::env;
use std::path::Path;

fn main() {
    let args: Vec<String> = env::args().collect();
    let prog = args
        .first()
        .and_then(|p| Path::new(p).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("kali-box");

    let (applet, sub_args): (&str, &[String]) = if prog == "kali-box" {
        if args.len() < 2 {
            println!("KaliWasm Native x86 Multi-Call Binary v2.0 (i686-linux-musl)");
            println!("Available applets: kalifetch, nmap, curl, nc, redis-cli, checksec, readelf");
            std::process::exit(0);
        }
        (&args[1], &args[2..])
    } else {
        (prog, &args[1..])
    };

    let code = match applet {
        "kalifetch" | "neofetch" => elf_diag::cmd_kalifetch(),
        "checksec" => elf_diag::cmd_checksec(sub_args),
        "readelf" => elf_diag::cmd_readelf(sub_args),
        "nmap" => net_diag::cmd_nmap(sub_args),
        "curl" => net_diag::cmd_curl(sub_args),
        "nc" | "netcat" => net_diag::cmd_nc(sub_args),
        "redis-cli" => net_diag::cmd_redis_cli(sub_args),
        _ => {
            eprintln!("kali-box: unknown applet '{}'", applet);
            1
        }
    };
    std::process::exit(code);
}
