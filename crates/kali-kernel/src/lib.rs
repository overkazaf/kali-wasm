//! KaliWasm OS — Rust WebAssembly Linux Microkernel (`kali_kernel.wasm`)
//! Exports C-ABI memory management, zero-overhead binary VFS transfer, and JSON RPC dispatcher.

pub mod commands_core;
pub mod commands_sec;
pub mod crypto;
pub mod elf;
pub mod net;
pub mod shell;
pub mod types;
pub mod vfs;

use crate::shell::Kernel;
use crate::types::{RpcEnvelope, VirtualHttpRequest};
use serde::Deserialize;
use std::alloc::{alloc, dealloc, Layout};
use std::ptr::{self, NonNull};
use std::sync::{Mutex, OnceLock};

fn kernel_instance() -> &'static Mutex<Kernel> {
    static INSTANCE: OnceLock<Mutex<Kernel>> = OnceLock::new();
    INSTANCE.get_or_init(|| Mutex::new(Kernel::new(1_766_663_200)))
}

fn alloc_exact_bytes(data: &[u8]) -> (*mut u8, usize) {
    let len = data.len();
    if len == 0 {
        return (NonNull::<u8>::dangling().as_ptr(), 0);
    }
    let ptr = kernel_alloc(len);
    if ptr.is_null() {
        return (ptr::null_mut(), 0);
    }
    unsafe {
        ptr::copy_nonoverlapping(data.as_ptr(), ptr, len);
    }
    (ptr, len)
}

fn pack_ptr_len(ptr: *mut u8, len: usize) -> u64 {
    ((ptr as usize as u64) << 32) | (len as u64)
}

#[no_mangle]
pub extern "C" fn kernel_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return NonNull::<u8>::dangling().as_ptr();
    }
    let Ok(layout) = Layout::from_size_align(len, 1) else {
        return ptr::null_mut();
    };
    unsafe { alloc(layout) }
}

#[no_mangle]
pub extern "C" fn kernel_dealloc(ptr: *mut u8, len: usize) {
    if len == 0 || ptr.is_null() {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len, 1) {
        unsafe {
            dealloc(ptr, layout);
        }
    }
}

#[no_mangle]
pub extern "C" fn kernel_init(now_unix_sec: u64) {
    if let Ok(mut guard) = kernel_instance().lock() {
        *guard = Kernel::new(now_unix_sec);
    }
}

#[no_mangle]
pub extern "C" fn kernel_write_bytes(
    path_ptr: *const u8,
    path_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    mode: u32,
) -> i32 {
    if path_ptr.is_null() || path_len == 0 || (data_len > 0 && data_ptr.is_null()) {
        return 0;
    }
    let path_slice = unsafe { std::slice::from_raw_parts(path_ptr, path_len) };
    let Ok(path_str) = std::str::from_utf8(path_slice) else {
        return 0;
    };
    let data_slice: &[u8] = if data_len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(data_ptr, data_len) }
    };

    let Ok(mut kernel) = kernel_instance().lock() else {
        return 0;
    };
    let now = kernel.now_unix_sec;
    let norm = vfs::normalize_path("/", path_str, "/home/kali");
    let _ = kernel.vfs.ensure_parent_dirs(&norm, 0, 0, now);
    match kernel
        .vfs
        .write_bytes(&norm, data_slice, Some(mode), 0, 0, now, false)
    {
        Ok(_) => 1,
        Err(_) => 0,
    }
}

#[no_mangle]
pub extern "C" fn kernel_read_bytes(path_ptr: *const u8, path_len: usize) -> u64 {
    if path_ptr.is_null() || path_len == 0 {
        return 0;
    }
    let path_slice = unsafe { std::slice::from_raw_parts(path_ptr, path_len) };
    let Ok(path_str) = std::str::from_utf8(path_slice) else {
        return 0;
    };
    let Ok(mut kernel) = kernel_instance().lock() else {
        return 0;
    };
    let norm = vfs::normalize_path("/", path_str, "/home/kali");
    match kernel.read_file_bytes_internal(&norm) {
        Ok(bytes) => {
            let (out_ptr, out_len) = alloc_exact_bytes(&bytes);
            pack_ptr_len(out_ptr, out_len)
        }
        Err(_) => 0,
    }
}

#[no_mangle]
pub extern "C" fn kernel_call(req_ptr: *const u8, req_len: usize) -> u64 {
    let resp_json = if req_ptr.is_null() || req_len == 0 {
        serde_json::to_vec(&RpcEnvelope {
            ok: false,
            data: serde_json::Value::Null,
            error: Some("Empty RPC request".to_string()),
            vfs_changed: None,
            packets_emitted: 0,
        })
        .unwrap_or_default()
    } else {
        let req_slice = unsafe { std::slice::from_raw_parts(req_ptr, req_len) };
        let envelope = match std::str::from_utf8(req_slice) {
            Ok(req_str) => dispatch_rpc_json(req_str),
            Err(e) => RpcEnvelope {
                ok: false,
                data: serde_json::Value::Null,
                error: Some(format!("Invalid UTF-8 request: {}", e)),
                vfs_changed: None,
                packets_emitted: 0,
            },
        };
        serde_json::to_vec(&envelope).unwrap_or_default()
    };

    let (out_ptr, out_len) = alloc_exact_bytes(&resp_json);
    pack_ptr_len(out_ptr, out_len)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcRequest {
    op: String,
    #[serde(default)]
    now_sec: Option<u64>,
    #[serde(default)]
    command_line: Option<String>,
    #[serde(default)]
    partial_line: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    old_path: Option<String>,
    #[serde(default)]
    new_path: Option<String>,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    mode: Option<u32>,
    #[serde(default)]
    pid: Option<u32>,
    #[serde(default)]
    since_id: Option<u64>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    req: Option<VirtualHttpRequest>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    json: Option<String>,
}

pub fn dispatch_rpc_json(req_str: &str) -> RpcEnvelope {
    let parsed: RpcRequest = match serde_json::from_str(req_str) {
        Ok(r) => r,
        Err(e) => {
            return RpcEnvelope {
                ok: false,
                data: serde_json::Value::Null,
                error: Some(format!("RPC JSON parse error: {}", e)),
                vfs_changed: None,
                packets_emitted: 0,
            };
        }
    };

    let Ok(mut kernel) = kernel_instance().lock() else {
        return RpcEnvelope {
            ok: false,
            data: serde_json::Value::Null,
            error: Some("Kernel mutex poisoned".to_string()),
            vfs_changed: None,
            packets_emitted: 0,
        };
    };

    if let Some(now) = parsed.now_sec {
        kernel.update_clock(now);
    }

    dispatch_on_kernel(&mut kernel, parsed)
}

fn dispatch_on_kernel(kernel: &mut Kernel, req: RpcRequest) -> RpcEnvelope {
    let pkt_before = kernel.net.next_packet_id;
    let mut vfs_changed: Option<String> = None;

    let data_res: Result<serde_json::Value, String> = match req.op.as_str() {
        "exec" => {
            let cmd = req.command_line.unwrap_or_default();
            let sid = req.session_id.unwrap_or_else(|| "default".to_string());
            let (res, changed) = kernel.exec_shell(&cmd, &sid);
            vfs_changed = changed;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "complete" => {
            let partial = req.partial_line.unwrap_or_default();
            let sid = req.session_id.unwrap_or_else(|| "default".to_string());
            let list = kernel.complete(&partial, &sid);
            serde_json::to_value(list).map_err(|e| e.to_string())
        }
        "getPromptInfo" => {
            let sid = req.session_id.unwrap_or_else(|| "default".to_string());
            let info = kernel.get_prompt_info(&sid);
            serde_json::to_value(info).map_err(|e| e.to_string())
        }
        "listDir" => {
            let path = req.path.unwrap_or_else(|| "/".to_string());
            let entries = kernel.list_dir_entries(&path).unwrap_or_default();
            serde_json::to_value(entries).map_err(|e| e.to_string())
        }
        "stat" => {
            let path = req.path.unwrap_or_else(|| "/".to_string());
            let entry = kernel.stat_entry(&path);
            serde_json::to_value(entry).map_err(|e| e.to_string())
        }
        "readFileText" => {
            let path = req.path.unwrap_or_default();
            let norm = vfs::normalize_path("/", &path, "/home/kali");
            let text_opt = kernel
                .read_file_bytes_internal(&norm)
                .ok()
                .map(|b| String::from_utf8_lossy(&b).into_owned());
            serde_json::to_value(text_opt).map_err(|e| e.to_string())
        }
        "writeFileText" => {
            let path = req.path.unwrap_or_default();
            let content = req.content.unwrap_or_default();
            let now = kernel.now_unix_sec;
            let norm = vfs::normalize_path("/", &path, "/home/kali");
            let _ = kernel.vfs.ensure_parent_dirs(&norm, 1000, 1000, now);
            let ok = match kernel.vfs.write_bytes(
                &norm,
                content.as_bytes(),
                req.mode,
                1000,
                1000,
                now,
                false,
            ) {
                Ok(p) => {
                    vfs_changed = Some(p);
                    true
                }
                Err(_) => false,
            };
            Ok(serde_json::Value::Bool(ok))
        }
        "mkdir" => {
            let path = req.path.unwrap_or_default();
            let now = kernel.now_unix_sec;
            let ok = match kernel.vfs.mkdir_p(&path, 1000, 1000, now) {
                Ok(p) => {
                    vfs_changed = Some(p);
                    true
                }
                Err(_) => false,
            };
            Ok(serde_json::Value::Bool(ok))
        }
        "remove" => {
            let path = req.path.unwrap_or_default();
            let ok = match kernel.vfs.remove(&path, true) {
                Ok(p) => {
                    vfs_changed = Some(p);
                    true
                }
                Err(_) => false,
            };
            Ok(serde_json::Value::Bool(ok))
        }
        "rename" => {
            let old_p = req.old_path.unwrap_or_default();
            let new_p = req.new_path.unwrap_or_default();
            let now = kernel.now_unix_sec;
            let ok = match kernel.vfs.rename(&old_p, &new_p, now) {
                Ok(p) => {
                    vfs_changed = Some(p);
                    true
                }
                Err(_) => false,
            };
            Ok(serde_json::Value::Bool(ok))
        }
        "chmod" => {
            let path = req.path.unwrap_or_default();
            let mode = req.mode.unwrap_or(0o644);
            let now = kernel.now_unix_sec;
            let ok = match kernel.vfs.chmod(&path, mode, now) {
                Ok(p) => {
                    vfs_changed = Some(p);
                    true
                }
                Err(_) => false,
            };
            Ok(serde_json::Value::Bool(ok))
        }
        "listProcesses" => serde_json::to_value(&kernel.processes).map_err(|e| e.to_string()),
        "killProcess" => {
            let pid = req.pid.unwrap_or(0);
            Ok(serde_json::Value::Bool(kernel.kill_process(pid)))
        }
        "getDmesg" => serde_json::to_value(&kernel.dmesg_log).map_err(|e| e.to_string()),
        "getStats" => serde_json::to_value(kernel.get_stats()).map_err(|e| e.to_string()),
        "getPackets" => {
            let pkts = kernel.net.get_packets(req.since_id);
            serde_json::to_value(pkts).map_err(|e| e.to_string())
        }
        "clearPackets" => {
            kernel.net.clear_packets();
            Ok(serde_json::Value::Bool(true))
        }
        "scanNetwork" => {
            let target = req.target.unwrap_or_else(|| "10.13.37.0/24".to_string());
            let profile = req.profile.unwrap_or_else(|| "intense".to_string());
            let res = kernel.net.scan_network(&target, &profile);
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "sendHttpRequest" => {
            let http_req = req.req.unwrap_or(VirtualHttpRequest {
                method: "GET".to_string(),
                url: "http://10.13.37.10/".to_string(),
                headers: Default::default(),
                body: None,
            });
            let resp = kernel.net.handle_http(&http_req);
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        "isInternalUrl" => {
            let u = req.url.unwrap_or_default();
            let normalized = if u.starts_with("http://") || u.starts_with("https://") {
                u
            } else {
                format!("http://{}", u)
            };
            Ok(serde_json::Value::Bool(kernel.net.is_internal_url(&normalized)))
        }
        "exportSnapshot" => Ok(serde_json::Value::String(kernel.vfs.export_snapshot())),
        "importSnapshot" => {
            let json = req.json.unwrap_or_default();
            let now = kernel.now_unix_sec;
            let ok = kernel.vfs.import_snapshot(&json, now);
            if ok {
                vfs_changed = Some("/".to_string());
            }
            Ok(serde_json::Value::Bool(ok))
        }
        "resetVfs" => {
            let now = kernel.now_unix_sec;
            kernel.vfs.reset(now);
            vfs_changed = Some("/".to_string());
            Ok(serde_json::Value::Bool(true))
        }
        other => Err(format!("Unknown RPC operation '{}'", other)),
    };

    let packets_emitted = (kernel.net.next_packet_id - pkt_before) as usize;
    match data_res {
        Ok(data) => RpcEnvelope {
            ok: true,
            data,
            error: None,
            vfs_changed,
            packets_emitted,
        },
        Err(err) => RpcEnvelope {
            ok: false,
            data: serde_json::Value::Null,
            error: Some(err),
            vfs_changed,
            packets_emitted,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{base64_decode, base64_encode, md5_hex, sha256_hex};

    #[test]
    fn test_crypto_md5_and_sha256_exact_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(md5_hex(b"dragon2026"), "f631e33a72fe2fa519940704fe8c86f8");
        assert_eq!(md5_hex(b"letmein1337"), "9c82c65298756b9113b841f3ec5792bd");

        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"dragon2026"),
            "b2a385f29915899dfc6d53aae530f98afe4666eac1e4b15cfa963cc9564c6395"
        );
        assert_eq!(
            sha256_hex(b"kalilinux"),
            "3a4af4bf756b177ce1e6d0b4e70ea28da8160b74ae18b4b11fa50ef4fbab2ff1"
        );

        let raw = b"\x00asm\x01\x00\x00\x00\xff\xfeKaliWasm";
        let enc = base64_encode(raw);
        assert_eq!(base64_decode(&enc).unwrap(), raw);
    }

    #[test]
    fn test_vfs_ops_proc_devices_and_snapshots() {
        let mut kernel = Kernel::new(1_766_663_200);

        // Dynamic /proc
        let (ver, _) = kernel.exec_shell("cat /proc/version", "s1");
        assert!(ver.stdout.contains("Linux version 6.12.8-kali-wasm"));

        let (p1, _) = kernel.exec_shell("cat /proc/1/status", "s1");
        assert!(p1.stdout.contains("Pid:\t1"));

        // /etc/hosts
        let (hosts, _) = kernel.exec_shell("cat /etc/hosts", "s1");
        assert!(hosts.stdout.contains("10.13.37.10"));
        assert!(hosts.stdout.contains("vault.ctf.local"));

        // Binary payload write + snapshot export/import roundtrip
        let sample_elf = b"\x7fELF\x02\x01\x01\x00KALI-VAULT-7F9A-2026\x00";
        kernel
            .vfs
            .write_bytes(
                "/opt/samples/test.elf",
                sample_elf,
                Some(0o755),
                0,
                0,
                1_766_663_200,
                false,
            )
            .unwrap();

        let snap = kernel.vfs.export_snapshot();
        let mut kernel2 = Kernel::new(1_766_663_300);
        assert!(kernel2.vfs.import_snapshot(&snap, 1_766_663_300));
        let restored = kernel2.read_file_bytes_internal("/opt/samples/test.elf").unwrap();
        assert_eq!(restored, sample_elf);
    }

    #[test]
    fn test_shell_pipes_redirections_env_sudo_and_completion() {
        let mut kernel = Kernel::new(1_766_663_200);

        // Pipe + grep + awk + output redirect
        let (res, changed) = kernel.exec_shell(
            "cat /etc/hosts | grep web01 | awk '{print $1}' > /tmp/web_ip.txt && cat /tmp/web_ip.txt",
            "tab1",
        );
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.stdout.trim(), "10.13.37.10");
        assert_eq!(changed.as_deref(), Some("/tmp/web_ip.txt"));

        // Append redirect + input redirect + wc -l
        let (res2, _) = kernel.exec_shell(
            "echo 10.13.37.99 >> /tmp/web_ip.txt && wc -l < /tmp/web_ip.txt",
            "tab1",
        );
        assert_eq!(res2.stdout.trim(), "2");

        // Env export + expansion + single vs double quotes
        let (res3, _) = kernel.exec_shell(
            "export TARGET_IP=10.13.37.99; echo \"target=$TARGET_IP\" '$TARGET_IP'",
            "tab1",
        );
        assert_eq!(res3.stdout.trim(), "target=10.13.37.99 $TARGET_IP");

        // sudo su + whoami + exit drops back to kali
        let _ = kernel.exec_shell("sudo su", "tab1");
        assert_eq!(kernel.get_prompt_info("tab1").user, "root");
        assert_eq!(kernel.get_prompt_info("tab1").uid, 0);
        let _ = kernel.exec_shell("exit", "tab1");
        assert_eq!(kernel.get_prompt_info("tab1").user, "kali");
        assert_eq!(kernel.get_prompt_info("tab1").uid, 1000);

        // Tab completion
        let cmd_matches = kernel.complete("sqlm", "tab1");
        assert_eq!(cmd_matches, vec!["sqlmap".to_string()]);
        let path_matches = kernel.complete("cat /etc/host", "tab1");
        assert!(path_matches.contains(&"/etc/hostname".to_string()));
        assert!(path_matches.contains(&"/etc/hosts".to_string()));
    }

    #[test]
    fn test_john_and_hashcat_crack_dragon2026() {
        let mut kernel = Kernel::new(1_766_663_200);

        let (john_res, _) = kernel.exec_shell("john /home/kali/loot/hashes.txt", "s1");
        assert_eq!(john_res.exit_code, 0);
        assert!(john_res.stdout.contains("dragon2026"));
        assert!(john_res.stdout.contains("letmein1337"));
        assert!(john_res.stdout.contains("kalilinux"));

        let dragon_md5 = md5_hex(b"dragon2026");
        let (hc_res, _) = kernel.exec_shell(
            &format!("hashcat -m 0 {} /usr/share/wordlists/rockyou.txt", dragon_md5),
            "s1",
        );
        assert_eq!(hc_res.exit_code, 0);
        assert!(hc_res.stdout.contains(&format!("{}:dragon2026", dragon_md5)));
    }

    #[test]
    fn test_sqli_on_10_13_37_10_and_hydra_and_admin_jwt() {
        let mut kernel = Kernel::new(1_766_663_200);

        let (sqli, _) = kernel.exec_shell(
            "curl \"http://10.13.37.10/products?id=1' UNION SELECT 1,2,3--\"",
            "s1",
        );
        assert_eq!(sqli.exit_code, 0);
        assert!(sqli.packets_emitted >= 2);
        let expected_dragon_md5 = md5_hex(b"dragon2026");
        assert!(sqli.stdout.contains(&format!("1 | admin | {}", expected_dragon_md5)));

        // Admin login with cracked password dragon2026
        let (admin, _) = kernel.exec_shell(
            "curl -X POST -d \"user=admin&pass=dragon2026\" http://10.13.37.10/admin",
            "s1",
        );
        assert!(admin.stdout.contains("/opt/samples/vault_auth.elf"));
        assert!(admin.stdout.contains("10.13.37.99:31337"));
        assert!(admin.stdout.contains("eyJ")); // Signed HS256 JWT

        // Hydra SSH crack on 10.13.37.20
        let (hydra, _) = kernel.exec_shell(
            "hydra -l svc_db -P /usr/share/wordlists/rockyou.txt ssh://10.13.37.20",
            "s1",
        );
        assert!(hydra.stdout.contains("password: letmein1337"));
    }

    #[test]
    fn test_nc_vault_flag_and_real_elf_inspection() {
        let mut kernel = Kernel::new(1_766_663_200);

        // Banner probe without token
        let (banner, _) = kernel.exec_shell("nc 10.13.37.99 31337", "s1");
        assert!(banner.stdout.contains("KaliVault Hardware Security Daemon"));

        // Unlock via piped stdin!
        let (unlock_pipe, _) =
            kernel.exec_shell("echo KALI-VAULT-7F9A-2026 | nc 10.13.37.99 31337", "s1");
        assert_eq!(unlock_pipe.exit_code, 0);
        assert!(unlock_pipe
            .stdout
            .contains("FLAG{k4l1_w4sm_r00t_v4ult_pwn3d_2026}"));

        // Unlock via CLI arg!
        let (unlock_arg, _) =
            kernel.exec_shell("nc 10.13.37.99 31337 KALI-VAULT-7F9A-2026", "s1");
        assert!(unlock_arg
            .stdout
            .contains("FLAG{k4l1_w4sm_r00t_v4ult_pwn3d_2026}"));

        // Verify real ELF64 sample inspection if built sample exists on disk
        let sample_disk = std::path::Path::new("../../public/samples/vault_auth.elf");
        if sample_disk.exists() {
            let elf_bytes = std::fs::read(sample_disk).unwrap();
            kernel
                .vfs
                .write_bytes(
                    "/opt/samples/vault_auth.elf",
                    &elf_bytes,
                    Some(0o755),
                    0,
                    0,
                    1_766_663_200,
                    false,
                )
                .unwrap();

            let (strs, _) =
                kernel.exec_shell("strings /opt/samples/vault_auth.elf | grep KALI-VAULT", "s1");
            assert_eq!(strs.stdout.trim(), "KALI-VAULT-7F9A-2026");

            let (chk, _) = kernel.exec_shell("checksec /opt/samples/vault_auth.elf", "s1");
            assert!(chk.stdout.contains("Full RELRO"));
            assert!(chk.stdout.contains("NX enabled"));
            assert!(chk.stdout.contains("PIE enabled"));

            let vuln_disk = std::path::Path::new("../../public/samples/vuln_stack.elf");
            if vuln_disk.exists() {
                let vuln_bytes = std::fs::read(vuln_disk).unwrap();
                kernel
                    .vfs
                    .write_bytes(
                        "/opt/samples/vuln_stack.elf",
                        &vuln_bytes,
                        Some(0o755),
                        0,
                        0,
                        1_766_663_200,
                        false,
                    )
                    .unwrap();
                let (chk_vuln, _) = kernel.exec_shell("checksec /opt/samples/vuln_stack.elf", "s1");
                assert!(chk_vuln.stdout.contains("No RELRO"));
                assert!(chk_vuln.stdout.contains("NX disabled"));
                assert!(chk_vuln.stdout.contains("No PIE"));
            }
        }
    }
}
