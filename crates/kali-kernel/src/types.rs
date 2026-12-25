use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VfsNodeKind {
    File,
    Dir,
    Symlink,
    Device,
    Proc,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VfsEntry {
    pub name: String,
    pub path: String,
    pub kind: VfsNodeKind,
    pub size: usize,
    pub mode: u32,
    pub mode_str: String,
    pub uid: u32,
    pub gid: u32,
    pub owner: String,
    pub group: String,
    pub inode: u64,
    pub mtime: u64,
    pub is_binary: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub user: String,
    pub uid: u32,
    pub state: String, // 'R' | 'S' | 'Z'
    pub cpu_pct: f32,
    pub mem_kb: u32,
    pub tty: String,
    pub start_time: String,
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PacketLayerField {
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PacketLayer {
    pub name: String,
    pub summary: String,
    pub fields: Vec<PacketLayerField>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PacketProtocol {
    ARP,
    ICMP,
    TCP,
    UDP,
    DNS,
    HTTP,
    SSH,
    SMB,
    REDIS,
    SQLI,
    VAULT,
}

impl PacketProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            PacketProtocol::ARP => "ARP",
            PacketProtocol::ICMP => "ICMP",
            PacketProtocol::TCP => "TCP",
            PacketProtocol::UDP => "UDP",
            PacketProtocol::DNS => "DNS",
            PacketProtocol::HTTP => "HTTP",
            PacketProtocol::SSH => "SSH",
            PacketProtocol::SMB => "SMB",
            PacketProtocol::REDIS => "REDIS",
            PacketProtocol::SQLI => "SQLI",
            PacketProtocol::VAULT => "VAULT",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetPacket {
    pub id: u64,
    pub timestamp: f64,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: PacketProtocol,
    pub length: usize,
    pub info: String,
    pub hex_bytes: String,
    pub layers: Vec<PacketLayer>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum DesktopActionEvent {
    #[serde(rename = "clear")]
    Clear,
    #[serde(rename = "toggle-undercover")]
    ToggleUndercover,
    #[serde(rename = "open-app", rename_all = "camelCase")]
    OpenApp {
        app_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        args: Option<serde_json::Value>,
    },
    #[serde(rename = "run-wasi", rename_all = "camelCase")]
    RunWasi {
        wasm_path: String,
        args: Vec<String>,
        cwd: String,
        env: BTreeMap<String, String>,
        stdin: String,
    },
    #[serde(rename = "fetch-external", rename_all = "camelCase")]
    FetchExternal {
        url: String,
        method: String,
        headers: BTreeMap<String, String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        body: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShellExecResult {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub cwd: String,
    pub user: String,
    pub uid: u32,
    pub hostname: String,
    pub packets_emitted: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actions: Option<Vec<DesktopActionEvent>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CyberPortInfo {
    pub port: u16,
    pub proto: String, // 'tcp' | 'udp'
    pub state: String, // 'open' | 'filtered' | 'closed'
    pub service: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cve: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CyberHostInfo {
    pub ip: String,
    pub hostname: String,
    pub mac: String,
    pub vendor: String,
    pub os: String,
    pub role: String, // 'gateway' | 'web' | 'database' | 'domain-controller' | 'ctf-vault' | 'local'
    pub latency_ms: f64,
    pub ports: Vec<CyberPortInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirtualHttpRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirtualHttpResponse {
    pub status: u16,
    pub status_text: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub raw_http: String,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KernelStats {
    pub kernel_version: String,
    pub arch: String,
    pub uptime_sec: u64,
    pub wasm_memory_bytes: usize,
    pub wasm_pages: usize,
    pub vfs_total_nodes: usize,
    pub vfs_used_bytes: usize,
    pub process_count: usize,
    pub packet_count: usize,
    pub current_user: String,
    pub current_uid: u32,
    pub cwd: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PromptInfo {
    pub user: String,
    pub uid: u32,
    pub hostname: String,
    pub cwd: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanNetworkResult {
    pub output: String,
    pub hosts: Vec<CyberHostInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcEnvelope {
    pub ok: bool,
    pub data: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vfs_changed: Option<String>,
    pub packets_emitted: usize,
}
