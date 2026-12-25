use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BinarySectionInfo {
    pub name: String,
    pub addr: String,
    pub offset: usize,
    pub size: usize,
    pub entropy: f64,
    pub flags: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BinarySymbolInfo {
    pub name: String,
    pub addr: String,
    pub size: u64,
    pub bind: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DisasmInstruction {
    pub addr: String,
    pub offset: usize,
    pub bytes_hex: String,
    pub mnemonic: String,
    pub operands: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol_label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtractedString {
    pub offset: usize,
    pub addr: String,
    pub value: String,
    pub section: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChecksecInfo {
    pub nx: bool,
    pub pie: bool,
    pub canary: bool,
    pub relro: String, // "Full" | "Partial" | "None"
    pub stripped: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BinaryHashes {
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WasmModuleInfo {
    pub version: u32,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
    pub function_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_pages: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BinaryAnalysisReport {
    pub format: String, // "ELF64" | "ELF32" | "WASM" | "RAW"
    pub arch: String,
    pub endian: String, // "little" | "big"
    pub entry_point: String,
    pub file_size: usize,
    pub overall_entropy: f64,
    pub hashes: BinaryHashes,
    pub checksec: ChecksecInfo,
    pub sections: Vec<BinarySectionInfo>,
    pub symbols: Vec<BinarySymbolInfo>,
    pub instructions: Vec<DisasmInstruction>,
    pub strings: Vec<ExtractedString>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wasm_info: Option<WasmModuleInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiHashDigest {
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub sha512: String,
    pub ntlm: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HashCrackResult {
    pub found: bool,
    pub algorithm: String, // "md5" | "sha1" | "sha256" | "ntlm" | "unknown"
    pub hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plaintext: Option<String>,
    pub attempts: usize,
    pub elapsed_ms: f64,
    pub hashes_per_sec: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XorBruteCandidate {
    pub key_byte: u8,
    pub key_hex: String,
    pub score: f64,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwtDecodeResult {
    pub valid_format: bool,
    pub header: String,
    pub payload: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_valid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cracked_secret: Option<String>,
}
