pub mod crypto;
pub mod disasm_x64;
pub mod elf_wasm;
pub mod types;

use serde::Deserialize;

use crate::crypto::{
    crack_hash, decode_jwt, hash_bytes_all, hash_text_all, identify_hash, rc4_transform,
    transform_text, xor_brute_single_byte, xor_bytes,
};
use crate::disasm_x64::disassemble_raw_x64;
use crate::elf_wasm::analyze_binary;

// ============================================================================
// Safe C-ABI Linear Memory FFI for wasm32-unknown-unknown
// Packed u64 return convention: ((ptr as u64) << 32) | (len as u64)
// Both sec_alloc and into_packed_buf use Box<[u8]> so capacity == len always.
// ============================================================================

fn into_packed_buf(bytes: Vec<u8>) -> u64 {
    if bytes.is_empty() {
        return 0;
    }
    let boxed: Box<[u8]> = bytes.into_boxed_slice();
    let len = boxed.len() as u32;
    let ptr = Box::into_raw(boxed) as *mut u8 as usize as u32;
    ((ptr as u64) << 32) | (len as u64)
}

fn into_packed_json<T: serde::Serialize>(val: &T) -> u64 {
    match serde_json::to_vec(val) {
        Ok(vec) => into_packed_buf(vec),
        Err(err) => {
            let fallback = format!("{{\"error\":{:?}}}", err.to_string());
            into_packed_buf(fallback.into_bytes())
        }
    }
}

unsafe fn slice_from_ffi<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(ptr, len)
    }
}

#[no_mangle]
pub extern "C" fn sec_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return std::ptr::null_mut();
    }
    let boxed: Box<[u8]> = vec![0u8; len].into_boxed_slice();
    Box::into_raw(boxed) as *mut u8
}

#[no_mangle]
pub extern "C" fn sec_dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    unsafe {
        let raw_slice = std::ptr::slice_from_raw_parts_mut(ptr, len);
        drop(Box::from_raw(raw_slice));
    }
}

#[no_mangle]
pub extern "C" fn sec_analyze_binary(ptr: *const u8, len: usize) -> u64 {
    let data = unsafe { slice_from_ffi(ptr, len) };
    let report = analyze_binary(data, None);
    into_packed_json(&report)
}

#[no_mangle]
pub extern "C" fn sec_disasm_x64(ptr: *const u8, len: usize, base_addr: u64) -> u64 {
    let data = unsafe { slice_from_ffi(ptr, len) };
    let insns = disassemble_raw_x64(data, base_addr);
    into_packed_json(&insns)
}

#[no_mangle]
pub extern "C" fn sec_hash_bytes(ptr: *const u8, len: usize) -> u64 {
    let data = unsafe { slice_from_ffi(ptr, len) };
    let digest = hash_bytes_all(data);
    into_packed_json(&digest)
}

#[no_mangle]
pub extern "C" fn sec_xor_bytes(
    data_ptr: *const u8,
    data_len: usize,
    key_ptr: *const u8,
    key_len: usize,
) -> u64 {
    let data = unsafe { slice_from_ffi(data_ptr, data_len) };
    let key = unsafe { slice_from_ffi(key_ptr, key_len) };
    into_packed_buf(xor_bytes(data, key))
}

#[no_mangle]
pub extern "C" fn sec_xor_brute_single(data_ptr: *const u8, data_len: usize, top_n: usize) -> u64 {
    let data = unsafe { slice_from_ffi(data_ptr, data_len) };
    let candidates = xor_brute_single_byte(data, top_n);
    into_packed_json(&candidates)
}

#[no_mangle]
pub extern "C" fn sec_rc4_transform(
    data_ptr: *const u8,
    data_len: usize,
    key_ptr: *const u8,
    key_len: usize,
) -> u64 {
    let data = unsafe { slice_from_ffi(data_ptr, data_len) };
    let key = unsafe { slice_from_ffi(key_ptr, key_len) };
    into_packed_buf(rc4_transform(data, key))
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "camelCase")]
enum JsonRpcRequest {
    #[serde(rename_all = "camelCase")]
    HashText { text: String },
    #[serde(rename_all = "camelCase")]
    IdentifyHash { hash: String },
    #[serde(rename_all = "camelCase")]
    CrackHash {
        hash: String,
        wordlist: Vec<String>,
        algorithm: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    TransformText { op: String, input: String },
    #[serde(rename_all = "camelCase")]
    DecodeJwt {
        token: String,
        secret_to_verify: Option<String>,
    },
}

#[no_mangle]
pub extern "C" fn sec_call_json(ptr: *const u8, len: usize) -> u64 {
    let raw = unsafe { slice_from_ffi(ptr, len) };
    let req: JsonRpcRequest = match serde_json::from_slice(raw) {
        Ok(r) => r,
        Err(err) => {
            let msg = serde_json::json!({ "error": format!("Invalid RPC JSON: {}", err) });
            return into_packed_json(&msg);
        }
    };

    match req {
        JsonRpcRequest::HashText { text } => {
            let res = hash_text_all(&text);
            into_packed_json(&res)
        }
        JsonRpcRequest::IdentifyHash { hash } => {
            let res = identify_hash(&hash);
            into_packed_json(&res)
        }
        JsonRpcRequest::CrackHash {
            hash,
            wordlist,
            algorithm,
        } => {
            let res = crack_hash(&hash, &wordlist, algorithm.as_deref());
            into_packed_json(&res)
        }
        JsonRpcRequest::TransformText { op, input } => {
            let out = transform_text(&op, &input);
            into_packed_json(&serde_json::json!({ "result": out }))
        }
        JsonRpcRequest::DecodeJwt {
            token,
            secret_to_verify,
        } => {
            let res = decode_jwt(&token, secret_to_verify.as_deref());
            into_packed_json(&res)
        }
    }
}

// ============================================================================
// Unit & Integration Tests (NIST/RFC Vectors + Real Sample ELF64 Binaries)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{
        base64_encode, from_hex_clean, hmac_sha256, md4_digest, md5_digest, ntlm_digest_str,
        sha1_digest, sha256_digest, sha512_digest, to_hex,
    };
    use std::path::PathBuf;

    fn sample_path(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../public/samples")
            .join(name)
    }

    #[test]
    fn test_nist_rfc_hash_vectors() {
        // MD5 (RFC 1321)
        assert_eq!(
            to_hex(&md5_digest(b"")),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
        assert_eq!(
            to_hex(&md5_digest(b"abc")),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            to_hex(&md5_digest(b"The quick brown fox jumps over the lazy dog")),
            "9e107d9d372bb6826bd81d3542a419d6"
        );

        // MD4 (RFC 1320) & NTLM
        assert_eq!(
            to_hex(&md4_digest(b"")),
            "31d6cfe0d16ae931b73c59d7e0c089c0"
        );
        assert_eq!(
            to_hex(&md4_digest(b"abc")),
            "a448017aaf21d8525fc10ae87aa6729d"
        );
        assert_eq!(
            to_hex(&ntlm_digest_str("Password")),
            "a4f49c406510bdcab6824ee7c30fd852"
        );
        assert_eq!(
            to_hex(&ntlm_digest_str("admin")),
            "209c6174da490caeb422f3fa5a7ae634"
        );

        // SHA-1 (FIPS 180-4)
        assert_eq!(
            to_hex(&sha1_digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            to_hex(&sha1_digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );

        // SHA-256 (FIPS 180-4)
        assert_eq!(
            to_hex(&sha256_digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(&sha256_digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // SHA-512 (FIPS 180-4)
        assert_eq!(
            to_hex(&sha512_digest(b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            to_hex(&sha512_digest(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );

        // HMAC-SHA256 (RFC 4231 Test Case 2)
        assert_eq!(
            to_hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RC4 official vector ("Key", "Plaintext" -> bbf316e8d940af0ad3)
        let rc4_ct = rc4_transform(b"Plaintext", b"Key");
        assert_eq!(to_hex(&rc4_ct), "bbf316e8d940af0ad3");
        assert_eq!(rc4_transform(&rc4_ct, b"Key"), b"Plaintext");
    }

    #[test]
    fn test_xor_brute_single_byte_0x5a_flag() {
        let enc_hex = "1c 16 1b 1d 21 22 6a 28 05 28 69 2c 69 28 29 69 05 2d 6e 29 37 05 68 6a 68 6c 27";
        let enc = from_hex_clean(enc_hex).expect("valid hex");
        let top = xor_brute_single_byte(&enc, 5);
        assert!(!top.is_empty());
        assert_eq!(top[0].key_byte, 0x5a);
        assert_eq!(top[0].key_hex, "0x5a");
        assert_eq!(top[0].preview, "FLAG{x0r_r3v3rs3_w4sm_2026}");
    }

    #[test]
    fn test_hash_cracker_and_jwt_decoder() {
        let target_sha256 = to_hex(&sha256_digest(b"Kali2026"));
        let words = vec!["ubuntu".to_string(), "kali".to_string()];
        let res = crack_hash(&target_sha256, &words, None);
        assert!(res.found);
        assert_eq!(res.algorithm, "sha256");
        assert_eq!(res.plaintext.as_deref(), Some("Kali2026"));

        // Auto-detect NTLM 32-hex
        let ntlm_hash = "a4f49c406510bdcab6824ee7c30fd852"; // "Password"
        let res_ntlm = crack_hash(ntlm_hash, &["password".to_string()], None);
        assert!(res_ntlm.found);
        assert_eq!(res_ntlm.algorithm, "ntlm");
        assert_eq!(res_ntlm.plaintext.as_deref(), Some("Password"));

        // Construct real HS256 JWT signed with "kali2026"
        let b64url = |b: &[u8]| {
            base64_encode(b)
                .trim_end_matches('=')
                .replace('+', "-")
                .replace('/', "_")
        };
        let hdr = b64url(br#"{"alg":"HS256","typ":"JWT"}"#);
        let pay = b64url(br#"{"sub":"root","role":"admin"}"#);
        let signing = format!("{}.{}", hdr, pay);
        let sig = b64url(&hmac_sha256(b"kali2026", signing.as_bytes()));
        let token = format!("{}.{}", signing, sig);

        let jwt_res = decode_jwt(&token, None);
        assert!(jwt_res.valid_format);
        assert_eq!(jwt_res.signature_valid, Some(true));
        assert_eq!(jwt_res.cracked_secret.as_deref(), Some("kali2026"));
    }

    #[test]
    fn test_real_elf64_vault_auth() {
        let bytes = std::fs::read(sample_path("vault_auth.elf")).expect("vault_auth.elf exists");
        let report = analyze_binary(&bytes, Some("vault_auth.elf"));

        assert_eq!(report.format, "ELF64");
        assert_eq!(report.arch, "x86_64");
        assert_eq!(report.endian, "little");
        assert_eq!(
            report.checksec,
            types::ChecksecInfo {
                nx: true,
                pie: true,
                canary: true,
                relro: "Full".to_string(),
                stripped: false,
            }
        );

        assert!(
            report
                .strings
                .iter()
                .any(|s| s.value == "KALI-VAULT-7F9A-2026"),
            "Expected MASTER_TOKEN string in .rodata"
        );
        assert!(
            report
                .strings
                .iter()
                .any(|s| s.value.contains("ACCESS GRANTED") && s.value.contains("31337")),
            "Expected full UTF-8 ACCESS GRANTED string in .rodata"
        );
        assert!(
            report
                .instructions
                .iter()
                .any(|i| i.symbol_label.as_deref() == Some("verify_access_token")),
            "Expected verify_access_token symbolLabel in disassembly"
        );
        assert!(
            report.instructions.iter().any(|i| {
                i.mnemonic == "lea"
                    && i.comment.as_deref() == Some("\"KALI-VAULT-7F9A-2026\"")
            }),
            "Expected RIP-relative LEA resolved to \"KALI-VAULT-7F9A-2026\""
        );
        assert!(
            report.instructions.iter().any(|i| {
                i.mnemonic == "call"
                    && i.comment.as_deref() == Some("verify_access_token")
            }),
            "Expected call resolved to verify_access_token"
        );
    }

    #[test]
    fn test_real_elf64_crackme_and_vuln_stack() {
        // crackme_xor.elf
        let crackme =
            std::fs::read(sample_path("crackme_xor.elf")).expect("crackme_xor.elf exists");
        let rep_crack = analyze_binary(&crackme, Some("crackme_xor.elf"));
        assert_eq!(rep_crack.format, "ELF64");
        assert!(rep_crack.checksec.nx);
        assert!(rep_crack.checksec.pie);
        assert!(!rep_crack.checksec.stripped);
        assert!(
            rep_crack
                .instructions
                .iter()
                .any(|i| i.symbol_label.as_deref() == Some("check_serial")),
            "Expected check_serial symbolLabel"
        );
        assert!(
            rep_crack
                .instructions
                .iter()
                .any(|i| i.mnemonic == "xor" && i.operands.contains("0x5a")),
            "Expected xor reg, 0x5a in check_serial disassembly"
        );

        // vuln_stack.elf
        let vuln = std::fs::read(sample_path("vuln_stack.elf")).expect("vuln_stack.elf exists");
        let rep_vuln = analyze_binary(&vuln, Some("vuln_stack.elf"));
        assert_eq!(rep_vuln.format, "ELF64");
        assert_eq!(
            rep_vuln.checksec,
            types::ChecksecInfo {
                nx: false,
                pie: false,
                canary: false,
                relro: "None".to_string(),
                stripped: false,
            }
        );
        assert!(
            rep_vuln
                .instructions
                .iter()
                .any(|i| i.symbol_label.as_deref() == Some("win_shell"))
        );
        assert!(
            rep_vuln
                .instructions
                .iter()
                .any(|i| i.symbol_label.as_deref() == Some("legacy_echo"))
        );
        assert!(
            rep_vuln
                .instructions
                .iter()
                .any(|i| i.mnemonic == "call" && i.comment.as_deref() == Some("strcpy@plt")),
            "Expected call resolved to strcpy@plt in legacy_echo"
        );
    }

    #[test]
    fn test_wasm_binary_parser() {
        // Minimal valid Wasm binary: magic + v1 + Type + Function + Memory(2 pages) + Export("memory", "add") + Code
        let wasm_bytes: &[u8] = &[
            0x00, 0x61, 0x73, 0x6d, // \0asm
            0x01, 0x00, 0x00, 0x00, // version 1
            // Type section (id=1, len=7): 1 func (i32, i32) -> i32
            0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
            // Function section (id=3, len=2): 1 func of type 0
            0x03, 0x02, 0x01, 0x00,
            // Memory section (id=5, len=3): 1 memory, min 2 pages
            0x05, 0x03, 0x01, 0x00, 0x02,
            // Export section (id=7, len=16): "memory" (mem 0), "add" (func 0)
            0x07, 0x10, 0x02,
            0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00,
            0x03, b'a', b'd', b'd', 0x00, 0x00,
            // Code section (id=10, len=9): 1 body: local.get 0, local.get 1, i32.add, end
            0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b,
        ];

        let rep = analyze_binary(wasm_bytes, Some("test.wasm"));
        assert_eq!(rep.format, "WASM");
        assert_eq!(rep.arch, "wasm32");
        let wi = rep.wasm_info.expect("wasmInfo populated");
        assert_eq!(wi.version, 1);
        assert_eq!(wi.function_count, 1);
        assert_eq!(wi.memory_pages, Some(2));
        assert!(wi.exports.contains(&"add".to_string()));
        assert!(wi.exports.contains(&"memory".to_string()));
        assert!(rep.instructions.iter().any(|i| i.mnemonic == "i32.add"));
    }
}
