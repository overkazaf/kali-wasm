use std::env;
use std::io::{self, Read};

// Compile-time multi-stage permutation generator so the bonus flag is reconstructed dynamically
const fn permute_key_byte(b: u8, idx: usize) -> u8 {
    let rot = b.rotate_left(3);
    let mask = ((idx as u8).wrapping_mul(0x1d)) ^ 0x5a;
    rot ^ mask
}

const fn encode_key_table<const N: usize>(src: &[u8; N]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = permute_key_byte(src[i], i);
        i += 1;
    }
    out
}

const fn encode_vault_flag<const N: usize>(src: &[u8; N]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        let s1 = src[i] ^ 0x3c;
        let s2 = s1.wrapping_add((i as u8).wrapping_mul(7));
        out[i] = s2 ^ 0xa5;
        i += 1;
    }
    out
}

static EXPECTED_STAGE_PERMUTATION: [u8; 15] = encode_key_table(b"WASI-RING3-2026");
static ENCODED_BONUS_FLAG: [u8; 37] = encode_vault_flag(b"FLAG{w4s1_us3rl4nd_s4ndb0x_exec_2026}");

// String artifact discoverable when inspecting /usr/local/bin/wasi-ctf.wasm in KaliRE
#[used]
static RE_DIAGNOSTIC_HINT: &[u8] =
    b"KaliRE_WASI_Vault_v1 :: StageToken=WASI-RING3-2026 :: Permute=ROL3_XOR_0x1D_0x5A";

#[no_mangle]
pub extern "C" fn verify_stage1_permutation(ptr: *const u8, len: usize) -> u32 {
    if ptr.is_null() || len != EXPECTED_STAGE_PERMUTATION.len() {
        return 0;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    let mut diff = 0u8;
    for (idx, &b) in slice.iter().enumerate() {
        diff |= permute_key_byte(b, idx) ^ EXPECTED_STAGE_PERMUTATION[idx];
    }
    if diff == 0 {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn verify_direct_flag_permutation(ptr: *const u8, len: usize) -> u32 {
    if ptr.is_null() || len != ENCODED_BONUS_FLAG.len() {
        return 0;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    let mut diff = 0u8;
    for (idx, &b) in slice.iter().enumerate() {
        let encoded = ((b ^ 0x3c).wrapping_add((idx as u8).wrapping_mul(7))) ^ 0xa5;
        diff |= encoded ^ ENCODED_BONUS_FLAG[idx];
    }
    if diff == 0 {
        1
    } else {
        0
    }
}

fn decrypt_bonus_flag() -> String {
    let mut out = Vec::with_capacity(ENCODED_BONUS_FLAG.len());
    for (i, &enc) in ENCODED_BONUS_FLAG.iter().enumerate() {
        let s2 = enc ^ 0xa5;
        let s1 = s2.wrapping_sub((i as u8).wrapping_mul(7));
        out.push(s1 ^ 0x3c);
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn main() {
    let _keep_hint = std::hint::black_box(RE_DIAGNOSTIC_HINT.len());

    println!("=== KaliWasm WASI Reverse-Engineering Challenge (wasm32-wasip1) ===");

    let args: Vec<String> = env::args().skip(1).collect();
    let candidate = if !args.is_empty() {
        args[0].trim().to_string()
    } else {
        let mut buf = String::new();
        let _ = io::stdin().read_to_string(&mut buf);
        buf.trim().to_string()
    };

    if candidate.is_empty() {
        println!("Usage : wasi-ctf <stage_token_or_flag>");
        println!("Hint  : Open /usr/local/bin/wasi-ctf.wasm in KaliRE to inspect Wasm");
        println!("        exports (verify_stage1_permutation) and Data section strings!");
        std::process::exit(1);
    }

    let cbytes = candidate.as_bytes();
    let unlocked = verify_stage1_permutation(cbytes.as_ptr(), cbytes.len()) == 1
        || verify_direct_flag_permutation(cbytes.as_ptr(), cbytes.len()) == 1;

    if unlocked {
        let flag = decrypt_bonus_flag();
        println!("[+] Multi-stage WASI permutation verified!");
        println!("[+] Sandbox Ring-3 Vault Unlocked: {}", flag);
    } else {
        println!("[-] Invalid stage token: {:?}", candidate);
        println!("    Inspect /usr/local/bin/wasi-ctf.wasm in KaliRE for the stage permutation.");
        std::process::exit(2);
    }
}
