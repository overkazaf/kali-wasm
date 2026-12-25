//! Pure-Rust cryptographic primitives for KaliWasm kernel:
//! MD5, SHA-256, HMAC-SHA256, Base64 / Base64URL, and HS256 JWT generation.

use std::sync::OnceLock;

fn first_64_primes() -> [u32; 64] {
    let mut out = [0u32; 64];
    let mut count = 0usize;
    let mut candidate = 2u32;
    while count < 64 {
        let mut is_p = true;
        let mut d = 2u32;
        while d * d <= candidate {
            if candidate % d == 0 {
                is_p = false;
                break;
            }
            d += 1;
        }
        if is_p {
            out[count] = candidate;
            count += 1;
        }
        candidate += 1;
    }
    out
}

/// Exact integer floor(sqrt(p * 2^64)) mod 2^32
fn frac_sqrt_u32(p: u32) -> u32 {
    let target: u128 = (p as u128) << 64;
    let mut lo: u128 = 1u128 << 32;
    let mut hi: u128 = 32u128 << 32;
    while lo < hi {
        let mid = lo + (hi - lo + 1) / 2;
        if mid.saturating_mul(mid) <= target {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    (lo & 0xffff_ffff) as u32
}

/// Exact integer floor(cbrt(p * 2^96)) mod 2^32
fn frac_cbrt_u32(p: u32) -> u32 {
    let target: u128 = (p as u128) << 96;
    let mut lo: u128 = 1u128 << 32;
    let mut hi: u128 = 16u128 << 32;
    while lo < hi {
        let mid = lo + (hi - lo + 1) / 2;
        let cube = mid.saturating_mul(mid).saturating_mul(mid);
        if cube <= target {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    (lo & 0xffff_ffff) as u32
}

struct CryptoTables {
    md5_t: [u32; 64],
    sha256_h0: [u32; 8],
    sha256_k: [u32; 64],
}

fn tables() -> &'static CryptoTables {
    static TABLES: OnceLock<CryptoTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut md5_t = [0u32; 64];
        for (i, slot) in md5_t.iter_mut().enumerate() {
            let s = ((i + 1) as f64).sin().abs();
            *slot = (s * 4294967296.0).floor() as u32;
        }
        let primes = first_64_primes();
        let mut sha256_h0 = [0u32; 8];
        for i in 0..8 {
            sha256_h0[i] = frac_sqrt_u32(primes[i]);
        }
        let mut sha256_k = [0u32; 64];
        for i in 0..64 {
            sha256_k[i] = frac_cbrt_u32(primes[i]);
        }
        CryptoTables {
            md5_t,
            sha256_h0,
            sha256_k,
        }
    })
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn md5_bytes(input: &[u8]) -> [u8; 16] {
    let t = &tables().md5_t;
    const R_SHIFTS: [[u32; 4]; 4] = [
        [7, 12, 17, 22],
        [5, 9, 14, 20],
        [4, 11, 16, 23],
        [6, 10, 15, 21],
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(input.len() + 72);
    msg.extend_from_slice(input);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (idx, word) in m.iter_mut().enumerate() {
            let off = idx * 4;
            *word = u32::from_le_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }

        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let round = i / 16;
            let (f, g) = match round {
                0 => ((b & c) | ((!b) & d), i),
                1 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let shift = R_SHIFTS[round][i % 4];
            let sum = a.wrapping_add(f).wrapping_add(t[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(sum.rotate_left(shift));
        }

        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut digest = [0u8; 16];
    digest[0..4].copy_from_slice(&a0.to_le_bytes());
    digest[4..8].copy_from_slice(&b0.to_le_bytes());
    digest[8..12].copy_from_slice(&c0.to_le_bytes());
    digest[12..16].copy_from_slice(&d0.to_le_bytes());
    digest
}

pub fn md5_hex(input: &[u8]) -> String {
    to_hex(&md5_bytes(input))
}

pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let tbl = tables();
    let mut h = tbl.sha256_h0;
    let k = &tbl.sha256_k;

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(input.len() + 72);
    msg.extend_from_slice(input);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let off = i * 4;
            w[i] = u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (idx, word) in h.iter().enumerate() {
        out[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256_hex(input: &[u8]) -> String {
    to_hex(&sha256_bytes(input))
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256_bytes(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + data.len());
    for &b in &key_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash = sha256_bytes(&inner);

    let mut outer = Vec::with_capacity(96);
    for &b in &key_block {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    sha256_bytes(&outer)
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn base64_encode(data: &[u8]) -> String {
    encode_b64_inner(data, B64_STD, true)
}

pub fn base64url_encode(data: &[u8]) -> String {
    encode_b64_inner(data, B64_URL, false)
}

fn encode_b64_inner(data: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(alphabet[((triple >> 18) & 0x3f) as usize] as char);
        out.push(alphabet[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(alphabet[((triple >> 6) & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alphabet[(triple & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut vals = Vec::with_capacity(input.len());
    for ch in input.bytes() {
        if ch.is_ascii_whitespace() || ch == b'=' {
            continue;
        }
        let v = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err(format!("base64: invalid byte 0x{:02x}", ch)),
        };
        vals.push(v);
    }

    if vals.len() % 4 == 1 {
        return Err("base64: invalid input length".to_string());
    }

    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for chunk in vals.chunks(4) {
        let c0 = chunk[0] as u32;
        let c1 = chunk[1] as u32;
        out.push(((c0 << 2) | (c1 >> 4)) as u8);
        if chunk.len() > 2 {
            let c2 = chunk[2] as u32;
            out.push((((c1 & 0x0f) << 4) | (c2 >> 2)) as u8);
            if chunk.len() > 3 {
                let c3 = chunk[3] as u32;
                out.push((((c2 & 0x03) << 6) | c3) as u8);
            }
        }
    }
    Ok(out)
}

pub fn make_hs256_jwt(header_json: &str, payload_json: &str, secret: &[u8]) -> String {
    let h = base64url_encode(header_json.as_bytes());
    let p = base64url_encode(payload_json.as_bytes());
    let signing_input = format!("{}.{}", h, p);
    let sig = hmac_sha256(secret, signing_input.as_bytes());
    format!("{}.{}", signing_input, base64url_encode(&sig))
}
