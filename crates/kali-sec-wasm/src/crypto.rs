use crate::types::{HashCrackResult, JwtDecodeResult, MultiHashDigest, XorBruteCandidate};

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn from_hex_clean(input: &str) -> Result<Vec<u8>, String> {
    let mut cleaned = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch.is_whitespace() || ch == ':' || ch == ',' || ch == '-' || ch == '_' {
            continue;
        }
        if ch == '0' && matches!(chars.peek(), Some('x' | 'X')) {
            chars.next();
            continue;
        }
        if ch == '\\' && matches!(chars.peek(), Some('x' | 'X')) {
            chars.next();
            continue;
        }
        cleaned.push(ch);
    }

    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if cleaned.len() % 2 != 0 {
        return Err("Hex input must have an even number of digits".to_string());
    }

    let bytes = cleaned.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| format!("Invalid hex digit '{}'", chunk[0] as char))?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| format!("Invalid hex digit '{}'", chunk[1] as char))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ============================================================================
// Pure-Rust MD5 (RFC 1321)
// ============================================================================

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
    0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
    0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
    0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
    0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

pub fn md5_digest(data: &[u8]) -> [u8; 16] {
    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            m[i] = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        }

        let mut a = a0;
        let mut b = b0;
        let mut c = c0;
        let mut d = d0;

        for i in 0..64 {
            let (f, g) = if i < 16 {
                ((b & c) | ((!b) & d), i)
            } else if i < 32 {
                ((d & b) | ((!d) & c), (5 * i + 1) % 16)
            } else if i < 48 {
                (b ^ c ^ d, (3 * i + 5) % 16)
            } else {
                (c ^ (b | (!d)), (7 * i) % 16)
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(MD5_S[i]));
            a = temp;
        }

        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

// ============================================================================
// Pure-Rust MD4 (RFC 1320) & NTLM (MD4 over UTF-16LE)
// ============================================================================

pub fn md4_digest(data: &[u8]) -> [u8; 16] {
    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    const R1_S: [u32; 4] = [3, 7, 11, 19];
    const R2_S: [u32; 4] = [3, 5, 9, 13];
    const R3_S: [u32; 4] = [3, 9, 11, 15];
    const R2_K: [usize; 16] = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
    const R3_K: [usize; 16] = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];

    for chunk in padded.chunks_exact(64) {
        let mut x = [0u32; 16];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            x[i] = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        }

        let mut a = a0;
        let mut b = b0;
        let mut c = c0;
        let mut d = d0;

        // Round 1
        for i in 0..16 {
            let f = (b & c) | ((!b) & d);
            let next = a.wrapping_add(f).wrapping_add(x[i]).rotate_left(R1_S[i % 4]);
            a = d;
            d = c;
            c = b;
            b = next;
        }

        // Round 2
        for i in 0..16 {
            let f = (b & c) | (b & d) | (c & d);
            let next = a
                .wrapping_add(f)
                .wrapping_add(x[R2_K[i]])
                .wrapping_add(0x5a827999)
                .rotate_left(R2_S[i % 4]);
            a = d;
            d = c;
            c = b;
            b = next;
        }

        // Round 3
        for i in 0..16 {
            let f = b ^ c ^ d;
            let next = a
                .wrapping_add(f)
                .wrapping_add(x[R3_K[i]])
                .wrapping_add(0x6ed9eba1)
                .rotate_left(R3_S[i % 4]);
            a = d;
            d = c;
            c = b;
            b = next;
        }

        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

pub fn ntlm_digest_str(text: &str) -> [u8; 16] {
    let mut utf16le = Vec::with_capacity(text.len() * 2);
    for code_unit in text.encode_utf16() {
        utf16le.extend_from_slice(&code_unit.to_le_bytes());
    }
    md4_digest(&utf16le)
}

pub fn ntlm_digest_bytes(data: &[u8]) -> [u8; 16] {
    if let Ok(s) = std::str::from_utf8(data) {
        ntlm_digest_str(s)
    } else {
        let mut utf16le = Vec::with_capacity(data.len() * 2);
        for &b in data {
            utf16le.push(b);
            utf16le.push(0);
        }
        md4_digest(&utf16le)
    }
}

// ============================================================================
// Pure-Rust SHA-1 (FIPS 180-4)
// ============================================================================

pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xefcdab89;
    let mut h2: u32 = 0x98badcfe;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xc3d2e1f0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;

        for i in 0..80 {
            let (f, k) = if i < 20 {
                ((b & c) | ((!b) & d), 0x5a827999u32)
            } else if i < 40 {
                (b ^ c ^ d, 0x6ed9eba1u32)
            } else if i < 60 {
                ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu32)
            } else {
                (b ^ c ^ d, 0xca62c1d6u32)
            };

            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

// ============================================================================
// Pure-Rust SHA-256 & HMAC-SHA256 (FIPS 180-4 / RFC 2104)
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        let mut f = h[5];
        let mut g = h[6];
        let mut hh = h[7];

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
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
    for (i, &word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256_digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner_buf = Vec::with_capacity(64 + message.len());
    for &kb in &key_block {
        inner_buf.push(kb ^ 0x36);
    }
    inner_buf.extend_from_slice(message);
    let inner_hash = sha256_digest(&inner_buf);

    let mut outer_buf = [0u8; 96];
    for (i, &kb) in key_block.iter().enumerate() {
        outer_buf[i] = kb ^ 0x5c;
    }
    outer_buf[64..96].copy_from_slice(&inner_hash);
    sha256_digest(&outer_buf)
}

// ============================================================================
// Pure-Rust SHA-512 (FIPS 180-4)
// ============================================================================

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

pub fn sha512_digest(data: &[u8]) -> [u8; 64] {
    let mut h: [u64; 8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];

    let bit_len = (data.len() as u128).wrapping_mul(8);
    let mut padded = Vec::with_capacity(((data.len() + 17 + 127) / 128) * 128);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 128) != 112 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(128) {
        let mut w = [0u64; 80];
        for (i, word) in chunk.chunks_exact(8).enumerate() {
            w[i] = u64::from_be_bytes([
                word[0], word[1], word[2], word[3], word[4], word[5], word[6], word[7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        let mut f = h[5];
        let mut g = h[6];
        let mut hh = h[7];

        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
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

    let mut out = [0u8; 64];
    for (i, &word) in h.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn hash_bytes_all(data: &[u8]) -> MultiHashDigest {
    MultiHashDigest {
        md5: to_hex(&md5_digest(data)),
        sha1: to_hex(&sha1_digest(data)),
        sha256: to_hex(&sha256_digest(data)),
        sha512: to_hex(&sha512_digest(data)),
        ntlm: to_hex(&ntlm_digest_bytes(data)),
    }
}

pub fn hash_text_all(text: &str) -> MultiHashDigest {
    let bytes = text.as_bytes();
    MultiHashDigest {
        md5: to_hex(&md5_digest(bytes)),
        sha1: to_hex(&sha1_digest(bytes)),
        sha256: to_hex(&sha256_digest(bytes)),
        sha512: to_hex(&sha512_digest(bytes)),
        ntlm: to_hex(&ntlm_digest_str(text)),
    }
}

// ============================================================================
// Hash Identification & Fast Dictionary + Rule Mutation Cracker
// ============================================================================

pub fn identify_hash(hash: &str) -> Vec<String> {
    let s = hash.trim();
    if s.is_empty() {
        return Vec::new();
    }

    if s.starts_with("$1$") || s.starts_with("$apr1$") {
        return vec!["MD5-Crypt ($1$)".to_string()];
    }
    if s.starts_with("$2a$") || s.starts_with("$2b$") || s.starts_with("$2y$") {
        return vec!["bcrypt ($2b$)".to_string()];
    }
    if s.starts_with("$5$") {
        return vec!["SHA-256-Crypt ($5$)".to_string()];
    }
    if s.starts_with("$6$") {
        return vec!["SHA-512-Crypt ($6$)".to_string()];
    }
    if s.starts_with("$argon2") {
        return vec!["Argon2".to_string()];
    }
    if s.starts_with("$pbkdf2") || s.starts_with("pbkdf2_") {
        return vec!["PBKDF2".to_string()];
    }
    if s.starts_with("$NT$") && s.len() == 36 {
        return vec!["NTLM".to_string()];
    }
    if s.starts_with('*') && s.len() == 41 && s[1..].bytes().all(|b| b.is_ascii_hexdigit()) {
        return vec!["MySQL5 (Double SHA-1)".to_string()];
    }

    let hex_part = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return match hex_part.len() {
            8 => vec!["CRC32".to_string(), "Adler-32".to_string()],
            16 => vec!["FNV-1a-64".to_string(), "MySQL323".to_string()],
            32 => vec![
                "MD5".to_string(),
                "NTLM".to_string(),
                "MD4".to_string(),
                "LM".to_string(),
            ],
            40 => vec![
                "SHA-1".to_string(),
                "RIPEMD-160".to_string(),
                "MySQL5".to_string(),
            ],
            56 => vec!["SHA-224".to_string(), "SHA3-224".to_string()],
            64 => vec![
                "SHA-256".to_string(),
                "HMAC-SHA256".to_string(),
                "SHA3-256".to_string(),
                "BLAKE2s".to_string(),
            ],
            96 => vec!["SHA-384".to_string(), "SHA3-384".to_string()],
            128 => vec![
                "SHA-512".to_string(),
                "SHA3-512".to_string(),
                "BLAKE2b".to_string(),
            ],
            _ => vec![format!("Hex Digest ({}-bit)", hex_part.len() * 4)],
        };
    }

    if s.split('.').count() == 3 && s.starts_with("eyJ") {
        return vec!["JWT (JSON Web Token)".to_string()];
    }

    vec!["Unknown".to_string()]
}

fn capitalize_ascii(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => {
            let mut out = String::with_capacity(s.len());
            out.push(first.to_ascii_uppercase());
            for ch in chars {
                out.push(ch.to_ascii_lowercase());
            }
            out
        }
    }
}

fn push_unique(candidates: &mut Vec<String>, candidate: String) {
    if !candidates.contains(&candidate) {
        candidates.push(candidate);
    }
}

fn generate_word_mutations(word: &str, out: &mut Vec<String>) {
    out.clear();
    let trimmed = word.trim();
    if trimmed.is_empty() {
        return;
    }

    let exact = trimmed.to_string();
    let lower = trimmed.to_ascii_lowercase();
    let upper = trimmed.to_ascii_uppercase();
    let cap = capitalize_ascii(trimmed);

    push_unique(out, exact.clone());
    push_unique(out, lower.clone());
    push_unique(out, upper);
    push_unique(out, cap.clone());

    const SUFFIXES: [&str; 4] = ["123", "2026", "!", "1"];
    for base in [&exact, &lower, &cap] {
        for suffix in SUFFIXES {
            let mut m = String::with_capacity(base.len() + suffix.len());
            m.push_str(base);
            m.push_str(suffix);
            push_unique(out, m);
        }
    }
}

pub fn crack_hash(hash: &str, wordlist: &[String], algorithm: Option<&str>) -> HashCrackResult {
    #[cfg(not(target_arch = "wasm32"))]
    let start_instant = std::time::Instant::now();

    let raw = hash.trim();
    let (clean_hex, forced_nt) = if let Some(rest) = raw.strip_prefix("$NT$") {
        (rest.trim().to_ascii_lowercase(), true)
    } else {
        (
            raw.strip_prefix("0x")
                .or_else(|| raw.strip_prefix("0X"))
                .unwrap_or(raw)
                .to_ascii_lowercase(),
            false,
        )
    };

    let target_bytes = match from_hex_clean(&clean_hex) {
        Ok(b) if !b.is_empty() => b,
        _ => {
            return HashCrackResult {
                found: false,
                algorithm: "unknown".to_string(),
                hash: raw.to_string(),
                plaintext: None,
                attempts: 0,
                elapsed_ms: 0.0,
                hashes_per_sec: 0.0,
            };
        }
    };

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mode {
        Md5,
        Ntlm,
        Md5OrNtlm,
        Sha1,
        Sha256,
        Unknown,
    }

    let req_alg = algorithm.unwrap_or("auto").trim().to_ascii_lowercase();
    let mode = if forced_nt || req_alg == "ntlm" {
        if target_bytes.len() == 16 {
            Mode::Ntlm
        } else {
            Mode::Unknown
        }
    } else if req_alg == "md5" {
        if target_bytes.len() == 16 {
            Mode::Md5
        } else {
            Mode::Unknown
        }
    } else if req_alg == "sha1" || req_alg == "sha-1" {
        if target_bytes.len() == 20 {
            Mode::Sha1
        } else {
            Mode::Unknown
        }
    } else if req_alg == "sha256" || req_alg == "sha-256" {
        if target_bytes.len() == 32 {
            Mode::Sha256
        } else {
            Mode::Unknown
        }
    } else {
        match target_bytes.len() {
            16 => Mode::Md5OrNtlm,
            20 => Mode::Sha1,
            32 => Mode::Sha256,
            _ => Mode::Unknown,
        }
    };

    if mode == Mode::Unknown {
        return HashCrackResult {
            found: false,
            algorithm: "unknown".to_string(),
            hash: clean_hex,
            plaintext: None,
            attempts: 0,
            elapsed_ms: 0.0,
            hashes_per_sec: 0.0,
        };
    }

    let default_words: Vec<String>;
    let active_words: &[String] = if wordlist.is_empty() {
        default_words = [
            "kali", "admin", "password", "root", "toor", "vault", "dragon", "letmein",
            "qwerty", "welcome", "shadow", "master", "kaliwasm", "secret", "monkey",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
        &default_words
    } else {
        wordlist
    };

    let mut attempts: usize = 0;
    let mut mutations = Vec::with_capacity(20);
    let mut found_plaintext: Option<String> = None;
    let mut matched_alg = match mode {
        Mode::Md5 | Mode::Md5OrNtlm => "md5",
        Mode::Ntlm => "ntlm",
        Mode::Sha1 => "sha1",
        Mode::Sha256 => "sha256",
        Mode::Unknown => "unknown",
    };

    // Also verify empty string once before iterating dictionary
    match mode {
        Mode::Md5 => {
            attempts += 1;
            if md5_digest(b"") == target_bytes.as_slice() {
                found_plaintext = Some(String::new());
            }
        }
        Mode::Ntlm => {
            attempts += 1;
            if ntlm_digest_str("") == target_bytes.as_slice() {
                found_plaintext = Some(String::new());
            }
        }
        Mode::Md5OrNtlm => {
            attempts += 1;
            if md5_digest(b"") == target_bytes.as_slice() {
                found_plaintext = Some(String::new());
                matched_alg = "md5";
            } else {
                attempts += 1;
                if ntlm_digest_str("") == target_bytes.as_slice() {
                    found_plaintext = Some(String::new());
                    matched_alg = "ntlm";
                }
            }
        }
        Mode::Sha1 => {
            attempts += 1;
            if sha1_digest(b"") == target_bytes.as_slice() {
                found_plaintext = Some(String::new());
            }
        }
        Mode::Sha256 => {
            attempts += 1;
            if sha256_digest(b"") == target_bytes.as_slice() {
                found_plaintext = Some(String::new());
            }
        }
        Mode::Unknown => {}
    }

    if found_plaintext.is_none() {
        'outer: for word in active_words {
            generate_word_mutations(word, &mut mutations);
            for candidate in &mutations {
                match mode {
                    Mode::Md5 => {
                        attempts += 1;
                        if md5_digest(candidate.as_bytes()) == target_bytes.as_slice() {
                            found_plaintext = Some(candidate.clone());
                            matched_alg = "md5";
                            break 'outer;
                        }
                    }
                    Mode::Ntlm => {
                        attempts += 1;
                        if ntlm_digest_str(candidate) == target_bytes.as_slice() {
                            found_plaintext = Some(candidate.clone());
                            matched_alg = "ntlm";
                            break 'outer;
                        }
                    }
                    Mode::Md5OrNtlm => {
                        attempts += 1;
                        if md5_digest(candidate.as_bytes()) == target_bytes.as_slice() {
                            found_plaintext = Some(candidate.clone());
                            matched_alg = "md5";
                            break 'outer;
                        }
                        attempts += 1;
                        if ntlm_digest_str(candidate) == target_bytes.as_slice() {
                            found_plaintext = Some(candidate.clone());
                            matched_alg = "ntlm";
                            break 'outer;
                        }
                    }
                    Mode::Sha1 => {
                        attempts += 1;
                        if sha1_digest(candidate.as_bytes()) == target_bytes.as_slice() {
                            found_plaintext = Some(candidate.clone());
                            matched_alg = "sha1";
                            break 'outer;
                        }
                    }
                    Mode::Sha256 => {
                        attempts += 1;
                        if sha256_digest(candidate.as_bytes()) == target_bytes.as_slice() {
                            found_plaintext = Some(candidate.clone());
                            matched_alg = "sha256";
                            break 'outer;
                        }
                    }
                    Mode::Unknown => break 'outer,
                }
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    let elapsed_ms = {
        let secs = start_instant.elapsed().as_secs_f64();
        (secs * 1000.0).max(0.001)
    };
    #[cfg(target_arch = "wasm32")]
    let elapsed_ms = 0.05;

    let hashes_per_sec = ((attempts as f64) / (elapsed_ms / 1000.0)).round();

    HashCrackResult {
        found: found_plaintext.is_some(),
        algorithm: matched_alg.to_string(),
        hash: clean_hex,
        plaintext: found_plaintext,
        attempts,
        elapsed_ms: (elapsed_ms * 1000.0).round() / 1000.0,
        hashes_per_sec,
    }
}

// ============================================================================
// XOR, Single-Byte XOR Brute-Forcer & RC4 Stream Cipher
// ============================================================================

pub fn xor_bytes(data: &[u8], key: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    data.iter()
        .enumerate()
        .map(|(i, &b)| b ^ key[i % key.len()])
        .collect()
}

fn score_plaintext_candidate(bytes: &[u8]) -> (f64, String) {
    if bytes.is_empty() {
        return (0.0, String::new());
    }

    // Ignore trailing C string NUL before XOR if decrypted trailing byte comes from 0x00 ^ key
    let mut score = 0.0f64;
    let mut printable_count = 0usize;
    let mut preview = String::with_capacity(bytes.len().min(120));

    for (idx, &b) in bytes.iter().enumerate() {
        if idx < 120 {
            if (0x20..=0x7e).contains(&b) {
                preview.push(b as char);
            } else if b == b'\n' {
                preview.push_str("\\n");
            } else if b == b'\t' {
                preview.push_str("\\t");
            } else {
                preview.push('.');
            }
        }

        match b {
            b'e' | b't' | b'a' | b'o' | b'i' | b'n' | b's' | b'h' | b'r' | b' ' => {
                printable_count += 1;
                score += 4.2;
            }
            b'E' | b'T' | b'A' | b'O' | b'I' | b'N' | b'S' | b'H' | b'R' => {
                printable_count += 1;
                score += 3.6;
            }
            b'a'..=b'z' => {
                printable_count += 1;
                score += 3.4;
            }
            b'A'..=b'Z' => {
                printable_count += 1;
                score += 3.0;
            }
            b'0'..=b'9' | b'_' | b'-' | b'{' | b'}' => {
                printable_count += 1;
                score += 3.1;
            }
            0x21..=0x7e => {
                printable_count += 1;
                score += 1.6;
            }
            b'\n' | b'\r' | b'\t' => {
                printable_count += 1;
                score += 1.0;
            }
            0x00 if idx + 1 == bytes.len() => {
                printable_count += 1;
            }
            _ => {
                score -= 12.0;
            }
        }
    }

    let ratio = (printable_count as f64) / (bytes.len() as f64);
    score = (score / (bytes.len() as f64)) * 20.0 * ratio;

    let upper_preview = preview.to_ascii_uppercase();
    if (upper_preview.contains("FLAG{")
        || upper_preview.contains("KALI{")
        || upper_preview.contains("CTF{")
        || upper_preview.contains("HTB{"))
        && upper_preview.contains('}')
    {
        score += 35.0;
    } else if upper_preview.starts_with("FLAG") || upper_preview.starts_with("KALI") {
        score += 15.0;
    }

    let rounded = (score.max(-99.0) * 100.0).round() / 100.0;
    (rounded, preview)
}

pub fn xor_brute_single_byte(data: &[u8], top_n: usize) -> Vec<XorBruteCandidate> {
    let limit = if top_n == 0 { 10 } else { top_n.min(256) };
    let mut candidates = Vec::with_capacity(256);
    let mut buf = vec![0u8; data.len()];

    for key in 0u8..=255u8 {
        for (dst, &src) in buf.iter_mut().zip(data.iter()) {
            *dst = src ^ key;
        }
        let (score, preview) = score_plaintext_candidate(&buf);
        candidates.push(XorBruteCandidate {
            key_byte: key,
            key_hex: format!("0x{:02x}", key),
            score,
            preview,
        });
    }

    candidates.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.key_byte.cmp(&b.key_byte))
    });
    candidates.truncate(limit);
    candidates
}

pub fn rc4_transform(data: &[u8], key: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    let mut s = [0u8; 256];
    for (idx, slot) in s.iter_mut().enumerate() {
        *slot = idx as u8;
    }

    let mut j: usize = 0;
    for i in 0..256 {
        j = (j + (s[i] as usize) + (key[i % key.len()] as usize)) & 0xff;
        s.swap(i, j);
    }

    let mut out = Vec::with_capacity(data.len());
    let mut i: usize = 0;
    j = 0;
    for &byte in data {
        i = (i + 1) & 0xff;
        j = (j + (s[i] as usize)) & 0xff;
        s.swap(i, j);
        let k = s[((s[i] as usize) + (s[j] as usize)) & 0xff];
        out.push(byte ^ k);
    }
    out
}

// ============================================================================
// Encodings / Text Transforms (Base64, Base64URL, Hex, URL, ROT13)
// ============================================================================

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(((data.len() + 2) / 3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64_STD[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_STD[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_STD[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_STD[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn base64_decode_any(input: &str) -> Result<Vec<u8>, String> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err(format!("Invalid Base64 character '{}'", b as char)),
        };
        vals.push(v);
    }

    if vals.len() % 4 == 1 {
        return Err("Invalid Base64 input length".to_string());
    }

    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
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

fn url_encode_str(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn url_decode_str(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn rot13_str(input: &str) -> String {
    input
        .chars()
        .map(|c| match c {
            'a'..='m' | 'A'..='M' => ((c as u8) + 13) as char,
            'n'..='z' | 'N'..='Z' => ((c as u8) - 13) as char,
            _ => c,
        })
        .collect()
}

pub fn transform_text(op: &str, input: &str) -> String {
    match op {
        "base64-encode" => base64_encode(input.as_bytes()),
        "base64-decode" => match base64_decode_any(input) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(e) => format!("[Error: {}]", e),
        },
        "hex-encode" => to_hex(input.as_bytes()),
        "hex-decode" => match from_hex_clean(input) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(e) => format!("[Error: {}]", e),
        },
        "url-encode" => url_encode_str(input),
        "url-decode" => url_decode_str(input),
        "rot13" => rot13_str(input),
        _ => format!("[Error: unsupported transform '{}']", op),
    }
}

// ============================================================================
// JWT Decoder, Signature Verifier & Weak HMAC-SHA256 Secret Cracker
// ============================================================================

const BUILTIN_JWT_SECRETS: &[&str] = &[
    "secret",
    "password",
    "123456",
    "admin",
    "kali",
    "kaliwasm",
    "kali-wasm",
    "kali2026",
    "jwtsecret",
    "jwt_secret",
    "jwt-secret",
    "supersecret",
    "changeme",
    "root",
    "toor",
    "vault",
    "HS256",
    "qwerty",
    "letmein",
    "development",
    "production",
    "test",
    "key",
    "private",
    "mysecret",
    "secret123",
    "password123",
    "KALI-VAULT-7F9A-2026",
];

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn decode_jwt(token: &str, secret_to_verify: Option<&str>) -> JwtDecodeResult {
    let trimmed = token.trim();
    let raw = if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
        trimmed[7..].trim()
    } else {
        trimmed
    };

    let parts: Vec<&str> = raw.split('.').collect();
    if parts.len() != 3 {
        return JwtDecodeResult {
            valid_format: false,
            header: String::new(),
            payload: String::new(),
            signature_valid: None,
            cracked_secret: None,
        };
    }

    let header_bytes = match base64_decode_any(parts[0]) {
        Ok(b) => b,
        Err(_) => {
            return JwtDecodeResult {
                valid_format: false,
                header: String::new(),
                payload: String::new(),
                signature_valid: None,
                cracked_secret: None,
            };
        }
    };
    let payload_bytes = match base64_decode_any(parts[1]) {
        Ok(b) => b,
        Err(_) => {
            return JwtDecodeResult {
                valid_format: false,
                header: String::new(),
                payload: String::new(),
                signature_valid: None,
                cracked_secret: None,
            };
        }
    };

    let header_json: serde_json::Value = match serde_json::from_slice(&header_bytes) {
        Ok(v) => v,
        Err(_) => {
            return JwtDecodeResult {
                valid_format: false,
                header: String::from_utf8_lossy(&header_bytes).into_owned(),
                payload: String::from_utf8_lossy(&payload_bytes).into_owned(),
                signature_valid: None,
                cracked_secret: None,
            };
        }
    };

    let header_pretty = serde_json::to_string_pretty(&header_json)
        .unwrap_or_else(|_| String::from_utf8_lossy(&header_bytes).into_owned());
    let payload_pretty = match serde_json::from_slice::<serde_json::Value>(&payload_bytes) {
        Ok(v) => serde_json::to_string_pretty(&v)
            .unwrap_or_else(|_| String::from_utf8_lossy(&payload_bytes).into_owned()),
        Err(_) => String::from_utf8_lossy(&payload_bytes).into_owned(),
    };

    let alg = header_json
        .get("alg")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_uppercase();

    let sig_bytes = base64_decode_any(parts[2]).ok();
    let signing_input = format!("{}.{}", parts[0], parts[1]);

    let mut signature_valid: Option<bool> = None;
    let mut cracked_secret: Option<String> = None;

    if alg == "HS256" {
        if let Some(ref expected_sig) = sig_bytes {
            if let Some(sec) = secret_to_verify.filter(|s| !s.is_empty()) {
                let mac = hmac_sha256(sec.as_bytes(), signing_input.as_bytes());
                let ok = ct_eq(&mac, expected_sig);
                signature_valid = Some(ok);
                if ok {
                    cracked_secret = Some(sec.to_string());
                }
            }

            if cracked_secret.is_none() {
                for &candidate in BUILTIN_JWT_SECRETS {
                    let mac = hmac_sha256(candidate.as_bytes(), signing_input.as_bytes());
                    if ct_eq(&mac, expected_sig) {
                        cracked_secret = Some(candidate.to_string());
                        if signature_valid.is_none() {
                            signature_valid = Some(true);
                        }
                        break;
                    }
                }
            }
        } else if secret_to_verify.filter(|s| !s.is_empty()).is_some() {
            signature_valid = Some(false);
        }
    } else if alg == "NONE" {
        signature_valid = Some(parts[2].is_empty());
    }

    JwtDecodeResult {
        valid_format: true,
        header: header_pretty,
        payload: payload_pretty,
        signature_valid,
        cracked_secret,
    }
}
