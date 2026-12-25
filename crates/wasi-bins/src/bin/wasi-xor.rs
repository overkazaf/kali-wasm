use std::env;
use std::fs;

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn try_decode_hex(input: &str) -> Option<Vec<u8>> {
    let mut clean = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_whitespace() || c == ':' || c == ',' {
            continue;
        }
        if c == '0' && matches!(chars.peek(), Some('x' | 'X')) {
            chars.next();
            continue;
        }
        if !c.is_ascii_hexdigit() {
            return None;
        }
        clean.push(c);
    }

    if clean.is_empty() {
        return None;
    }
    if clean.len() == 1 {
        clean.insert(0, '0');
    }
    if clean.len() % 2 != 0 {
        return None;
    }

    let bytes = clean.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn to_ascii_preview(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| {
            if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() < 2 {
        println!("Usage: wasi-xor <key_hex_or_text> <hex_data_or_text>");
        println!("Example: wasi-xor 5a 1c161b1d21226a280528692c69282969052d6e293705686a686c27");
        return;
    }

    let key_arg = &args[0];
    let data_arg = args[1..].join("");

    let key_bytes = try_decode_hex(key_arg).unwrap_or_else(|| key_arg.as_bytes().to_vec());
    if key_bytes.is_empty() {
        eprintln!("wasi-xor: key must not be empty");
        std::process::exit(1);
    }

    let data_bytes = if let Some(hex_bytes) = try_decode_hex(&data_arg) {
        hex_bytes
    } else if args.len() == 2 {
        fs::read(&args[1]).unwrap_or_else(|_| args[1].as_bytes().to_vec())
    } else {
        args[1..].join(" ").into_bytes()
    };

    let xored: Vec<u8> = data_bytes
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ key_bytes[i % key_bytes.len()])
        .collect();

    println!("Key (hex)   : {}", to_hex(&key_bytes));
    println!("Input len   : {} bytes", data_bytes.len());
    println!("Output (hex): {}", to_hex(&xored));
    println!("Output (txt): {}", to_ascii_preview(&xored));
}
