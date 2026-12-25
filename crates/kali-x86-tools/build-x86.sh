#!/usr/bin/env bash
set -euo pipefail

CRATE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$CRATE_DIR/../.." && pwd)"
OUT_DIR="$ROOT_DIR/public/vm/bin"
mkdir -p "$OUT_DIR"

cargo build --manifest-path "$CRATE_DIR/Cargo.toml" \
  --bin kali-box --target i686-unknown-linux-musl --release
cp "$CRATE_DIR/target/i686-unknown-linux-musl/release/kali-box" "$OUT_DIR/kali-box"

rustc --edition=2021 --target i686-unknown-linux-musl \
  -C opt-level=1 -C panic=abort -C relocation-model=static \
  -C link-self-contained=no -C link-arg=-nostdlib -C link-arg=-Wl,--build-id=none \
  "$CRATE_DIR/src/bin/crackme_x86.rs" -o "$OUT_DIR/crackme_x86.elf"

rustc --edition=2021 --target i686-unknown-linux-musl \
  -C opt-level=1 -C panic=abort -C relocation-model=static \
  -C link-self-contained=no -C link-arg=-nostdlib -C link-arg=-Wl,--build-id=none \
  "$CRATE_DIR/src/bin/vault_auth_x86.rs" -o "$OUT_DIR/vault_auth_x86.elf"

chmod +x "$OUT_DIR/kali-box" "$OUT_DIR/crackme_x86.elf" "$OUT_DIR/vault_auth_x86.elf"
ls -lh "$OUT_DIR"
