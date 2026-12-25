#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$ROOT_DIR/public/wasm/bin" "$ROOT_DIR/public/samples" "$ROOT_DIR/public/vm/bin"

if [[ -f "$ROOT_DIR/scripts/build-samples.sh" ]] && command -v gcc >/dev/null 2>&1; then
  bash "$ROOT_DIR/scripts/build-samples.sh"
fi

if [[ -f "$ROOT_DIR/crates/kali-kernel/Cargo.toml" ]]; then
  echo "[build-wasm] Building kali-kernel (wasm32-unknown-unknown)..."
  cargo build --manifest-path "$ROOT_DIR/crates/kali-kernel/Cargo.toml" \
    --target wasm32-unknown-unknown --release
  cp "$ROOT_DIR/crates/kali-kernel/target/wasm32-unknown-unknown/release/kali_kernel.wasm" \
    "$ROOT_DIR/public/wasm/kali_kernel.wasm"
fi

if [[ -f "$ROOT_DIR/crates/kali-sec-wasm/Cargo.toml" ]]; then
  echo "[build-wasm] Building kali-sec-wasm (wasm32-unknown-unknown)..."
  cargo build --manifest-path "$ROOT_DIR/crates/kali-sec-wasm/Cargo.toml" \
    --target wasm32-unknown-unknown --release
  cp "$ROOT_DIR/crates/kali-sec-wasm/target/wasm32-unknown-unknown/release/kali_sec_wasm.wasm" \
    "$ROOT_DIR/public/wasm/kali_sec_wasm.wasm"
fi

if [[ -f "$ROOT_DIR/crates/wasi-bins/Cargo.toml" ]]; then
  echo "[build-wasm] Building WASI userland binaries (wasm32-wasip1)..."
  cargo build --manifest-path "$ROOT_DIR/crates/wasi-bins/Cargo.toml" \
    --target wasm32-wasip1 --release
  for wasm_file in "$ROOT_DIR/crates/wasi-bins/target/wasm32-wasip1/release/"*.wasm; do
    if [[ -f "$wasm_file" ]]; then
      cp "$wasm_file" "$ROOT_DIR/public/wasm/bin/$(basename "$wasm_file")"
    fi
  done
fi

if [[ -f "$ROOT_DIR/crates/kali-x86-tools/Cargo.toml" ]] && rustup target list --installed 2>/dev/null | grep -q "i686-unknown-linux-musl"; then
  echo "[build-wasm] Building native i686 Linux ELF binaries (i686-unknown-linux-musl)..."
  if [[ -f "$ROOT_DIR/crates/kali-x86-tools/build-x86.sh" ]]; then
    bash "$ROOT_DIR/crates/kali-x86-tools/build-x86.sh"
  else
    cargo build --manifest-path "$ROOT_DIR/crates/kali-x86-tools/Cargo.toml" \
      --target i686-unknown-linux-musl --release
    if [[ -f "$ROOT_DIR/crates/kali-x86-tools/target/i686-unknown-linux-musl/release/kali-box" ]]; then
      cp "$ROOT_DIR/crates/kali-x86-tools/target/i686-unknown-linux-musl/release/kali-box" \
        "$ROOT_DIR/public/vm/bin/kali-box"
    fi
    for elf_bin in crackme_x86 vault_auth_x86; do
      if [[ -f "$ROOT_DIR/crates/kali-x86-tools/target/i686-unknown-linux-musl/release/$elf_bin" ]]; then
        cp "$ROOT_DIR/crates/kali-x86-tools/target/i686-unknown-linux-musl/release/$elf_bin" \
          "$ROOT_DIR/public/vm/bin/${elf_bin}.elf"
      fi
    done
  fi
fi

echo "[build-wasm] Built WebAssembly & Native x86 Linux ELF artifacts:"
ls -lh "$ROOT_DIR/public/wasm" "$ROOT_DIR/public/wasm/bin" "$ROOT_DIR/public/vm/bin" || true
