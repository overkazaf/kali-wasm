#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$ROOT_DIR/public/wasm/bin" "$ROOT_DIR/public/samples"

if [[ -f "$ROOT_DIR/scripts/build-samples.sh" ]]; then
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

echo "[build-wasm] Built WebAssembly artifacts:"
ls -lh "$ROOT_DIR/public/wasm" "$ROOT_DIR/public/wasm/bin" || true
