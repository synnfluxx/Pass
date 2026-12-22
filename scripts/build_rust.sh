#!/usr/bin/env bash
set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.cargo/bin:$PATH"

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
CORE_DIR="$ROOT/core"
TARGET_DIR="${CARGO_TARGET_DIR:-$CORE_DIR/target}"
BINDGEN_TARGET_DIR="$TARGET_DIR/bindgen"
GEN_DIR="$ROOT/macos/Generated"
INC_DIR="$GEN_DIR/include"

STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pass-bindgen.XXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT

echo "Building clean pass_core (release, without bindgen CLI)..."
cargo build --locked --release --lib --manifest-path "$CORE_DIR/Cargo.toml" --target-dir "$TARGET_DIR"

echo "Generating Swift bindings via uniffi-bindgen (isolated target-dir)..."
(cd "$CORE_DIR" && cargo run --locked --release --features bindgen --bin uniffi-bindgen --target-dir "$BINDGEN_TARGET_DIR" -- \
  generate \
  --library "$TARGET_DIR/release/libpass_core.dylib" \
  --language swift \
  --out-dir "$STAGE_DIR")

mkdir -p "$INC_DIR"
cp "$TARGET_DIR/release/libpass_core.a" "$STAGE_DIR/libpass_core.a"

mv -f "$STAGE_DIR/libpass_core.a" "$GEN_DIR/libpass_core.a"
mv -f "$STAGE_DIR/pass_core.swift" "$GEN_DIR/pass_core.swift"
mv -f "$STAGE_DIR/pass_coreFFI.h" "$INC_DIR/pass_coreFFI.h"
mv -f "$STAGE_DIR/pass_coreFFI.modulemap" "$INC_DIR/module.modulemap"

echo "Done. Artifacts staged atomically in $GEN_DIR"
