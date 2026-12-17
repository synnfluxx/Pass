#!/usr/bin/env bash
set -euo pipefail

umask 077
export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.cargo/bin:$PATH"

if [ $# -lt 1 ]; then
  echo "Usage: $0 <CHROME_EXTENSION_ID> [EXTRA_EXTENSION_ID ...]" >&2
  echo "Find the 32-char ID in chrome://extensions or arc://extensions after loading extension/ unpacked." >&2
  exit 1
fi

VALID_ORIGINS=()
for EXT_ID in "$@"; do
  if [[ ! "$EXT_ID" =~ ^[a-p]{32}$ ]]; then
    echo "Error: Invalid Chrome extension ID '$EXT_ID' (expected 32 lowercase letters a-p)." >&2
    exit 1
  fi
  VALID_ORIGINS+=("chrome-extension://$EXT_ID/")
done

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/core/target}"
INSTALL_DIR="$HOME/Library/Application Support/Pass/bin"
BIN_PATH="$INSTALL_DIR/pass-nmh"

echo "Building pass-nmh (release)..."
cargo build --release --manifest-path "$ROOT/core/Cargo.toml" --target-dir "$TARGET_DIR" --bin pass-nmh

mkdir -p "$INSTALL_DIR"
chmod 700 "$INSTALL_DIR"

# Atomic install avoids overwriting a live Mach-O binary in-place (prevents SIGKILL on Apple Silicon).
TMP_BIN="$INSTALL_DIR/.pass-nmh.$$"
install -m 700 "$TARGET_DIR/release/pass-nmh" "$TMP_BIN"
mv -f "$TMP_BIN" "$BIN_PATH"

MANIFEST_JSON="$(python3 - "$BIN_PATH" "${VALID_ORIGINS[@]}" <<'PY'
import json, sys
bin_path = sys.argv[1]
origins = sys.argv[2:]
print(json.dumps({
    "name": "dev.mxwq.pass",
    "description": "Pass local encrypted vault native messaging host",
    "path": bin_path,
    "type": "stdio",
    "allowed_origins": origins,
}, indent=2))
PY
)"

BROWSER_BASES=(
  "$HOME/Library/Application Support/Google/Chrome"
  "$HOME/Library/Application Support/Arc/User Data"
  "$HOME/Library/Application Support/BraveSoftware/Brave-Browser"
  "$HOME/Library/Application Support/Chromium"
  "$HOME/Library/Application Support/Microsoft Edge"
)

REGISTERED=0
for BASE in "${BROWSER_BASES[@]}"; do
  if [ -d "$BASE" ]; then
    DIR="$BASE/NativeMessagingHosts"
    mkdir -p "$DIR"
    printf '%s\n' "$MANIFEST_JSON" > "$DIR/dev.mxwq.pass.json"
    chmod 600 "$DIR/dev.mxwq.pass.json"
    echo "Registered: $DIR/dev.mxwq.pass.json"
    REGISTERED=$((REGISTERED + 1))
  fi
done

if [ "$REGISTERED" -eq 0 ]; then
  FALLBACK="$HOME/Library/Application Support/Google/Chrome/NativeMessagingHosts"
  mkdir -p "$FALLBACK"
  printf '%s\n' "$MANIFEST_JSON" > "$FALLBACK/dev.mxwq.pass.json"
  chmod 600 "$FALLBACK/dev.mxwq.pass.json"
  echo "Registered (default Chrome path): $FALLBACK/dev.mxwq.pass.json"
fi

echo "Done! Reload the Pass extension in your browser."
