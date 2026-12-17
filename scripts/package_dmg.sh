#!/usr/bin/env bash
set -euo pipefail

# Packages a built Pass.app into a compressed, drag-to-Applications macOS DMG.
# Works both for fresh installs and in-place upgrades (user vault lives in
# ~/Library/Application Support/Pass/ and is untouched when replacing Pass.app).
#
# Usage:
#   scripts/package_dmg.sh <path-to-Pass.app> <output.dmg> [volume-name]

if [ "$#" -lt 2 ]; then
  echo "Usage: $0 <path-to-Pass.app> <output.dmg> [volume-name]" >&2
  exit 1
fi

APP_PATH="$1"
OUT_DMG="$2"
VOL_NAME="${3:-Pass}"

if [ ! -d "$APP_PATH" ] || [ ! -f "$APP_PATH/Contents/MacOS/Pass" ]; then
  echo "Error: invalid Pass.app bundle at '$APP_PATH'" >&2
  exit 1
fi

mkdir -p "$(dirname "$OUT_DMG")"
rm -f "$OUT_DMG"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pass-dmg.XXXXXX")"
STAGE_DIR="$WORK_DIR/stage"
RW_DMG="$WORK_DIR/rw.dmg"
MOUNT_DIR=""

cleanup() {
  if [ -n "$MOUNT_DIR" ] && [ -d "$MOUNT_DIR" ]; then
    hdiutil detach "$MOUNT_DIR" -quiet || hdiutil detach "$MOUNT_DIR" -force -quiet || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

mkdir -p "$STAGE_DIR"

echo "Staging Pass.app and /Applications symlink..."
ditto "$APP_PATH" "$STAGE_DIR/Pass.app"
ln -s /Applications "$STAGE_DIR/Applications"

# Apply app icon as DMG volume icon when available
if [ -f "$STAGE_DIR/Pass.app/Contents/Resources/AppIcon.icns" ]; then
  cp "$STAGE_DIR/Pass.app/Contents/Resources/AppIcon.icns" "$STAGE_DIR/.VolumeIcon.icns"
fi

# Compute size with generous headroom (minimum 32 MB)
APP_KB="$(du -sk "$STAGE_DIR" | awk '{print $1}')"
DMG_MB=$(( (APP_KB / 1024) + 24 ))
if [ "$DMG_MB" -lt 32 ]; then
  DMG_MB=32
fi

echo "Creating read-write DMG (${DMG_MB} MB)..."
hdiutil create \
  -volname "$VOL_NAME" \
  -srcfolder "$STAGE_DIR" \
  -fs HFS+ \
  -fsargs "-c c=64,a=16,e=16" \
  -format UDRW \
  -size "${DMG_MB}m" \
  "$RW_DMG" >/dev/null

# Attach to set custom volume icon bit (and Finder layout when a GUI session is available)
MOUNT_DIR="$WORK_DIR/mnt"
mkdir -p "$MOUNT_DIR"
hdiutil attach -readwrite -noverify -noautoopen -mountpoint "$MOUNT_DIR" "$RW_DMG" >/dev/null

if [ -f "$MOUNT_DIR/.VolumeIcon.icns" ] && command -v SetFile >/dev/null 2>&1; then
  SetFile -c icnC "$MOUNT_DIR/.VolumeIcon.icns" 2>/dev/null || true
  SetFile -a C "$MOUNT_DIR" 2>/dev/null || true
fi

# Optional Finder window polish when running in an interactive macOS desktop session
if [ -z "${CI:-}" ] && pgrep -qx Finder 2>/dev/null; then
  osascript <<EOF >/dev/null 2>&1 || true
tell application "Finder"
  tell disk "$VOL_NAME"
    open
    set current view of container window to icon view
    set toolbar visible of container window to false
    set statusbar visible of container window to false
    set the bounds of container window to {240, 180, 820, 520}
    set viewOptions to the icon view options of container window
    set arrangement of viewOptions to not arranged
    set icon size of viewOptions to 108
    set position of item "Pass.app" of container window to {155, 160}
    set position of item "Applications" of container window to {425, 160}
    close
    open
    update without registering applications
    delay 1
    close
  end tell
end tell
EOF
fi

sync
hdiutil detach "$MOUNT_DIR" -quiet || hdiutil detach "$MOUNT_DIR" -force -quiet
MOUNT_DIR=""

echo "Compressing final UDZO DMG -> $OUT_DMG..."
hdiutil convert "$RW_DMG" \
  -format UDZO \
  -imagekey zlib-level=9 \
  -o "$OUT_DMG" >/dev/null

hdiutil verify "$OUT_DMG" >/dev/null
echo "DMG ready and verified: $OUT_DMG ($(du -h "$OUT_DMG" | awk '{print $1}'))"
