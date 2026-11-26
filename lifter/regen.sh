#!/bin/sh
# Regenerate generated/ from BlackOps.exe and binkw32.dll.
# Usage: lifter/regen.sh [extra lifter args, e.g. --trace]
set -eu
R=$(cd "$(dirname "$0")/.." && pwd)
GD=${GAME_DIR:-$(for d in \
  "$HOME/Games/Call of Duty - Black Ops" \
  "$HOME/.var/app/com.valvesoftware.Steam/.local/share/Steam/steamapps/common/Call of Duty Black Ops" \
  "$HOME/.local/share/Steam/steamapps/common/Call of Duty Black Ops"; do
  [ -d "$d" ] && echo "$d" && break
done)}
OUT=${OUT_DIR:-"$R/generated"}
TARGET=${CARGO_TARGET_DIR:-"$R/lifter/target"}
cd "$R/lifter"
CARGO_TARGET_DIR="$TARGET" cargo build --release -q
rm -rf "$OUT"
"$TARGET/release/lifter" lift \
  --config config/bo1.toml \
  --game "$GD/" \
  --out "$OUT" \
  --sigs "$R/runtime/hle/sigs_generated.inc" \
  "$@"
