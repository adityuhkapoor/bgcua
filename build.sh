#!/bin/zsh
set -euo pipefail
cd "$(dirname "$0")"

OUT="${PREFIX:-$HOME/.local/bin}/bgcua"
mkdir -p "$(dirname "$OUT")" .build/lib

BLOOD_BIN="${BLOOD:-blood}"
if ! command -v "$BLOOD_BIN" >/dev/null 2>&1; then
  if [[ -x "$HOME/.blood/bin/blood" ]]; then
    BLOOD_BIN="$HOME/.blood/bin/blood"
  else
    echo "error: blood compiler not found on PATH (or ~/.blood/bin/blood)" >&2
    exit 1
  fi
fi

clang -O2 -fobjc-arc -Wall -Wextra -Wno-unused-parameter -mmacosx-version-min=14.0 \
  -c c/macos_bridge.m -o .build/lib/macos_bridge.o
ar rcs .build/lib/libbgcua_macos.a .build/lib/macos_bridge.o

TMP_OUT="$OUT.tmp.$$"
"$BLOOD_BIN" build --release -o "$TMP_OUT"
chmod +x "$TMP_OUT"
mv -f "$TMP_OUT" "$OUT"

EXT_DST="${XDG_DATA_HOME:-$HOME/.local/share}/bgcua/extension"
if [[ -d extension ]]; then
  mkdir -p "$EXT_DST"
  cp extension/manifest.json extension/background.js "$EXT_DST/"
fi

echo "Built $OUT (extension assets synced to $EXT_DST)"
