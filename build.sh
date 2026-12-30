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

"$BLOOD_BIN" build --release -o "$OUT"
chmod +x "$OUT"
echo "Built $OUT"

# Warn (or update when supported) if Chrome's native messaging host shim points at a stale binary.
SHIM="${BGCUA_NATIVE_HOST_SHIM:-$HOME/.local/share/bgcua/bgcua-native-host}"
if [[ -f "$SHIM" ]]; then
  CURRENT_TARGET="$(grep -oE '"[^"]+"[[:space:]]+native-host' "$SHIM" | head -n1 | sed -E 's/"([^"]+)".*/\1/' || true)"
  if [[ -n "$CURRENT_TARGET" && "$CURRENT_TARGET" != "$OUT" ]]; then
    if "$OUT" --help 2>&1 | grep -q "native-host"; then
      TMP_SHIM="${SHIM}.tmp.$$"
      printf '#!/bin/sh\nexec "%s" native-host "$@"\n' "$OUT" > "$TMP_SHIM"
      chmod +x "$TMP_SHIM"
      mv "$TMP_SHIM" "$SHIM"
      echo "Updated native-host shim $SHIM -> $OUT"
    else
      echo "WARNING: stale native-host shim $SHIM points to $CURRENT_TARGET (not $OUT); this branch has no native-host subcommand." >&2
    fi
  fi
fi
