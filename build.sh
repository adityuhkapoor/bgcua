#!/bin/zsh
set -euo pipefail
cd "$(dirname "$0")"
OUT="${PREFIX:-$HOME/.local/bin}/bgcua"
mkdir -p "$(dirname "$OUT")"

swiftc -O -parse-as-library \
  -framework AppKit -framework CoreGraphics -framework ApplicationServices \
  -framework ScreenCaptureKit -framework ImageIO -framework UniformTypeIdentifiers \
  Windows.swift AXEngine.swift BackgroundInput.swift Capture.swift Browser.swift Front.swift Bridge.swift BatchEngine.swift MCPServer.swift \
  -o "$OUT"
chmod +x "$OUT"
echo "Built $OUT"
