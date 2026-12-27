#!/bin/zsh
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"
BGCUA="$DIR/.build/bgcua"
PROBE="$DIR/.build/focus_probe"
OUT_LOG="/tmp/bgcua-secret-verify-$$.json"
MCP_LOG="/tmp/bgcua-secret-mcp-$$.log"
PROBE_LOG="/tmp/bgcua-secret-probe-$$.log"
SHOT_PATH="/tmp/bgcua-secret-shot-$$.png"
SSN_FILE="/tmp/bgcua-secret-ssn-$$.txt"
PASS_FILE="/tmp/bgcua-secret-pass-$$.txt"

SSN_RAW="918273645"
SSN_DASH="918-27-3645"
PASS_RAW="Tr1al!By#Fire\$2026"

printf "%s\n" "$SSN_RAW" > "$SSN_FILE"
printf "%s\n" "$PASS_RAW" > "$PASS_FILE"
chmod 600 "$SSN_FILE" "$PASS_FILE"

node -e '
const http = require("http");
const html = `<!doctype html><html><body style="margin:24px;font-family:sans-serif;background:#ffffff;color:#000000">
  <h1>Secret Redaction Trial By Fire</h1>
  <label for="ssn">Social Security Number</label>
  <input id="ssn" type="text" aria-label="Social Security Number" style="display:block;width:280px;height:36px;font-size:18px;background:#ffffff;color:#000000;border:1px solid #333;margin:8px 0" />
  <div id="echo" style="margin:8px 0;font-size:16px">ECHO:NONE</div>
  <label for="pw">Account Password</label>
  <input id="pw" type="password" aria-label="Account Password" style="display:block;width:280px;height:36px;font-size:18px;background:#ffffff;color:#000000;border:1px solid #333;margin:8px 0" />
  <label for="name">Full Name</label>
  <input id="name" type="text" aria-label="Full Name" style="display:block;width:280px;height:36px;font-size:18px;background:#ffffff;color:#000000;border:1px solid #333;margin:8px 0" />
  <button id="check" style="padding:8px 16px;margin-top:8px">Verify Values</button>
  <div id="verdict">PENDING</div>
  <script>
    const ssnEl = document.getElementById("ssn");
    const pwEl = document.getElementById("pw");
    const nameEl = document.getElementById("name");
    let ssnTrusted = false, pwTrusted = false;
    ssnEl.addEventListener("input", (e) => {
      ssnTrusted = !!e.isTrusted;
      const d = e.target.value.replace(/\\D/g, "");
      if (d.length === 9) {
        const fmt = d.slice(0,3) + "-" + d.slice(3,5) + "-" + d.slice(5);
        e.target.value = fmt;
        document.getElementById("echo").textContent = "ECHO:" + fmt;
      }
    });
    pwEl.addEventListener("input", (e) => { pwTrusted = !!e.isTrusted; });
    document.getElementById("check").addEventListener("click", () => {
      const okSsn = ssnEl.value === "918-27-3645" && ssnTrusted;
      const okPw = pwEl.value === "Tr1al!By#Fire$2026" && pwTrusted;
      const okName = nameEl.value === "Ada Lovelace";
      document.getElementById("verdict").textContent =
        "VERDICT:SSN=" + okSsn + "|PW=" + okPw + "|NAME=" + okName + "|TAG=" + ssnEl.getAttribute("data-bgcua-redacted");
    });
  </script>
</body></html>`;
const s = http.createServer((req, res) => { res.writeHead(200, {"Content-Type": "text/html; charset=utf-8"}); res.end(html); });
s.listen(0, "127.0.0.1", () => { console.log(s.address().port); });
setTimeout(() => process.exit(0), 60000);
' > /tmp/bgcua-sec-port-$$.txt &
NODE_PID=$!
trap 'kill $NODE_PID 2>/dev/null || true; rm -f /tmp/bgcua-sec-port-$$.txt "$OUT_LOG" "$MCP_LOG" "$PROBE_LOG" "$SHOT_PATH" "$SSN_FILE" "$PASS_FILE"' EXIT

for i in {1..30}; do
  [[ -s /tmp/bgcua-sec-port-$$.txt ]] && break
  sleep 0.1
done
PORT="$(cat /tmp/bgcua-sec-port-$$.txt)"
URL="http://127.0.0.1:${PORT}/"
echo "Secret test fixture at $URL"

if [[ -x "$PROBE" ]]; then
  "$PROBE" 20 > "$PROBE_LOG" 2>&1 &
  PROBE_PID=$!
  sleep 0.2
fi

"$BGCUA" batch "{
  \"stopOnError\": false,
  \"steps\": [
    {\"op\": \"open\", \"url\": \"$URL\", \"width\": 900, \"height\": 700, \"timeoutMs\": 12000},
    {\"op\": \"wait_for\", \"text\": \"Social Security Number\", \"timeoutMs\": 5000},
    {\"op\": \"fill\", \"role\": \"AXTextField\", \"text\": \"Social Security Number\", \"valueFile\": \"$SSN_FILE\"},
    {\"op\": \"fill\", \"role\": \"AXSecureTextField\", \"text\": \"Account Password\", \"valueFile\": \"$PASS_FILE\", \"deleteAfterRead\": true},
    {\"op\": \"fill\", \"role\": \"AXTextField\", \"text\": \"Full Name\", \"value\": \"Ada Lovelace\"},
    {\"op\": \"press\", \"role\": \"AXButton\", \"text\": \"Verify Values\"},
    {\"op\": \"wait_for\", \"text\": \"VERDICT:\", \"timeoutMs\": 5000},
    {\"op\": \"tree\", \"interactiveOnly\": true},
    {\"op\": \"text\", \"maxChars\": 8000},
    {\"op\": \"capture\", \"outPath\": \"$SHOT_PATH\"},
    {\"op\": \"close\"}
  ]
}" > "$OUT_LOG"

if [[ -n "${PROBE_PID:-}" ]]; then
  kill $PROBE_PID 2>/dev/null || true
  wait $PROBE_PID 2>/dev/null || true
fi

echo "=== STEP SUMMARY ==="
jq -r 'to_entries[] | "[\(.key)] \(.value.op): ok=\(.value.ok) method=\(.value.method // "-") msg=\(.value.message // "-")"' "$OUT_LOG"
echo "=== REDACTED TEXT ==="
TEXT="$(jq -r '.[8].text // ""' "$OUT_LOG")"
echo "$TEXT"

echo "=== AIRTIGHT LEAK AUDIT ==="
# 1. Exact & formatted secrets MUST NOT appear ANYWHERE in the full JSON output!
if grep -qF "$SSN_RAW" "$OUT_LOG"; then echo "FAIL: raw SSN leaked in output!"; exit 1; fi
if grep -qF "$SSN_DASH" "$OUT_LOG"; then echo "FAIL: formatted SSN leaked in output!"; exit 1; fi
if grep -qF "$PASS_RAW" "$OUT_LOG"; then echo "FAIL: password leaked in output!"; exit 1; fi

# 2. DOM MUST have received the true trusted values + redaction tag!
echo "$TEXT" | grep -q "VERDICT:SSN=true|PW=true|NAME=true|TAG=1" || { echo "FAIL: DOM did not receive exact trusted secret values!"; exit 1; }

# 3. Echoed SSN in page text MUST be replaced with [REDACTED]!
echo "$TEXT" | grep -q "ECHO:\[REDACTED\]" || { echo "FAIL: echoed formatted SSN was not redacted in page text!"; exit 1; }

# 4. deleteAfterRead MUST have removed PASS_FILE!
if [[ -e "$PASS_FILE" ]]; then echo "FAIL: deleteAfterRead did not delete password file!"; exit 1; fi

# 5. All batch steps must be ok=true and valid JSON!
jq -e 'all(.[]; .ok == true)' "$OUT_LOG" > /dev/null || { echo "FAIL: one or more batch steps failed"; exit 1; }

# 6. Screenshot MUST exist and have solid black pixels over the SSN input box!
[[ -s "$SHOT_PATH" ]] || { echo "FAIL: screenshot missing"; exit 1; }
SSN_BOX="$(jq -r '.[2].node.rect // empty | "\(.x) \(.y) \(.w) \(.h)"' "$OUT_LOG")"
WIN_BOX="$(jq -r '.[0].window | "\(.x) \(.y) \(.w) \(.h)"' "$OUT_LOG")"
echo "SSN rect: $SSN_BOX | Win rect: $WIN_BOX"
swift -e '
import ImageIO
import CoreGraphics
import Foundation
let args = CommandLine.arguments
let path = args[1]
let sx = Double(args[2])!, sy = Double(args[3])!, sw = Double(args[4])!, sh = Double(args[5])!
let wx = Double(args[6])!, wy = Double(args[7])!, ww = Double(args[8])!, wh = Double(args[9])!
let src = CGImageSourceCreateWithURL(URL(fileURLWithPath: path) as CFURL, nil)!
let img = CGImageSourceCreateImageAtIndex(src, 0, nil)!
let iw = Double(img.width), ih = Double(img.height)
let rx = (sx - wx + sw / 2.0) * (iw / ww)
let ry = (sy - wy + sh / 2.0) * (ih / wh)
var rgba: [UInt8] = [0, 0, 0, 0]
let cs = CGColorSpaceCreateDeviceRGB()
let ctx = CGContext(data: &rgba, width: 1, height: 1, bitsPerComponent: 8, bytesPerRow: 4, space: cs, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
ctx.draw(img, in: CGRect(x: -rx, y: -(ih - 1.0 - ry), width: iw, height: ih))
let luma = (Int(rgba[0]) + Int(rgba[1]) + Int(rgba[2])) / 3
print("SSN input center pixel luma=\(luma) at (\(Int(rx)),\(Int(ry))) in \(Int(iw))x\(Int(ih))")
if luma > 5 {
    fputs("FAIL: SSN input box was NOT black-masked in screenshot (luma=\(luma))!\n", stderr)
    exit(1)
}
' "$SHOT_PATH" ${=SSN_BOX} ${=WIN_BOX}

# 7. Zero keyboard focus steals!
WID="$(jq -r '.[0].window.wid // 0' "$OUT_LOG")"
if [[ -f "$PROBE_LOG" ]] && grep -q "keyboard: .* wid ${WID} " "$PROBE_LOG"; then
  echo "FAIL: background window wid $WID stole keyboard focus!"
  exit 1
fi

# 8. Also verify persistent `bgcua mcp` JSON-RPC session never leaks across separate tool calls!
python3 - "$BGCUA" "$URL" "$SSN_FILE" "$SSN_RAW" "$SSN_DASH" <<'PY'
import sys, subprocess, json
bgcua, url, ssn_file, ssn_raw, ssn_dash = sys.argv[1:]
p = subprocess.Popen([bgcua, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
transcript = []
def rpc(i, m, params):
    p.stdin.write(json.dumps({"jsonrpc":"2.0","id":i,"method":m,"params":params}) + "\n")
    p.stdin.flush()
    line = p.stdout.readline()
    transcript.append(line)
    return json.loads(line)
rpc(1, "initialize", {"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"verify","version":"1"}})
open_res = json.loads(rpc(2, "tools/call", {"name":"bgcua_open","arguments":{"url":url,"width":900,"height":700}})["result"]["content"][0]["text"])
wid = open_res["window"]["wid"]
try:
    rpc(3, "tools/call", {"name":"bgcua_wait","arguments":{"op":"wait_for","wid":wid,"text":"Social Security Number","timeoutMs":5000}})
    fill_res = json.loads(rpc(4, "tools/call", {"name":"bgcua_act","arguments":{"op":"fill","wid":wid,"role":"AXTextField","text":"Social Security Number","valueFile":ssn_file}})["result"]["content"][0]["text"])
    assert fill_res["ok"], f"MCP secret fill failed: {fill_res}"
    tree_res = json.loads(rpc(5, "tools/call", {"name":"bgcua_tree","arguments":{"wid":wid,"interactiveOnly":True}})["result"]["content"][0]["text"])
    text_res = json.loads(rpc(6, "tools/call", {"name":"bgcua_text","arguments":{"wid":wid}})["result"]["content"][0]["text"])
    assert "ECHO:[REDACTED]" in text_res["text"], f"MCP text did not redact echoed SSN: {text_res['text']}"
    # Verify SSN node in tree has [REDACTED]
    ssn_nodes = [n for n in tree_res["nodes"] if "social security" in (n.get("title") or "").lower()]
    assert ssn_nodes and ssn_nodes[0].get("value") == "[REDACTED]", f"MCP tree did not redact SSN node: {ssn_nodes}"
finally:
    rpc(7, "tools/call", {"name":"bgcua_close","arguments":{"wid":wid}})
    p.stdin.close()
    p.wait(timeout=5)
full = "\n".join(transcript)
assert ssn_raw not in full, "FAIL: raw SSN leaked in MCP JSON-RPC transcript!"
assert ssn_dash not in full, "FAIL: dashed SSN leaked in MCP JSON-RPC transcript!"
print("MCP JSON-RPC multi-call leak audit PASSED (0 leaks across 7 RPC frames)!")
PY

echo "ALL SECRET REDACTION TRIAL-BY-FIRE ASSERTIONS PASSED!"
