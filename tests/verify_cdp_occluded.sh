#!/bin/zsh
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"
BGCUA="${BGCUA:-$HOME/.local/bin/bgcua}"
PROBE="$DIR/.build/focus_probe"
OUT_LOG="/tmp/bgcua-verify-$$.json"
PROBE_LOG="/tmp/bgcua-probe-$$.log"
CAP_PNG="/tmp/bgcua-verify-cap-$$.png"

if [[ ! -x "$PROBE" ]]; then
  mkdir -p "$DIR/.build"
  swiftc -O -parse-as-library "$DIR/tests/focus_probe.swift" -o "$PROBE"
fi

node -e '
const http = require("http");
const page1 = `<!doctype html><html><body style="margin:24px;font-family:sans-serif">
  <h1>BGCUA Zero-Extension Native Test</h1>
  <div role="menu">
    <div id="del" role="menuitem" tabindex="0" style="padding:12px 20px;border:1px solid #333;display:inline-block;cursor:pointer">Delete</div>
  </div>
  <div id="status">IDLE</div>
  <textarea id="desc" aria-label="Description" style="display:block;width:300px;height:80px;margin-top:12px">OLD VALUE</textarea>
  <div id="filled">UNFILLED</div>
  <input id="search" aria-label="Search" value="stale" style="display:block;width:260px;padding:6px;margin-top:12px" />
  <div id="keystatus">NOKEY</div>
  <div id="scrollstatus">SCROLLED:0</div>
  <button aria-label="Inbox Alert Row" style="width:40px;height:24px"></button>
  <a id="blanklink" href="/blank" target="_blank" style="display:inline-block;margin-left:12px;padding:6px 10px;border:1px solid #555">Open Blank Tab</a>
  <div style="height:1800px">Spacer</div>
  <button id="bottom">Bottom Sentinel</button>
  <script>
    document.getElementById("del").addEventListener("click", (e) => {
      document.getElementById("status").textContent = e.isTrusted ? "MENU_CLICKED_TRUSTED" : "MENU_CLICKED_UNTRUSTED";
    });
    let inputEvents = 0;
    document.getElementById("desc").addEventListener("input", (e) => {
      inputEvents++;
      document.getElementById("filled").textContent = "FILLED|" + e.target.value.replace(/\\n/g, "<NL>") + "|TRUSTED=" + e.isTrusted + "|N=" + inputEvents;
    });
    document.getElementById("search").addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        document.getElementById("keystatus").textContent = "ENTER_SUBMITTED:" + e.target.value + ":TRUSTED=" + e.isTrusted;
      }
    });
    window.addEventListener("scroll", () => {
      document.getElementById("scrollstatus").textContent = "SCROLLED:" + Math.round(window.scrollY);
    });
  </script>
</body></html>`;
const page2 = `<!doctype html><html><body><h1>PAGE2_LOADED_OK</h1></body></html>`;
const blankPage = `<!doctype html><html><body><h1>BLANK_TAB_LOADED_OK</h1></body></html>`;
const s = http.createServer((req, res) => {
  res.writeHead(200, {"Content-Type": "text/html; charset=utf-8"});
  if (req.url === "/page2") res.end(page2);
  else if (req.url === "/blank") res.end(blankPage);
  else res.end(page1);
});
s.listen(0, "127.0.0.1", () => { console.log(s.address().port); });
setTimeout(() => process.exit(0), 45000);
' > /tmp/bgcua-port-$$.txt &
NODE_PID=$!
trap 'kill $NODE_PID 2>/dev/null || true; rm -f /tmp/bgcua-port-$$.txt "$OUT_LOG" "$PROBE_LOG" "$CAP_PNG"' EXIT

for i in {1..30}; do
  [[ -s /tmp/bgcua-port-$$.txt ]] && break
  sleep 0.1
done
PORT="$(cat /tmp/bgcua-port-$$.txt)"
URL1="http://127.0.0.1:${PORT}/"
URL2="http://127.0.0.1:${PORT}/page2"
PROFILE="${BGCUA_TEST_PROFILE:-Default}"
echo "Test fixture running at $URL1 (profile=$PROFILE)"

"$PROBE" 18 > "$PROBE_LOG" 2>&1 &
PROBE_PID=$!
sleep 0.2

"$BGCUA" batch "{
  \"stopOnError\": false,
  \"steps\": [
    {\"op\": \"open\", \"url\": \"$URL1\", \"profile\": \"$PROFILE\", \"width\": 900, \"height\": 700, \"timeoutMs\": 12000},
    {\"op\": \"wait_for\", \"role\": \"AXMenuItem\", \"text\": \"Delete\", \"timeoutMs\": 6000},
    {\"op\": \"press\", \"role\": \"AXMenuItem\", \"text\": \"Delete\"},
    {\"op\": \"wait_for\", \"text\": \"NOPE|MENU_CLICKED_TRUSTED|OTHER\", \"timeoutMs\": 5000},
    {\"op\": \"fill\", \"role\": \"AXTextArea\", \"text\": \"Description\", \"value\": \"[UPD 14] Line1\\nLine2 🕸️\"},
    {\"op\": \"fill\", \"role\": \"AXTextField\", \"text\": \"Search\", \"value\": \"tipalti\"},
    {\"op\": \"key\", \"key\": \"Return\"},
    {\"op\": \"scroll\", \"deltaY\": -400},
    {\"op\": \"sleep\", \"ms\": 300},
    {\"op\": \"text\", \"maxChars\": 8000},
    {\"op\": \"capture\", \"outPath\": \"$CAP_PNG\", \"maxWidth\": 900},
    {\"op\": \"press\", \"role\": \"AXLink\", \"text\": \"Open Blank Tab\", \"delivery\": \"ax\"},
    {\"op\": \"sleep\", \"ms\": 350},
    {\"op\": \"navigate\", \"url\": \"$URL2\", \"timeoutMs\": 10000},
    {\"op\": \"wait_for\", \"text\": \"PAGE2_LOADED_OK\", \"timeoutMs\": 6000},
    {\"op\": \"close\"}
  ]
}" > "$OUT_LOG"

kill $PROBE_PID 2>/dev/null || true
wait $PROBE_PID 2>/dev/null || true

echo "=== STEP SUMMARY ==="
jq -r 'to_entries[] | "[\(.key)] \(.value.op): ok=\(.value.ok) method=\(.value.method // "-") msg=\(.value.message // "-")"' "$OUT_LOG"
echo "=== PAGE TEXT ==="
TEXT="$(jq -r '[.[] | select(.op == "text")][0].text // ""' "$OUT_LOG")"
echo "$TEXT"
echo "=== FOCUS PROBE ==="
cat "$PROBE_LOG"

WID="$(jq -r '.[0].window.wid // 0' "$OUT_LOG")"
TARGET_PID="$(jq -r '.[0].window.pid // 0' "$OUT_LOG")"
echo "=== ASSERTIONS (wid=$WID, pid=$TARGET_PID) ==="
echo "$TEXT" | grep -q "MENU_CLICKED_TRUSTED" || { echo "FAIL: AXMenuItem click did not fire trusted click"; exit 1; }
echo "$TEXT" | grep -q "FILLED|\[UPD 14\] Line1<NL>Line2 🕸️|TRUSTED=true" || { echo "FAIL: textarea fill did not fire trusted multiline+emoji input"; exit 1; }
KEY_METHOD="$(jq -r '[.[] | select(.op == "key")][0].method // ""' "$OUT_LOG")"
if [[ "$KEY_METHOD" == tab:* ]]; then
  echo "$TEXT" | grep -q "ENTER_SUBMITTED:tipalti:" || { echo "FAIL: search fill + Enter key ($KEY_METHOD) did not submit"; exit 1; }
else
  echo "$TEXT" | grep -q "ENTER_SUBMITTED:tipalti:TRUSTED=true" || { echo "FAIL: search fill + Enter key ($KEY_METHOD) did not submit trusted"; exit 1; }
fi
echo "$TEXT" | grep -qE "SCROLLED:[1-9][0-9]*" || { echo "FAIL: scroll did not scroll viewport"; exit 1; }
echo "$TEXT" | grep -q "Inbox Alert Row" || { echo "FAIL: leaf button title missing from bgcua text"; exit 1; }
[[ -s "$CAP_PNG" ]] || { echo "FAIL: capture PNG was not created"; exit 1; }
jq -e 'any(.[]; .op == "press" and (.method // "" | startswith("ax:")) and .ok == true)' "$OUT_LOG" > /dev/null || { echo "FAIL: target=_blank AXPress step did not succeed via ax:"; exit 1; }
jq -e 'all(.[]; .foregroundLeak != true and .errorCode != "FOREGROUND_LEAK_DETECTED")' "$OUT_LOG" > /dev/null || { echo "FAIL: FOREGROUND_LEAK_DETECTED in batch output"; exit 1; }
if grep -q "keyboard: .* wid ${WID} " "$PROBE_LOG"; then
  echo "FAIL: background window wid $WID stole keyboard focus!"
  exit 1
fi
if grep -q "front to back: ${WID}," "$PROBE_LOG"; then
  echo "FAIL: background window wid $WID jumped to the frontmost visual z-order!"
  exit 1
fi
INIT_FRONT="$(head -n 1 "$PROBE_LOG" | sed -n 's/.*keyboard: \(pid [0-9]* wid [0-9]*\).*/\1/p')"
FINAL_FRONT="$(tail -n 1 "$PROBE_LOG" | sed -n 's/.*keyboard: \(pid [0-9]* wid [0-9]*\).*/\1/p')"
INIT_PID="$(echo "$INIT_FRONT" | sed -n 's/pid \([0-9]*\) .*/\1/p')"
if [[ -n "$INIT_PID" && "$TARGET_PID" -gt 0 && "$INIT_PID" != "$TARGET_PID" ]]; then
  if grep -q "keyboard: pid ${TARGET_PID} " "$PROBE_LOG"; then
    echo "FAIL: background browser pid $TARGET_PID stole keyboard focus!"
    exit 1
  fi
fi
if [[ -n "$INIT_FRONT" && -n "$FINAL_FRONT" && "$INIT_FRONT" != "$FINAL_FRONT" ]]; then
  echo "FAIL: foreground focus shifted from '$INIT_FRONT' to '$FINAL_FRONT' by end of batch!"
  exit 1
fi
jq -e 'all(.[]; .ok == true)' "$OUT_LOG" > /dev/null || { echo "FAIL: one or more batch steps returned ok=false"; exit 1; }
echo "ALL ASSERTIONS PASSED!"
