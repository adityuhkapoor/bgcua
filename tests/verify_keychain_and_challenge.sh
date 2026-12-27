#!/bin/zsh
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"
BGCUA="$DIR/.build/bgcua"
SOCK="/tmp/bgcua-kc-test-$$.sock"
KC_SVC_RAW="bgcua-test-raw-$$"
KC_SVC_JSON="bgcua-test-json-$$"
KC_ACCT="test-acct-$$"

cleanup() {
  rm -f "$SOCK"
  security delete-generic-password -s "$KC_SVC_RAW" -a "$KC_ACCT" >/dev/null 2>&1 || true
  security delete-generic-password -s "$KC_SVC_JSON" -a "$KC_ACCT" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "=== 1. Add temporary macOS Keychain test items (raw string + JSON object) ==="
security add-generic-password -U -s "$KC_SVC_RAW" -a "$KC_ACCT" -w "RawKeychainSecret!77" >/dev/null
security add-generic-password -U -s "$KC_SVC_JSON" -a "$KC_ACCT" -w '{"ssn":"555443333","pin":"8088"}' >/dev/null

echo "=== 2. Verify end-to-end Keychain injection, zero-leak verification, MCP redaction & fail-closed challenge halt ==="
python3 - "$BGCUA" "$SOCK" "$KC_SVC_RAW" "$KC_SVC_JSON" "$KC_ACCT" <<'PY'
import sys, os, time, json, struct, subprocess, threading, base64

bgcua, sock_path, svc_raw, svc_json, acct = sys.argv[1:]
env = os.environ.copy()
env["BGCUA_NATIVE_SOCKET"] = sock_path
env["BGCUA_BRIDGE"] = "native"

# Find any Chromium window ID (mock native-host handles all browser commands safely without touching Chrome)
wins = json.loads(subprocess.check_output([bgcua, "windows", '{"app":"Chrome"}'], env=env, text=True))
assert len(wins) > 0, "Expected at least one Chrome window for selector resolution"
wid = wins[0]["wid"]

host = subprocess.Popen(
    [bgcua, "native-host"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    env=env,
)

state = {
    "fill_verify_mode": "exact",
    "read_text": "Welcome to your account dashboard.",
    "decoded_secrets": [],
    "cmds": [],
}

def chrome_peer():
    while True:
        hdr = host.stdout.read(4)
        if not hdr or len(hdr) < 4:
            break
        (length,) = struct.unpack("<I", hdr)
        body = host.stdout.read(length)
        if not body or len(body) < length:
            break
        msg = json.loads(body.decode("utf-8"))
        rid = msg.get("id", 0)
        cmd = msg.get("cmd", "")
        state["cmds"].append(cmd)
        if cmd == "ping":
            reply = {"id": rid, "ok": True, "value": {"extensionId": "opnkieaeikcamimnlplcneafagnfahch", "version": "1.2.0"}}
        elif cmd == "find_window":
            reply = {"id": rid, "ok": True, "value": 9001}
        elif cmd == "fill_live":
            decoded = base64.b64decode(msg["secretB64"]).decode("utf-8")
            state["decoded_secrets"].append(decoded)
            mode = state["fill_verify_mode"]
            if mode == "exact":
                ver = {"verified": True, "mode": "exact", "expectedLen": len(decoded), "actualLen": len(decoded)}
            elif mode == "digits":
                ver = {"verified": True, "mode": "digits", "expectedLen": len(decoded), "actualLen": len(decoded) + 2}
            else:
                ver = {"verified": False, "mode": "mismatch", "expectedLen": len(decoded), "actualLen": 0}
            reply = {
                "id": rid,
                "ok": True,
                "value": {
                    "vx": 100.0,
                    "vy": 120.0,
                    "info": {"id": "live", "role": "AXTextField", "title": "SSN", "value": "[REDACTED]", "rect": {"x": 50, "y": 80, "w": 200, "h": 30}},
                    "verification": ver,
                },
            }
        elif cmd == "click_live":
            reply = {
                "id": rid,
                "ok": True,
                "value": {
                    "vx": 100.0,
                    "vy": 200.0,
                    "info": {"id": "live", "role": "AXButton", "title": "Next", "rect": {"x": 50, "y": 180, "w": 100, "h": 32}},
                },
            }
        elif cmd == "read_text":
            reply = {"id": rid, "ok": True, "value": {"text": state["read_text"], "truncated": False}}
        else:
            reply = {"id": rid, "ok": False, "error": f"unexpected cmd {cmd}"}
        raw = json.dumps(reply).encode("utf-8")
        host.stdin.write(struct.pack("<I", len(raw)) + raw)
        host.stdin.flush()

t = threading.Thread(target=chrome_peer, daemon=True)
t.start()

for _ in range(50):
    if os.path.exists(sock_path):
        break
    time.sleep(0.05)
assert os.path.exists(sock_path), "native-host did not create Unix socket"

def cli(cmd_name, payload):
    raw = subprocess.check_output([bgcua, cmd_name, json.dumps(payload)], env=env, text=True).strip()
    return raw, json.loads(raw)

# 2a. Fail-closed validation checks
_, r = cli("act", {"op": "fill", "wid": wid, "text": "SSN", "keychainService": svc_raw})
assert r["ok"] is False and "both" in r["message"].lower(), r

_, r = cli("act", {"op": "fill", "wid": wid, "text": "SSN", "value": "x", "keychainService": svc_raw, "keychainAccount": acct})
assert r["ok"] is False and "only one" in r["message"].lower(), r

_, r = cli("act", {"op": "fill", "wid": wid, "text": "SSN", "keychainService": svc_raw, "keychainAccount": acct, "deleteAfterRead": True})
assert r["ok"] is False and "deleteAfterRead" in r["message"], r

_, r = cli("act", {"op": "fill", "wid": wid, "text": "SSN", "keychainService": "bgcua-missing-99999", "keychainAccount": "nobody"})
assert r["ok"] is False and "not found" in r["message"].lower(), r

# 2b. Raw macOS Keychain secret injection + exact verification + zero leak
state["fill_verify_mode"] = "exact"
raw_out, r = cli("act", {"op": "fill", "wid": wid, "text": "SSN", "keychainService": svc_raw, "keychainAccount": acct})
assert r["ok"] is True, r
assert "RawKeychainSecret!77" not in raw_out, f"Secret leaked to stdout: {raw_out}"
assert state["decoded_secrets"][-1] == "RawKeychainSecret!77"
assert r["verification"]["verified"] is True and r["verification"]["mode"] == "exact", r

# 2c. JSON macOS Keychain secret injection (keychainJsonKey="ssn") + digits verification + zero leak
state["fill_verify_mode"] = "digits"
raw_out, r = cli("act", {"op": "fill", "wid": wid, "text": "SSN", "keychainService": svc_json, "keychainAccount": acct, "keychainJsonKey": "ssn"})
assert r["ok"] is True, r
assert "555443333" not in raw_out and "8088" not in raw_out, f"JSON Keychain secret leaked: {raw_out}"
assert state["decoded_secrets"][-1] == "555443333"
assert r["verification"]["verified"] is True and r["verification"]["mode"] == "digits", r

# 2d. Post-fill verification mismatch fails closed with code FILL_VERIFICATION_MISMATCH
state["fill_verify_mode"] = "mismatch"
raw_out, r = cli("act", {"op": "fill", "wid": wid, "text": "SSN", "keychainService": svc_json, "keychainAccount": acct, "keychainJsonKey": "ssn"})
assert r["ok"] is False, r
assert r.get("code") == "FILL_VERIFICATION_MISMATCH", r
assert r["verification"]["verified"] is False and r["verification"]["mode"] == "mismatch", r
assert "555443333" not in raw_out, f"Secret leaked on mismatch: {raw_out}"

# 2e. Persistent MCP session: Keychain fill registers SSN variants in vault and redacts subsequent bgcua_text
mcp = subprocess.Popen([bgcua, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, text=True)
def rpc(req):
    mcp.stdin.write(json.dumps(req) + "\n")
    mcp.stdin.flush()
    line = mcp.stdout.readline()
    return line, json.loads(line)

state["fill_verify_mode"] = "digits"
_, init_r = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})
assert "result" in init_r
line_fill, fill_r = rpc({
    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
    "params": {"name": "bgcua_act", "arguments": {"op": "fill", "wid": wid, "text": "SSN", "keychainService": svc_json, "keychainAccount": acct, "keychainJsonKey": "ssn"}}
})
assert "555443333" not in line_fill
fill_body = json.loads(fill_r["result"]["content"][0]["text"])
assert fill_body["ok"] is True and fill_body["verification"]["verified"] is True

state["read_text"] = "Submitted SSN 555-44-3333 (raw 555443333) successfully."
line_txt, txt_r = rpc({
    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
    "params": {"name": "bgcua_text", "arguments": {"wid": wid}}
})
assert "555443333" not in line_txt and "555-44-3333" not in line_txt, f"Keychain secret leaked in MCP text: {line_txt}"
txt_body = json.loads(txt_r["result"]["content"][0]["text"])
assert "[REDACTED]" in txt_body["text"], txt_body
mcp.stdin.close()
mcp.wait(timeout=5)

# 2f. Fail-closed challenge detection on bgcua text & bgcua batch
state["read_text"] = "Security check: Please verify you are human to continue."
_, r_passive = cli("text", {"wid": wid})
assert r_passive["ok"] is True, r_passive
assert r_passive["challenge"]["detected"] is True and r_passive["challenge"]["kind"] == "captcha", r_passive
assert "code" not in r_passive, r_passive

_, r_strict = cli("text", {"wid": wid, "stopOnChallenge": True})
assert r_strict["ok"] is False, r_strict
assert r_strict.get("code") == "HUMAN_VERIFICATION_REQUIRED", r_strict
assert r_strict["challenge"]["kind"] == "captcha", r_strict

# Batch halts after step 1 when challenge detected on text
_, b1 = cli("batch", {"wid": wid, "stopOnChallenge": True, "steps": [{"op": "text"}, {"op": "sleep", "ms": 10}]})
assert len(b1) == 1, f"Batch did not halt on challenge: {b1}"
assert b1[0]["ok"] is False and b1[0]["code"] == "HUMAN_VERIFICATION_REQUIRED", b1

# Batch auto-probes after press and halts on 2FA verification prompt
state["read_text"] = "Two-factor authentication: Enter the 6-digit code we sent to your phone."
_, b2 = cli("batch", {"wid": wid, "stopOnChallenge": True, "steps": [{"op": "press", "text": "Next"}, {"op": "sleep", "ms": 10}]})
assert len(b2) == 1, f"Batch did not auto-halt after press challenge: {b2}"
assert b2[0]["ok"] is False and b2[0]["code"] == "HUMAN_VERIFICATION_REQUIRED", b2
assert b2[0]["challenge"]["kind"] == "verification", b2

host.stdin.close()
host.wait(timeout=5)
print("ALL KEYCHAIN, ZERO-LEAK VERIFICATION & CHALLENGE DETECTION ASSERTIONS PASSED!")
PY
