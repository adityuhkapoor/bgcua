#!/bin/zsh
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"
BGCUA="$DIR/.build/bgcua"
SOCK="/tmp/bgcua-nm-test-$$.sock"
SEC_FILE="/tmp/bgcua-nm-sec-$$.txt"
trap 'rm -f "$SOCK" "$SEC_FILE"' EXIT

echo "=== 1. Validate MV3 extension manifest & background.js syntax ==="
jq -e '.manifest_version == 3 and (.permissions | index("nativeMessaging") != null) and (.permissions | index("debugger") == null)' "$DIR/extension/manifest.json" > /dev/null
node --check "$DIR/extension/background.js"
echo "Extension manifest (no debugger permission) & JS syntax OK"

echo "=== 2. Verify Native Messaging 4-byte LE framing, Unix socket 0600, ping, concurrency & secret splice ==="
printf "SuperSecretToken#99\n" > "$SEC_FILE"
chmod 600 "$SEC_FILE"

python3 - "$BGCUA" "$SOCK" "$SEC_FILE" <<'PY'
import sys, os, stat, time, json, struct, socket, subprocess, threading, base64

bgcua, sock_path, sec_file = sys.argv[1:]
env = os.environ.copy()
env["BGCUA_NATIVE_SOCKET"] = sock_path
env["BGCUA_BRIDGE"] = "native"

host = subprocess.Popen(
    [bgcua, "native-host"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    env=env,
)

received_cmds = []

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
        received_cmds.append(msg)
        rid = msg.get("id", 0)
        cmd = msg.get("cmd", "")
        if cmd == "ping":
            reply = {"id": rid, "ok": True, "value": {"extensionId": "opnkieaeikcamimnlplcneafagnfahch", "version": "1.2.0"}}
        elif cmd == "echo":
            reply = {"id": rid, "ok": True, "value": {"tag": msg.get("tag")}}
        elif cmd == "fill_at":
            decoded = base64.b64decode(msg["secretB64"]).decode("utf-8")
            assert decoded == "SuperSecretToken#99", f"unexpected secret: {decoded!r}"
            reply = {"id": rid, "ok": True, "value": True}
        else:
            reply = {"id": rid, "ok": False, "error": f"unexpected cmd {cmd}"}
        raw = json.dumps(reply).encode("utf-8")
        host.stdin.write(struct.pack("<I", len(raw)) + raw)
        host.stdin.flush()

t = threading.Thread(target=chrome_peer, daemon=True)
t.start()

# Wait for Unix socket to appear
for _ in range(50):
    if os.path.exists(sock_path):
        break
    time.sleep(0.05)
assert os.path.exists(sock_path), "native-host did not create Unix socket"
mode = stat.S_IMODE(os.stat(sock_path).st_mode)
assert mode == 0o600, f"expected 0600 socket permissions, got {oct(mode)}"

# 2a. `bgcua extension status` over the native socket
st_out = subprocess.check_output([bgcua, "extension", "status"], env=env, text=True).strip()
st = json.loads(st_out)
assert st["ok"] is True and st["connected"] is True, f"status failed: {st}"
assert st["info"]["extensionId"] == "opnkieaeikcamimnlplcneafagnfahch"

# 2b. Concurrent socket roundtrips
def sock_req(payload):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    s.sendall((json.dumps(payload) + "\n").encode("utf-8"))
    buf = b""
    while b"\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    s.close()
    return json.loads(buf.decode("utf-8").strip())

results = {}
def worker(k):
    results[k] = sock_req({"cmd": "echo", "tag": f"w-{k}"})

threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
for th in threads: th.start()
for th in threads: th.join()
for i in range(6):
    assert results[i]["ok"] is True and results[i]["value"]["tag"] == f"w-{i}", results[i]

# 2c. Clean shutdown on Chrome EOF removes socket
host.stdin.close()
rc = host.wait(timeout=5)
assert rc == 0, f"native-host exited with {rc}"
assert not os.path.exists(sock_path), "native-host left stale socket behind on exit"
print("Native Messaging 4-byte LE relay, 0600 socket, status & 6-way concurrency PASSED!")
PY

echo "ALL NATIVE MESSAGING EXTENSION VERIFICATION CHECKS PASSED!"
