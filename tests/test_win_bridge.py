#!/usr/bin/env python3
"""Static, structural, and CLI tests for bgcua's zero-console Windows Session-1 bridge."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PS1_PATH = ROOT / "windows" / "bgcua_win_bg.ps1"
VBS_PATH = ROOT / "windows" / "bgcua_win_launch.vbs"
BIN_PATH = Path(os.environ.get("BGCUA_BIN", str(ROOT / ".build" / "bin" / "bgcua")))


def strip_ps_comments(src: str) -> str:
    # Remove <# ... #> block comments and full/trailing # comments outside single-quoted strings
    src = re.sub(r"<#.*?#>", "", src, flags=re.S)
    lines = []
    for line in src.splitlines():
        if line.lstrip().startswith("#"):
            continue
        lines.append(line)
    return "\n".join(lines)


def check_balanced_delims(src: str) -> None:
    # Strip PowerShell here-strings @' ... '@ before checking braces/parens
    cleaned = re.sub(r"@'.*?'@", "''", src, flags=re.S)
    cleaned = strip_ps_comments(cleaned)
    stack = []
    pairs = {"}": "{", ")": "("}
    in_sq = False
    in_dq = False
    i = 0
    while i < len(cleaned):
        ch = cleaned[i]
        if in_sq:
            if ch == "'":
                if i + 1 < len(cleaned) and cleaned[i + 1] == "'":
                    i += 2
                    continue
                in_sq = False
        elif in_dq:
            if ch == "`" and i + 1 < len(cleaned):
                i += 2
                continue
            if ch == '"':
                in_dq = False
        else:
            if ch == "'":
                in_sq = True
            elif ch == '"':
                in_dq = True
            elif ch in "{(":
                stack.append(ch)
            elif ch in "})":
                assert stack and stack[-1] == pairs[ch], f"Unbalanced delimiter {ch} near char {i}"
                stack.pop()
        i += 1
    assert not in_sq, "Unterminated single-quoted string in ps1"
    assert not in_dq, "Unterminated double-quoted string in ps1"
    assert not stack, f"Unclosed delimiters in ps1: {stack}"


def test_ps1_zero_activation_and_invariants() -> None:
    raw = PS1_PATH.read_text(encoding="utf-8")
    code = strip_ps_comments(raw)

    # Strict ban on window-activating or input-moving Win32/UI APIs
    forbidden = [
        "SetForegroundWindow",
        "ShowWindow",
        "SetFocus",
        "SetCursorPos",
        "mouse_event",
        "SendInput",
        "AppActivate",
        "BringWindowToTop",
        "SwitchToThisWindow",
    ]
    for api in forbidden:
        assert api not in code, f"Forbidden activating API found in {PS1_PATH}: {api}"

    # Required CDP + read-only UIA + FG guard + self-cleaning primitives
    required = [
        "GetForegroundWindow",
        "GetWindowThreadProcessId",
        "FOREGROUND_LEAK_DETECTED",
        "ClientWebSocket",
        "/json/list",
        "Runtime.evaluate",
        "userGesture",
        "DevToolsActivePort",
        "UIAutomationClient",
        "AutomationElement]::FromHandle",
        "Unregister-ScheduledTask",
        "Remove-Item",
        "finally {",
        "Test-LoopbackWsUrl",
    ]
    for token in required:
        assert token in raw, f"Missing required token in {PS1_PATH}: {token}"

    check_balanced_delims(raw)


def test_vbs_hidden_launcher_invariants() -> None:
    raw = VBS_PATH.read_text(encoding="utf-8")
    assert 'CreateObject("WScript.Shell")' in raw
    assert "sh.Run(cmdLine, 0, True)" in raw
    assert "DeleteFile WScript.ScriptFullName, True" in raw
    assert "WScript.Quit rc" in raw
    assert "SetForegroundWindow" not in raw
    assert "AppActivate" not in raw


def test_js_snippets_parse_with_node() -> None:
    raw = PS1_PATH.read_text(encoding="utf-8")
    text_m = re.search(r"\$shadowTextJs = @'\n(.*?)\n'@", raw, flags=re.S)
    tree_m = re.search(r"\$shadowTreeJsTemplate = @'\n(.*?)\n'@", raw, flags=re.S)
    assert text_m and tree_m, "Could not extract Shadow-DOM JS snippets from ps1"

    node_bin = subprocess.run(["which", "node"], capture_output=True, text=True).stdout.strip()
    if not node_bin:
        return

    text_js = text_m.group(1)
    tree_js = (
        tree_m.group(1)
        .replace("__MAX_NODES__", "200")
        .replace("__MAX_DEPTH__", "15")
        .replace("__INTERACTIVE_ONLY__", "true")
    )
    for label, expr in [("shadowTextJs", text_js), ("shadowTreeJs", tree_js)]:
        proc = subprocess.run(
            [node_bin, "--check"],
            input=f"const _x = {expr};\n",
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, f"{label} syntax error: {proc.stderr}"


def test_cli_win_subcommands() -> None:
    if not BIN_PATH.is_file():
        print(f"Skipping CLI tests (binary not found at {BIN_PATH})")
        return

    # 1. win_plan
    p1 = subprocess.run(
        [
            str(BIN_PATH),
            "win_plan",
            json.dumps(
                {
                    "op": "text",
                    "taskName": "dad-probe",
                    "sessionUser": "dad",
                    "browser": "edge",
                    "urlContains": "example.com",
                    "timeoutMs": 10000,
                }
            ),
        ],
        capture_output=True,
        text=True,
    )
    assert p1.returncode == 0, p1.stderr
    plan = json.loads(p1.stdout)
    assert plan["ok"] is True
    assert plan["creationFlags"] == 0x08000000
    assert plan["vbsWindowStyle"] == 0
    assert "wscript.exe //B //NoLogo" in plan["schtasksCreateCmd"]
    assert "/RU \"dad\" /IT" in plan["schtasksCreateCmd"]
    assert ", 0, True)" in plan["vbsSource"]
    assert "Stop-ScheduledTask" in plan["cleanupCmd"]
    assert "Unregister-ScheduledTask" in plan["cleanupCmd"]
    assert "Remove-Item" in plan["cleanupCmd"]
    assert "finally {" in plan["sshOrchestrationPs"]

    # 2. win_cdp_filter
    cdp_payload = {
        "port": 9222,
        "urlContains": "orders",
        "targets": [
            {
                "id": "sw",
                "type": "service_worker",
                "title": "sw",
                "url": "https://shop.example.com/sw.js",
                "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/page/sw",
            },
            {
                "id": "remote",
                "type": "page",
                "title": "Orders Remote",
                "url": "https://shop.example.com/orders",
                "webSocketDebuggerUrl": "ws://192.168.1.99:9222/devtools/page/remote",
            },
            {
                "id": "good",
                "type": "page",
                "title": "My Orders",
                "url": "https://shop.example.com/orders",
                "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/page/good",
            },
        ],
    }
    p2 = subprocess.run(
        [str(BIN_PATH), "win_cdp_filter", json.dumps(cdp_payload)],
        capture_output=True,
        text=True,
    )
    assert p2.returncode == 0, p2.stderr
    cdp = json.loads(p2.stdout)
    assert cdp["ok"] is True
    assert cdp["count"] == 1
    assert cdp["selectedId"] == "good"

    # 3. win_fg_check (clean -> exit 0, leak -> exit 1 with FOREGROUND_LEAK_DETECTED)
    p3_ok = subprocess.run(
        [
            str(BIN_PATH),
            "win_fg_check",
            json.dumps(
                {
                    "op": "text",
                    "method": "cdp_ws",
                    "beforeHwnd": 500,
                    "afterHwnd": 500,
                    "text": "ok",
                }
            ),
        ],
        capture_output=True,
        text=True,
    )
    assert p3_ok.returncode == 0, p3_ok.stderr
    assert json.loads(p3_ok.stdout)["foregroundLeak"] is False

    p3_leak = subprocess.run(
        [
            str(BIN_PATH),
            "win_fg_check",
            json.dumps(
                {
                    "op": "text",
                    "method": "uia_readonly",
                    "beforeHwnd": 500,
                    "afterHwnd": 900,
                    "targetHwnd": 900,
                    "text": "cvv: 999",
                }
            ),
        ],
        capture_output=True,
        text=True,
    )
    assert p3_leak.returncode == 1
    leak = json.loads(p3_leak.stdout)
    assert leak["ok"] is False
    assert leak["foregroundLeak"] is True
    assert leak["errorCode"] == "FOREGROUND_LEAK_DETECTED"
    assert "[REDACTED_CVV]" in leak["text"]
    assert "999" not in leak["text"]


def main() -> int:
    test_ps1_zero_activation_and_invariants()
    test_vbs_hidden_launcher_invariants()
    test_js_snippets_parse_with_node()
    test_cli_win_subcommands()
    print("PASS: all Windows zero-console bridge checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
