# bgcua

Zero-dependency, zero-extension macOS CLI and MCP server for parallel background Computer Use and multi-profile browser automation, written in [Blood](https://blood-lang.org/) with an Objective-C macOS framework bridge.

`bgcua` hooks directly into **all and any** of your real, signed-in browser profiles (Google Chrome `Default` / `Profile 1..N`, Chrome Canary/Beta, Brave, Edge, Arc, Vivaldi, Chromium, Safari) and native macOS apps — with **zero Chrome extensions**, **zero BrowserMCP**, **zero separate debugging browsers**, and **zero disruption** to your foreground computer use or active browser tabs.

## Architecture

| Module | Mechanism | Notes |
| --- | --- | --- |
| `src/windows.blood` | Window filtering, profile tagging, sorting & strict resolution | Filters layer-0 windows (`>= 50x50`) by `app`, `profile`, `titleContains`, `pid`, and `includeEmptyTitles`; tags Chromium windows with their profile name; prefers on-screen and larger windows; never falls through on missing `wid` or empty selectors. |
| `src/front.blood` | Front app & window lookup | Queries SkyLight `_SLPSGetFrontProcess` via `MacSys` — works for Electron apps and without a run loop. |
| `src/browser.blood` | Native multi-browser, multi-profile & tab lifecycle | Discovers all profiles via Chromium `Local State` + Safari; enumerates all active & alternative tabs via read-only Apple Events; opens background windows (or non-active tabs with `mode: "tab"`) in any real profile tucked behind the Dock with SkyLight focus-guard restoration; tracks owned windows/tabs in `~/Library/Caches/bgcua/`. |
| `src/executor.blood` | Deterministic `100 ms` AX polling & `batch` engine | Routes `press` / `select` / `fill` / `click_at` / `scroll` / `key` through direct `AXUIElement` (`AXPress`, `AXSetValue`, `AXSelected`, `AXScrollToVisible`, AX hit-testing), SkyLight `CGEventField 51/58` window-targeted events (works on occluded same-PID Chrome windows without clicking the user's foreground window), and direct alternative-tab DOM execution when `tabId` is specified. |
| `src/redact.blood` | Always-on secret & payment card redaction | Luhn-10 PAN scanner (`[REDACTED_PAN_••••<last4>]`), labeled CVV/CVC/security-code masking (`[REDACTED_CVV]`), SSN masking, `Bearer` / `api-key` redaction, and AX node value scrubbing — enforced on all `tree` and `text` outputs by default. |
| `src/vcard_vault.blood` | Zero-leak AES-256-GCM virtual card vault bridge | Interoperable with `blood-browser-lab`'s AES-256-GCM vault (`BVSB`/`BCSP`, AAD `vcard:<card_id>\|<merchant_lock>`, 32-byte master key in macOS Keychain `blood-browser.vault`), enforcing Touch ID approval, 1-day default TTL (`86400s`), `oneTime`, `spendLimitCents`, `merchantLock`, multi-card support, and redacted audit ledger. |
| `src/mcp.blood` & `main.blood` | Stdio JSON-RPC 2.0 MCP server + CLI entrypoint | Exposes 14 MCP tools over newline-delimited JSON-RPC (`bgcua mcp`) and identical CLI subcommands. |
| `src/macos.blood` & `c/macos_bridge.m` | Typed `extern service MacSys` + ARC Objective-C bridge | Native macOS shim (`CoreGraphics`, `AppKit`, `ApplicationServices` batched `AXUIElement` + 12-snapshot handle cache, `SkyLight` `SLEventPostToPid` with `CGEventField 51/58`, `_SLPSGetFrontProcess` / `_SLPSSetFrontProcessWithOptions`, `ScreenCaptureKit` + `screencapture` fallback, `ImageIO`, `LocalAuthentication` Touch ID, `Security` Keychain, and in-process `NSAppleScript`). Zero `std.Unsafe` in Blood. |

## Requirements

- macOS 14+
- [Blood](https://blood-lang.org/) compiler (`blood` v0.0.24+ on `PATH` or `~/.blood/bin/blood`)
- Xcode Command Line Tools (`clang`)
- **No Chrome extensions, no BrowserMCP, no `--remote-debugging-port` flags, no separate Chrome profile required.**

## macOS Permissions

Grant these permissions to the terminal app or MCP client host that spawns `bgcua` (or to the `bgcua` binary if invoked directly):

1. **Accessibility** (`System Settings -> Privacy & Security -> Accessibility`) — required for AX tree reads, `AXPress` / `AXSetValue` / `AXScrollToVisible`, and `CGEvent` delivery.
2. **Screen Recording** (`System Settings -> Privacy & Security -> Screen & System Audio Recording`) — required for window screenshots and reading window titles via `CGWindowListCopyWindowInfo`.
3. **Automation** (`System Settings -> Privacy & Security -> Automation`) — allows read-only tab listing, background close, and optional non-active tab JS execution against browsers you automate.

## Build, Test & Install

```sh
./build.sh
blood test
```

By default, `./build.sh` compiles the Objective-C macOS framework bridge (`c/macos_bridge.m`) and builds an optimized Blood release binary (`blood build --release`) to `~/.local/bin/bgcua`, creating the directory if needed. Override the install directory with `PREFIX`:

```sh
PREFIX=/usr/local/bin ./build.sh
```

Ensure `$HOME/.local/bin` is on your `PATH`.

## MCP Setup

`bgcua mcp` speaks standard newline-delimited JSON-RPC 2.0 over stdio. Add it to your MCP client configuration:

```json
{
  "mcpServers": {
    "bgcua": {
      "command": "bgcua",
      "args": ["mcp"]
    }
  }
}
```

If your MCP host does not inherit `~/.local/bin` in `PATH`, pass the absolute path to the installed binary in `"command"`.

## CLI & MCP Tool Reference

Every MCP tool maps 1:1 to a CLI subcommand accepting a single JSON argument:

```sh
bgcua <mcp | profiles | tabs | open | navigate | text | close | windows | tree | capture | act | wait | batch | vcard_seal | vcard_fill> [json]
```

### Window & Tab Selector Parameters

Shared by `tree`, `capture`, `act`, `wait`, `text`, and `batch` (as default target):

- `wid` (`integer`): Exact `CGWindowID` (highest priority).
- `pid` (`integer`): Filter by process ID.
- `app` / `browser` (`string`): Case-insensitive substring match against app name or bundle ID.
- `profile` (`string`): Case-insensitive match against browser profile name, directory (`Default`, `Profile 1`), or email.
- `titleContains` (`string`): Case-insensitive substring match against window title.
- `tabId` (`string`): Optional specific tab ID (from `bgcua_tabs` or `bgcua_open` with `mode: "tab"`) to read or act on an alternative (non-active) tab without switching the user's active tab.

When multiple windows match without `wid`, on-screen windows and larger areas are preferred. A `wid` that no longer exists, or a call with no selector at all, is an error: `bgcua` never picks another window instead.

### Multi-Profile & Alternative-Tab Workflows

```sh
# 1. Discover all profiles across Chrome, Brave, Edge, Arc, Safari, etc.
bgcua profiles '{}'

# 2. Open a Dock-tucked background window in ANY real signed-in Chrome profile
bgcua open '{"url":"https://example.com","profile":"Order"}'
bgcua text '{"wid":1234}'
bgcua navigate '{"wid":1234,"url":"https://example.org"}'
bgcua close '{"wid":1234}'

# 3. Inspect or drive an alternative (non-active) tab without touching the user's active tab
bgcua tabs '{"browser":"Chrome"}'
bgcua open '{"mode":"tab","wid":1234,"url":"https://example.com"}'   # -> tabId
bgcua text '{"wid":1234,"tabId":"861960515"}'
bgcua close '{"wid":1234,"tabId":"861960515"}'
```

- Background windows are positioned with their bottom edge tucked behind the Dock and pushed to the back of the browser's window stack so macOS keeps rendering them without obstructing your foreground work.
- `close` refuses windows/tabs `bgcua` did not open. While the user is focused in a window `bgcua` opened, mutating actions are blocked unless targeting an owned background tab or `allowForeground: true`.
- Raw pointer/key events are guarded against same-PID occlusion so background browser automation never clicks or types into the user's active browser window.

`tests/focus_probe.swift` prints every change of front app, keyboard window, and window z-order while something runs, and `tests/verify_cdp_occluded.sh` runs an end-to-end verification suite (override profile with `BGCUA_TEST_PROFILE="Order"`).

### Tools

#### 1. `bgcua_profiles` / `bgcua profiles`
List all browser profiles across installed/running Chromium browsers and Safari (`browser`, `bundleId`, `profileDir`, `name`, `gaiaName`, `email`, `running`, `pid`, `openWindows`, `jsAppleEvents`, `cdpAvailable`).

- Parameters: optional `browser` filter.

#### 2. `bgcua_tabs` / `bgcua tabs`
List all open tabs (both active and non-active/alternative tabs) across all running browser windows and profiles.

- Parameters: optional `browser`, `profile`, `wid`, `titleContains`, `urlContains`.

#### 3. `bgcua_open` / `bgcua open`
Open a background window (`mode: "window"`, default) or non-active background tab (`mode: "tab"`) in any signed-in browser profile.

- Required: `url`. Optional: `browser`, `profile`, `mode` (`"window"` | `"tab"`), `wid` (for `mode: "tab"`), `width` (default `1200`), `height` (default `800`), `timeoutMs` (default `15000`). In a `batch`, later steps automatically inherit the created `wid` (and `tabId` in `mode: "tab"`).

#### 4. `bgcua_navigate` / `bgcua navigate`
- Required: `wid`, `url`. Optional: `tabId`, `timeoutMs` (default `15000`), `allowForeground`.

#### 5. `bgcua_text` / `bgcua text`
Window or alternative-tab content as plain text, one line per block.

- Parameters: window selector, optional `tabId`, `scope`, `maxChars` (default `20000`; `truncated` says when it was reached).

#### 6. `bgcua_close` / `bgcua close`
- Required: `wid`. Optional: `tabId` (closes only that tab without closing the window).

#### 7. `bgcua_windows` / `bgcua windows`
List standard macOS windows (with `profile` tagged on Chromium windows).

- Parameters: `app`, `profile`, `titleContains`, `pid`, `includeEmptyTitles` (`boolean`, default `false`) — all optional.

#### 8. `bgcua_tree` / `bgcua tree`
Snapshot a window's Accessibility tree and cache live element handles (`snapshotId`, node `id`s like `e1`, `e2`).

- Parameters: window selector + `scope` (`"content"` default | `"window"`), `interactiveOnly` (`boolean`), `filter` (`string`, pipe-separated case-insensitive substrings), `maxDepth` (`integer`, default `28`), `maxNodes` (`integer`, default `400`).

#### 9. `bgcua_capture` / `bgcua capture`
Capture a pixel-perfect screenshot of any background, occluded, or Incognito window via `ScreenCaptureKit` (with fast `screencapture` fallback).

- Parameters: window selector + `outPath` (`string`, defaults to `/tmp/bgcua-<wid>-<ts>.png`; `.jpg`/`.jpeg` saves JPEG at 0.85 quality), `maxWidth` (`integer`, default `1280`).

#### 10. `bgcua_act` / `bgcua act`
Perform a single background UI action (`press`, `select`, `fill`, `click_at`, `key`, `scroll`) on any window or alternative tab (`tabId`) without moving the cursor or stealing focus.

- `press`: Direct `AXPress` (fires trusted clicks on buttons, links, checkboxes, `AXMenuItem`, etc. even on occluded same-PID Chrome windows), with occlusion-guarded fallback.
- `select`: Direct `AXSelected` / `AXSelectedRows` (walking up to 6 hops to enclosing `AXRow` / `AXOutlineRow`).
- `fill`: Direct `AXSetValue` (fires trusted `input` events with multiline/Unicode support) + in-window `AXWebArea` & input focus so a follow-up `key: "Return"` submits cleanly.
- `click_at`: Hit-tests inside the target window's own AX tree first (`ax_click_at`) for occluded browser windows, with occlusion-guarded `CGEventField 51/58` fallback.
- `scroll`: Exact JS scroll (when JS-AE enabled) -> Pure AX `AXScrollToVisible` (works on every Chrome profile even when deeply occluded) -> `CGEventField 51/58` scroll.
- `key`: SkyLight `SLEventPostToPid` with `CGEventField 51` (saves/restores `AXMain` when the browser is backgrounded; refuses raw key injection while the user is actively typing in another window of the same browser; blocks `cmd+n`).

#### 11. `bgcua_wait` / `bgcua wait`
Poll the live AX tree (or alternative tab when `tabId` is given) every `100 ms` until an element appears (`wait_for`) or disappears (`wait_gone`).

#### 12. `bgcua_batch` / `bgcua batch`
Execute an ordered array of steps (`open`, `navigate`, `text`, `close`, `press`, `select`, `fill`, `click_at`, `key`, `scroll`, `wait_for`, `wait_gone`, `tree`, `capture`, `sleep`) in a single call.

#### 13. `bgcua_vcard_seal` / `bgcua vcard_seal`
Seal a virtual payment card into the AES-256-GCM encrypted vault (`blood-browser.vault` 32-byte master key in macOS Keychain) after macOS Touch ID approval. Validates Luhn-10, encrypts PAN/CVV bound to `vcard:<card_id>|<merchant_lock>` AAD, persists only sealed ciphertext on disk, and returns strictly redacted metadata (`cardId`, `last4`, `expMonth`, `expYear`, `expiresUnix`, `oneTime`, `spendLimitCents`, `merchantLock`) with zero PAN/CVV in output.

- Supports reading payment input fields directly in native memory from a user-owned browser tab (`wid`/`app`/`titleContains` + optional `panSelector`/`cvvSelector`/`expSelector`/`nameSelector`) OR sealing structured test inputs (`pan`, `cvv`, `expMonth`, `expYear`, `cardholderName`).
- Policy defaults: `ttlSeconds: 86400` (1 day), `oneTime: true`, `spendLimitCents: 5000`, optional `merchantLock` (exact host or `*.domain.com`).

#### 14. `bgcua_vcard_fill` / `bgcua vcard_fill`
Fill checkout fields (`cc-number`, `cc-exp`, `cc-csc`, `cc-name`) on a target browser tab strictly in native memory after macOS Touch ID approval. Verifies `status == active`, `now < expiresUnix`, `spentCents + amountCents <= spendLimitCents`, and `merchantLock` against the target tab's live URL origin, immediately transitions `oneTime` cards to `consumed`, wipes decrypted memory, and returns a strictly redacted receipt (`last4` only, zero PAN/CVV).

- Required: `cardId` + target browser window selector (`wid`/`app`/`titleContains`, optional `tabId`). Optional: `profile`, `amountCents`.

### Automatic Secret & Payment Redaction

All `bgcua_tree` and `bgcua_text` outputs pass through `src/redact.blood` unconditionally (always ON, no opt-out):

- 13–19 digit Luhn-10 payment card sequences (contiguous, space-separated, or hyphen-separated) -> `[REDACTED_PAN_••••<last4>]`
- Labeled CVV / CVC / CSC / security-code values and AX CVV/`AXSecureTextField` node values -> `[REDACTED_CVV]` / `[REDACTED_SECRET]`
- Valid US SSN patterns -> `[REDACTED_SSN]`
- `Bearer <token>` and `api-key` / `x-api-key` / `api_key` values -> `[REDACTED_TOKEN]` / `[REDACTED_API_KEY]`

## Windows Zero-Console Session-1 Bridge

For remote/local Windows background browser inspection without flashing a `powershell.exe` or `cmd.exe` console window on the desktop user's screen:

| File | Purpose |
| --- | --- |
| `src/win_bridge.blood` | Pure Blood module generating validated zero-console Session-1 launch specs (`CREATE_NO_WINDOW` `0x08000000` / `wscript.exe //B //NoLogo` with `WindowStyle = 0`), atomic `try/finally` scheduled-task cleanup, loopback-only CDP `/json/list` filtering & `Runtime.evaluate` Shadow-DOM payloads, and strict Windows Foreground Guard classification (`FOREGROUND_LEAK_DETECTED` whenever `beforeHwnd != afterHwnd`). |
| `windows/bgcua_win_launch.vbs` | Standalone hidden VBScript launcher (`WshShell.Run cmd, 0, True`, optional `--self-delete`) propagating exit codes with zero visible console window. |
| `windows/bgcua_win_bg.ps1` | Session-1 PowerShell helper: probes local Chromium/Edge/Brave/Vivaldi CDP endpoints (`--remote-debugging-port` + `DevToolsActivePort`) with loopback WebSocket `Runtime.evaluate` (works even when minimized), falls back to strictly read-only `System.Windows.Automation` (UIA) without activating/focusing/moving the pointer, enforces `GetForegroundWindow()` before & after, and cleans up scheduled task / temp artifacts in `finally`. |

### CLI Helpers

```sh
# Generate & verify a zero-console Session-1 launch spec (schtasks + hidden VBS + try/finally cleanup)
bgcua win_plan '{"op":"text","sessionUser":"dad","urlContains":"example.com","timeoutMs":15000}'

# Filter CDP /json/list targets (loopback WebSocket only, skips extensions/service workers/about:blank)
bgcua win_cdp_filter '{"port":9222,"titleContains":"Order","targets":[...]}'

# Verify Windows Foreground Guard snapshot (fails loudly with exit code 1 & FOREGROUND_LEAK_DETECTED on mismatch)
bgcua win_fg_check '{"op":"text","method":"uia_readonly","beforeHwnd":1001,"afterHwnd":1001}'
```

Run the Windows bridge structural & CLI verification suite:

```sh
python3 tests/test_win_bridge.py
```

## License

MIT — see [LICENSE](LICENSE).
