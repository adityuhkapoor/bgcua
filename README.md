# bgcua

Zero-dependency pure Swift macOS CLI and MCP server for parallel background Computer Use.

`bgcua` inspects, captures, and automates macOS application and browser windows without moving the physical cursor, stealing window focus, or interrupting foreground work.

## Architecture

| Module | Mechanism | Notes |
| --- | --- | --- |
| `Windows.swift` | `CGWindowListCopyWindowInfo` + `NSWorkspace` | Lists layer-0 windows (`>= 50x50`) with `wid`, `pid`, `app`, `bundleId`, `title`, and bounds (~3 ms, zero focus change). |
| `AXEngine.swift` | Scoped, cached `AXUIElement` + `_AXUIElementGetWindow` | Enables `AXEnhancedUserInterface` and `AXManualAccessibility` per PID with a `1 s` IPC timeout, resolves exact windows by `CGWindowID`, batches attribute reads via `AXUIElementCopyMultipleAttributeValues`, scopes `content` snapshots via BFS to `AXSheet` / `AXWebArea`, and caches up to 12 live handle snapshots in RAM for `<2 ms` lookups. |
| `BackgroundInput.swift` | Direct AX actions + SkyLight `SLEventPostToPid` | Prefers `AXPress`, `AXSelected` / `AXSelectedRows` (walking up to enclosing `AXRow` / `AXOutlineRow`), and `AXSetValue`. Falls back to PID- and `CGWindowID`-targeted `CGEvent`s (fields `41`, `91`, `92`) routed to the resolved element/XPC extension PID (`AXUIElementGetPid` / `AXUIElementCopyElementAtPosition`) via `SkyLight.framework`'s `SLEventPostToPid` (or `CGEvent.postToPid`), with an off-screen `(-1, -1)` primer click to satisfy Chromium/Electron user-activation checks without cursor warp. |
| `Capture.swift` | `ScreenCaptureKit` (`SCScreenshotManager`) | Uses `SCContentFilter(desktopIndependentWindow:)` to capture occluded, background, or Incognito windows without raising them, scaled to `maxWidth` (default `1280`) as PNG or JPEG. |
| `Browser.swift` | Browser windows bgcua owns | Opens a window behind everything, tucked behind the Dock, and loads pages in it. Refuses windows it did not open, and its own while the user is in them. |
| `Bridge.swift` | BrowserMCP extension + CDP calls over stdio MCP | `chrome.windows.create({focused: false})`, `chrome.tabs.update`, and zoom-normalized CDP `Input.dispatchMouseEvent` / `Input.dispatchKeyEvent` / `Input.insertText` routed straight to the target tab (immune to occluded same-PID browser windows and React/MUI controlled inputs/menus). |
| `Front.swift` | SkyLight `_SLPSGetFrontProcess` | Which app and window the user is in. Works for Electron apps and without a run loop. |
| `BatchEngine.swift` | Deterministic `100 ms` AX polling + sequential `batch` | `wait_for` and `wait_gone` poll the live AX tree every `100 ms` instead of blind sleeps; `batch` executes multi-step UI sequences in a single call with `stopOnError`. |
| `MCPServer.swift` | Stdio JSON-RPC 2.0 MCP server + CLI entrypoint | Exposes 10 MCP tools over newline-delimited JSON-RPC (`bgcua mcp`) and identical CLI subcommands. |

## Requirements

- macOS 14+ (required for `SCScreenshotManager`)
- Xcode Command Line Tools (`swiftc`)
- For `open`, `navigate` and `close` only: the BrowserMCP extension (`browsermcp setup`). Everything else has no dependency. Set `BGCUA_BROWSERMCP` if the `browsermcp` command is not on `PATH`.

## macOS Permissions

Grant both permissions to the terminal app or MCP client host that spawns `bgcua` (or to the `bgcua` binary if invoked directly):

1. **Accessibility** (`System Settings -> Privacy & Security -> Accessibility`) — required for AX tree reads, `AXPress` / `AXSetValue`, and `CGEvent` delivery.
2. **Screen Recording** (`System Settings -> Privacy & Security -> Screen & System Audio Recording`) — required for `ScreenCaptureKit` window screenshots and reading window titles via `CGWindowListCopyWindowInfo`.

## Build & Install

```sh
./build.sh
```

By default, `./build.sh` compiles an optimized single binary (`swiftc -O -parse-as-library`) to `~/.local/bin/bgcua`, creating the directory if needed. Override the install directory with `PREFIX`:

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
bgcua <mcp | open | navigate | text | close | windows | tree | capture | act | wait | batch> [json]
```

### Window Selector Parameters

Shared by `tree`, `capture`, `act`, `wait`, and `batch` (as default target):

- `wid` (`integer`): Exact `CGWindowID` (highest priority).
- `pid` (`integer`): Filter by process ID.
- `app` (`string`): Case-insensitive substring match against app name or bundle ID.
- `titleContains` (`string`): Case-insensitive substring match against window title.

When multiple windows match without `wid`, on-screen windows and larger areas are preferred. A `wid` that no longer exists, or a call with no selector at all, is an error: bgcua never picks another window instead.

### Working in a browser without interrupting anyone

```sh
bgcua open '{"url":"https://example.com"}'                 # -> window.wid
bgcua text '{"wid":1234}'                                  # read it
bgcua navigate '{"wid":1234,"url":"https://example.org"}'  # same window, next page
bgcua close '{"wid":1234}'
```

- The window opens behind every other window in the user's signed-in browser. The front app and the keyboard do not change.
- Do not use `cmd+n`, the New Window menu item or AppleScript for this. Each makes the browser the front app and moves the keyboard to it. `key` refuses `cmd+n`.
- The window's bottom edge sits behind the Dock. A window that is wholly covered is no longer drawn, so its screenshot is black and its tree has no page. With the Dock hidden or on a side there is no such strip, and a covered window may read empty.
- `navigate` and `close` refuse windows bgcua did not open. While the user is in a window bgcua opened, only reading it is allowed.

`tests/focus_probe.swift` prints every change of front app, keyboard window and window order while something runs.

### Tools

#### `bgcua_open` / `bgcua open`
- Required: `url`. Optional: `width` (default `1200`), `height` (default `800`), `timeoutMs` (page load, default `15000`). In a `batch`, later steps use the new window.

#### `bgcua_navigate` / `bgcua navigate`
- Required: `wid`, `url`. Optional: `timeoutMs` (default `15000`).

#### `bgcua_text` / `bgcua text`
Window content as plain text, one line per block.

- Parameters: window selector, `scope`, `maxChars` (default `20000`; `truncated` says when it was reached).

#### `bgcua_close` / `bgcua close`
- Required: `wid`.

#### 1. `bgcua_windows` / `bgcua windows`
List standard macOS windows.

- Parameters: `app`, `titleContains`, `pid`, `includeEmptyTitles` (`boolean`, default `false`) — all optional.

```sh
bgcua windows '{"app":"Chrome"}'
```

#### 2. `bgcua_tree` / `bgcua tree`
Snapshot a window's Accessibility tree and cache live element handles (`snapshotId`, node `id`s like `e1`, `e2`).

- Parameters: window selector + `scope` (`"content"` default | `"window"`), `interactiveOnly` (`boolean`), `filter` (`string`, pipe-separated case-insensitive substrings, e.g. `"Sign|Enable|Close"`), `maxDepth` (`integer`, default `28`), `maxNodes` (`integer`, default `400`).

```sh
bgcua tree '{"app":"Safari","interactiveOnly":true,"filter":"Search|Submit"}'
```

#### 3. `bgcua_capture` / `bgcua capture`
Capture a background or occluded window screenshot via `ScreenCaptureKit`.

- Parameters: window selector + `outPath` (`string`, defaults to `/tmp/bgcua-<wid>-<ts>.png`; `.jpg`/`.jpeg` saves JPEG at 0.85 quality), `maxWidth` (`integer`, default `1280`).

```sh
bgcua capture '{"wid":1234,"outPath":"/tmp/window.png","maxWidth":1280}'
```

#### 4. `bgcua_act` / `bgcua act`
Perform a single background UI action.

- Required: `op` — `"press"` | `"select"` | `"fill"` | `"click_at"` | `"key"` | `"scroll"`.
- Target resolution (`press`, `select`, `fill`): cached `id` (+ optional `snapshotId`) or live query (`scope`, `role`, `text`, `exactText`, `nth`).
- `press` options: `delivery` (`"auto"` default | `"ax"` | `"event"`), `right` (`boolean`), `doubleClick` (`boolean`). For bridged Chromium windows, `delivery: "event"`, `AXPress` failures, and web roles where `AXPress` silently no-ops (`AXMenuItem`, `AXRow`, `AXOutlineRow`, `AXCell`) route through trusted CDP clicks normalized by page zoom.
- `select` options: `selected` (`boolean`, default `true`), `delivery` (`"auto"` default | `"ax"` | `"event"`). Sets `AXSelected` (or parent `AXSelectedRows`), automatically walking up to 6 ancestor hops to find an enclosing `AXRow` / `AXOutlineRow` when targeting child text inside a native table or outline.
- `fill` options: `value` (`string`), `delivery` (`"auto"` default | `"ax"` | `"event"`). For bridged browser windows (`delivery != "ax"`), focuses the target via CDP, clears existing text, and inserts `value` via `Input.insertText` so React/MUI controlled inputs always fire trusted `input` events; falls back to `AXSetValue` and `AXFocused` + `Cmd+A` + PID-targeted typing for native apps.
- `click_at` options: window-relative `x`, `y` (`number`), `right` (`boolean`), `doubleClick` (`boolean`). Automatically resolves hosted XPC extension PIDs at `(x, y)` via `AXUIElementCopyElementAtPosition`.
- `scroll` options: optional window-relative `x`, `y` (defaults to window center), `deltaY` (`integer`, default `-240`), `deltaX` (`integer`, default `0`).
- `key` options: `key` (`"enter"`, `"return"`, `"tab"`, `"space"`, `"delete"`, `"backspace"`, `"escape"`, `"esc"`, `"left"`, `"right"`, `"up"`, `"down"`, `"home"`, `"end"`, `"pageup"`, `"pagedown"`, `"a"`–`"z"`), `modifiers` (`["cmd"|"command"|"meta", "shift", "alt"|"option", "ctrl"|"control"]`).

```sh
bgcua act '{"wid":1234,"op":"select","text":"TIDAL"}'
bgcua act '{"wid":1234,"op":"press","id":"e12","snapshotId":"s1"}'
bgcua act '{"wid":1234,"op":"fill","role":"AXTextField","text":"Search","value":"hello"}'
bgcua act '{"wid":1234,"op":"key","key":"enter"}'
```

#### 5. `bgcua_wait` / `bgcua wait`
Poll the live AX tree every `100 ms` until a matching element appears or disappears.

- Required: `op` — `"wait_for"` | `"wait_gone"`.
- Parameters: window selector, `scope`, `role`, `text` (supports pipe-separated alternatives like `"Saved|Updated"`), `exactText`, `nth`, `timeoutMs` (`integer`, default `6000`).

```sh
bgcua wait '{"wid":1234,"op":"wait_for","role":"AXButton","text":"Continue","timeoutMs":5000}'
```

#### 6. `bgcua_batch` / `bgcua batch`
Execute an ordered array of steps in a single call.

- Required: `steps` (`array` of action objects supporting `open`, `navigate`, `text`, `close`, `press`, `select`, `fill`, `click_at`, `key`, `scroll`, `wait_for`, `wait_gone`, `tree`, `capture`, and `sleep` with `ms` clamped to `0..30000`).
- Optional: default window selector (`wid`, `pid`, `app`, `titleContains` inherited by steps that omit them), `stopOnError` (`boolean`, default `true`).

```sh
bgcua batch '{
  "wid": 1234,
  "steps": [
    {"op": "fill", "role": "AXTextField", "text": "Email", "value": "user@example.com"},
    {"op": "press", "role": "AXButton", "text": "Continue"},
    {"op": "wait_for", "text": "Done", "timeoutMs": 5000}
  ]
}'
```

## License

MIT — see [LICENSE](LICENSE).
