import Foundation
import ApplicationServices
import CoreGraphics

enum MCPServer {
    static let toolsSchema: [[String: Any]] = [
        [
            "name": "bgcua_open",
            "description": "Open a browser window of your own BEHIND the user's windows, in their signed-in browser, and load a URL (needs the BrowserMCP extension). Start here for any web task: it never takes the keyboard or covers their work. Do not press cmd+n or cmd+t, which do. Returns window.wid for the other tools; close it with bgcua_close.",
            "inputSchema": [
                "type": "object",
                "required": ["url"],
                "properties": [
                    "url": ["type": "string", "description": "Full http(s) address"],
                    "width": ["type": "number"],
                    "height": ["type": "number"],
                    "timeoutMs": ["type": "integer", "description": "Page load wait, default 15000"]
                ]
            ]
        ],
        [
            "name": "bgcua_navigate",
            "description": "Load another URL in a window opened by bgcua_open and wait for it. Refuses windows bgcua did not open, and any window the user has moved into.",
            "inputSchema": [
                "type": "object",
                "required": ["wid", "url"],
                "properties": [
                    "wid": ["type": "integer"],
                    "url": ["type": "string"],
                    "timeoutMs": ["type": "integer", "description": "Default 15000"]
                ]
            ]
        ],
        [
            "name": "bgcua_text",
            "description": "Read a window's content as plain text, one line per block. Use it to read pages and threads; use bgcua_tree when you need elements to act on.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "wid": ["type": "integer"],
                    "pid": ["type": "integer"],
                    "app": ["type": "string"],
                    "titleContains": ["type": "string"],
                    "scope": ["type": "string", "enum": ["content", "window"]],
                    "maxChars": ["type": "integer", "description": "Default 20000"]
                ]
            ]
        ],
        [
            "name": "bgcua_close",
            "description": "Close a window opened by bgcua_open. Refuses any other window.",
            "inputSchema": [
                "type": "object",
                "required": ["wid"],
                "properties": ["wid": ["type": "integer"]]
            ]
        ],
        [
            "name": "bgcua_windows",
            "description": "List macOS windows with wid, pid, app, title, and bounds (~3ms, zero focus change).",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "app": ["type": "string", "description": "Filter by app name or bundle ID substring"],
                    "titleContains": ["type": "string", "description": "Filter by window title substring"],
                    "pid": ["type": "integer", "description": "Filter by process ID"],
                    "includeEmptyTitles": ["type": "boolean", "description": "Include untitled standard windows (default false)"]
                ]
            ]
        ],
        [
            "name": "bgcua_tree",
            "description": "Read a background window's Accessibility tree without stealing focus or moving the cursor (~15-40ms). Caches live AX handles in RAM for instant <2ms actions.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "wid": ["type": "integer"],
                    "pid": ["type": "integer"],
                    "app": ["type": "string"],
                    "titleContains": ["type": "string"],
                    "scope": ["type": "string", "enum": ["content", "window"], "description": "content (default, skips Chrome bookmarks/toolbars) or window"],
                    "interactiveOnly": ["type": "boolean"],
                    "filter": ["type": "string", "description": "Pipe-separated case-insensitive filter (e.g. 'Sign|Enable|Close')"],
                    "maxDepth": ["type": "integer"],
                    "maxNodes": ["type": "integer"]
                ]
            ]
        ],
        [
            "name": "bgcua_capture",
            "description": "Capture a pixel-perfect screenshot of any background, occluded, or Incognito window via ScreenCaptureKit (~25ms, zero focus change).",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "wid": ["type": "integer"],
                    "pid": ["type": "integer"],
                    "app": ["type": "string"],
                    "titleContains": ["type": "string"],
                    "outPath": ["type": "string"],
                    "maxWidth": ["type": "integer", "description": "Default 1280"]
                ]
            ]
        ],
        [
            "name": "bgcua_act",
            "description": "Perform one background UI action (press, select, fill, click_at, key, scroll) without moving the cursor or stealing window focus. Prefers direct AXPress/AXSelected (~2ms) with trusted CDP input routing for bridged browser windows (immune to occluded same-PID windows and React/MUI controlled inputs/menus) and PID-targeted CGEvent fallback for native apps.",
            "inputSchema": [
                "type": "object",
                "required": ["op"],
                "properties": [
                    "op": ["type": "string", "enum": ["press", "select", "fill", "click_at", "key", "scroll"]],
                    "wid": ["type": "integer"],
                    "pid": ["type": "integer"],
                    "app": ["type": "string"],
                    "titleContains": ["type": "string"],
                    "scope": ["type": "string", "enum": ["content", "window"]],
                    "snapshotId": ["type": "string"],
                    "id": ["type": "string", "description": "Element ID from bgcua_tree (e.g. e12)"],
                    "role": ["type": "string"],
                    "text": ["type": "string", "description": "Case-insensitive text match if id omitted (supports pipe-separated alternatives like 'Saved|Updated')"],
                    "exactText": ["type": "string"],
                    "nth": ["type": "integer"],
                    "value": ["type": "string"],
                    "selected": ["type": "boolean", "description": "Target state for op=select (default true)"],
                    "x": ["type": "number", "description": "Window-relative X for click_at/scroll"],
                    "y": ["type": "number", "description": "Window-relative Y for click_at/scroll"],
                    "right": ["type": "boolean"],
                    "doubleClick": ["type": "boolean"],
                    "deltaX": ["type": "integer"],
                    "deltaY": ["type": "integer"],
                    "key": ["type": "string"],
                    "modifiers": ["type": "array", "items": ["type": "string"]],
                    "delivery": ["type": "string", "enum": ["auto", "ax", "event"]]
                ]
            ]
        ],
        [
            "name": "bgcua_wait",
            "description": "Poll a background window's live AX tree every 100ms until an element appears (wait_for) or disappears (wait_gone). Replaces slow blind sleeps.",
            "inputSchema": [
                "type": "object",
                "required": ["op"],
                "properties": [
                    "op": ["type": "string", "enum": ["wait_for", "wait_gone"]],
                    "wid": ["type": "integer"],
                    "pid": ["type": "integer"],
                    "app": ["type": "string"],
                    "titleContains": ["type": "string"],
                    "scope": ["type": "string", "enum": ["content", "window"]],
                    "role": ["type": "string"],
                    "text": ["type": "string", "description": "Case-insensitive match (supports pipe-separated alternatives like 'Saved|Updated')"],
                    "exactText": ["type": "string"],
                    "timeoutMs": ["type": "integer", "description": "Default 6000"]
                ]
            ]
        ],
        [
            "name": "bgcua_batch",
            "description": "Execute a deterministic multi-step background UI sequence (open, navigate, text, close, press, select, fill, wait_for, wait_gone, tree, capture, key, scroll, click_at) in ONE tool call with zero LLM round trips and zero cursor/focus stealing. Steps after an open use the window it made.",
            "inputSchema": [
                "type": "object",
                "required": ["steps"],
                "properties": [
                    "wid": ["type": "integer"],
                    "pid": ["type": "integer"],
                    "app": ["type": "string"],
                    "titleContains": ["type": "string"],
                    "stopOnError": ["type": "boolean", "description": "Default true"],
                    "steps": [
                        "type": "array",
                        "items": ["type": "object"]
                    ]
                ]
            ]
        ]
    ]

    static func run() async {
        // Line-delimited JSON-RPC 2.0 (standard MCP stdio transport)
        while let line = readLine(strippingNewline: true) {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { continue }
            if trimmed.hasPrefix("Content-Length:") { continue }
            guard let data = trimmed.data(using: .utf8),
                  let msg = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { continue }
            await handleMessage(msg)
        }
    }

    private static func writeJSON(_ obj: [String: Any]) {
        guard let data = try? JSONSerialization.data(withJSONObject: obj, options: []),
              var str = String(data: data, encoding: .utf8) else { return }
        str.append("\n")
        FileHandle.standardOutput.write(Data(str.utf8))
    }

    private static func handleMessage(_ msg: [String: Any]) async {
        let id = msg["id"]
        guard let method = msg["method"] as? String else { return }
        let params = (msg["params"] as? [String: Any]) ?? [:]

        switch method {
        case "initialize":
            let clientProto = (params["protocolVersion"] as? String) ?? "2024-11-05"
            writeJSON([
                "jsonrpc": "2.0",
                "id": id ?? NSNull(),
                "result": [
                    "protocolVersion": clientProto,
                    "capabilities": ["tools": [:]],
                    "serverInfo": ["name": "bgcua", "version": "1.1.0"]
                ]
            ])

        case "notifications/initialized", "notifications/cancelled":
            return

        case "ping":
            if let id = id { writeJSON(["jsonrpc": "2.0", "id": id, "result": [:]]) }

        case "tools/list":
            writeJSON([
                "jsonrpc": "2.0",
                "id": id ?? NSNull(),
                "result": ["tools": toolsSchema]
            ])

        case "tools/call":
            let name = (params["name"] as? String) ?? ""
            let args = (params["arguments"] as? [String: Any]) ?? [:]
            let resultText = await dispatchTool(name: name, args: args)
            writeJSON([
                "jsonrpc": "2.0",
                "id": id ?? NSNull(),
                "result": [
                    "content": [["type": "text", "text": resultText]]
                ]
            ])

        default:
            if let id = id {
                writeJSON([
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": ["code": -32601, "message": "Method not found: \(method)"]
                ])
            }
        }
    }

    private static func encodeJSON<T: Encodable>(_ val: T) -> String {
        let enc = JSONEncoder()
        enc.outputFormatting = [.withoutEscapingSlashes]
        guard let d = try? enc.encode(val), let s = String(data: d, encoding: .utf8) else { return "{}" }
        return s
    }

    private static func decodeArgs<T: Decodable>(_ dict: [String: Any], as type: T.Type) -> T? {
        guard let d = try? JSONSerialization.data(withJSONObject: dict) else { return nil }
        return try? JSONDecoder().decode(type, from: d)
    }

    static func dispatchTool(name: String, args: [String: Any]) async -> String {
        switch name {
        case "bgcua_windows":
            let app = args["app"] as? String
            let title = args["titleContains"] as? String
            let pid = (args["pid"] as? Int).map { Int32($0) }
            let includeEmpty = (args["includeEmptyTitles"] as? Bool) ?? false
            let wins = WindowManager.listWindows(appFilter: app, titleFilter: title, pidFilter: pid, includeEmptyTitles: includeEmpty)
            return encodeJSON(wins)

        case "bgcua_tree":
            let sel = WindowSelector(
                wid: (args["wid"] as? Int).map { UInt32($0) },
                pid: (args["pid"] as? Int).map { Int32($0) },
                app: args["app"] as? String,
                titleContains: args["titleContains"] as? String
            )
            guard let win = WindowManager.resolve(sel) else {
                return "{\"ok\":false,\"error\":\"Window not found\"}"
            }
            let scope = (args["scope"] as? String) ?? "content"
            let interactiveOnly = (args["interactiveOnly"] as? Bool) ?? false
            let filter = args["filter"] as? String
            let maxDepth = (args["maxDepth"] as? Int) ?? 28
            let maxNodes = (args["maxNodes"] as? Int) ?? 400
            guard let tr = AXEngine.shared.snapshotTree(
                win: win, scope: scope, interactiveOnly: interactiveOnly,
                filter: filter, maxDepth: maxDepth, maxNodes: maxNodes
            ) else {
                return "{\"ok\":false,\"error\":\"AX tree failed for wid \(win.wid)\"}"
            }
            return encodeJSON(tr)

        case "bgcua_capture", "bgcua_open", "bgcua_navigate", "bgcua_text", "bgcua_close":
            var merged = args
            merged["op"] = String(name.dropFirst("bgcua_".count))
            guard let req = decodeArgs(merged, as: ActionRequest.self) else {
                return "{\"ok\":false,\"error\":\"Invalid arguments\"}"
            }
            return encodeJSON(await Executor.runSingle(req, defaultTarget: nil))

        case "bgcua_act", "bgcua_wait":
            guard let req = decodeArgs(args, as: ActionRequest.self) else {
                return "{\"ok\":false,\"error\":\"Invalid arguments\"}"
            }
            return encodeJSON(await Executor.runSingle(req, defaultTarget: nil))

        case "bgcua_batch":
            let defaultTarget = WindowSelector(
                wid: (args["wid"] as? Int).map { UInt32($0) },
                pid: (args["pid"] as? Int).map { Int32($0) },
                app: args["app"] as? String,
                titleContains: args["titleContains"] as? String
            )
            let stopOnError = (args["stopOnError"] as? Bool) ?? true
            guard let rawSteps = args["steps"] as? [[String: Any]],
                  let stepData = try? JSONSerialization.data(withJSONObject: rawSteps),
                  let steps = try? JSONDecoder().decode([ActionRequest].self, from: stepData) else {
                return "{\"ok\":false,\"error\":\"Invalid steps array\"}"
            }
            let out = await Executor.runBatch(steps, defaultTarget: defaultTarget, stopOnError: stopOnError)
            return encodeJSON(out)

        default:
            return "{\"ok\":false,\"error\":\"Unknown tool \(name)\"}"
        }
    }
}

@main
struct BgCuaApp {
    static func main() async {
        let args = Array(CommandLine.arguments.dropFirst())
        guard let cmd = args.first else {
            fputs("bgcua: usage: bgcua <mcp | open | navigate | text | close | windows | tree | capture | act | wait | batch> [json]\n", stderr)
            exit(1)
        }
        if cmd == "mcp" {
            await MCPServer.run()
            return
        }

        let jsonStr = args.dropFirst().first ?? "{}"
        let dict: [String: Any] = (jsonStr.data(using: .utf8).flatMap {
            try? JSONSerialization.jsonObject(with: $0) as? [String: Any]
        }) ?? [:]

        let toolName: String
        switch cmd {
        case "open", "navigate", "text", "close": toolName = "bgcua_\(cmd)"
        case "windows": toolName = "bgcua_windows"
        case "tree": toolName = "bgcua_tree"
        case "capture": toolName = "bgcua_capture"
        case "act": toolName = "bgcua_act"
        case "wait": toolName = "bgcua_wait"
        case "batch": toolName = "bgcua_batch"
        default:
            fputs("Unknown command: \(cmd)\n", stderr)
            exit(1)
        }

        let out = await MCPServer.dispatchTool(name: toolName, args: dict)
        print(out)
    }
}
