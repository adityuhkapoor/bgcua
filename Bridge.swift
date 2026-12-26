import Foundation
import CoreGraphics

// Browser steps that must not disturb the person at the Mac, done with extension calls: chrome.windows.create takes
// {focused: false}, chrome.tabs.update loads a page without raising anything, and CDP Input.* events target the
// exact background tab even when other windows of the same browser PID sit directly on top of it. bgcua has no
// extension of its own, so it asks the BrowserMCP one, through the MCP server that ships with it.
enum Bridge {
    static func makeWindow(url: String, frame: CGRect) throws -> Int {
        let made = try run("""
        await (async () => {
          const made = await browser.chrome.call("windows.create", [{url: \(quote(url)), focused: false, state: "normal", left: \(Int(frame.minX)), top: \(Int(frame.minY)), width: \(Int(frame.width)), height: \(Int(frame.height))}]);
          return [made.id, made.tabs[0].id];
        })()
        """)
        guard let ids = made as? [Int], ids.count == 2 else { throw Browser.Failure(message: "The browser extension made no window: \(made)") }
        // The extension closes what a client opened when that client leaves, unless it was told to keep it
        _ = try connected().call("session_finish", ["keep": [["tab": String(ids[1]), "status": "deliverable"]]])
        return ids[0]
    }

    /// Loads url in the window's active tab. False when it is still loading at the deadline.
    static func load(window: Int, url: String, timeoutMs: Int) throws -> Bool {
        let done = try run("""
        await (async () => {
          const t = (await browser.chrome.call("tabs.query", [{windowId: \(window), active: true}]))[0];
          await browser.chrome.call("tabs.update", [t.id, {url: \(quote(url))}]);
          const end = Date.now() + \(timeoutMs);
          let done = false;
          while (!done && Date.now() < end) {
            await new Promise(r => setTimeout(r, 150));
            const n = await browser.chrome.call("tabs.get", [t.id]);
            done = n.status === "complete" && !n.pendingUrl;
          }
          return done;
        })()
        """, timeoutMs: timeoutMs + 10_000)
        return done as? Bool ?? false
    }

    static func closeWindow(_ id: Int) throws {
        _ = try run("await browser.chrome.call(\"windows.remove\", [\(id)]); true")
    }

    /// Finds a unique Chrome window in the extension's profile matching the given screen bounds (and title if needed).
    static func findWindow(bounds: CGRect, title: String) throws -> Int? {
        let res = try run("""
        await (async () => {
          const wins = await browser.chrome.call("windows.getAll", [{populate: true}]);
          const bx = \(Int(bounds.origin.x.rounded())), by = \(Int(bounds.origin.y.rounded())), bw = \(Int(bounds.size.width.rounded())), bh = \(Int(bounds.size.height.rounded()));
          const wantTitle = \(quote(title)).toLowerCase();
          const near = (a, b) => typeof a === "number" && Math.abs(a - b) <= 6;
          let hits = (wins || []).filter(w => w.state !== "minimized" && near(w.left, bx) && near(w.top, by) && near(w.width, bw) && near(w.height, bh));
          if (hits.length > 1 && wantTitle) {
            const byTitle = hits.filter(w => {
              const t = (w.tabs || []).find(x => x.active);
              const tt = (t && t.title ? t.title : "").toLowerCase();
              return tt && (wantTitle.includes(tt) || tt.includes(wantTitle));
            });
            if (byTitle.length > 0) hits = byTitle;
          }
          if (hits.length === 1) return hits[0].id;
          return null;
        })()
        """, timeoutMs: 8_000)
        return res as? Int
    }

    /// Dispatches a trusted CDP mouse click at AX-relative viewport points (x, y), dividing by Chrome's page zoom to get exact CSS viewport coordinates.
    static func click(window: Int, x: Double, y: Double, right: Bool = false, doubleClick: Bool = false) throws {
        let btn = right ? "right" : "left"
        let buttons = right ? 2 : 1
        let clicks = doubleClick ? 2 : 1
        let body = """
          const x = \(x) / zoom, y = \(y) / zoom;
          await tab.cdp.send("Input.dispatchMouseEvent", {type: "mouseMoved", x, y, button: "none", buttons: 0});
          for (let c = 1; c <= \(clicks); c++) {
            await tab.cdp.send("Input.dispatchMouseEvent", {type: "mousePressed", x, y, button: "\(btn)", buttons: \(buttons), clickCount: c});
            await tab.cdp.send("Input.dispatchMouseEvent", {type: "mouseReleased", x, y, button: "\(btn)", buttons: 0, clickCount: c});
          }
          return true;
        """
        _ = try withActiveTab(window: window, body: body)
    }

    /// Focuses the input at AX-relative viewport points (x, y), clears its existing text, and inserts value via trusted CDP Input.insertText.
    static func fill(window: Int, x: Double, y: Double, value: String) throws {
        let body = """
          const x = \(x) / zoom, y = \(y) / zoom, val = \(quote(value));
          await tab.cdp.send("Input.dispatchMouseEvent", {type: "mouseMoved", x, y, button: "none", buttons: 0});
          await tab.cdp.send("Input.dispatchMouseEvent", {type: "mousePressed", x, y, button: "left", buttons: 1, clickCount: 1});
          await tab.cdp.send("Input.dispatchMouseEvent", {type: "mouseReleased", x, y, button: "left", buttons: 0, clickCount: 1});
          await tab.evaluate(() => {
            const el = document.activeElement;
            if (!el) return;
            if (typeof el.select === "function") el.select();
            else if (el.isContentEditable) document.execCommand("selectAll");
          });
          await tab.cdp.send("Input.dispatchKeyEvent", {type: "rawKeyDown", key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8, nativeVirtualKeyCode: 8});
          await tab.cdp.send("Input.dispatchKeyEvent", {type: "keyUp", key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8, nativeVirtualKeyCode: 8});
          if (val.length > 0) {
            await tab.cdp.send("Input.insertText", {text: val});
          }
          return true;
        """
        _ = try withActiveTab(window: window, body: body)
    }

    /// Dispatches a trusted CDP mouseWheel event at AX-relative viewport points (x, y). Negates macOS pixel deltas so negative deltaY scrolls down.
    static func scroll(window: Int, x: Double, y: Double, deltaX: Int32, deltaY: Int32) throws {
        let body = """
          await tab.cdp.send("Input.dispatchMouseEvent", {type: "mouseWheel", x: \(x) / zoom, y: \(y) / zoom, deltaX: \(-Int(deltaX)), deltaY: \(-Int(deltaY))});
          return true;
        """
        _ = try withActiveTab(window: window, body: body)
    }

    /// Dispatches a trusted CDP keyboard event directly to the window's active tab without stealing focus.
    static func key(window: Int, key: String, modifiers: [String] = []) throws {
        let spec = cdpKeySpec(key: key, modifiers: modifiers)
        let textPart = spec.text.map { ", text: \(quote($0)), unmodifiedText: \(quote($0))" } ?? ""
        let charStep = spec.text != nil
            ? "\n          await tab.cdp.send(\"Input.dispatchKeyEvent\", {type: \"char\", modifiers: \(spec.modMask), key: \(quote(spec.key)), code: \(quote(spec.code)), windowsVirtualKeyCode: \(spec.vk), nativeVirtualKeyCode: \(spec.vk)\(textPart)});"
            : ""
        let body = """
          await tab.cdp.send("Input.dispatchKeyEvent", {type: "rawKeyDown", modifiers: \(spec.modMask), key: \(quote(spec.key)), code: \(quote(spec.code)), windowsVirtualKeyCode: \(spec.vk), nativeVirtualKeyCode: \(spec.vk)\(textPart)});\(charStep)
          await tab.cdp.send("Input.dispatchKeyEvent", {type: "keyUp", modifiers: \(spec.modMask), key: \(quote(spec.key)), code: \(quote(spec.code)), windowsVirtualKeyCode: \(spec.vk), nativeVirtualKeyCode: \(spec.vk)});
          return true;
        """
        _ = try withActiveTab(window: window, body: body)
    }

    private static func withActiveTab(window: Int, body: String, timeoutMs: Int = 15_000) throws -> Any {
        let script = """
        await (async () => {
          const tabs = await browser.chrome.call("tabs.query", [{windowId: \(window), active: true}]);
          if (!tabs || !tabs[0]) throw new Error("no active tab in window \(window)");
          const tid = tabs[0].id;
          const zoom = (await browser.chrome.call("tabs.getZoom", [tid])) || 1;
          const controlled = await browser.tabs.list();
          const existing = (controlled || []).find(x => x.tabId === tid);
          const tab = existing ? await browser.tabs.get(existing.id) : await browser.user.claimTab({tabId: tid});
          try {
        \(body)
          } finally {
            if (!existing) await tab.release().catch(() => {});
          }
        })()
        """
        return try run(script, timeoutMs: timeoutMs)
    }

    private struct CDPKeySpec {
        let key: String
        let code: String
        let vk: Int
        let text: String?
        let modMask: Int
    }

    private static func cdpKeySpec(key: String, modifiers: [String]) -> CDPKeySpec {
        var mask = 0
        for m in modifiers {
            switch m.lowercased() {
            case "alt", "option": mask |= 1
            case "ctrl", "control": mask |= 2
            case "cmd", "command", "meta": mask |= 4
            case "shift": mask |= 8
            default: break
            }
        }
        let hasAccel = (mask & (2 | 4)) != 0
        switch key.lowercased() {
        case "enter", "return": return CDPKeySpec(key: "Enter", code: "Enter", vk: 13, text: hasAccel ? nil : "\r", modMask: mask)
        case "tab": return CDPKeySpec(key: "Tab", code: "Tab", vk: 9, text: nil, modMask: mask)
        case "space", " ": return CDPKeySpec(key: " ", code: "Space", vk: 32, text: hasAccel ? nil : " ", modMask: mask)
        case "backspace", "delete": return CDPKeySpec(key: "Backspace", code: "Backspace", vk: 8, text: nil, modMask: mask)
        case "escape", "esc": return CDPKeySpec(key: "Escape", code: "Escape", vk: 27, text: nil, modMask: mask)
        case "left", "arrowleft": return CDPKeySpec(key: "ArrowLeft", code: "ArrowLeft", vk: 37, text: nil, modMask: mask)
        case "up", "arrowup": return CDPKeySpec(key: "ArrowUp", code: "ArrowUp", vk: 38, text: nil, modMask: mask)
        case "right", "arrowright": return CDPKeySpec(key: "ArrowRight", code: "ArrowRight", vk: 39, text: nil, modMask: mask)
        case "down", "arrowdown": return CDPKeySpec(key: "ArrowDown", code: "ArrowDown", vk: 40, text: nil, modMask: mask)
        case "home": return CDPKeySpec(key: "Home", code: "Home", vk: 36, text: nil, modMask: mask)
        case "end": return CDPKeySpec(key: "End", code: "End", vk: 35, text: nil, modMask: mask)
        case "pageup": return CDPKeySpec(key: "PageUp", code: "PageUp", vk: 33, text: nil, modMask: mask)
        case "pagedown": return CDPKeySpec(key: "PageDown", code: "PageDown", vk: 34, text: nil, modMask: mask)
        default:
            if key.count == 1, let ch = key.first, let ascii = ch.asciiValue {
                let upper = key.uppercased()
                let shifted = (mask & 8) != 0
                let outKey = shifted ? upper : key
                let code: String
                let vk: Int
                if ascii >= 65 && ascii <= 90 {
                    code = "Key\(upper)"; vk = Int(ascii)
                } else if ascii >= 97 && ascii <= 122 {
                    code = "Key\(upper)"; vk = Int(ascii - 32)
                } else if ascii >= 48 && ascii <= 57 {
                    code = "Digit\(key)"; vk = Int(ascii)
                } else {
                    code = ""; vk = Int(ascii)
                }
                return CDPKeySpec(key: outKey, code: code, vk: vk, text: hasAccel ? nil : outKey, modMask: mask)
            }
            return CDPKeySpec(key: key, code: key, vk: 0, text: nil, modMask: mask)
        }
    }

    private static func quote(_ s: String) -> String {
        String(decoding: (try? JSONSerialization.data(withJSONObject: s, options: .fragmentsAllowed)) ?? Data("\"\"".utf8), as: UTF8.self)
    }

    private static func run(_ code: String, timeoutMs: Int = 20_000) throws -> Any {
        try connected().call("js", ["code": code, "timeoutMs": timeoutMs], within: Double(timeoutMs) / 1000 + 10)["value"] ?? NSNull()
    }

    private static var server: Server?

    /// The MCP server stays up between calls (starting it takes about a second); the CLI's one ends with the process.
    private static func connected() throws -> Server {
        if let s = server, s.running { return s }
        let s = try Server()
        server = s
        return s
    }

    private static func executable() -> URL? {
        let env = ProcessInfo.processInfo.environment
        if let p = env["BGCUA_BROWSERMCP"] { return URL(fileURLWithPath: p) }
        let dirs = (env["PATH"] ?? "").split(separator: ":").map(String.init)
            + [NSHomeDirectory() + "/.local/bin", "/opt/homebrew/bin", "/usr/local/bin"]
        return dirs.map { URL(fileURLWithPath: $0).appendingPathComponent("browsermcp") }
            .first { FileManager.default.isExecutableFile(atPath: $0.path) }
    }

    private final class Server {
        private let process = Process(), input = Pipe(), output = Pipe()
        private var buffer = Data(), lastId = 0

        init() throws {
            guard let exe = executable() else {
                throw Browser.Failure(message: "Opening a window without interrupting the user needs the BrowserMCP extension (`browsermcp setup`). Refusing rather than taking the front")
            }
            process.executableURL = exe
            process.arguments = ["stdio"]
            process.standardInput = input
            process.standardOutput = output
            process.standardError = FileHandle.nullDevice
            try process.run()
            _ = try request("initialize", ["protocolVersion": "2024-11-05", "capabilities": [:] as [String: Any],
                                           "clientInfo": ["name": "bgcua", "version": "1.1.0"]], within: 15)
            try send(["jsonrpc": "2.0", "method": "notifications/initialized"])
        }

        var running: Bool { process.isRunning }

        func call(_ tool: String, _ arguments: [String: Any], within seconds: Double = 30) throws -> [String: Any] {
            let m = try request("tools/call", ["name": tool, "arguments": arguments], within: seconds)
            let content = ((m["result"] as? [String: Any])?["content"] as? [[String: Any]])?.first?["text"] as? String ?? ""
            guard let r = try? JSONSerialization.jsonObject(with: Data(content.utf8)) as? [String: Any],
                  (m["result"] as? [String: Any])?["isError"] as? Bool != true, r["ok"] as? Bool != false else {
                throw Browser.Failure(message: "The browser extension refused \(tool): \(content.isEmpty ? "\(m["error"] ?? "no reply")" : String(content.prefix(300)))")
            }
            return r
        }

        private func send(_ m: [String: Any]) throws {
            try input.fileHandleForWriting.write(contentsOf: JSONSerialization.data(withJSONObject: m) + Data([10]))
        }

        private func request(_ method: String, _ params: [String: Any], within seconds: Double) throws -> [String: Any] {
            let late = DispatchWorkItem { [process] in process.terminate() } // ends a read that never gets its answer
            DispatchQueue.global().asyncAfter(deadline: .now() + seconds, execute: late)
            defer { late.cancel() }
            lastId += 1
            try send(["jsonrpc": "2.0", "id": lastId, "method": method, "params": params])
            while true {
                while let nl = buffer.firstIndex(of: 10) {
                    let line = Data(buffer[buffer.startIndex..<nl])
                    buffer = Data(buffer[buffer.index(after: nl)...])
                    if let m = try? JSONSerialization.jsonObject(with: line) as? [String: Any], m["id"] as? Int == lastId { return m }
                }
                let more = output.fileHandleForReading.availableData
                if more.isEmpty { throw Browser.Failure(message: "The BrowserMCP server did not answer; run `browsermcp doctor`") }
                buffer += more
            }
        }
    }
}
