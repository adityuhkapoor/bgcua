import Foundation

// Browser steps that must not disturb the person at the Mac, done with extension calls: chrome.windows.create takes
// {focused: false}, and chrome.tabs.update loads a page without raising anything. bgcua has no extension of its own, so
// it asks the BrowserMCP one, through the MCP server that ships with it.
enum Bridge {
    static func makeWindow(url: String, frame: CGRect) throws -> Int {
        let made = try run("""
        let made = await browser.chrome.call("windows.create", [{url: \(quote(url)), focused: false, state: "normal", left: \(Int(frame.minX)), top: \(Int(frame.minY)), width: \(Int(frame.width)), height: \(Int(frame.height))}]); [made.id, made.tabs[0].id]
        """)
        guard let ids = made as? [Int], ids.count == 2 else { throw Browser.Failure(message: "The browser extension made no window: \(made)") }
        // The extension closes what a client opened when that client leaves, unless it was told to keep it
        _ = try connected().call("session_finish", ["keep": [["tab": String(ids[1]), "status": "deliverable"]]])
        return ids[0]
    }

    /// Loads url in the window's active tab. False when it is still loading at the deadline.
    static func load(window: Int, url: String, timeoutMs: Int) throws -> Bool {
        let done = try run("""
        let t = (await browser.chrome.call("tabs.query", [{windowId: \(window), active: true}]))[0];
        await browser.chrome.call("tabs.update", [t.id, {url: \(quote(url))}]);
        let end = Date.now() + \(timeoutMs), done = false;
        while (!done && Date.now() < end) { await new Promise(r => setTimeout(r, 150)); let n = await browser.chrome.call("tabs.get", [t.id]); done = n.status === "complete" && !n.pendingUrl; }
        done
        """, timeoutMs: timeoutMs + 10_000)
        return done as? Bool ?? false
    }

    static func closeWindow(_ id: Int) throws {
        _ = try run("await browser.chrome.call(\"windows.remove\", [\(id)]); true")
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
