import Foundation
import CoreGraphics

// Background browser windows: open one behind everything, load pages in it, close it. Reading and acting on it is the
// rest of bgcua's job.
//
// The rule is that the person at the Mac never notices: not a window in front for an instant, not one lost keystroke.
// Measured with tests/focus_probe.swift, these all break it, because the browser makes itself the front app: cmd+n, the
// New Window menu item, an Apple event that makes a window, and an Apple event that sets a tab's URL. So every step
// here is an extension call (Bridge.swift), which does none of that.
enum Browser {
    struct Failure: Error { let message: String }

    // The CLI is a new process each call, so what bgcua opened is kept on disk: CGWindowID -> the browser's window id.
    private struct Owned: Codable { let wid: UInt32; let pid: Int32; let browserId: Int }

    private static let ownedDir = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("bgcua/windows", isDirectory: true)

    private static func ownedFile(_ wid: UInt32) -> URL { ownedDir.appendingPathComponent("\(wid).json") }

    private static func owned(_ win: WindowInfo) -> Owned? {
        guard let d = try? Data(contentsOf: ownedFile(win.wid)),
              let o = try? JSONDecoder().decode(Owned.self, from: d), o.pid == win.pid else { return nil }
        return o
    }

    /// Chrome window id for a window opened by bgcua_open, or nil.
    static func ownedBrowserId(_ win: WindowInfo) -> Int? {
        owned(win)?.browserId
    }

    /// True for Chromium-family browsers that can host the BrowserMCP extension.
    static func isChromium(_ win: WindowInfo) -> Bool {
        let b = win.bundleId.lowercased()
        return b.contains("chrome") || b.contains("chromium") || b.contains("brave") || b.contains("arc") || b.contains("edge")
    }

    /// Resolves the browser window id for CDP input routing: exact owned id first, else a unique bounds+title match.
    static func resolveBrowserId(_ win: WindowInfo) -> Int? {
        if let id = ownedBrowserId(win) { return id }
        guard isChromium(win) else { return nil }
        return try? Bridge.findWindow(bounds: CGRect(x: win.x, y: win.y, width: win.w, height: win.h), title: win.title)
    }

    /// Why an op must not touch this window now, or nil. The person at the Mac can move into a window bgcua opened;
    /// while it is the one in front of them, it is theirs.
    static func blocked(_ win: WindowInfo) -> String? {
        guard owned(win) != nil, let front = Front.now(), front.wid == win.wid else { return nil }
        return "wid \(win.wid) is the window the user is working in now. Leave it and open another with op=open"
    }

    static func open(url: String, width: Double?, height: Double?, timeoutMs: Int) async throws -> (win: WindowInfo, loaded: Bool) {
        try check(url)
        // The blank page's title is its address, which tells this window apart from one another agent opens meanwhile
        let token = "bgcua" + UUID().uuidString.prefix(8) // short: long titles are cut in the middle
        let id = try Bridge.makeWindow(url: "about:blank#\(token)", frame: place(CGSize(width: width ?? 1200, height: height ?? 800)))
        do {
            let win = try await find(token)
            try FileManager.default.createDirectory(at: ownedDir, withIntermediateDirectories: true)
            try JSONEncoder().encode(Owned(wid: win.wid, pid: win.pid, browserId: id)).write(to: ownedFile(win.wid))
            return (win, try Bridge.load(window: id, url: url, timeoutMs: timeoutMs))
        } catch {
            try? Bridge.closeWindow(id) // never leave a window nobody owns
            throw error
        }
    }

    static func navigate(_ win: WindowInfo, url: String, timeoutMs: Int) throws -> Bool {
        try check(url)
        return try Bridge.load(window: try requireOwned(win).browserId, url: url, timeoutMs: timeoutMs)
    }

    static func close(_ win: WindowInfo) throws {
        try Bridge.closeWindow(try requireOwned(win).browserId)
        try? FileManager.default.removeItem(at: ownedFile(win.wid))
    }

    private static func requireOwned(_ win: WindowInfo) throws -> Owned {
        guard let o = owned(win) else {
            throw Failure(message: "wid \(win.wid) was not opened by bgcua, so it may be the user's. Use op=open to get a window of your own")
        }
        return o
    }

    /// Where to put the window. macOS tells an app when a window is wholly covered, and the browser then stops drawing it:
    /// its screenshot goes black and its Accessibility tree loses the page. Apps do not cover the strip the Dock sits on,
    /// so a window whose bottom edge ends behind the Dock is never wholly covered, and the Dock hides that edge.
    private static func place(_ size: CGSize) -> CGRect {
        guard let dock = AXEngine.shared.dockFrame(), dock.width > dock.height, size.width <= dock.width else {
            return CGRect(origin: CGPoint(x: 40, y: 60), size: size)
        }
        return CGRect(x: dock.midX - size.width / 2, y: dock.minY + dock.height * 0.6 - size.height, width: size.width, height: size.height)
    }

    private static func check(_ url: String) throws {
        guard let scheme = URL(string: url)?.scheme?.lowercased(), ["http", "https"].contains(scheme) else {
            throw Failure(message: "url must be a full http(s) address")
        }
    }

    private static func find(_ token: String) async throws -> WindowInfo {
        for _ in 0..<100 {
            if let w = WindowManager.listWindows(titleFilter: token).first { return w }
            try? await Task.sleep(nanoseconds: 30_000_000)
        }
        throw Failure(message: "The new window never appeared")
    }
}
