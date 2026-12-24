import Foundation
import ApplicationServices

struct ActionRequest: Codable {
    var op: String // press | select | fill | click_at | key | scroll | wait_for | wait_gone | tree | capture | sleep
    var wid: UInt32?
    var pid: Int32?
    var app: String?
    var titleContains: String?
    var scope: String? // content | window
    var snapshotId: String?
    var id: String?
    var role: String?
    var text: String?
    var exactText: String?
    var nth: Int?
    var value: String?
    var selected: Bool?
    var x: Double?
    var y: Double?
    var right: Bool?
    var doubleClick: Bool?
    var deltaX: Int32?
    var deltaY: Int32?
    var key: String?
    var modifiers: [String]?
    var delivery: String? // auto | ax | event
    var timeoutMs: Int?
    var filter: String?
    var interactiveOnly: Bool?
    var outPath: String?
    var maxWidth: Int?
    var ms: Int?
}

struct ActionOutcome: Codable {
    let op: String
    let ok: Bool
    let elapsedMs: Double
    var method: String?
    var message: String?
    var node: NodeInfo?
    var tree: TreeResult?
    var capture: CaptureResult?
}

enum Executor {
    static func runSingle(_ req: ActionRequest, defaultTarget: WindowSelector?) async -> ActionOutcome {
        let t0 = CFAbsoluteTimeGetCurrent()
        func ms() -> Double { ((CFAbsoluteTimeGetCurrent() - t0) * 10000).rounded() / 10 }

        if req.op == "sleep" {
            let dur = max(0, min(req.ms ?? 250, 30_000))
            try? await Task.sleep(nanoseconds: UInt64(dur) * 1_000_000)
            return ActionOutcome(op: req.op, ok: true, elapsedMs: ms(), method: "sleep", message: "slept \(dur)ms")
        }

        let sel = WindowSelector(
            wid: req.wid ?? defaultTarget?.wid,
            pid: req.pid ?? defaultTarget?.pid,
            app: req.app ?? defaultTarget?.app,
            titleContains: req.titleContains ?? defaultTarget?.titleContains
        )
        guard let win = WindowManager.resolve(sel) else {
            return ActionOutcome(op: req.op, ok: false, elapsedMs: ms(), message: "Window not found for selector")
        }
        let scope = req.scope ?? "content"

        switch req.op {
        case "tree":
            if let tr = AXEngine.shared.snapshotTree(
                win: win,
                scope: scope,
                interactiveOnly: req.interactiveOnly ?? false,
                filter: req.filter
            ) {
                return ActionOutcome(op: req.op, ok: true, elapsedMs: ms(), method: "ax", tree: tr)
            }
            return ActionOutcome(op: req.op, ok: false, elapsedMs: ms(), message: "Failed to read AX tree for wid \(win.wid)")

        case "capture":
            let out = req.outPath ?? "/tmp/bgcua-\(win.wid)-\(Int(Date().timeIntervalSince1970 * 1000)).png"
            do {
                let cap = try await WindowCapture.capture(wid: win.wid, outPath: out, maxWidth: req.maxWidth ?? 1280)
                return ActionOutcome(op: req.op, ok: true, elapsedMs: ms(), method: "screencapturekit", capture: cap)
            } catch {
                return ActionOutcome(op: req.op, ok: false, elapsedMs: ms(), message: error.localizedDescription)
            }

        case "wait_for", "wait_gone":
            let wantPresent = (req.op == "wait_for")
            let timeout = Double(req.timeoutMs ?? 6000) / 1000.0
            let deadline = CFAbsoluteTimeGetCurrent() + timeout
            while true {
                let hit = AXEngine.shared.findLiveElement(
                    win: win, scope: scope, role: req.role,
                    textContains: req.text, exactText: req.exactText, nth: req.nth ?? 0
                )
                if wantPresent && hit != nil {
                    return ActionOutcome(op: req.op, ok: true, elapsedMs: ms(), method: "ax_poll", node: hit!.info)
                }
                if !wantPresent && hit == nil {
                    return ActionOutcome(op: req.op, ok: true, elapsedMs: ms(), method: "ax_poll", message: "element gone")
                }
                if CFAbsoluteTimeGetCurrent() >= deadline {
                    return ActionOutcome(op: req.op, ok: false, elapsedMs: ms(), message: "timeout after \(req.timeoutMs ?? 6000)ms")
                }
                try? await Task.sleep(nanoseconds: 100_000_000) // 100ms fast poll
            }

        case "press":
            let target: (el: AXUIElement, info: NodeInfo)?
            if let nid = req.id {
                target = AXEngine.shared.lookup(snapshotId: req.snapshotId, nodeId: nid)
            } else {
                target = AXEngine.shared.findLiveElement(
                    win: win, scope: scope, role: req.role,
                    textContains: req.text, exactText: req.exactText, nth: req.nth ?? 0
                )
            }
            guard let t = target else {
                return ActionOutcome(op: req.op, ok: false, elapsedMs: ms(), message: "Element not found")
            }
            let mode = req.delivery ?? "auto"
            if mode == "auto" || mode == "ax" {
                let res = AXEngine.shared.performAXPress(t.el)
                if res.ok {
                    return ActionOutcome(op: req.op, ok: true, elapsedMs: ms(), method: "ax:\(res.actionUsed ?? "AXPress")", node: t.info)
                }
                if mode == "ax" {
                    return ActionOutcome(op: req.op, ok: false, elapsedMs: ms(), message: "AXPress failed (code \(res.error))", node: t.info)
                }
            }
            // Background PID-targeted coordinate click fallback (resolves hosted XPC element PID when present)
            if let r = AXEngine.shared.copyRect(t.el) ?? t.info.rect {
                let cx = r.x + r.w / 2.0
                let cy = r.y + r.h / 2.0
                let targetPid = AXEngine.shared.elementPid(t.el) ?? win.pid
                let ok = BackgroundInput.clickAt(pid: targetPid, wid: win.wid, x: cx, y: cy, right: req.right ?? false, doubleClick: req.doubleClick ?? false)
                return ActionOutcome(op: req.op, ok: ok, elapsedMs: ms(), method: "cg_pid_click(\(Int(cx)),\(Int(cy)),pid=\(targetPid))", node: t.info)
            }
            return ActionOutcome(op: req.op, ok: false, elapsedMs: ms(), message: "AXPress failed and element has no rect", node: t.info)

        case "select":
            let target: (el: AXUIElement, info: NodeInfo)?
            if let nid = req.id {
                target = AXEngine.shared.lookup(snapshotId: req.snapshotId, nodeId: nid)
            } else {
                target = AXEngine.shared.findLiveElement(
                    win: win, scope: scope, role: req.role,
                    textContains: req.text, exactText: req.exactText, nth: req.nth ?? 0
                )
            }
            guard let t = target else {
                return ActionOutcome(op: req.op, ok: false, elapsedMs: ms(), message: "Element not found for select")
            }
            let wantSelected = req.selected ?? true
            let mode = req.delivery ?? "auto"
            if mode == "auto" || mode == "ax" {
                let res = AXEngine.shared.performAXSelect(t.el, selected: wantSelected)
                if res.ok {
                    return ActionOutcome(op: req.op, ok: true, elapsedMs: ms(), method: res.method ?? "ax:AXSelected", node: t.info)
                }
                if mode == "ax" {
                    return ActionOutcome(op: req.op, ok: false, elapsedMs: ms(), message: "AXSelected failed (code \(res.error))", node: t.info)
                }
            }
            if let r = AXEngine.shared.copyRect(t.el) ?? t.info.rect {
                let cx = r.x + r.w / 2.0
                let cy = r.y + r.h / 2.0
                let targetPid = AXEngine.shared.elementPid(t.el) ?? win.pid
                let ok = BackgroundInput.clickAt(pid: targetPid, wid: win.wid, x: cx, y: cy)
                return ActionOutcome(op: req.op, ok: ok, elapsedMs: ms(), method: "cg_pid_click(\(Int(cx)),\(Int(cy)),pid=\(targetPid))", node: t.info)
            }
            return ActionOutcome(op: req.op, ok: false, elapsedMs: ms(), message: "AXSelected failed and element has no rect", node: t.info)

        case "fill":
            let val = req.value ?? ""
            let target: (el: AXUIElement, info: NodeInfo)?
            if let nid = req.id {
                target = AXEngine.shared.lookup(snapshotId: req.snapshotId, nodeId: nid)
            } else {
                target = AXEngine.shared.findLiveElement(
                    win: win, scope: scope, role: req.role,
                    textContains: req.text, exactText: req.exactText, nth: req.nth ?? 0
                )
            }
            guard let t = target else {
                return ActionOutcome(op: req.op, ok: false, elapsedMs: ms(), message: "Element not found for fill")
            }
            let setRes = AXEngine.shared.performAXSetValue(t.el, value: val)
            if setRes.ok {
                return ActionOutcome(op: req.op, ok: true, elapsedMs: ms(), method: "ax:AXSetValue", node: t.info)
            }
            let targetPid = AXEngine.shared.elementPid(t.el) ?? win.pid
            _ = AXEngine.shared.performAXFocus(t.el)
            _ = BackgroundInput.pressKey(pid: targetPid, wid: win.wid, key: "a", modifiers: ["cmd"])
            let ok = BackgroundInput.typeText(pid: targetPid, wid: win.wid, text: val)
            return ActionOutcome(op: req.op, ok: ok, elapsedMs: ms(), method: "cg_pid_type(pid=\(targetPid))", node: t.info)

        case "click_at":
            guard let rx = req.x, let ry = req.y else {
                return ActionOutcome(op: req.op, ok: false, elapsedMs: ms(), message: "x and y required (window-relative)")
            }
            let gx = win.x + rx
            let gy = win.y + ry
            let targetPid = AXEngine.shared.pidAtPoint(win: win, x: gx, y: gy)
            let ok = BackgroundInput.clickAt(pid: targetPid, wid: win.wid, x: gx, y: gy, right: req.right ?? false, doubleClick: req.doubleClick ?? false)
            return ActionOutcome(op: req.op, ok: ok, elapsedMs: ms(), method: "cg_pid_click(\(Int(gx)),\(Int(gy)),pid=\(targetPid))")

        case "scroll":
            let gx = win.x + (req.x ?? (win.w / 2.0))
            let gy = win.y + (req.y ?? (win.h / 2.0))
            let targetPid = AXEngine.shared.pidAtPoint(win: win, x: gx, y: gy)
            let ok = BackgroundInput.scrollAt(pid: targetPid, wid: win.wid, x: gx, y: gy, deltaY: req.deltaY ?? -240, deltaX: req.deltaX ?? 0)
            return ActionOutcome(op: req.op, ok: ok, elapsedMs: ms(), method: "cg_pid_scroll(pid=\(targetPid))")

        case "key":
            guard let k = req.key else {
                return ActionOutcome(op: req.op, ok: false, elapsedMs: ms(), message: "key required")
            }
            let ok = BackgroundInput.pressKey(pid: win.pid, wid: win.wid, key: k, modifiers: req.modifiers ?? [])
            return ActionOutcome(op: req.op, ok: ok, elapsedMs: ms(), method: "cg_pid_key")

        default:
            return ActionOutcome(op: req.op, ok: false, elapsedMs: ms(), message: "Unknown op: \(req.op)")
        }
    }

    static func runBatch(_ steps: [ActionRequest], defaultTarget: WindowSelector?, stopOnError: Bool = true) async -> [ActionOutcome] {
        var out: [ActionOutcome] = []
        for step in steps {
            let r = await runSingle(step, defaultTarget: defaultTarget)
            out.append(r)
            if stopOnError && !r.ok { break }
        }
        return out
    }
}
