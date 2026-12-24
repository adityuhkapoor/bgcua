import Foundation
import ApplicationServices
import CoreGraphics

// Standard macOS private AX bridge for matching an AXUIElement window to its CGWindowID
@_silgen_name("_AXUIElementGetWindow")
func _AXUIElementGetWindow(_ element: AXUIElement, _ windowID: UnsafeMutablePointer<CGWindowID>) -> AXError

struct RectInfo: Codable {
    let x: Double
    let y: Double
    let w: Double
    let h: Double
}

struct NodeInfo: Codable {
    let id: String
    let role: String
    let subrole: String?
    let title: String?
    let desc: String?
    let value: String?
    let enabled: Bool
    let focused: Bool
    let actions: [String]
    let rect: RectInfo?
}

struct TreeResult: Codable {
    let snapshotId: String
    let wid: UInt32
    let pid: Int32
    let title: String
    let scope: String
    let elapsedMs: Double
    let totalWalked: Int
    let returned: Int
    let nodes: [NodeInfo]
}

final class AXEngine {
    static let shared = AXEngine()

    private var enhancedPids = Set<Int32>()
    private var snapshotSeq = 0
    private var elementCache: [String: [String: (el: AXUIElement, info: NodeInfo)]] = [:]
    private let maxCachedSnapshots = 12
    private var snapshotOrder: [String] = []

    private let interactiveRoles: Set<String> = [
        "AXButton", "AXLink", "AXCheckBox", "AXRadioButton", "AXTextField",
        "AXTextArea", "AXComboBox", "AXPopUpButton", "AXMenuButton", "AXMenuItem",
        "AXTab", "AXSwitch", "AXSlider", "AXDisclosureTriangle", "AXIncrementor",
        "AXSearchField", "AXSecureTextField"
    ]

    private let skipSubtreeRoles: Set<String> = [
        "AXMenuBar"
    ]

    func ensureEnhancedUI(pid: Int32) {
        if enhancedPids.contains(pid) { return }
        let appEl = AXUIElementCreateApplication(pid)
        AXUIElementSetAttributeValue(appEl, "AXEnhancedUserInterface" as CFString, kCFBooleanTrue)
        AXUIElementSetAttributeValue(appEl, "AXManualAccessibility" as CFString, kCFBooleanTrue)
        enhancedPids.insert(pid)
    }

    func findAXWindow(win: WindowInfo) -> AXUIElement? {
        ensureEnhancedUI(pid: win.pid)
        let appEl = AXUIElementCreateApplication(win.pid)
        var windowsRef: CFTypeRef?
        let err = AXUIElementCopyAttributeValue(appEl, kAXWindowsAttribute as CFString, &windowsRef)
        guard err == .success, let axWindows = windowsRef as? [AXUIElement] else { return nil }

        // 1. Exact CGWindowID match via _AXUIElementGetWindow
        for w in axWindows {
            var wid: CGWindowID = 0
            if _AXUIElementGetWindow(w, &wid) == .success && wid == win.wid {
                return w
            }
        }
        // 2. Fallback: title match
        for w in axWindows {
            if let t = copyString(w, kAXTitleAttribute), !win.title.isEmpty, t.contains(win.title) || win.title.contains(t) {
                return w
            }
        }
        return axWindows.first
    }

    private func findContentRoot(window: AXUIElement) -> AXUIElement {
        // BFS up to depth 8 for an open dialog/sheet or AXWebArea so we skip Chrome bookmarks/tabs
        var queue: [(AXUIElement, Int)] = [(window, 0)]
        var webArea: AXUIElement? = nil
        var visited = 0

        while !queue.isEmpty && visited < 120 {
            let (el, depth) = queue.removeFirst()
            visited += 1
            let role = copyString(el, kAXRoleAttribute) ?? ""
            if role == "AXSheet" { return el }
            if role == "AXWebArea" {
                webArea = el
                break
            }
            if depth < 8 {
                for child in copyChildren(el) {
                    let cRole = copyString(child, kAXRoleAttribute) ?? ""
                    if cRole == "AXToolbar" || cRole == "AXTabGroup" { continue }
                    queue.append((child, depth + 1))
                }
            }
        }
        return webArea ?? window
    }

    func snapshotTree(
        win: WindowInfo,
        scope: String = "content",
        interactiveOnly: Bool = false,
        filter: String? = nil,
        maxDepth: Int = 28,
        maxNodes: Int = 400
    ) -> TreeResult? {
        let t0 = CFAbsoluteTimeGetCurrent()
        guard let axWin = findAXWindow(win: win) else { return nil }

        let root: AXUIElement = (scope == "window") ? axWin : findContentRoot(window: axWin)

        snapshotSeq += 1
        let snapId = "s\(snapshotSeq)"
        var cacheForSnap: [String: (el: AXUIElement, info: NodeInfo)] = [:]
        var nodes: [NodeInfo] = []
        nodes.reserveCapacity(min(maxNodes, 256))

        let filterLow = filter?.lowercased()
        var walked = 0
        var idCounter = 0

        func walk(_ el: AXUIElement, depth: Int) {
            if depth > maxDepth || nodes.count >= maxNodes || walked > 6000 { return }
            walked += 1

            let role = copyString(el, kAXRoleAttribute) ?? ""
            if skipSubtreeRoles.contains(role) { return }

            let subrole = copyString(el, kAXSubroleAttribute)
            let title = trimStr(copyString(el, kAXTitleAttribute))
            let desc = trimStr(copyString(el, kAXDescriptionAttribute))
            let val = trimStr(copyValueString(el))
            let actions = copyActions(el)
            let isInteractive = interactiveRoles.contains(role) || actions.contains(kAXPressAction as String)
            let hasContent = (title != nil) || (desc != nil) || (val != nil)

            var include = false
            if interactiveOnly {
                include = isInteractive
            } else {
                include = isInteractive || (hasContent && role != "AXGenericElement")
            }

            if include, let fl = filterLow, !fl.isEmpty {
                let hay = "\(role) \(subrole ?? "") \(title ?? "") \(desc ?? "") \(val ?? "")".lowercased()
                let parts = fl.split(separator: "|").map { String($0) }
                include = parts.contains(where: { hay.contains($0) })
            }

            if include {
                idCounter += 1
                let nid = "e\(idCounter)"
                let rect = copyRect(el)
                let enabled = copyBool(el, kAXEnabledAttribute) ?? true
                let focused = copyBool(el, kAXFocusedAttribute) ?? false
                let info = NodeInfo(
                    id: nid,
                    role: role,
                    subrole: subrole,
                    title: title,
                    desc: desc,
                    value: val,
                    enabled: enabled,
                    focused: focused,
                    actions: actions,
                    rect: rect
                )
                nodes.append(info)
                cacheForSnap[nid] = (el, info)
            }

            if depth < maxDepth && nodes.count < maxNodes {
                let children = copyChildren(el)
                for c in children {
                    walk(c, depth: depth + 1)
                    if nodes.count >= maxNodes { break }
                }
            }
        }

        walk(root, depth: 0)

        elementCache[snapId] = cacheForSnap
        snapshotOrder.append(snapId)
        if snapshotOrder.count > maxCachedSnapshots {
            let old = snapshotOrder.removeFirst()
            elementCache.removeValue(forKey: old)
        }

        let elapsed = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
        return TreeResult(
            snapshotId: snapId,
            wid: win.wid,
            pid: win.pid,
            title: win.title,
            scope: scope,
            elapsedMs: (elapsed * 10).rounded() / 10,
            totalWalked: walked,
            returned: nodes.count,
            nodes: nodes
        )
    }

    func lookup(snapshotId: String?, nodeId: String) -> (el: AXUIElement, info: NodeInfo)? {
        if let sid = snapshotId, let item = elementCache[sid]?[nodeId] {
            return item
        }
        // Fallback: latest snapshot
        if let latest = snapshotOrder.last, let item = elementCache[latest]?[nodeId] {
            return item
        }
        return nil
    }

    func findLiveElement(
        win: WindowInfo,
        scope: String = "content",
        role: String? = nil,
        textContains: String? = nil,
        exactText: String? = nil,
        nth: Int = 0
    ) -> (el: AXUIElement, info: NodeInfo)? {
        guard let axWin = findAXWindow(win: win) else { return nil }
        let root = (scope == "window") ? axWin : findContentRoot(window: axWin)
        let roleLow = role?.lowercased()
        let textLow = textContains?.lowercased()
        let exactLow = exactText?.lowercased()
        var matchIndex = 0
        var found: (AXUIElement, NodeInfo)? = nil
        var walked = 0

        func walk(_ el: AXUIElement, depth: Int) {
            if found != nil || depth > 28 || walked > 6000 { return }
            walked += 1
            let r = copyString(el, kAXRoleAttribute) ?? ""
            if skipSubtreeRoles.contains(r) { return }

            let title = trimStr(copyString(el, kAXTitleAttribute))
            let desc = trimStr(copyString(el, kAXDescriptionAttribute))
            let val = trimStr(copyValueString(el))

            var ok = true
            if let rl = roleLow, !rl.isEmpty {
                if !r.lowercased().contains(rl) { ok = false }
            }
            if ok, let elx = exactLow, !elx.isEmpty {
                let candidates = [title, desc, val].compactMap { $0?.lowercased() }
                if !candidates.contains(elx) { ok = false }
            }
            if ok, let tl = textLow, !tl.isEmpty {
                let hay = "\(title ?? "") \(desc ?? "") \(val ?? "")".lowercased()
                if !hay.contains(tl) { ok = false }
            }

            if ok {
                if matchIndex == nth {
                    let info = NodeInfo(
                        id: "live",
                        role: r,
                        subrole: copyString(el, kAXSubroleAttribute),
                        title: title,
                        desc: desc,
                        value: val,
                        enabled: copyBool(el, kAXEnabledAttribute) ?? true,
                        focused: copyBool(el, kAXFocusedAttribute) ?? false,
                        actions: copyActions(el),
                        rect: copyRect(el)
                    )
                    found = (el, info)
                    return
                }
                matchIndex += 1
            }

            for c in copyChildren(el) {
                walk(c, depth: depth + 1)
                if found != nil { return }
            }
        }

        walk(root, depth: 0)
        return found
    }

    func performAXPress(_ el: AXUIElement) -> (ok: Bool, actionUsed: String?, error: Int32) {
        let actions = copyActions(el)
        let preferred = [kAXPressAction as String, kAXConfirmAction as String, kAXPickAction as String, kAXShowMenuAction as String]
        for act in preferred {
            if actions.contains(act) {
                let err = AXUIElementPerformAction(el, act as CFString)
                if err == .success { return (true, act, 0) }
            }
        }
        let err = AXUIElementPerformAction(el, kAXPressAction as CFString)
        return (err == .success, err == .success ? (kAXPressAction as String) : nil, err.rawValue)
    }

    func performAXSetValue(_ el: AXUIElement, value: String) -> (ok: Bool, error: Int32) {
        var settable = DarwinBoolean(false)
        let check = AXUIElementIsAttributeSettable(el, kAXValueAttribute as CFString, &settable)
        guard check == .success && settable.boolValue else {
            return (false, check.rawValue)
        }
        let err = AXUIElementSetAttributeValue(el, kAXValueAttribute as CFString, value as CFString)
        return (err == .success, err.rawValue)
    }

    func performAXFocus(_ el: AXUIElement) -> Bool {
        return AXUIElementSetAttributeValue(el, kAXFocusedAttribute as CFString, kCFBooleanTrue) == .success
    }

    // MARK: - Helpers
    private func copyString(_ el: AXUIElement, _ attr: String) -> String? {
        var ref: CFTypeRef?
        guard AXUIElementCopyAttributeValue(el, attr as CFString, &ref) == .success else { return nil }
        return ref as? String
    }

    private func copyValueString(_ el: AXUIElement) -> String? {
        var ref: CFTypeRef?
        guard AXUIElementCopyAttributeValue(el, kAXValueAttribute as CFString, &ref) == .success, let v = ref else { return nil }
        if let s = v as? String { return s }
        if let n = v as? NSNumber { return n.stringValue }
        return nil
    }

    private func copyBool(_ el: AXUIElement, _ attr: String) -> Bool? {
        var ref: CFTypeRef?
        guard AXUIElementCopyAttributeValue(el, attr as CFString, &ref) == .success else { return nil }
        if let b = ref as? Bool { return b }
        if let n = ref as? NSNumber { return n.boolValue }
        return nil
    }

    private func copyChildren(_ el: AXUIElement) -> [AXUIElement] {
        var ref: CFTypeRef?
        guard AXUIElementCopyAttributeValue(el, kAXChildrenAttribute as CFString, &ref) == .success,
              let arr = ref as? [AXUIElement] else { return [] }
        return arr
    }

    private func copyActions(_ el: AXUIElement) -> [String] {
        var names: CFArray?
        guard AXUIElementCopyActionNames(el, &names) == .success, let arr = names as? [String] else { return [] }
        return arr
    }

    func copyRect(_ el: AXUIElement) -> RectInfo? {
        var posRef: CFTypeRef?
        var sizeRef: CFTypeRef?
        guard AXUIElementCopyAttributeValue(el, kAXPositionAttribute as CFString, &posRef) == .success,
              AXUIElementCopyAttributeValue(el, kAXSizeAttribute as CFString, &sizeRef) == .success,
              let pVal = posRef, let sVal = sizeRef else { return nil }
        var pt = CGPoint.zero
        var sz = CGSize.zero
        guard AXValueGetValue(pVal as! AXValue, .cgPoint, &pt),
              AXValueGetValue(sVal as! AXValue, .cgSize, &sz) else { return nil }
        if sz.width <= 0 || sz.height <= 0 { return nil }
        return RectInfo(x: pt.x.rounded(), y: pt.y.rounded(), w: sz.width.rounded(), h: sz.height.rounded())
    }

    private func trimStr(_ s: String?) -> String? {
        guard let s = s?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty else { return nil }
        if s.count > 260 { return String(s.prefix(260)) + "..." }
        return s
    }
}
