import Foundation
import ApplicationServices
import CoreGraphics
import AppKit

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
    let selected: Bool?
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
        AXUIElementSetMessagingTimeout(appEl, 1.0)
        AXUIElementSetAttributeValue(appEl, "AXEnhancedUserInterface" as CFString, kCFBooleanTrue)
        AXUIElementSetAttributeValue(appEl, "AXManualAccessibility" as CFString, kCFBooleanTrue)
        enhancedPids.insert(pid)
    }

    func elementPid(_ el: AXUIElement) -> Int32? {
        var pid: pid_t = 0
        guard AXUIElementGetPid(el, &pid) == .success, pid > 0 else { return nil }
        return pid
    }

    func pidAtPoint(win: WindowInfo, x: Double, y: Double) -> Int32 {
        ensureEnhancedUI(pid: win.pid)
        let appEl = AXUIElementCreateApplication(win.pid)
        var hitEl: AXUIElement?
        if AXUIElementCopyElementAtPosition(appEl, Float(x), Float(y), &hitEl) == .success,
           let el = hitEl,
           let elPid = elementPid(el) {
            return elPid
        }
        return win.pid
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
        // Never guess between several windows: the wrong one may be the one the user is in
        return axWindows.count == 1 ? axWindows[0] : nil
    }

    func dockFrame() -> CGRect? {
        guard let dock = NSRunningApplication.runningApplications(withBundleIdentifier: "com.apple.dock").first else { return nil }
        let list = copyChildren(AXUIElementCreateApplication(dock.processIdentifier)).first { copyString($0, kAXRoleAttribute) == "AXList" }
        return list.flatMap(copyRect).map { CGRect(x: $0.x, y: $0.y, width: $0.w, height: $0.h) }
    }

    // MARK: - Page text

    /// The window's content as plain text, one line per block. Far smaller than a tree when the point is to read.
    func readText(win: WindowInfo, scope: String, maxChars: Int) -> (text: String, truncated: Bool)? {
        guard let axWin = findAXWindow(win: win) else { return nil }
        let root = (scope == "window") ? axWin : findContentRoot(window: axWin)
        let inline: Set<String> = ["AXStaticText", "AXLink", "AXButton", "AXImage"]
        let leafLabelRoles: Set<String> = ["AXButton", "AXLink", "AXMenuItem", "AXCheckBox", "AXRadioButton", "AXHeading"]
        let attrs = [kAXRoleAttribute as String, kAXValueAttribute as String, kAXTitleAttribute as String, kAXChildrenAttribute as String]
        var lines: [String] = []
        var line = "", count = 0, walked = 0, truncated = false

        func flush() {
            let s = line.split(whereSeparator: \.isWhitespace).joined(separator: " ")
            line = ""
            if s.isEmpty { return }
            lines.append(s)
            count += s.count + 1
        }
        func walk(_ el: AXUIElement, _ depth: Int) {
            if truncated || depth > 80 { return }
            walked += 1
            if count >= maxChars || walked > 40_000 { truncated = true; return }
            let a = copyMultiple(el, attrs)
            let role = (a[kAXRoleAttribute as String] as? String) ?? ""
            if skipSubtreeRoles.contains(role) { return }
            if role == "AXStaticText" {
                let s = extractValueString(a[kAXValueAttribute as String]) ?? (a[kAXTitleAttribute as String] as? String) ?? ""
                line += " " + s
                return
            }
            let block = !inline.contains(role)
            if block { flush() }
            let beforeLines = lines.count
            let beforeLineLen = line.count
            let children = (a[kAXChildrenAttribute as String] as? [AXUIElement]) ?? []
            for c in children { walk(c, depth + 1) }
            // Leaf interactive controls (e.g. ARIA buttons/links whose text lives only on AXTitle)
            if lines.count == beforeLines && line.count == beforeLineLen && leafLabelRoles.contains(role) {
                if let t = trimStr(a[kAXTitleAttribute as String] as? String) {
                    line += " " + t
                }
            }
            if block { flush() }
        }
        walk(root, 0)
        flush()
        let text = lines.joined(separator: "\n")
        return (String(text.prefix(maxChars)), truncated || text.count > maxChars)
    }

    /// Screen rect of the window's AXWebArea in macOS logical points (1:1 with CDP viewport DIP coordinates), or nil for non-web windows.
    func webAreaRect(win: WindowInfo) -> RectInfo? {
        guard let axWin = findAXWindow(win: win) else { return nil }
        guard let webArea = findWebArea(window: axWin) else { return nil }
        return copyRect(webArea)
    }

    private func findWebArea(window: AXUIElement) -> AXUIElement? {
        var queue: [(AXUIElement, Int)] = [(window, 0)]
        var visited = 0
        while !queue.isEmpty && visited < 120 {
            let (el, depth) = queue.removeFirst()
            visited += 1
            let role = copyString(el, kAXRoleAttribute) ?? ""
            if role == "AXWebArea" { return el }
            if depth < 8 {
                for child in copyChildren(el) {
                    let cRole = copyString(child, kAXRoleAttribute) ?? ""
                    if cRole == "AXToolbar" || cRole == "AXTabGroup" { continue }
                    queue.append((child, depth + 1))
                }
            }
        }
        return nil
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
        let filterParts: [String] = filterLow?.split(separator: "|").map { String($0) } ?? []
        let walkAttrs: [String] = [
            kAXRoleAttribute as String,
            kAXSubroleAttribute as String,
            kAXTitleAttribute as String,
            kAXDescriptionAttribute as String,
            kAXValueAttribute as String,
            kAXChildrenAttribute as String
        ]
        let detailAttrs: [String] = [
            kAXPositionAttribute as String,
            kAXSizeAttribute as String,
            kAXEnabledAttribute as String,
            kAXFocusedAttribute as String,
            kAXSelectedAttribute as String
        ]
        var walked = 0
        var idCounter = 0

        func walk(_ el: AXUIElement, depth: Int) {
            if depth > maxDepth || nodes.count >= maxNodes || walked > 6000 { return }
            walked += 1

            let attrs = copyMultiple(el, walkAttrs)
            let role = (attrs[kAXRoleAttribute as String] as? String) ?? copyString(el, kAXRoleAttribute) ?? ""
            if skipSubtreeRoles.contains(role) { return }

            let subrole = attrs[kAXSubroleAttribute as String] as? String
            let title = trimStr(attrs[kAXTitleAttribute as String] as? String)
            let desc = trimStr(attrs[kAXDescriptionAttribute as String] as? String)
            let val = trimStr(extractValueString(attrs[kAXValueAttribute as String]))
            let children = (attrs[kAXChildrenAttribute as String] as? [AXUIElement]) ?? []

            let hasContent = (title != nil) || (desc != nil) || (val != nil)
            let roleInteractive = interactiveRoles.contains(role)
            let isRowRole = (role == "AXRow" || role == "AXOutlineRow")

            var filterPassed = true
            var roleMatchedFilter = false
            if !filterParts.isEmpty {
                let roleLow = role.lowercased()
                roleMatchedFilter = filterParts.contains(where: { roleLow.contains($0) })
                let hay = "\(roleLow) \((subrole ?? "").lowercased()) \((title ?? "").lowercased()) \((desc ?? "").lowercased()) \((val ?? "").lowercased())"
                filterPassed = roleMatchedFilter || filterParts.contains(where: { hay.contains($0) })
            }

            if filterPassed {
                var actions: [String]? = nil
                var isInteractive = roleInteractive
                if !isInteractive {
                    if interactiveOnly || (!hasContent && !isRowRole) {
                        let a = copyActions(el)
                        actions = a
                        isInteractive = a.contains(kAXPressAction as String)
                    }
                }

                let include: Bool
                if interactiveOnly {
                    include = isInteractive || (isRowRole && roleMatchedFilter)
                } else {
                    include = isInteractive || (hasContent && role != "AXGenericElement") || (isRowRole && roleMatchedFilter)
                }

                if include {
                    idCounter += 1
                    let nid = "e\(idCounter)"
                    let finalActions = actions ?? copyActions(el)
                    let details = copyMultiple(el, detailAttrs)
                    let rect = extractRect(posRef: details[kAXPositionAttribute as String], sizeRef: details[kAXSizeAttribute as String])
                    let enabled = extractBool(details[kAXEnabledAttribute as String]) ?? true
                    let focused = extractBool(details[kAXFocusedAttribute as String]) ?? false
                    let selected = extractBool(details[kAXSelectedAttribute as String])
                    let info = NodeInfo(
                        id: nid,
                        role: role,
                        subrole: subrole,
                        title: title,
                        desc: desc,
                        value: val,
                        enabled: enabled,
                        focused: focused,
                        selected: selected,
                        actions: finalActions,
                        rect: rect
                    )
                    nodes.append(info)
                    cacheForSnap[nid] = (el, info)
                }
            }

            if depth < maxDepth && nodes.count < maxNodes {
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
        let walkAttrs: [String] = [
            kAXRoleAttribute as String,
            kAXTitleAttribute as String,
            kAXDescriptionAttribute as String,
            kAXValueAttribute as String,
            kAXChildrenAttribute as String
        ]
        var matchIndex = 0
        var found: (AXUIElement, NodeInfo)? = nil
        var walked = 0

        func walk(_ el: AXUIElement, depth: Int) {
            if found != nil || depth > 28 || walked > 6000 { return }
            walked += 1
            let attrs = copyMultiple(el, walkAttrs)
            let r = (attrs[kAXRoleAttribute as String] as? String) ?? copyString(el, kAXRoleAttribute) ?? ""
            if skipSubtreeRoles.contains(r) { return }

            let title = trimStr(attrs[kAXTitleAttribute as String] as? String)
            let desc = trimStr(attrs[kAXDescriptionAttribute as String] as? String)
            let val = trimStr(extractValueString(attrs[kAXValueAttribute as String]))
            let children = (attrs[kAXChildrenAttribute as String] as? [AXUIElement]) ?? []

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
                if !hay.contains(tl) {
                    let parts = tl.split(separator: "|").map { String($0) }.filter { !$0.isEmpty }
                    if parts.count <= 1 || !parts.contains(where: { hay.contains($0) }) {
                        ok = false
                    }
                }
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
                        selected: copyBool(el, kAXSelectedAttribute),
                        actions: copyActions(el),
                        rect: copyRect(el)
                    )
                    found = (el, info)
                    return
                }
                matchIndex += 1
            }

            for c in children {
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

    func performAXSelect(_ el: AXUIElement, selected: Bool = true) -> (ok: Bool, method: String?, error: Int32) {
        var cur: AXUIElement? = el
        var lastErr: AXError = .attributeUnsupported
        for hop in 0...6 {
            guard let node = cur else { break }
            var settable = DarwinBoolean(false)
            let check = AXUIElementIsAttributeSettable(node, kAXSelectedAttribute as CFString, &settable)
            if check == .success && settable.boolValue {
                let err = AXUIElementSetAttributeValue(
                    node,
                    kAXSelectedAttribute as CFString,
                    selected ? kCFBooleanTrue : kCFBooleanFalse
                )
                if err == .success {
                    let role = copyString(node, kAXRoleAttribute) ?? "AXElement"
                    return (true, "ax:AXSelected(\(role),hop=\(hop))", 0)
                }
                lastErr = err
            }

            let role = copyString(node, kAXRoleAttribute) ?? ""
            if (role == "AXRow" || role == "AXOutlineRow"),
               let parent = copyElement(node, kAXParentAttribute) {
                var rowsSettable = DarwinBoolean(false)
                if AXUIElementIsAttributeSettable(parent, kAXSelectedRowsAttribute as CFString, &rowsSettable) == .success && rowsSettable.boolValue {
                    let newRows: [AXUIElement] = selected ? [node] : []
                    let err = AXUIElementSetAttributeValue(parent, kAXSelectedRowsAttribute as CFString, newRows as CFArray)
                    if err == .success {
                        return (true, "ax:AXSelectedRows(\(role),hop=\(hop))", 0)
                    }
                    lastErr = err
                }
            }
            cur = copyElement(node, kAXParentAttribute)
        }
        return (false, nil, lastErr.rawValue)
    }

    // MARK: - Helpers
    private func copyMultiple(_ el: AXUIElement, _ attrs: [String]) -> [String: CFTypeRef] {
        var valuesRef: CFArray?
        let err = AXUIElementCopyMultipleAttributeValues(el, attrs as CFArray, [], &valuesRef)
        guard err == .success, let arr = valuesRef as? [AnyObject], arr.count == attrs.count else {
            return [:]
        }
        var out: [String: CFTypeRef] = [:]
        out.reserveCapacity(attrs.count)
        for (idx, val) in arr.enumerated() {
            let tid = CFGetTypeID(val)
            if tid == CFNullGetTypeID() { continue }
            if tid == AXValueGetTypeID() {
                let axVal = val as! AXValue
                if AXValueGetType(axVal) == .axError { continue }
            }
            out[attrs[idx]] = val
        }
        return out
    }

    private func copyElement(_ el: AXUIElement, _ attr: String) -> AXUIElement? {
        var ref: CFTypeRef?
        guard AXUIElementCopyAttributeValue(el, attr as CFString, &ref) == .success, let val = ref else { return nil }
        guard CFGetTypeID(val) == AXUIElementGetTypeID() else { return nil }
        return (val as! AXUIElement)
    }

    private func extractValueString(_ ref: CFTypeRef?) -> String? {
        guard let v = ref else { return nil }
        if let s = v as? String { return s }
        if let n = v as? NSNumber { return n.stringValue }
        return nil
    }

    private func extractBool(_ ref: CFTypeRef?) -> Bool? {
        guard let v = ref else { return nil }
        if let b = v as? Bool { return b }
        if let n = v as? NSNumber { return n.boolValue }
        return nil
    }

    private func extractRect(posRef: CFTypeRef?, sizeRef: CFTypeRef?) -> RectInfo? {
        guard let pVal = posRef, let sVal = sizeRef,
              CFGetTypeID(pVal) == AXValueGetTypeID(),
              CFGetTypeID(sVal) == AXValueGetTypeID() else { return nil }
        var pt = CGPoint.zero
        var sz = CGSize.zero
        guard AXValueGetValue(pVal as! AXValue, .cgPoint, &pt),
              AXValueGetValue(sVal as! AXValue, .cgSize, &sz) else { return nil }
        if sz.width <= 0 || sz.height <= 0 { return nil }
        return RectInfo(x: pt.x.rounded(), y: pt.y.rounded(), w: sz.width.rounded(), h: sz.height.rounded())
    }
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
