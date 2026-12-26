import Foundation
import CoreGraphics
import AppKit
import ApplicationServices

struct WindowInfo: Codable {
    let wid: UInt32
    let pid: Int32
    let app: String
    let bundleId: String
    let title: String
    let x: Double
    let y: Double
    let w: Double
    let h: Double
    let onScreen: Bool
    let layer: Int
}

struct WindowSelector: Codable {
    var wid: UInt32?
    var pid: Int32?
    var app: String?
    var titleContains: String?
}

enum WindowManager {
    static func listWindows(appFilter: String? = nil, titleFilter: String? = nil, pidFilter: Int32? = nil, includeEmptyTitles: Bool = false) -> [WindowInfo] {
        let opts: CGWindowListOption = [.excludeDesktopElements]
        guard let rawList = CGWindowListCopyWindowInfo(opts, kCGNullWindowID) as? [[String: Any]] else {
            return []
        }

        // Cache running app metadata by PID
        var appMeta: [Int32: (name: String, bundle: String)] = [:]
        for app in NSWorkspace.shared.runningApplications {
            appMeta[app.processIdentifier] = (app.localizedName ?? "", app.bundleIdentifier ?? "")
        }

        var results: [WindowInfo] = []
        results.reserveCapacity(rawList.count)

        for entry in rawList {
            guard let wid = entry[kCGWindowNumber as String] as? UInt32,
                  let pid = entry[kCGWindowOwnerPID as String] as? Int32 else { continue }
            let layer = (entry[kCGWindowLayer as String] as? Int) ?? 0
            if layer != 0 { continue } // standard app windows only

            guard let boundsDict = entry[kCGWindowBounds as String] as? [String: Any],
                  let x = boundsDict["X"] as? Double,
                  let y = boundsDict["Y"] as? Double,
                  let w = boundsDict["Width"] as? Double,
                  let h = boundsDict["Height"] as? Double else { continue }
            if w < 50 || h < 50 { continue }

            let ownerName = (entry[kCGWindowOwnerName as String] as? String) ?? appMeta[pid]?.name ?? ""
            let bundleId = appMeta[pid]?.bundle ?? ""
            let title = (entry[kCGWindowName as String] as? String) ?? ""
            let onScreen = (entry[kCGWindowIsOnscreen as String] as? Bool) ?? false

            if !includeEmptyTitles && title.isEmpty { continue }
            if let pf = pidFilter, pid != pf { continue }
            if let af = appFilter, !af.isEmpty {
                let low = af.lowercased()
                if !ownerName.lowercased().contains(low) && !bundleId.lowercased().contains(low) { continue }
            }
            if let tf = titleFilter, !tf.isEmpty {
                if !title.lowercased().contains(tf.lowercased()) { continue }
            }

            results.append(WindowInfo(
                wid: wid, pid: pid, app: ownerName, bundleId: bundleId,
                title: title, x: x, y: y, w: w, h: h, onScreen: onScreen, layer: layer
            ))
        }
        return results
    }

    static func resolve(_ sel: WindowSelector) -> WindowInfo? {
        if let wid = sel.wid {
            let all = listWindows(includeEmptyTitles: true)
            // A window id names one window. If it is gone, say so: falling through would act on some other window.
            return all.first(where: { $0.wid == wid })
        }
        // No selector is a mistake in the call, not a request for the largest window on screen
        if sel.pid == nil, (sel.app ?? "").isEmpty, (sel.titleContains ?? "").isEmpty { return nil }
        var matches = listWindows(appFilter: sel.app, titleFilter: sel.titleContains, pidFilter: sel.pid, includeEmptyTitles: false)
        if matches.isEmpty, sel.titleContains == nil, (sel.app != nil || sel.pid != nil) {
            matches = listWindows(appFilter: sel.app, titleFilter: nil, pidFilter: sel.pid, includeEmptyTitles: true)
        }
        return matches.sorted { a, b in
            if a.onScreen != b.onScreen { return a.onScreen && !b.onScreen }
            return (a.w * a.h) > (b.w * b.h)
        }.first
    }
}
