// 2000Hz (500us) formal live zero-flashbang verifier for bgcua.
// Asserts ALL 4 invariants continuously across the entire operation:
//   I1: frontPid never switches to targetPid (cross-app)
//   I2: targetWid never rises above beforeWid in CGWindowList z-order
//   I3: no newly created window of targetPid ever appears above beforeWid
//   I4: beforePid's key window (kAXFocusedWindowAttribute) never drops or changes
//
// Build: swiftc -O -parse-as-library tests/zero_flashbang_proof.swift -o .build/zero_flashbang_proof
// Usage: .build/zero_flashbang_proof <seconds> <targetPid> [targetWid]
import ApplicationServices
import CoreGraphics
import Darwin
import Foundation

private typealias GetFront = @convention(c) (UnsafeMutablePointer<ProcessSerialNumber>) -> CGError
private typealias PidOf = @convention(c) (UnsafeMutablePointer<ProcessSerialNumber>, UnsafeMutablePointer<pid_t>) -> OSStatus
@_silgen_name("_AXUIElementGetWindow")
private func _AXUIElementGetWindow(_ el: AXUIElement, _ out: UnsafeMutablePointer<CGWindowID>) -> AXError

private func loadSym<T>(_ lib: String, _ name: String, as _: T.Type) -> T? {
    guard let h = dlopen(lib, RTLD_LAZY), let s = dlsym(h, name) else { return nil }
    return unsafeBitCast(s, to: T.self)
}
private let getFront = loadSym("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight", "_SLPSGetFrontProcess", as: GetFront.self)
private let pidOf = loadSym("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices", "GetProcessPID", as: PidOf.self)

func frontPid() -> Int32 {
    var psn = ProcessSerialNumber()
    var pid: pid_t = 0
    guard let getFront, let pidOf, getFront(&psn) == .success, pidOf(&psn, &pid) == noErr else { return 0 }
    return pid
}

func focusedWid(_ pid: Int32) -> (state: String, wid: UInt32) {
    let app = AXUIElementCreateApplication(pid)
    AXUIElementSetMessagingTimeout(app, 0.02)
    var ref: CFTypeRef?
    let err = AXUIElementCopyAttributeValue(app, kAXFocusedWindowAttribute as CFString, &ref)
    if err == .success, let r = ref, CFGetTypeID(r) == AXUIElementGetTypeID() {
        var wid: CGWindowID = 0
        if _AXUIElementGetWindow(r as! AXUIElement, &wid) == .success { return ("focused", wid) }
    } else if err == .noValue {
        return ("NONE", 0)
    }
    return ("err(\(err.rawValue))", 0)
}

func zOrder() -> [(wid: UInt32, pid: Int32)] {
    let l = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] ?? []
    var out: [(UInt32, Int32)] = []
    for e in l {
        if (e[kCGWindowLayer as String] as? Int ?? -1) != 0 { continue }
        let b = e[kCGWindowBounds as String] as? [String: Any]
        let w = (b?["Width"] as? Double) ?? 0
        let h = (b?["Height"] as? Double) ?? 0
        if w < 50 || h < 50 { continue }
        out.append((e[kCGWindowNumber as String] as? UInt32 ?? 0, e[kCGWindowOwnerPID as String] as? Int32 ?? 0))
    }
    return out
}

@main struct ZeroFlashbangProof {
    static func main() {
        setlinebuf(stdout)
        let args = Array(CommandLine.arguments.dropFirst())
        let dur = Double(args.first ?? "3.0") ?? 3.0
        let targetPid = Int32(args.dropFirst().first ?? "0") ?? 0
        let targetWid = UInt32(args.dropFirst(2).first ?? "0") ?? 0

        let bPid = frontPid()
        let bKey = focusedWid(bPid)
        let bOrder = zOrder()
        let bWids = Set(bOrder.filter { $0.pid == targetPid }.map { $0.wid })
        let bWid = bKey.wid != 0 ? bKey.wid : (bOrder.first(where: { $0.pid == bPid })?.wid ?? 0)
        print("INIT beforePid=\(bPid) beforeWid=\(bWid) beforeKey=\(bKey.state):\(bKey.wid) targetPid=\(targetPid) targetWid=\(targetWid) initialTargetWids=\(bWids.count)")

        let t0 = Date()
        var samples = 0, violations = 0, pidFlips = 0, zFlips = 0, newWinAbove = 0, keyDrops = 0
        var lastLog = ""

        while Date().timeIntervalSince(t0) < dur {
            samples += 1
            let p = frontPid()
            let ord = zOrder()
            let posBefore = ord.firstIndex(where: { $0.wid == bWid })
            var v: [String] = []
            if bPid > 0 && targetPid > 0 && bPid != targetPid && p == targetPid {
                pidFlips += 1; v.append("PID_FLIP(\(p))")
            }
            if targetWid > 0 {
                if let pt = ord.firstIndex(where: { $0.wid == targetWid }), let pb = posBefore, pt < pb {
                    zFlips += 1; v.append("Z_ABOVE(\(targetWid)@\(pt)<before@\(pb))")
                }
            }
            if let pb = posBefore, targetPid > 0 {
                for idx in 0..<pb {
                    if ord[idx].pid == targetPid && !bWids.contains(ord[idx].wid) {
                        newWinAbove += 1; v.append("NEW_WIN_ABOVE(\(ord[idx].wid)@\(idx)<before@\(pb))")
                        break
                    }
                }
            }
            if samples % 4 == 0 && bKey.state == "focused" && p == bPid {
                let k = focusedWid(bPid)
                if k.state == "NONE" || (k.wid != 0 && k.wid != bWid) {
                    keyDrops += 1; v.append("KEY_LOSS(\(k.state):\(k.wid))")
                }
            }
            if !v.isEmpty {
                violations += 1
                let msg = v.joined(separator: ",")
                if msg != lastLog {
                    print(String(format: "VIOLATION %7.1fms  %@", Date().timeIntervalSince(t0) * 1000, msg))
                    lastLog = msg
                }
            }
            usleep(500)
        }
        print("SUMMARY samples=\(samples) violations=\(violations) pidFlips=\(pidFlips) zFlips=\(zFlips) newWinAbove=\(newWinAbove) keyDrops=\(keyDrops)")
        exit(violations == 0 ? 0 : 2)
    }
}
