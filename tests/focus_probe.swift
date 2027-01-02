// Watches, while a command runs, which window has the keyboard and which is on top. Prints every change with its time.
// build: swiftc -O -parse-as-library tests/focus_probe.swift -o .build/focus_probe; usage: focus_probe <seconds>
import CoreGraphics
import Darwin
import Foundation

private typealias GetFront = @convention(c) (UnsafeMutablePointer<ProcessSerialNumber>) -> CGError
private typealias PidOf = @convention(c) (UnsafeMutablePointer<ProcessSerialNumber>, UnsafeMutablePointer<pid_t>) -> OSStatus

private func loadSymbol<T>(_ lib: String, _ name: String, as _: T.Type) -> T? {
    guard let h = dlopen(lib, RTLD_LAZY), let s = dlsym(h, name) else { return nil }
    return unsafeBitCast(s, to: T.self)
}

private let getFront = loadSymbol("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight", "_SLPSGetFrontProcess", as: GetFront.self)
private let pidOf = loadSymbol("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices", "GetProcessPID", as: PidOf.self)

func frontNow() -> (pid: Int32, wid: UInt32)? {
    var psn = ProcessSerialNumber()
    var pid: pid_t = 0
    guard let getFront, let pidOf, getFront(&psn) == .success, pidOf(&psn, &pid) == noErr else { return nil }
    let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] ?? []
    let top = list.first { $0[kCGWindowOwnerPID as String] as? Int32 == pid && $0[kCGWindowLayer as String] as? Int == 0 }
    return (pid, top?[kCGWindowNumber as String] as? UInt32 ?? 0)
}

func focus() -> String { frontNow().map { "pid \($0.pid) wid \($0.wid)" } ?? "?" }
func order() -> String {
    let l = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] ?? []
    return l.filter { $0[kCGWindowLayer as String] as? Int == 0 }.map { "\($0[kCGWindowNumber as String] as? Int ?? 0)" }.joined(separator: ",")
}
@main struct Probe {
    static func main() {
        setlinebuf(stdout)
        let t0 = Date(), end = Double(CommandLine.arguments.dropFirst().first ?? "3") ?? 3
        var last = ""
        while Date().timeIntervalSince(t0) < end {
            let s = "keyboard: \(focus())  front to back: \(order())"
            if s != last { print(String(format: "%7.1f ms  ", Date().timeIntervalSince(t0) * 1000) + s); last = s }
            usleep(2000)
        }
    }
}
