// Watches, while a command runs, which window has the keyboard and which is on top. Prints every change with its time.
// build: swiftc -O -parse-as-library Front.swift tests/focus_probe.swift -o .build/focus_probe; usage: focus_probe <seconds>
import CoreGraphics
import Foundation

func focus() -> String { Front.now().map { "pid \($0.pid) wid \($0.wid)" } ?? "?" }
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
