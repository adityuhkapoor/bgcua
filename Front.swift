import CoreGraphics
import Darwin
import Foundation

// Which app is in front, and its top window. SkyLight's process call sees every app: the Accessibility "focused
// application" is empty for many Electron apps, and NSWorkspace goes stale in a process without a run loop.
enum Front {
    private typealias GetFront = @convention(c) (UnsafeMutablePointer<ProcessSerialNumber>) -> CGError
    private typealias PidOf = @convention(c) (UnsafeMutablePointer<ProcessSerialNumber>, UnsafeMutablePointer<pid_t>) -> OSStatus

    private static func symbol<T>(_ lib: String, _ name: String, as _: T.Type) -> T? {
        guard let h = dlopen(lib, RTLD_LAZY), let s = dlsym(h, name) else { return nil }
        return unsafeBitCast(s, to: T.self)
    }
    private static let getFront = symbol("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight", "_SLPSGetFrontProcess", as: GetFront.self)
    private static let pidOf = symbol("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices", "GetProcessPID", as: PidOf.self)

    static func now() -> (pid: Int32, wid: UInt32)? {
        var psn = ProcessSerialNumber()
        var pid: pid_t = 0
        guard let getFront, let pidOf, getFront(&psn) == .success, pidOf(&psn, &pid) == noErr else { return nil }
        let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] ?? []
        let top = list.first { $0[kCGWindowOwnerPID as String] as? Int32 == pid && $0[kCGWindowLayer as String] as? Int == 0 }
        return (pid, top?[kCGWindowNumber as String] as? UInt32 ?? 0)
    }
}
