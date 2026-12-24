import Foundation
import CoreGraphics
import ApplicationServices
import Darwin

enum BackgroundInput {
    // CGEvent integer field IDs for targeting a specific CGWindowID without cursor warp
    private static let fieldEventTargetUnixPID = CGEventField(rawValue: 41)!
    private static let fieldWindowUnderMouse = CGEventField(rawValue: 91)!
    private static let fieldWindowUnderMouseCanHandle = CGEventField(rawValue: 92)!

    private typealias SLEventPostToPidFn = @convention(c) (Int32, CGEvent) -> CGError
    private static var eventSeq: Int64 = 100

    private static let slEventPostToPid: SLEventPostToPidFn? = {
        guard let h = dlopen("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight", RTLD_LAZY),
              let sym = dlsym(h, "SLEventPostToPid") else { return nil }
        return unsafeBitCast(sym, to: SLEventPostToPidFn.self)
    }()

    private static func nextSeq() -> Int64 {
        eventSeq += 1
        return eventSeq
    }

    private static func post(_ ev: CGEvent, pid: Int32, wid: UInt32) {
        ev.setIntegerValueField(fieldEventTargetUnixPID, value: Int64(pid))
        ev.setIntegerValueField(fieldWindowUnderMouse, value: Int64(wid))
        ev.setIntegerValueField(fieldWindowUnderMouseCanHandle, value: Int64(wid))
        if let fn = slEventPostToPid {
            _ = fn(pid, ev)
        } else {
            ev.postToPid(pid)
        }
    }

    static func clickAt(pid: Int32, wid: UInt32, x: Double, y: Double, right: Bool = false, doubleClick: Bool = false, primer: Bool = true) -> Bool {
        let src = CGEventSource(stateID: .hidSystemState)
        let pt = CGPoint(x: x, y: y)
        let btn: CGMouseButton = right ? .right : .left
        let downType: CGEventType = right ? .rightMouseDown : .leftMouseDown
        let upType: CGEventType = right ? .rightMouseUp : .leftMouseUp
        let clicks = doubleClick ? 2 : 1

        // 1. Optional off-screen primer click to satisfy Chromium/Electron user-activation gate without moving physical cursor
        if primer {
            let off = CGPoint(x: -1, y: -1)
            if let pd = CGEvent(mouseEventSource: src, mouseType: .leftMouseDown, mouseCursorPosition: off, mouseButton: .left),
               let pu = CGEvent(mouseEventSource: src, mouseType: .leftMouseUp, mouseCursorPosition: off, mouseButton: .left) {
                pd.setIntegerValueField(.mouseEventNumber, value: nextSeq())
                pu.setIntegerValueField(.mouseEventNumber, value: nextSeq())
                post(pd, pid: pid, wid: wid)
                usleep(6_000)
                post(pu, pid: pid, wid: wid)
                usleep(6_000)
            }
        }

        // 2. Targeted mouseMoved so renderer updates hit-test & hover target
        if let move = CGEvent(mouseEventSource: src, mouseType: .mouseMoved, mouseCursorPosition: pt, mouseButton: btn) {
            post(move, pid: pid, wid: wid)
            usleep(12_000)
        }

        // 3. Targeted mouseDown + mouseUp straight to target PID + WID
        for c in 1...clicks {
            let num = nextSeq()
            guard let down = CGEvent(mouseEventSource: src, mouseType: downType, mouseCursorPosition: pt, mouseButton: btn),
                  let up = CGEvent(mouseEventSource: src, mouseType: upType, mouseCursorPosition: pt, mouseButton: btn) else {
                return false
            }
            down.setIntegerValueField(.mouseEventClickState, value: Int64(c))
            up.setIntegerValueField(.mouseEventClickState, value: Int64(c))
            down.setIntegerValueField(.mouseEventNumber, value: num)
            up.setIntegerValueField(.mouseEventNumber, value: num)
            post(down, pid: pid, wid: wid)
            usleep(20_000)
            post(up, pid: pid, wid: wid)
            if c < clicks { usleep(35_000) }
        }
        return true
    }

    static func scrollAt(pid: Int32, wid: UInt32, x: Double, y: Double, deltaY: Int32, deltaX: Int32 = 0) -> Bool {
        let src = CGEventSource(stateID: .hidSystemState)
        guard let ev = CGEvent(scrollWheelEvent2Source: src, units: .pixel, wheelCount: 2, wheel1: deltaY, wheel2: deltaX, wheel3: 0) else {
            return false
        }
        ev.location = CGPoint(x: x, y: y)
        post(ev, pid: pid, wid: wid)
        return true
    }

    static func typeText(pid: Int32, wid: UInt32 = 0, text: String) -> Bool {
        let src = CGEventSource(stateID: .hidSystemState)
        for scalar in text.utf16 {
            var ch = scalar
            guard let down = CGEvent(keyboardEventSource: src, virtualKey: 0, keyDown: true),
                  let up = CGEvent(keyboardEventSource: src, virtualKey: 0, keyDown: false) else { return false }
            down.keyboardSetUnicodeString(stringLength: 1, unicodeString: &ch)
            up.keyboardSetUnicodeString(stringLength: 1, unicodeString: &ch)
            post(down, pid: pid, wid: wid)
            usleep(3_000)
            post(up, pid: pid, wid: wid)
            usleep(3_000)
        }
        return true
    }

    static func pressKey(pid: Int32, wid: UInt32 = 0, key: String, modifiers: [String] = []) -> Bool {
        guard let code = keyCode(for: key) else { return false }
        let src = CGEventSource(stateID: .hidSystemState)
        var flags: CGEventFlags = []
        for m in modifiers {
            switch m.lowercased() {
            case "cmd", "command", "meta": flags.insert(.maskCommand)
            case "shift": flags.insert(.maskShift)
            case "alt", "option": flags.insert(.maskAlternate)
            case "ctrl", "control": flags.insert(.maskControl)
            default: break
            }
        }
        guard let down = CGEvent(keyboardEventSource: src, virtualKey: code, keyDown: true),
              let up = CGEvent(keyboardEventSource: src, virtualKey: code, keyDown: false) else { return false }
        down.flags = flags
        up.flags = flags
        post(down, pid: pid, wid: wid)
        usleep(10_000)
        post(up, pid: pid, wid: wid)
        return true
    }

    private static func keyCode(for name: String) -> CGKeyCode? {
        let map: [String: CGKeyCode] = [
            "enter": 36, "return": 36, "tab": 48, "space": 49,
            "delete": 51, "backspace": 51, "escape": 53, "esc": 53,
            "left": 123, "right": 124, "down": 125, "up": 126,
            "home": 115, "end": 119, "pageup": 116, "pagedown": 121,
            "a": 0, "b": 11, "c": 8, "d": 2, "e": 14, "f": 3, "g": 5, "h": 4,
            "i": 34, "j": 38, "k": 40, "l": 37, "m": 46, "n": 45, "o": 31, "p": 35,
            "q": 12, "r": 15, "s": 1, "t": 17, "u": 32, "v": 9, "w": 13, "x": 7,
            "y": 16, "z": 6
        ]
        return map[name.lowercased()]
    }
}
