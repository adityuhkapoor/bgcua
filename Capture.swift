import Foundation
import ScreenCaptureKit
import CoreGraphics
import ImageIO
import UniformTypeIdentifiers

struct CaptureResult: Codable {
    let path: String
    let wid: UInt32
    let width: Int
    let height: Int
    let elapsedMs: Double
}

enum WindowCapture {
    static func capture(wid: UInt32, outPath: String, maxWidth: Int = 1280) async throws -> CaptureResult {
        let t0 = CFAbsoluteTimeGetCurrent()
        let content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: false)
        guard let scWin = content.windows.first(where: { $0.windowID == wid }) else {
            throw NSError(domain: "bgcua", code: 404, userInfo: [NSLocalizedDescriptionKey: "Window \(wid) not found in ScreenCaptureKit"])
        }

        let filter = SCContentFilter(desktopIndependentWindow: scWin)
        let cfg = SCStreamConfiguration()
        let srcW = max(1, Int(scWin.frame.width))
        let srcH = max(1, Int(scWin.frame.height))
        if maxWidth > 0 && srcW > maxWidth {
            let scale = Double(maxWidth) / Double(srcW)
            cfg.width = maxWidth
            cfg.height = max(1, Int((Double(srcH) * scale).rounded()))
        } else {
            cfg.width = srcW
            cfg.height = srcH
        }
        cfg.showsCursor = false
        cfg.captureResolution = .best

        let cgImage = try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: cfg)

        let url = URL(fileURLWithPath: outPath)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let isJpg = outPath.lowercased().hasSuffix(".jpg") || outPath.lowercased().hasSuffix(".jpeg")
        let uti = (isJpg ? UTType.jpeg : UTType.png).identifier as CFString
        guard let dest = CGImageDestinationCreateWithURL(url as CFURL, uti, 1, nil) else {
            throw NSError(domain: "bgcua", code: 500, userInfo: [NSLocalizedDescriptionKey: "Failed to create image destination at \(outPath)"])
        }
        if isJpg {
            CGImageDestinationAddImage(dest, cgImage, [kCGImageDestinationLossyCompressionQuality: 0.85] as CFDictionary)
        } else {
            CGImageDestinationAddImage(dest, cgImage, nil)
        }
        guard CGImageDestinationFinalize(dest) else {
            throw NSError(domain: "bgcua", code: 500, userInfo: [NSLocalizedDescriptionKey: "Failed to write screenshot to \(outPath)"])
        }

        let elapsed = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
        return CaptureResult(
            path: outPath,
            wid: wid,
            width: cgImage.width,
            height: cgImage.height,
            elapsedMs: (elapsed * 10).rounded() / 10
        )
    }
}
