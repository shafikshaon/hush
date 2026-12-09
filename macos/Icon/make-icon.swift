// Draws the Hush app icon at 1024x1024 and writes a PNG.
// Usage: swift make-icon.swift out.png
import AppKit
import CoreGraphics

let size: CGFloat = 1024
let out = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "icon.png"
let cs = CGColorSpace(name: CGColorSpace.sRGB)!
let ctx = CGContext(data: nil, width: Int(size), height: Int(size), bitsPerComponent: 8, bytesPerRow: 0,
                    space: cs, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!

func color(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1) -> CGColor { CGColor(colorSpace: cs, components: [r, g, b, a])! }

// macOS icon grid: 824 pt body centered in 1024, corner radius ~185.
let body = CGRect(x: 100, y: 100, width: 824, height: 824)
let squircle = CGPath(roundedRect: body, cornerWidth: 185, cornerHeight: 185, transform: nil)

// Soft drop shadow.
ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -12), blur: 28, color: color(0, 0, 0, 0.35))
ctx.addPath(squircle); ctx.setFillColor(color(0.05, 0.10, 0.25)); ctx.fillPath()
ctx.restoreGState()

// Background gradient: deep indigo to teal.
ctx.saveGState()
ctx.addPath(squircle); ctx.clip()
let bg = CGGradient(colorsSpace: cs, colors: [color(0.07, 0.11, 0.33), color(0.04, 0.38, 0.55)] as CFArray, locations: [0, 1])!
ctx.drawLinearGradient(bg, start: CGPoint(x: 512, y: 924), end: CGPoint(x: 512, y: 100), options: [])
// Subtle top sheen.
let sheen = CGGradient(colorsSpace: cs, colors: [color(1, 1, 1, 0.10), color(1, 1, 1, 0)] as CFArray, locations: [0, 1])!
ctx.drawLinearGradient(sheen, start: CGPoint(x: 512, y: 924), end: CGPoint(x: 512, y: 560), options: [])
ctx.restoreGState()

// Shield.
let shield = CGMutablePath()
shield.move(to: CGPoint(x: 512, y: 810))
shield.addCurve(to: CGPoint(x: 280, y: 720), control1: CGPoint(x: 430, y: 770), control2: CGPoint(x: 350, y: 740))
shield.addLine(to: CGPoint(x: 280, y: 520))
shield.addCurve(to: CGPoint(x: 512, y: 210), control1: CGPoint(x: 280, y: 370), control2: CGPoint(x: 400, y: 270))
shield.addCurve(to: CGPoint(x: 744, y: 520), control1: CGPoint(x: 624, y: 270), control2: CGPoint(x: 744, y: 370))
shield.addLine(to: CGPoint(x: 744, y: 720))
shield.addCurve(to: CGPoint(x: 512, y: 810), control1: CGPoint(x: 674, y: 740), control2: CGPoint(x: 594, y: 770))
shield.closeSubpath()
ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -8), blur: 18, color: color(0, 0, 0, 0.30))
ctx.addPath(shield)
ctx.setFillColor(color(0.97, 0.98, 1.0))
ctx.fillPath()
ctx.restoreGState()

// Signal: a dot with two arcs, in the background blue.
let ink = color(0.07, 0.20, 0.42)
let center = CGPoint(x: 512, y: 440)
ctx.setFillColor(ink)
ctx.fillEllipse(in: CGRect(x: center.x - 34, y: center.y - 34, width: 68, height: 68))
ctx.setStrokeColor(ink)
ctx.setLineWidth(40)
ctx.setLineCap(.round)
for r: CGFloat in [120, 200] {
    ctx.addArc(center: center, radius: r, startAngle: .pi * 0.22, endAngle: .pi * 0.78, clockwise: false)
    ctx.strokePath()
}
// The slash: the signal is hushed.
ctx.setStrokeColor(color(0.95, 0.27, 0.27))
ctx.setLineWidth(46)
ctx.move(to: CGPoint(x: 372, y: 330)); ctx.addLine(to: CGPoint(x: 652, y: 690))
ctx.strokePath()

let image = ctx.makeImage()!
let rep = NSBitmapImageRep(cgImage: image)
try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: out))
print("wrote \(out)")
