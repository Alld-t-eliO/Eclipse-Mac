import AppKit

for size in [16, 32, 128, 256, 512] {
  for scale in [1, 2] {
    let n = size * scale
    let bitmap = NSBitmapImageRep(
      bitmapDataPlanes: nil, pixelsWide: n, pixelsHigh: n, bitsPerSample: 8, samplesPerPixel: 4,
      hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    let context = NSGraphicsContext(bitmapImageRep: bitmap)!
    NSGraphicsContext.current = context
    context.cgContext.scaleBy(x: CGFloat(n) / 1024, y: CGFloat(n) / 1024)
    let base = NSColor(srgbRed: 18 / 255, green: 20 / 255, blue: 27 / 255, alpha: 1)
    base.setFill()
    NSBezierPath(
      roundedRect: NSRect(x: 100, y: 100, width: 824, height: 824), xRadius: 188, yRadius: 188
    ).fill()
    NSColor(srgbRed: 89 / 255, green: 219 / 255, blue: 239 / 255, alpha: 1).setFill()
    NSBezierPath(ovalIn: NSRect(x: 220, y: 220, width: 584, height: 584)).fill()
    base.setFill()
    NSBezierPath(ovalIn: NSRect(x: 324, y: 307, width: 456, height: 466)).fill()
    NSGraphicsContext.current = nil
    let name = "icon_\(size)x\(size)" + (scale == 2 ? "@2x" : "") + ".png"
    try bitmap.representation(using: .png, properties: [:])!.write(
      to: URL(fileURLWithPath: "target/Signature.iconset/" + name))
  }
}
