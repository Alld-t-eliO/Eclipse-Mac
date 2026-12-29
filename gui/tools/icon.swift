import AppKit

// Use the original RGBA artwork at every macOS icon resolution.
let data = try Data(contentsOf: URL(fileURLWithPath: "gui/EclipseLogo.png"))
guard let logo = NSBitmapImageRep(data: data)?.cgImage else {
  fatalError("Logo Eclipse illisible")
}
for size in [16, 32, 128, 256, 512] {
  for scale in [1, 2] {
    let n = size * scale
    let context = CGContext(
      data: nil, width: n, height: n, bitsPerComponent: 8, bytesPerRow: 0,
      space: CGColorSpace(name: CGColorSpace.sRGB)!,
      bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    context.interpolationQuality = .high
    context.draw(logo, in: CGRect(x: 0, y: 0, width: n, height: n))
    let icon = NSBitmapImageRep(cgImage: context.makeImage()!)
    let name = "icon_\(size)x\(size)" + (scale == 2 ? "@2x" : "") + ".png"
    try icon.representation(using: .png, properties: [:])!.write(
      to: URL(fileURLWithPath: "target/Eclipse.iconset/" + name))
  }
}
