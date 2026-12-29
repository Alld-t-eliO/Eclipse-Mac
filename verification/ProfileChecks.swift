import AppKit
import SwiftUI

@MainActor func verifyProfile() throws {
  let fm = FileManager.default
  let folder = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  try fm.createDirectory(at: folder, withIntermediateDirectories: true)
  defer { try? fm.removeItem(at: folder) }
  let file = folder.appendingPathComponent("private/profile.plist")
  let original = folder.appendingPathComponent("icon.png")
  try fm.copyItem(
    at: URL(fileURLWithPath: "target/Eclipse.iconset/icon_512x512.png"), to: original)
  let photo = try Portrait(url: original, limit: 1024)
  var banner = photo
  banner.framing = Framing().adjusted(
    photo.size, in: PhotoSlot.banner.frame, by: CGSize(width: 50, height: -18), factor: 1.75)
  let draft = LocalProfile(name: "Éclipse", avatar: photo, banner: banner)
  try draft.save(to: file)
  try fm.removeItem(at: original)
  let restored = try LocalProfile.read(from: file)
  precondition(
    restored.name == draft.name && restored.avatar?.image.width == 512
      && restored.banner?.framing == banner.framing)
  let attrs = try fm.attributesOfItem(atPath: file.path)
  precondition((attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600)
  for size in [CGSize(width: 150, height: 1600), CGSize(width: 1500, height: 100), photo.size] {
    for slot in [PhotoSlot.banner, .avatar] {
      for zoom in [0.5, 1, 1.65, 8, 11] {
        for delta in [-10000.0, -12.0, 12.0, 10000.0] {
          let crop = Framing().adjusted(
            size, in: slot.frame, by: CGSize(width: delta, height: -delta), factor: zoom)
          let rect = crop.placement(size, in: slot.frame)
          precondition(
            rect.minX <= 0.01 && rect.minY <= 0.01 && rect.maxX >= slot.frame.width - 0.01
              && rect.maxY >= slot.frame.height - 0.01)
          precondition((1...8).contains(crop.zoom))
          let thumb = crop.placement(
            size, in: CGSize(width: slot.frame.width * 0.3, height: slot.frame.height * 0.3))
          precondition(
            abs(thumb.minX - rect.minX * 0.3) < 0.001 && abs(thumb.minY - rect.minY * 0.3) < 0.001)
        }
      }
    }
  }
  func capture<V: View>(_ view: V, _ name: String) throws {
    let v = NSHostingView(rootView: view.preferredColorScheme(.dark))
    let rect = NSRect(origin: .zero, size: v.fittingSize)
    let w = NSWindow(contentRect: rect, styleMask: [.borderless], backing: .buffered, defer: false)
    w.contentView = v
    v.frame = rect
    v.layoutSubtreeIfNeeded()
    RunLoop.main.run(until: Date().addingTimeInterval(0.1))
    let bitmap = v.bitmapImageRepForCachingDisplay(in: rect)!
    v.cacheDisplay(in: rect, to: bitmap)
    try bitmap.representation(using: .png, properties: [:])!.write(
      to: URL(fileURLWithPath: "target/profile-" + name + ".png"))
    print(name, rect.size)
  }
  try capture(ProfileEditor(draft: restored, commit: { _ in }), "editor")
  try capture(
    ProfileEditor(draft: restored, commit: { _ in }, editing: .banner, candidate: banner), "crop")
  try LocalProfile().save(to: file)
  let cleared = try LocalProfile.read(from: file)
  precondition(cleared.avatar == nil && cleared.banner == nil)
  print("Profil · 120 cadrages, relecture sans source et suppression OK")
}
