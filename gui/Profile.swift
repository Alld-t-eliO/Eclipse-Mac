import ImageIO
import SwiftUI
import UniformTypeIdentifiers

// Express the centre in source coordinates, independent of the window and display scale.
struct Framing: Codable, Equatable {
  var x = 0.5, y = 0.5, zoom = 1.0

  func placement(_ source: CGSize, in size: CGSize) -> CGRect {
    let scale = max(size.width / source.width, size.height / source.height) * min(8, max(1, zoom))
    let w = source.width * scale
    let h = source.height * scale
    return CGRect(
      x: min(0, max(size.width - w, size.width / 2 - x * w)),
      y: min(0, max(size.height - h, size.height / 2 - y * h)), width: w, height: h)
  }
  func adjusted(_ source: CGSize, in size: CGSize, by drag: CGSize = .zero, factor: Double? = nil)
    -> Self
  {
    var next = self
    next.zoom = min(8, max(1, factor ?? zoom))
    let rect = next.placement(source, in: size)
    let dx = size.width / (2 * rect.width)
    let dy = size.height / (2 * rect.height)
    next.x = min(1 - dx, max(dx, x - drag.width / rect.width))
    next.y = min(1 - dy, max(dy, y - drag.height / rect.height))
    return next
  }
}

struct Portrait: Codable {
  private let bytes: Data
  let image: CGImage
  var framing = Framing()
  var size: CGSize { CGSize(width: image.width, height: image.height) }
  enum CodingKeys: String, CodingKey { case bytes, framing }
  private static func decode(_ source: CGImageSource?, limit: Int) throws -> CGImage {
    let options: [CFString: Any] = [
      kCGImageSourceCreateThumbnailFromImageAlways: true,
      kCGImageSourceCreateThumbnailWithTransform: true, kCGImageSourceThumbnailMaxPixelSize: limit,
      kCGImageSourceShouldCacheImmediately: true,
    ]
    guard let source,
      let cg = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary)
    else {
      throw CocoaError(.fileReadCorruptFile)
    }
    return cg
  }
  init(url: URL, limit: Int) throws {
    let info = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
    guard info.isRegularFile == true, let count = info.fileSize, count <= 100 * 1024 * 1024 else {
      throw CocoaError(.fileReadTooLarge)
    }
    let cg = try Self.decode(CGImageSourceCreateWithURL(url as CFURL, nil), limit: limit)
    let output = NSMutableData()
    guard
      let dest = CGImageDestinationCreateWithData(output, UTType.png.identifier as CFString, 1, nil)
    else { throw CocoaError(.fileWriteUnknown) }
    CGImageDestinationAddImage(dest, cg, nil)
    guard CGImageDestinationFinalize(dest) else { throw CocoaError(.fileWriteUnknown) }
    bytes = output as Data
    image = cg
  }
  init(from decoder: Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    bytes = try container.decode(Data.self, forKey: .bytes)
    framing = try container.decode(Framing.self, forKey: .framing)
    guard framing.x.isFinite, framing.y.isFinite, framing.zoom.isFinite else {
      throw CocoaError(.fileReadCorruptFile)
    }
    image = try Self.decode(CGImageSourceCreateWithData(bytes as CFData, nil), limit: 2560)
  }
}

struct LocalProfile: Codable {
  var name = ""
  var avatar: Portrait?
  var banner: Portrait?
  var display: String { name.isEmpty ? NSUserName() : name }
  static let file = URL.applicationSupportDirectory.appendingPathComponent(
    "Eclipse/Signature/profile.plist")
  static func read(from url: URL = file) throws -> Self {
    guard FileManager.default.fileExists(atPath: url.path) else { return Self() }
    let info = try url.resourceValues(forKeys: [
      .fileSizeKey, .isRegularFileKey, .isSymbolicLinkKey,
    ])
    guard info.isRegularFile == true, info.isSymbolicLink != true, let n = info.fileSize,
      n <= 80 * 1024 * 1024
    else { throw CocoaError(.fileReadCorruptFile) }
    return try PropertyListDecoder().decode(Self.self, from: Data(contentsOf: url))
  }
  func save(to url: URL = file) throws {
    let folder = url.deletingLastPathComponent()
    let fm = FileManager.default
    try fm.createDirectory(
      at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let attrs = try fm.attributesOfItem(atPath: folder.path)
    guard attrs[.type] as? FileAttributeType == .typeDirectory,
      (attrs[.ownerAccountID] as? NSNumber)?.uint32Value == getuid(),
      let mode = attrs[.posixPermissions] as? NSNumber, mode.intValue & 0o077 == 0
    else { throw CocoaError(.fileWriteNoPermission) }
    let encoder = PropertyListEncoder()
    encoder.outputFormat = .binary
    let bytes = try encoder.encode(self)
    guard bytes.count <= 80 * 1024 * 1024 else { throw CocoaError(.fileWriteOutOfSpace) }
    let tmp = folder.appendingPathComponent(UUID().uuidString)
    defer { try? fm.removeItem(at: tmp) }
    try bytes.write(to: tmp, options: .withoutOverwriting)
    try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: tmp.path)
    guard rename(tmp.path, url.path) == 0 else { throw CocoaError(.fileWriteUnknown) }
  }
}

struct FramedPhoto: View {
  let photo: Portrait
  var body: some View {
    GeometryReader { proxy in
      let rect = photo.framing.placement(photo.size, in: proxy.size)
      Image(decorative: photo.image, scale: 1).resizable().interpolation(.high)
        .frame(width: rect.width, height: rect.height).offset(x: rect.minX, y: rect.minY)
    }.clipped()
  }
}
struct Avatar: View {
  let profile: LocalProfile
  let side: CGFloat
  var body: some View {
    ZStack {
      Ink.active
      if let photo = profile.avatar {
        FramedPhoto(photo: photo)
      } else {
        Text(String(profile.display.prefix(1)).uppercased()).font(
          .system(size: side * 0.44, weight: .semibold)
        ).foregroundStyle(Ink.cyan)
      }
    }.frame(width: side, height: side).clipShape(
      RoundedRectangle(cornerRadius: side * 0.24, style: .continuous))
  }
}
enum PhotoSlot: String, Identifiable {
  case banner = "Bannière"
  case avatar = "Photo de profil"
  var id: String { rawValue }
  var frame: CGSize {
    self == .banner ? CGSize(width: 540, height: 180) : CGSize(width: 240, height: 240)
  }
}
struct CropEditor: View {
  let slot: PhotoSlot
  @Binding var photo: Portrait
  @GestureState private var translation = CGSize.zero
  @GestureState private var pinch = 1.0
  @FocusState private var focused: Bool
  var body: some View {
    let size = slot.frame
    var preview = photo
    let _ =
      preview.framing = photo.framing.adjusted(
        photo.size, in: size, by: translation, factor: photo.framing.zoom * pinch)
    VStack(spacing: 16) {
      ZStack {
        Ink.rail
        FramedPhoto(photo: preview)
        if translation != .zero || pinch != 1 {
          Path { p in
            for n in [1.0 / 3, 2.0 / 3] {
              p.move(to: CGPoint(x: size.width * n, y: 0))
              p.addLine(to: CGPoint(x: size.width * n, y: size.height))
              p.move(to: CGPoint(x: 0, y: size.height * n))
              p.addLine(to: CGPoint(x: size.width, y: size.height * n))
            }
          }.stroke(.white.opacity(0.65), lineWidth: 0.7)
        }
      }.frame(width: size.width, height: size.height)
        .clipShape(RoundedRectangle(cornerRadius: slot == .avatar ? 58 : 12))
        .overlay(
          RoundedRectangle(cornerRadius: slot == .avatar ? 58 : 12).strokeBorder(
            Ink.cyan.opacity(0.65))
        )
        .contentShape(Rectangle()).focusable().focusEffectDisabled().focused($focused)
        .accessibilityLabel("Cadrage de la photo")
        .gesture(
          DragGesture(minimumDistance: 0).updating($translation) { value, state, _ in
            state = value.translation
          }
          .onEnded { v in
            focused = true
            move(v.translation)
          }
        )
        .simultaneousGesture(
          MagnifyGesture().updating($pinch) { v, s, _ in s = v.magnification }
            .onEnded { v in zoom(photo.framing.zoom * v.magnification) }
        )
        .onMoveCommand { direction in
          switch direction {
          case .left: move(CGSize(width: -1, height: 0))
          case .right: move(CGSize(width: 1, height: 0))
          case .up: move(CGSize(width: 0, height: -1))
          case .down: move(CGSize(width: 0, height: 1))
          default: break
          }
        }.onAppear { focused = true }
      Text("Glisse la photo pour la cadrer. Utilise les flèches pour affiner la position.")
        .secondary()
      HStack(spacing: 10) {
        Button {
          zoom(photo.framing.zoom - 0.1)
        } label: {
          Image(systemName: "minus.magnifyingglass")
        }.disabled(photo.framing.zoom <= 1).help("Dézoomer")
        Slider(value: Binding(get: { photo.framing.zoom }, set: zoom), in: 1...8)
          .accessibilityLabel("Zoom")
        Button {
          zoom(photo.framing.zoom + 0.1)
        } label: {
          Image(systemName: "plus.magnifyingglass")
        }.disabled(photo.framing.zoom >= 8).help("Zoomer")
        Text("\(Int((preview.framing.zoom*100).rounded())) %").monospacedDigit().frame(width: 58)
        Button("Réinitialiser") { photo.framing = Framing() }.buttonStyle(
          SignatureButton(kind: .plain))
      }
    }
  }
  func move(_ by: CGSize) {
    photo.framing = photo.framing.adjusted(photo.size, in: slot.frame, by: by)
  }
  func zoom(_ factor: Double) {
    photo.framing = photo.framing.adjusted(photo.size, in: slot.frame, factor: factor)
  }
}
struct ProfileEditor: View {
  @Environment(\.dismiss) var dismiss
  @LocalState var draft: LocalProfile
  let commit: (LocalProfile) -> Void
  @LocalState var editing: PhotoSlot?
  @LocalState var candidate: Portrait?
  @LocalState var busy = false
  @LocalState var failure: String?
  var body: some View {
    VStack(spacing: 16) {
      HStack {
        Text(editing.map { "Recadrer · " + $0.rawValue } ?? "Mon profil").font(
          .system(size: 21, weight: .semibold)
        ).tracking(-0.4)
        Spacer()
        if busy { ProgressView().controlSize(.small) }
      }
      if let editing, let candidate {
        CropEditor(
          slot: editing,
          photo: Binding(get: { self.candidate ?? candidate }, set: { self.candidate = $0 }))
      } else {
        VStack(spacing: 0) {
          Button {
            change(.banner)
          } label: {
            ZStack {
              Ink.active
              if let banner = draft.banner {
                FramedPhoto(photo: banner)
              } else {
                Label("Choisir une bannière", systemImage: "photo.badge.plus").foregroundStyle(
                  Ink.cyan
                ).padding(.bottom, 24)
              }
            }.frame(width: 540, height: 180).contentShape(Rectangle())
          }.buttonStyle(.plain).help("Modifier la bannière")
          HStack(alignment: .bottom, spacing: 14) {
            Button {
              change(.avatar)
            } label: {
              Avatar(profile: draft, side: 84).overlay(alignment: .bottomTrailing) {
                Image(systemName: "camera.fill").font(.system(size: 12)).foregroundStyle(Ink.cyan)
                  .frame(width: 26, height: 26).background(Ink.rail, in: Circle())
              }.padding(4).background(Ink.card, in: RoundedRectangle(cornerRadius: 24))
            }.buttonStyle(.plain).help("Modifier la photo de profil")
            VStack(alignment: .leading, spacing: 4) {
              Text(draft.display).font(.system(size: 17, weight: .semibold)).lineLimit(1)
              Text("Éclipse Signature").secondary()
            }.padding(.bottom, 5)
            Spacer()
          }.padding(.horizontal, 16).padding(.top, -36).padding(.bottom, 12)
        }.background(Ink.card).clipShape(RoundedRectangle(cornerRadius: 14))
        HStack {
          Text("Nom affiché")
          TextField(NSUserName(), text: $draft.name).textFieldStyle(.roundedBorder)
            .onChange(of: draft.name) { draft.name = String(draft.name.prefix(40)) }
        }
        HStack {
          controls(.banner)
          controls(.avatar)
          Spacer()
        }
      }
      if let failure {
        Text(failure).foregroundStyle(Ink.red).fixedSize(horizontal: false, vertical: true)
      }
      HStack {
        Button("Annuler") {
          if editing != nil {
            editing = nil
            candidate = nil
            failure = nil
          } else {
            dismiss()
          }
        }.buttonStyle(SignatureButton(kind: .plain)).keyboardShortcut(.cancelAction)
        Spacer()
        if let editing {
          Button("Changer de photo") { choose(editing) }.buttonStyle(SignatureButton(kind: .plain))
          Button("Appliquer") {
            set(editing, candidate)
            self.editing = nil
            candidate = nil
            failure = nil
          }.keyboardShortcut(.defaultAction)
        } else {
          Button("Enregistrer") { save() }.keyboardShortcut(.defaultAction)
        }
      }
    }.frame(width: 540).padding(20).foregroundStyle(Ink.text).background(Ink.bg)
      .tint(Ink.cyan).buttonStyle(SignatureButton()).disabled(busy).interactiveDismissDisabled()
  }
  func current(_ slot: PhotoSlot) -> Portrait? { slot == .avatar ? draft.avatar : draft.banner }
  func set(_ slot: PhotoSlot, _ photo: Portrait?) {
    if slot == .avatar { draft.avatar = photo } else { draft.banner = photo }
  }
  func controls(_ slot: PhotoSlot) -> some View {
    Menu {
      Button("Choisir une image…") { choose(slot) }
      if current(slot) != nil {
        Button("Recadrer") { change(slot) }
        Button("Retirer", role: .destructive) { set(slot, nil) }
      }
    } label: {
      Label(slot.rawValue, systemImage: slot == .avatar ? "person.crop.square" : "photo")
    }.fixedSize()
  }
  func change(_ slot: PhotoSlot) {
    if let image = current(slot) {
      candidate = image
      editing = slot
      failure = nil
    } else {
      choose(slot)
    }
  }
  func choose(_ slot: PhotoSlot) {
    let panel = NSOpenPanel()
    panel.title = slot.rawValue
    panel.allowedContentTypes = [.png, .jpeg, .heic, .heif, .tiff, .webP]
    panel.canChooseDirectories = false
    panel.allowsMultipleSelection = false
    panel.prompt = "Choisir"
    guard panel.runModal() == .OK, let url = panel.url else { return }
    busy = true
    failure = nil
    Task {
      defer { busy = false }
      do {
        candidate = try await Task.detached(priority: .userInitiated) {
          try Portrait(url: url, limit: slot == .avatar ? 1024 : 2560)
        }.value
        editing = slot
      } catch {
        failure = "Impossible de lire cette image. Choisis une photo valide de moins de 100 Mo."
      }
    }
  }
  func save() {
    busy = true
    failure = nil
    var value = draft
    value.name = value.name.trimmingCharacters(in: .whitespacesAndNewlines)
    Task {
      defer { busy = false }
      do {
        try await Task.detached(priority: .userInitiated) { [value] in try value.save() }.value
        commit(value)
        dismiss()
      } catch { failure = "Enregistrement impossible. " + error.localizedDescription }
    }
  }
}
