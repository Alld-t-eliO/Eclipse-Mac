import SwiftUI

extension Color {
  init(rgb: Int) {
    self.init(
      .sRGB, red: Double(rgb >> 16) / 255, green: Double((rgb >> 8) & 255) / 255,
      blue: Double(rgb & 255) / 255, opacity: 1)
  }
}
enum Ink {
  static let bg = Color(rgb: 0x0D0E13), rail = Color(rgb: 0x12141B), card = Color(rgb: 0x171922),
    edge = Color(rgb: 0x282B36)
  static let text = Color(rgb: 0xF1F3FC), muted = Color(rgb: 0x9297AB), cyan = Color(rgb: 0x59DBEF),
    violet = Color(rgb: 0xA18AF9)
  static let green = Color(rgb: 0x57D9A3), amber = Color(rgb: 0xF5B85C), red = Color(rgb: 0xFF647C),
    active = Color(rgb: 0x1D303B)
  static func tone(_ key: String) -> Color {
    switch key {
    case "error": return red
    case "warning": return amber
    case "ok": return green
    default: return muted
    }
  }
}
struct SignatureButton: ButtonStyle {
  enum Kind { case action, plain, nav, selected }
  var kind: Kind = .action
  @Environment(\.isEnabled) var enabled
  @Environment(\.accessibilityReduceMotion) var reduced
  @LocalState private var hovered = false
  func makeBody(configuration: Configuration) -> some View {
    let active = kind == .action || kind == .selected
    return configuration.label.font(.system(size: 13, weight: active ? .medium : .regular))
      .foregroundStyle(active ? Ink.cyan : hovered ? Ink.text : Ink.muted)
      .padding(.horizontal, kind == .plain ? 6 : 11).frame(minHeight: 34)
      .background(
        active ? Ink.active : hovered ? Ink.edge : Color.clear,
        in: RoundedRectangle(cornerRadius: 8)
      )
      .overlay(
        RoundedRectangle(cornerRadius: 8).stroke(
          active && hovered ? Ink.cyan.opacity(0.55) : .clear)
      )
      .contentShape(Rectangle()).opacity(!enabled ? 0.4 : configuration.isPressed ? 0.65 : 1)
      .onHover { hovered = $0 }
      .animation(reduced ? nil : .easeOut(duration: 0.14), value: hovered)
      .animation(reduced ? nil : .easeOut(duration: 0.09), value: configuration.isPressed)
  }
}
private struct CardStyle: ViewModifier {
  @AppStorage("dense") var dense = false
  func body(content: Content) -> some View {
    content.padding(dense ? 12 : 18).frame(maxWidth: .infinity, alignment: .leading).background(
      Ink.card, in: RoundedRectangle(cornerRadius: 14)
    ).overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(Ink.edge)).shadow(
      color: .black.opacity(0.09), radius: 3, y: 2)
  }
}
extension View {
  func card() -> some View { modifier(CardStyle()) }
  func secondary() -> some View { font(.system(size: 12)).foregroundStyle(Ink.muted) }
  func heading() -> some View {
    font(.system(size: 15, weight: .semibold)).foregroundStyle(Ink.text)
  }
}
struct Field: View {
  var placeholder: String
  @Binding var query: String
  var autofocus = false
  @FocusState var focused: Bool
  @LocalState var hover = false
  var body: some View {
    HStack {
      Image(systemName: "magnifyingglass").foregroundStyle(Ink.muted)
      TextField("", text: $query, prompt: Text(placeholder).foregroundColor(Ink.muted))
        .textFieldStyle(.plain).focused($focused)
      if !query.isEmpty {
        Button {
          query = ""
        } label: {
          Image(systemName: "xmark.circle.fill")
        }.buttonStyle(SignatureButton(kind: .plain)).help("Effacer")
      }
    }.padding(.horizontal, 10).frame(height: 36).background(
      Ink.rail, in: RoundedRectangle(cornerRadius: 8)
    ).overlay(
      RoundedRectangle(cornerRadius: 8).stroke(focused ? Ink.cyan : hover ? Ink.muted : Ink.edge)
    ).onHover { hover = $0 }.onAppear { if autofocus { focused = true } }
  }
}
struct Badge: View {
  let text: String, color: Color
  var body: some View {
    HStack(spacing: 6) {
      Circle().fill(color).frame(width: 6, height: 6)
      Text(text).font(.system(size: 12)).foregroundStyle(color)
    }.fixedSize()
  }
}
struct Bar: View {
  var fraction: Double
  var body: some View {
    GeometryReader { g in
      Capsule().fill(Ink.edge).overlay(alignment: .leading) {
        Capsule().fill(Ink.green).frame(width: g.size.width * min(1, max(0, fraction)))
      }
    }.frame(height: 5).accessibilityLabel("Proportion active").accessibilityValue(
      fraction.formatted(.percent))
  }
}
struct Spark: View {
  let values: [Double?], color: Color
  var body: some View {
    Canvas { ctx, size in
      let valid = values.compactMap { $0 }
      guard let low = valid.min(), let high = valid.max() else { return }
      let span = max(6, high - low)
      let middle = (low + high) / 2
      var line = Path()
      var previous: CGPoint?
      for (i, v) in values.enumerated() {
        guard let v else {
          previous = nil
          continue
        }
        let point = CGPoint(
          x: 2 + (size.width - 4) * Double(i) / Double(max(1, values.count - 1)),
          y: size.height * (0.5 - (v - middle) / span * 0.82))
        if let p = previous {
          let x = (p.x + point.x) / 2
          line.addCurve(
            to: point, control1: CGPoint(x: x, y: p.y), control2: CGPoint(x: x, y: point.y))
        } else {
          line.move(to: point)
        }
        previous = point
      }
      ctx.stroke(
        line, with: .color(color),
        style: StrokeStyle(lineWidth: 1.75, lineCap: .round, lineJoin: .round))
      if let p = previous {
        ctx.fill(
          Path(ellipseIn: CGRect(x: p.x - 2, y: p.y - 2, width: 4, height: 4)), with: .color(color))
      }
    }.frame(height: 40).accessibilityHidden(true)
  }
}
struct Metric: View {
  let index: Int, samples: [[Double?]], caption: String
  var body: some View {
    let title = ["CPU", "Mémoire", "Stockage"][index]
    let values = samples.map { $0[index] }
    let color = [Ink.cyan, Ink.violet, Ink.green][index]
    VStack(alignment: .leading, spacing: 8) {
      HStack {
        Text(title)
        Spacer()
        Image(systemName: ["waveform.path.ecg", "memorychip", "internaldrive"][index])
      }.foregroundStyle(Ink.muted)
      if let value = values.last ?? nil {
        HStack(alignment: .firstTextBaseline, spacing: 4) {
          Text(value.formatted(.number.precision(.fractionLength(0...1)))).font(
            .system(size: 30, weight: .semibold)
          ).tracking(-0.75).monospacedDigit()
          Text("%").foregroundStyle(Ink.muted)
        }
      } else {
        Text("—").font(.system(size: 30, weight: .semibold))
      }
      Text((values.last ?? nil) == nil ? "Indisponible" : caption).secondary().lineLimit(1)
      if values.compactMap({ $0 }).count > 1 {
        Spark(values: values, color: color)
      } else {
        Text("Historique insuffisant").secondary().frame(height: 40)
      }
    }.card()
  }
}
struct Rows: View {
  let data: GroupData, icon: String, empty: String
  var limit = 10000
  var body: some View {
    if let error = data.error {
      Label(error, systemImage: "exclamationmark.triangle").foregroundStyle(Ink.amber).padding(
        .vertical, 8)
    } else if data.items.isEmpty {
      Text(empty).secondary().padding(.vertical, 8)
    } else {
      LazyVStack(spacing: 0) {
        ForEach(0..<min(limit, data.items.count), id: \.self) { i in
          let r = data.items[i]
          if i > 0 { Rectangle().fill(Ink.edge).frame(height: 1) }
          HStack(spacing: 12) {
            Image(systemName: icon).foregroundStyle(Ink.cyan).frame(width: 34, height: 34)
              .background(Ink.active, in: RoundedRectangle(cornerRadius: 8))
            VStack(alignment: .leading, spacing: 4) {
              Text(r.label).fontWeight(.medium).lineLimit(2)
              if !r.detail.isEmpty { Text(r.subtitle).secondary().lineLimit(2) }
            }
            Spacer(minLength: 4)
            Badge(text: r.status, color: Ink.tone(r.tone))
          }.padding(.vertical, 11).contentShape(Rectangle()).contextMenu {
            Button("Copier les informations") {
              NSPasteboard.general.clearContents()
              NSPasteboard.general.setString(
                [r.title, r.detail, r.status].joined(separator: " · "), forType: .string)
            }
          }.help(r.detail)
        }
      }
    }
  }
}
typealias LocalState<Value> = SwiftUI.State<Value>
