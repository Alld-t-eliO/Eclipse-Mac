import AppKit
import SwiftUI

@main struct Check {
  @MainActor static func main() throws {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    app.finishLaunching()
    try verifyProfile()
    try verifyNotes()
    let store = Store()
    let data = try Backend.read()
    store.samples = data.history + [data.metrics]
    store.snapshot = data
    store.updated = Date()
    for tool in Tool.allCases {
      guard let url = WorkspaceAction(tool).executable,
        FileManager.default.isExecutableFile(atPath: url.path)
      else { fatalError(tool.title) }
    }
    func waitFor(line: Int = #line, _ predicate: () -> Bool) {
      let limit = Date().addingTimeInterval(10)
      while Date() < limit && !predicate() {
        RunLoop.main.run(until: Date().addingTimeInterval(0.05))
      }
      precondition(predicate(), "Délai de dialogue dépassé ligne \(line)")
    }
    let dialogue = Dialogue()
    dialogue.start(WorkspaceAction(.settings))
    waitFor { dialogue.frame?.kind == "menu" }
    dialogue.answer("1")
    waitFor { dialogue.frame?.title == "APPARENCE" }
    dialogue.answer("0")
    waitFor { dialogue.frame?.kind == "menu" }
    dialogue.answer("0")
    waitFor { dialogue.frame?.kind == "done" }
    dialogue.close()
    print("Dialogue SwiftUI ↔ Rust OK")
    let console = ConsoleState()
    let pane = NSHostingView(
      rootView: ConsolePane(action: WorkspaceAction(.infrastructure), state: console))
    let terminalWindow = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: 860, height: 540), styleMask: [.borderless],
      backing: .buffered, defer: false)
    terminalWindow.contentView = pane
    pane.layoutSubtreeIfNeeded()
    waitFor { console.view != nil }
    RunLoop.main.run(until: Date().addingTimeInterval(1))
    console.view?.send(txt: "\u{1b}")
    waitFor { console.result != nil }
    precondition(console.result == "Session terminée")
    print("Console embarquée OK")
    for width in [1120, 740] {
      let rect = NSRect(x: 0, y: 0, width: width, height: width == 740 ? 610 : 780)
      let w = NSWindow(
        contentRect: rect, styleMask: [.borderless], backing: .buffered, defer: false)
      for p in Page.allCases {
        store.page = p
        let v = NSHostingView(rootView: Root().environmentObject(store).preferredColorScheme(.dark))
        w.contentView = v
        v.frame = rect
        v.layoutSubtreeIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.12))
        guard let bitmap = v.bitmapImageRepForCachingDisplay(in: rect) else { fatalError() }
        v.cacheDisplay(in: rect, to: bitmap)
        let png = bitmap.representation(using: .png, properties: [:])!
        try png.write(
          to: URL(fileURLWithPath: "target/preview-\(width)-\(p.id).png"), options: .atomic)
        print(width, p.title, png.count)
      }
    }
  }
}
