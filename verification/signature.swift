import AppKit
import SwiftUI

let fixtureHome = URL(fileURLWithPath: ProcessInfo.processInfo.environment["HOME"]!)

@main struct Check {
  @MainActor static func main() throws {
    let home = ProcessInfo.processInfo.environment["HOME"] ?? ""
    precondition(
      home.hasPrefix("/private/tmp/eclipse-") && LocalProfile.file.path.hasPrefix(home + "/"))
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    app.finishLaunching()
    if CommandLine.arguments.last == "--run-fixture" {
      let dialog = Dialogue()
      func wait(_ kind: String) {
        let until = Date().addingTimeInterval(12)
        while Date() < until && dialog.frame?.kind != kind {
          RunLoop.main.run(until: Date().addingTimeInterval(0.03))
        }
        precondition(
          dialog.frame?.kind == kind,
          "Wanted \(kind) got \(dialog.frame?.kind ?? "nil") \(dialog.frame?.prompt ?? "nil")")
      }
      dialog.start(WorkspaceAction(.automations))
      wait("menu")
      precondition(dialog.frame?.choices.first?.label.hasPrefix("execution-fixture · ") == true)
      dialog.answer("1")
      wait("input")
      dialog.answer("execution-fixture")
      wait("input")
      dialog.answer("run")
      wait("done")
      let report = dialog.frame?.receipt ?? ""
      precondition(report.contains("CPU") && report.contains("Réussi"))
      let snapshot = try Backend.read()
      guard let row = snapshot.activity.items.first else { fatalError("Événement absent") }
      precondition(row.category == "Automatisation" && row.status == "OK")
      precondition(row.output == nil && report.contains("sortie non enregistrée"))
      precondition(row.context?.contains(where: { $0.contains("Trousseau") }) == true)
      print(
        "Automatisation · aucun accès au Trousseau personnel avec HOME isolé, alerte visible OK")
      return
    }
    let testHome = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("eclipse-check-" + UUID().uuidString)
    try FileManager.default.createDirectory(
      at: testHome, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: testHome) }
    try Data(
      #"[{"name":"execution-fixture","command":["status"],"enabled":true,"every":"hour"}]"#.utf8
    ).write(to: testHome.appendingPathComponent("jobs.json"))
    let child = Process()
    child.executableURL = Bundle.main.executableURL
    child.arguments = ["--run-fixture"]
    child.environment = [
      "HOME": testHome.path, "CFFIXED_USER_HOME": testHome.path,
      "ECLIPSE_AUTOMATION_HOME": testHome.path, "PATH": "/usr/bin:/bin",
      "USER": "test",
    ]
    try child.run()
    child.waitUntilExit()
    precondition(child.terminationStatus == 0)
    let env = EngineLimits.environment([
      "HOME": home, "TERM": "old", "ECLIPSE_LINE_INPUT": "1", "ECLIPSE_BIN": "private",
      "ECLIPSE_INFRA_HOME": "/private", "AWS_SECRET_ACCESS_KEY": "fixture",
      "BASH_ENV": "fixture", "DYLD_INSERT_LIBRARIES": "fixture"
    ], terminal: true)
    precondition(Set(env.keys) == Set(["HOME", "TERM", "COLORTERM", "PATH"]))
    precondition((try? EngineLimits.budget(["--adaptive"], input: Data(count: 16385))) == nil)
    precondition((try? EngineLimits.budget(["--inspect", "bad\narg"], input: nil)) == nil)
    precondition((try? EngineLimits.budget(["--not-a-command"], input: nil)) == nil)
    precondition((try? ScreenFrame.decode(Data([30, 123]))) == nil)
    let invalid = Data([30]) + Data(#"{"kind":"other","title":"","prompt":"","lines":[],"choices":[]}"#.utf8)
    precondition((try? ScreenFrame.decode(invalid)) == nil)
    let closed = Dialogue()
    closed.close()
    closed.receive(.failure("late"))
    precondition(closed.frame == nil)
    print("IPC · limites, environnement terminal et trames tardives ou invalides OK")
    let inspection = Inspection()
    // No signed output exists in this temporary profile. Failure must precede Touch ID.
    inspection.run(["result", String(repeating: "a", count: 64)])
    inspection.hideReceipt()
    inspection.result = InspectionResult(items: nil, text: "fixture", error: nil, token: nil, pid: nil)
    RunLoop.main.run(until: Date().addingTimeInterval(0.5))
    precondition(inspection.result?.text == "fixture" && inspection.failure == nil)
    inspection.hideReceipt()
    precondition(inspection.result == nil && !inspection.busy && inspection.failure == nil)
    print("Compte rendu · masquage et réponse périmée simulée OK")
    try verifyProfile()
    try verifyNotes()
    try verifyVaultProtection()
    try verifyReports()
    try verifyTargets()
    let store = Store()
    let event = Record(
      title: "infra-list-begin", detail: "", status: "Début", tone: "", context: ["Profil · demo"])
    precondition(event.category == "Docker" && event.summaryLine.contains("demo"))
    let alert = Record(
      title: "network", detail: "Vérifier", status: "WARNING", tone: "warning",
      finding: "mac.network.enabled.1",
      evidence: "sample 42 test 3u IPv4 0x0 0t0 TCP *:8080 (LISTEN)")
    precondition(
      alert.processAlert && alert.summaryLine.contains("8080")
        && alert.summaryLine.contains("PID 42"))
    let target = DockerHost(
      name: "demo",
      server: Record(
        title: "demo", detail: "", status: "", tone: "", revision: "test", role: "monitor"))
    precondition(
      !target.permitted && target.args("list") == ["docker", "demo", "test", "list", "", ""])
    let sample = Record(
      title: "script", detail: "", status: "OK", tone: "ok", output: "fixture",
      context: ["Nom · essai"])
    precondition(sample.category == "Scripts" && sample.displayTitle == "Script · essai")
    let runDialog = Dialogue()
    runDialog.receive(
      ScreenFrame(kind: "running", title: "essai", prompt: "travail", lines: [], choices: []))
    runDialog.answer("ignored")
    precondition(runDialog.frame?.running == true)
    let receipt = ScreenFrame(
      kind: "done", title: "essai", prompt: "", lines: [], choices: [],
      receipt: "Essai · code de sortie 0\nSortie vérifiée")
    runDialog.receive(receipt)
    precondition(runDialog.frame?.receipt == receipt.receipt)
    let rendered = NSHostingView(
      rootView: FormStep(dialog: runDialog, frame: receipt).preferredColorScheme(.dark))
    rendered.frame = NSRect(x: 0, y: 0, width: 600, height: 300)
    rendered.layoutSubtreeIfNeeded()
    precondition(rendered.fittingSize.height > 50)
    let data: Snapshot
    if ProcessInfo.processInfo.environment["SYNTHETIC_DASHBOARD"] == "1" {
      let empty = GroupData(items: [], error: nil, at: nil, alerts: nil)
      data = Snapshot(
        monitor: nil, version: "fixture", host: "test", metrics: [20, 35, 90], history: [],
        free: nil, settings: Preferences(theme: "default", panels: "all", layout: "auto"),
        servers: empty, activity: empty, copies: empty, security: empty, docker: empty)
    } else {
      data = try Backend.read()
    }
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
    let partial = Store()
    var fixture = data
    fixture.copies = GroupData(items: [], error: "fixture", at: nil, alerts: nil)
    partial.snapshot = fixture
    partial.page = .backups
    partial.refreshVisible()
    precondition(partial.busy)
    partial.page = .servers
    partial.page = .backups
    waitFor { !partial.busy }
    precondition(partial.snapshot?.copies.error == "fixture" && partial.visibleDate == nil)
    partial.refreshVisible()
    waitFor { !partial.busy }
    precondition(
      partial.failure == nil && partial.snapshot?.copies.error == nil && partial.visibleDate != nil)
    partial.page = .notebooks
    partial.refreshVisible()
    precondition(!partial.busy && partial.visibleDate == nil)
    print("Sections · retour tardif ignoré, lecture locale et page inactive OK")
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
    console.stop()
    precondition(console.view == nil)
    let interrupted = ConsoleState()
    let second = NSHostingView(rootView: ConsolePane(action: WorkspaceAction(.infrastructure), state: interrupted))
    terminalWindow.contentView = second
    second.layoutSubtreeIfNeeded()
    waitFor { interrupted.view != nil }
    RunLoop.main.run(until: Date().addingTimeInterval(0.5))
    interrupted.stop()
    precondition(interrupted.view == nil)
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
