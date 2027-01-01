import SwiftTerm
import SwiftUI

struct WorkspaceAction: Identifiable {
  let id = UUID()
  let title: String
  let args: [String]
  let console: Bool
  var installed = false
  init(_ tool: Tool) {
    title = tool.title
    console = [.today, .live, .queue, .infrastructure].contains(tool)
    args = console ? ["--" + tool.rawValue] : ["--desktop", tool.rawValue]
    installed = tool == .schedule
  }
  init(_ name: String, _ op: String, _ server: Record? = nil) {
    title = server.map { $0.title + "   /   " + name } ?? name
    console = ["ssh", "sftp"].contains(op)
    args =
      [console ? "--desktop-console" : "--desktop", op] + (server?.revision.map { [$0] } ?? [])
  }
  var executable: URL? {
    if installed {
      return FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(
        ".local/share/eclipse-native/bin/eclipse")
    }
    return Bundle.main.url(forAuxiliaryExecutable: "eclipse-engine")
  }
}

struct ScreenFrame: Decodable {
  struct Choice: Decodable { let key, label: String }
  let kind, title, prompt: String
  let lines: [String]
  let choices: [Choice]
  var receipt: String? = nil
  var running: Bool { kind == "running" }
  var final: Bool { kind == "done" || kind == "error" }
  static func failure(_ text: String) -> Self {
    Self(kind: "error", title: "", prompt: text, lines: [], choices: [])
  }
}
@MainActor final class Dialogue: ObservableObject {
  @Published var frame: ScreenFrame?
  @Published var step = 0
  private(set) var startedAt = Date()
  private(set) var previousOutput: [String] = []
  private let process = Process(), input = Pipe(), output = Pipe()
  private var started = false
  func start(_ action: WorkspaceAction) {
    guard !started else { return }
    started = true
    guard let exe = action.executable else {
      frame = .failure("Moteur introuvable")
      return
    }
    if action.installed {
      guard let embedded = Bundle.main.url(forAuxiliaryExecutable: "eclipse-engine"),
        (try? exe.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])).map({
          $0.isRegularFile == true && $0.isSymbolicLink == false
        }) == true,
        FileManager.default.contentsEqual(atPath: exe.path, andPath: embedded.path)
      else {
        frame = .failure(
          "Commande installée absente ou différente du moteur embarqué. Vérifie l’installation.")
        return
      }
    }
    process.executableURL = exe
    process.arguments = action.args
    process.standardInput = input
    process.standardOutput = output
    process.standardError = FileHandle.nullDevice
    do { try process.run() } catch {
      frame = .failure(error.localizedDescription)
      return
    }
    let reader = output.fileHandleForReading
    Task.detached(priority: .userInitiated) { [weak self] in
      do {
        var pending = Data()
        while true {
          let bytes = reader.availableData
          if bytes.isEmpty { break }
          pending.append(bytes)
          guard pending.count <= 16 * 1024 * 1024 else { throw CocoaError(.fileReadTooLarge) }
          while let end = pending.firstIndex(of: 10) {
            let line = pending[..<end]
            if let marker = line.firstIndex(of: 30) {
              let message = try JSONDecoder().decode(
                ScreenFrame.self, from: line[line.index(after: marker)...])
              await self?.receive(message)
              if message.final { return }
            }
            pending.removeSubrange(...end)
          }
        }
        await self?.receive(.failure("Le moteur s’est arrêté avant la fin de l’action."))
      } catch { await self?.receive(.failure(error.localizedDescription)) }
    }
  }
  func receive(_ value: ScreenFrame) {
    if value.running {
      if frame?.running != true || frame?.title != value.title { startedAt = Date() }
    } else {
      step += 1
    }
    frame = value
  }
  func answer(_ text: String) {
    guard let frame, !frame.final, !frame.running, !text.contains("\n"), !text.contains("\r"),
      text.utf8.count <= 4096
    else { return }
    previousOutput = frame.kind == "pause" ? frame.lines : []
    self.frame = nil
    do { try input.fileHandleForWriting.write(contentsOf: Data((text + "\n").utf8)) } catch {
      receive(.failure("La session est fermée."))
    }
  }
  func close() {
    // EOF cancels pending prompts. Never submit an empty confirmation on close.
    try? input.fileHandleForWriting.close()
    try? output.fileHandleForReading.close()
  }
}

struct RunOutput: View {
  let value: String
  var body: some View {
    Text(verbatim: value).font(.system(size: 12, design: .monospaced))
      .lineSpacing(4).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
      .frame(maxWidth: .infinity, alignment: .leading).padding(14).background(
        Ink.rail, in: RoundedRectangle(cornerRadius: 10))
  }
}

struct LiveRun: View {
  let frame: ScreenFrame
  let started: Date
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack(spacing: 10) {
        ProgressView().controlSize(.small)
        Text(verbatim: frame.title).heading()
        Spacer()
        Text(started, style: .timer).monospacedDigit().foregroundStyle(Ink.cyan)
      }
      Text("En cours · dernières sorties").secondary()
      ScrollViewReader { reader in
        ScrollView {
          if frame.prompt.isEmpty {
            Text("En attente de la première sortie…").secondary().padding()
          } else {
            RunOutput(value: frame.prompt)
          }
          Color.clear.frame(height: 1).id("end")
        }.onChange(of: frame.prompt) { reader.scrollTo("end", anchor: .bottom) }
      }
    }.padding(20).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
  }
}

struct FormStep: View {
  @ObservedObject var dialog: Dialogue
  let frame: ScreenFrame
  @LocalState var entry = ""
  @FocusState var focus: Bool
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      if !frame.title.isEmpty {
        Text(frame.title.replacingOccurrences(of: " // ", with: "   /   ")).font(
          .system(size: 12, weight: .semibold)
        ).foregroundStyle(Ink.cyan)
      }
      if !frame.lines.isEmpty {
        Text(frame.lines.joined(separator: "\n")).font(.system(size: 12, design: .monospaced))
          .lineSpacing(5).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
          .card()
      }
      if frame.kind == "error" {
        Label(frame.prompt, systemImage: "exclamationmark.triangle").foregroundStyle(Ink.red).card()
      } else if frame.kind == "done" {
        if !frame.prompt.isEmpty {
          Label(frame.prompt, systemImage: "info.circle").foregroundStyle(Ink.cyan)
        } else if frame.receipt?.isEmpty != false {
          if frame.lines.isEmpty && !dialog.previousOutput.isEmpty {
            RunOutput(value: dialog.previousOutput.joined(separator: "\n"))
          }
          Label("Session terminée", systemImage: "info.circle").foregroundStyle(Ink.muted)
        }
      } else if frame.kind == "menu" {
        LazyVStack(spacing: 6) {
          ForEach(frame.choices, id: \.key) { choice in
            Button {
              dialog.answer(choice.key)
            } label: {
              HStack(spacing: 12) {
                Image(systemName: choice.key == "0" ? "chevron.left" : "chevron.right")
                  .foregroundStyle(Ink.cyan).frame(width: 16)
                Text(choice.label).foregroundStyle(Ink.text).multilineTextAlignment(.leading)
                Spacer()
                Text(choice.key).font(.system(size: 11, design: .monospaced)).foregroundStyle(
                  Ink.muted)
              }.padding(.vertical, 8)
            }.buttonStyle(SignatureButton(kind: .nav)).background(
              Ink.card, in: RoundedRectangle(cornerRadius: 8))
          }
        }
      } else if frame.kind == "pause" {
        Button("Continuer") { dialog.answer("") }.keyboardShortcut(.defaultAction)
      } else if frame.kind == "review" {
        HStack {
          Button("Annuler") { dialog.answer("0") }
          Button("Confirmer après lecture") { dialog.answer("") }
        }
      } else {
        Text(frame.prompt).heading()
        HStack {
          Group {
            if frame.kind == "password" {
              SecureField("Saisie masquée", text: $entry)
            } else {
              TextField("Réponse", text: $entry)
            }
          }
          .textFieldStyle(.plain).focused($focus).padding(10).background(
            Ink.card, in: RoundedRectangle(cornerRadius: 8)
          ).overlay(RoundedRectangle(cornerRadius: 8).stroke(focus ? Ink.cyan : Ink.edge))
          Button("Valider") {
            dialog.answer(entry)
            entry = ""
          }.keyboardShortcut(.defaultAction).disabled(
            entry.utf8.count > 4096 || entry.contains("\n") || entry.contains("\r"))
        }.onAppear { focus = true }
      }
      if let receipt = frame.receipt, !receipt.isEmpty {
        Label("Compte rendu", systemImage: "doc.text").foregroundStyle(Ink.cyan)
        RunOutput(value: receipt)
      }
    }
  }
}

@MainActor final class ConsoleState: ObservableObject, LocalProcessTerminalViewDelegate {
  @Published var result: String?
  weak var view: LocalProcessTerminalView?
  func sizeChanged(source: LocalProcessTerminalView, newCols: Int, newRows: Int) {}
  func setTerminalTitle(source: LocalProcessTerminalView, title: String) {}
  func hostCurrentDirectoryUpdate(source: TerminalView, directory: String?) {}
  func processTerminated(source: TerminalView, exitCode: Int32?) {
    result = exitCode == 0 ? "Session terminée" : "Session interrompue ou en échec"
  }
  func processFailedToStart(source: TerminalView, error: LocalProcessError) {
    result = "Impossible de démarrer la console."
  }
}
struct ConsolePane: NSViewRepresentable {
  let action: WorkspaceAction
  let state: ConsoleState
  func makeNSView(context: Context) -> LocalProcessTerminalView {
    let view = LocalProcessTerminalView(frame: NSRect(x: 0, y: 0, width: 780, height: 430))
    state.view = view
    view.processDelegate = state
    view.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
    view.nativeBackgroundColor = NSColor(Ink.bg)
    view.nativeForegroundColor = NSColor(Ink.text)
    view.restrictSessionOutput()
    DispatchQueue.main.async {
      guard let exe = action.executable else {
        state.result = "Moteur absent"
        return
      }
      var env = ProcessInfo.processInfo.environment
      env["TERM"] = "xterm-256color"
      env["COLORTERM"] = "truecolor"
      env.removeValue(forKey: "ECLIPSE_LINE_INPUT")
      view.startProcess(
        executable: exe.path, args: action.args, environment: env.map { "\($0.key)=\($0.value)" },
        currentDirectory: NSHomeDirectory())
      view.window?.makeFirstResponder(view)
    }
    return view
  }
  func updateNSView(_ nsView: LocalProcessTerminalView, context: Context) {}
}
struct Workspace: View {
  let action: WorkspaceAction
  @EnvironmentObject var store: Store
  @StateObject private var dialog = Dialogue()
  @StateObject private var console = ConsoleState()
  @LocalState private var stopping = false
  func close() {
    dialog.close()
    store.workspace = nil
    store.refresh()
  }
  var body: some View {
    VStack(spacing: 0) {
      HStack {
        Image(systemName: action.console ? "terminal" : "square.grid.2x2").foregroundStyle(Ink.cyan)
        Text(action.title).heading()
        Spacer()
        if dialog.frame?.final == true && dialog.frame?.receipt?.isEmpty == false {
          Button("Voir dans Activité") {
            close()
            store.page = .activity
          }
        }
        Button("Fermer") {
          if action.console && console.result == nil { stopping = true } else { close() }
        }.disabled(!action.console && (dialog.frame == nil || dialog.frame?.running == true))
          .keyboardShortcut(.cancelAction)
      }.padding(16).background(Ink.rail)
      if action.console {
        ConsolePane(action: action, state: console).padding(10)
        if let result = console.result { Text(result).secondary().padding(10) }
      } else if let frame = dialog.frame, frame.running {
        LiveRun(frame: frame, started: dialog.startedAt)
      } else if let frame = dialog.frame {
        ScrollView {
          FormStep(dialog: dialog, frame: frame).padding(20).frame(
            maxWidth: .infinity, alignment: .leading)
        }.id(dialog.step)
      } else {
        ProgressView("Traitement en cours…").frame(maxWidth: .infinity, maxHeight: .infinity)
      }
    }.frame(
      width: min(action.console ? 940 : 740, max(620, (NSApp.mainWindow?.frame.width ?? 950) - 64)),
      height: min(640, max(420, (NSApp.mainWindow?.frame.height ?? 730) - 110))
    )
    .background(Ink.bg).foregroundStyle(Ink.text).buttonStyle(SignatureButton()).tint(Ink.cyan)
    .interactiveDismissDisabled()
    .onAppear { if !action.console { dialog.start(action) } }
    .onDisappear { dialog.close() }
    .alert("Interrompre la session ?", isPresented: $stopping) {
      Button("Continuer", role: .cancel) {}
      Button("Interrompre", role: .destructive) {
        console.view?.terminate()
        close()
      }
    } message: {
      Text(
        "Une opération en cours peut être interrompue. Pour quitter normalement, utilise la commande de sortie de la session."
      )
    }
  }
}
