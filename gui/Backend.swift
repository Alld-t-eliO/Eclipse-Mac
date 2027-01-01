import AppKit
import SwiftUI

struct DiagnosticInfo: Decodable {
  let source, explanation: String
  let risk, expected, next: String?
}
struct Record: Decodable {
  var diagnostic: DiagnosticInfo? = nil, target: String? = nil
  let title, detail, status, tone: String
  var revision: String? = nil, role: String? = nil, port: Int? = nil, metrics: [Double?]? = nil
  var output: String? = nil
  var context: [String]? = nil, finding: String? = nil, evidence: String? = nil
  var label: String {
    switch title {
    case "preferences-change": return "Préférences modifiées"
    case "preferences-change-begin": return "Modification des préférences"
    case "scan": return "Analyse du Mac"
    case "snapshot": return "Copie de récupération"
    default: return title
    }
  }
  var subtitle: String { Self.dateLabel(detail) }
  static func dateLabel(_ detail: String) -> String {
    let date =
      (try? Date(detail, strategy: .iso8601.time(includingFractionalSeconds: true)))
      ?? (try? Date(detail, strategy: .iso8601))
    guard let date else { return detail }
    return UserDefaults.standard.bool(forKey: "isoDates")
      ? date.ISO8601Format() : date.formatted(date: .abbreviated, time: .shortened)
  }
}
struct GroupData: Decodable {
  let items: [Record]
  let error, at: String?
  let alerts: Int?
}
struct Preferences: Decodable { let theme, panels, layout: String }
struct MonitorBadge: Decodable {
  let last, open: Int
  let stale, enabled: Bool
  let state: String
  var label: String {
    "Supervision · " + (enabled ? "autorisée" : "désactivée") + " · " + monitorDate(last)
      + (stale ? " · obsolète" : "") + " · " + String(open) + " en cours"
  }
}
private struct SectionReply: Decodable {
  struct Fields: Decodable {
    let metrics: [Double?]?, free: Int64?, monitor: [String: MonitorBadge]?
    let servers, activity, copies, security, docker: GroupData?
  }
  let schema: Int, section: String, data: Fields
  func applying(_ name: String, to old: Snapshot) throws -> Snapshot {
    let error = CocoaError(.fileReadCorruptFile)
    guard schema == 1, section == name else { throw error }
    var result = old
    switch name {
    case "system":
      guard let m = data.metrics, m.count == 3 else { throw error }
      result.metrics = m
      result.free = data.free
    case "servers", "profiles":
      guard let servers = data.servers else { throw error }
      result.servers = servers
      if name == "servers" {
        result.monitor = data.monitor
      } else {
        guard let docker = data.docker else { throw error }
        result.docker = docker
      }
    case "activity":
      guard let v = data.activity else { throw error }
      result.activity = v
    case "copies":
      guard let v = data.copies else { throw error }
      result.copies = v
    case "security":
      guard let v = data.security else { throw error }
      result.security = v
    default: throw error
    }
    return result
  }
}
struct Snapshot: Decodable {
  var monitor: [String: MonitorBadge]?
  let version, host: String
  var metrics: [Double?]
  let history: [[Double?]]
  var free: Int64?
  let settings: Preferences
  var servers, activity, copies, security, docker: GroupData
}
enum EngineLimits {
  static let adaptiveRequest = 16_384
  static let answer = 4096
  static let frame = 16 << 20
  static let chunk = 65_536

  static func budget(_ args: [String], input: Data?) throws -> (bytes: Int, seconds: Int) {
    guard !args.isEmpty, args.count <= 7,
      args.allSatisfy({ $0.utf8.count <= answer && !$0.contains(where: { $0.isNewline || $0 == "\0" }) })
    else { throw VaultFailure("Paramètres du moteur incorrects.") }
    if let input {
      guard args == ["--adaptive"], !input.isEmpty, input.count <= adaptiveRequest else {
        throw VaultFailure("Requête de supervision incorrecte.")
      }
      return (4 << 20, 240)
    }
    switch (args[0], args.count) {
    case ("--signature", 1), ("--signature-section", 2): return (frame, 90)
    case ("--signature-theme", 2): return (chunk, 30)
    case ("--inspect", 2...7): return (8 << 20, 240)
    default: throw VaultFailure("Commande de bureau incorrecte.")
    }
  }

  static func environment(_ source: [String: String], terminal: Bool) -> [String: String] {
    var keys = ["HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_CTYPE", "SSH_AUTH_SOCK"]
    if !terminal {
      keys += ["ECLIPSE_AUTOMATION_HOME", "ECLIPSE_FAVORIS_PATH", "ECLIPSE_INFRA_HOME",
        "ECLIPSE_PLUGINS_HOME", "ECLIPSE_RECOVERY_HOME", "ECLIPSE_SCRIPTS_HOME",
        "ECLIPSE_SECURITY_STATE_PATH"]
    }
    var env = source.filter { keys.contains($0.key) }
    env["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin"
    if terminal {
      env["TERM"] = "xterm-256color"
      env["COLORTERM"] = "truecolor"
    }
    return env
  }

  // A dialogue writer waits for an answer after each short frame. Read one
  // available chunk, never wait for the requested byte count or EOF.
  static func readChunk(_ reader: FileHandle) throws -> Data {
    var data = Data(count: chunk)
    while true {
      let n = data.withUnsafeMutableBytes { raw in
        Darwin.read(reader.fileDescriptor, raw.baseAddress!, raw.count)
      }
      if n < 0 && errno == EINTR { continue }
      guard n >= 0 else { throw VaultFailure("Lecture du moteur interrompue.") }
      data.count = n
      return data
    }
  }

  static func stop(_ process: Process) {
    guard process.isRunning else { return }
    process.terminate()
    DispatchQueue.global().asyncAfter(deadline: .now() + 2) {
      if process.isRunning { _ = Darwin.kill(process.processIdentifier, SIGKILL) }
    }
  }
}

enum Backend {
  // Called on a worker. Bound both pipe directions and the wait after EOF.
  static func execute(_ args: [String], input: Data? = nil, auditReceipt: Bool = false) throws -> Data {
    let budget = try EngineLimits.budget(args, input: input)
    guard let exe = Bundle.main.url(forAuxiliaryExecutable: "eclipse-engine") else {
      throw VaultFailure("Moteur introuvable.")
    }
    let process = Process(), output = Pipe(), writer = input.map { _ in Pipe() }
    process.executableURL = exe
    process.arguments = args
    process.environment = EngineLimits.environment(ProcessInfo.processInfo.environment, terminal: false)
    process.standardOutput = output
    if let writer { process.standardInput = writer } else { process.standardInput = FileHandle.nullDevice }
    process.standardError = FileHandle.nullDevice
    let ended = DispatchSemaphore(value: 0)
    process.terminationHandler = { _ in ended.signal() }
    if !auditReceipt { try Task.checkCancellation() }
    do { try process.run() } catch { throw VaultFailure("Démarrage du moteur impossible.") }
    let reader = output.fileHandleForReading
    var completed = false
    defer {
      try? writer?.fileHandleForWriting.close()
      try? reader.close()
      if !completed { EngineLimits.stop(process) }
    }
    let deadline = DispatchTime.now() + .seconds(budget.seconds)
    func check() throws {
      if !auditReceipt { try Task.checkCancellation() }
      guard DispatchTime.now() < deadline else {
        throw VaultFailure("Délai dépassé. Vérifie le journal avant de réessayer.")
      }
    }
    func ready(_ fd: Int32, _ events: Int32) throws {
      var p = pollfd(fd: fd, events: Int16(events), revents: 0)
      while true {
        try check()
        let n = Darwin.poll(&p, 1, 200)
        if n > 0 { return }
        if n < 0 && errno != EINTR { throw VaultFailure("Communication interrompue.") }
      }
    }
    if let input, let writer {
      let handle = writer.fileHandleForWriting, fd = handle.fileDescriptor
      guard fcntl(fd, F_SETNOSIGPIPE, 1) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else {
        throw VaultFailure("Canal indisponible.")
      }
      try input.withUnsafeBytes { bytes in
        var sent = 0
        while sent < bytes.count {
          try ready(fd, POLLOUT)
          let n = Darwin.write(fd, bytes.baseAddress!.advanced(by: sent), bytes.count - sent)
          if n < 0 && (errno == EAGAIN || errno == EINTR) { continue }
          guard n > 0 else { throw VaultFailure("Requête interrompue.") }
          sent += n
        }
      }
      try handle.close()
    }
    var data = Data()
    while true {
      try ready(reader.fileDescriptor, POLLIN)
      let part = try EngineLimits.readChunk(reader)
      if part.isEmpty { break }
      guard part.count <= budget.bytes - data.count else { throw VaultFailure("Réponse trop volumineuse.") }
      data.append(part)
    }
    while ended.wait(timeout: .now() + .milliseconds(200)) == .timedOut { try check() }
    try check()
    guard process.terminationReason == .exit, process.terminationStatus == 0,
      !data.isEmpty || args.first == "--signature-theme"
    else { throw VaultFailure("Moteur indisponible ou réponse incomplète. Vérifie le journal.") }
    completed = true
    return data
  }
  static func read() throws -> Snapshot {
    let data = try JSONDecoder().decode(Snapshot.self, from: execute(["--signature"]))
    guard data.metrics.count == 3 && data.history.allSatisfy({ $0.count == 3 }) else {
      throw CocoaError(.fileReadCorruptFile)
    }
    return data
  }
}
enum Tool: String, CaseIterable, Identifiable {
  case scripts, automations, plugins, doctor, alerts, files, recovery
  case today, metrics
  case processes = "process-manager"
  case infrastructure, backups
  case compare = "compare-copies"
  case protection, diagnostics, journal, settings, schedule, explorer, queue, notifications,
    maintenance, live, health
  var id: String { rawValue }
  var title: String {
    switch self {
    case .scripts: return "Scripts"
    case .automations: return "Automatisations"
    case .plugins: return "Extensions"
    case .doctor: return "Dépendances"
    case .alerts: return "Alertes"
    case .files: return "Opérations sur les fichiers"
    case .recovery: return "Récupération locale"
    case .today: return "Console classique"
    case .metrics: return "Historique des mesures"
    case .processes: return "Gestion des processus"
    case .infrastructure: return "Console infrastructure"
    case .backups: return "Centre de sauvegarde"
    case .compare: return "Comparer les copies"
    case .protection: return "Contrôles de sécurité"
    case .diagnostics: return "Diagnostics"
    case .journal: return "Journal complet"
    case .settings: return "Configuration avancée"
    case .schedule: return "Planification"
    case .explorer: return "Explorateur"
    case .queue: return "File de tâches"
    case .notifications: return "Notifications"
    case .maintenance: return "Maintenance"
    case .live: return "Supervision en direct"
    case .health: return "État de santé"
    }
  }
}
@MainActor final class Store: ObservableObject {
  @Published var snapshot: Snapshot?
  @Published var updated: Date? { didSet { sectionDates.removeAll() } }
  private var sectionDates = [Page: Date]()
  var visibleDate: Date? { sectionDates[page] ?? updated }
  @Published var busy = false
  @Published var failure: String?
  @Published var notice: String?
  private var pageRevision = UUID()
  @Published var page = DisplayDefaults.start(UserDefaults.standard.integer(forKey: "startPage")) {
    didSet { if page != oldValue { pageRevision = UUID() } }
  }
  @Published var selectedServer = ""
  @Published var monitorTarget: String?
  @Published var monitorSection = 0
  @Published var monitorRefresh = UUID()
  @Published var monitorManual = false
  func refreshVisible(manual: Bool = false) {
    guard !busy, workspace == nil else { return }
    monitorManual = manual
    guard snapshot != nil else {
      refresh()
      return
    }
    switch page {
    case .security: monitorRefresh = UUID()
    case .system: refreshSection("system")
    case .servers: refreshSection("servers")
    case .docker: refreshSection("profiles")
    case .activity: refreshSection("activity")
    case .backups: refreshSection("copies")
    case .home: refresh()
    default: if manual { refresh() }
    }
  }
  func refreshSection(_ name: String) {
    guard !busy, let old = snapshot else { return }
    busy = true
    failure = nil
    let ticket = pageRevision
    Task {
      defer { busy = false }
      do {
        let result = try await Task.detached {
          try JSONDecoder().decode(
            SectionReply.self, from: Backend.execute(["--signature-section", name])
          ).applying(name, to: old)
        }.value
        guard ticket == pageRevision else { return }
        if name == "system" { samples = Array(samples.suffix(31)) + [result.metrics] }
        snapshot = result
        sectionDates[page] = Date()
      } catch { if ticket == pageRevision { failure = error.localizedDescription } }
    }
  }
  func center(_ section: Int, machine: String? = nil) {
    monitorSection = section
    monitorTarget = machine
    page = .security
  }
  @Published var palette = false
  var afterPalette: WorkspaceAction?
  @Published var workspace: WorkspaceAction?
  @Published var samples = [[Double?]]()
  private var notification: Task<Void, Never>?
  func toast(_ message: String) {
    notification?.cancel()
    notice = message
    notification = Task {
      try? await Task.sleep(nanoseconds: 3_500_000_000)
      if !Task.isCancelled { notice = nil }
    }
  }
  func refresh(theme: String? = nil) {
    guard !busy else { return }
    busy = true
    failure = nil
    Task {
      defer { busy = false }
      do {
        let result = try await Task.detached(priority: .userInitiated) {
          if let theme { _ = try Backend.execute(["--signature-theme", theme]) }
          return try Backend.read()
        }.value
        if snapshot == nil { samples = result.history }
        samples = Array((samples + [result.metrics]).suffix(32))
        snapshot = result
        updated = Date()
        if theme != nil { toast("Couleurs du terminal enregistrées") }
      } catch { failure = error.localizedDescription }
    }
  }
}
