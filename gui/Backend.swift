import AppKit
import SwiftUI

struct Record: Decodable {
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
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return formatter.date(from: detail)?.formatted(date: .abbreviated, time: .shortened) ?? detail
  }
}
struct GroupData: Decodable {
  let items: [Record]
  let error, at: String?
  let alerts: Int?
}
struct Preferences: Decodable { let theme, panels, layout: String }
struct Snapshot: Decodable {
  let version, host: String
  let metrics: [Double?]
  let history: [[Double?]]
  let free: Int64?
  let settings: Preferences
  let servers, activity, copies, security, docker: GroupData
}
enum Backend {
  static func execute(_ args: [String]) throws -> Data {
    let process = Process()
    let output = Pipe()
    process.executableURL = Bundle.main.url(forAuxiliaryExecutable: "eclipse-engine")
    guard process.executableURL != nil else { throw CocoaError(.fileNoSuchFile) }
    process.arguments = args
    process.standardOutput = output
    process.standardInput = FileHandle.nullDevice
    process.standardError = FileHandle.nullDevice
    try process.run()
    let data = output.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    guard process.terminationStatus == 0 else {
      throw NSError(
        domain: "Eclipse", code: 1,
        userInfo: [
          NSLocalizedDescriptionKey:
            "Échec de la commande Eclipse. Vérifie le journal et les préférences dans le terminal."
        ])
    }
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
  @Published var updated: Date?
  @Published var busy = false
  @Published var failure: String?
  @Published var notice: String?
  @Published var page = Page.home
  @Published var selectedServer = ""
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
