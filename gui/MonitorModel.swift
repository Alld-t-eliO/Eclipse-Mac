import AppKit
import CryptoKit
import SwiftUI

enum MonitorAPI {
  static func call(_ request: [String: Any]) throws -> Data {
    let confidential = ["audit", "channel"].contains(request["op"] as? String ?? "")
    let ephemeral = confidential ? SymmetricKey(size: .bits256) : nil
    var bytes = Data()
    defer { bytes.resetBytes(in: bytes.indices) }
    if let ephemeral {
      bytes.append(Data("EAP1".utf8))
      ephemeral.withUnsafeBytes { bytes.append(contentsOf: $0) }
    }
    bytes.append(try JSONSerialization.data(withJSONObject: request))
    guard bytes.count <= 16384, let exe = Bundle.main.url(forAuxiliaryExecutable: "eclipse-engine")
    else { throw VaultFailure("Requête invalide.") }
    let process = Process()
    let input = Pipe()
    let output = Pipe()
    process.executableURL = exe
    process.arguments = ["--adaptive"]
    process.standardInput = input
    process.standardOutput = output
    process.standardError = FileHandle.nullDevice
    try process.run()
    try input.fileHandleForWriting.write(contentsOf: bytes)
    try input.fileHandleForWriting.close()
    var result = Data()
    while let part = try output.fileHandleForReading.read(upToCount: 65536), !part.isEmpty {
      if result.count + part.count > 4 * 1024 * 1024 {
        process.terminate()
        throw VaultFailure("Résultat trop volumineux.")
      }
      result.append(part)
    }
    process.waitUntilExit()
    guard process.terminationStatus == 0 else {
      throw VaultFailure("Moteur de supervision indisponible.")
    }
    if let ephemeral {
      result = try AES.GCM.open(
        AES.GCM.SealedBox(combined: result), using: ephemeral, authenticating: Data("EAP1".utf8))
    }
    if let error = try? JSONDecoder().decode(Failure.self, from: result) {
      throw VaultFailure(error.error)
    }
    return result
  }
  private struct Failure: Decodable { let error: String }
}
struct MonitorPolicy: Codable, Equatable {
  var enabled = false, learning = true, interval = 15, deep = 360, window = 7, retention = 90,
    capacity = 4096,
    threshold = 90, pause = 0, maintenance = 0, idle = 180
  var cpu_limit: Int?, ram_limit: Int?, disk_limit: Int?
  var recap = true, correlation_minutes = 30
  var mode = "silent", quiet_from = 0, quiet_to = 0, cooldown = 60, recovery = false,
    categories = [String](), levels = [String](), confidence = [String](), muted = 0, digest = 0
}
struct MonitorState: Decodable {
  struct Machine: Decodable, Identifiable {
    let id, name: String
    let probe: Bool?
    let role, kind: String?
  }
  struct Status: Decodable {
    let state: String
    let last, attempt, deep: Int?
    let scheduled, started, finished, next_due, late_seconds, network_deferred: Int?
    let stale: Bool
  }
  struct Incident: Decodable, Identifiable {
    let id, rule, level, reason, confidence, evidence, status, recommendation: String
    let count, opened, seen: Int
    let candidate, decrease: Bool?
    let diagnostic: DiagnosticInfo?, revision: String?
    let at, closed: Int?
    let stale: Bool?
    let excepted: Bool
    let confidence_reason, context: String?
  }
  struct Version: Decodable, Identifiable {
    let id, action: String
    let version, at: Int
    let approved, changed: [String]
  }
  struct Decision: Decodable, Identifiable {
    let id, incident, rule, decision, previous: String
    let at, expires, author: Int
    let revoked: Bool
    let origin: String?
  }
  struct Stat: Decodable {
    let count: Int
    let median, distance, anchor: Double?
  }
  struct Quality: Decodable {
    let states: [String: Int], rules: [String: [String: Int]], notifications, events: Int
    let mean_seconds: Int?
  }
  struct Relation: Decodable, Identifiable {
    let id, cause, reason, level, confidence: String
    let at: Int
    let members, rules: [String]
  }
  let id: String?, target_changed: Bool?, scan_states: [String: String]?
  struct Capacity: Decodable {
    let used, image, limit, machines, share, effective, estimate: Int
    let pressure: Bool
    let remaining, raw, span_seconds, thinned, window_samples, oldest_age: Int?
  }
  let overloaded: Bool?
  let capacity_info: Capacity?
  let memory_issue: String?
  let keychain_stage: String?, keychain_status: Int?
  var canAuthorizeMemory: Bool {
    id == "mac" && memory_error == true && memory_issue == "keychain" && keychain_status != -25300
  }
  var canRecover: Bool { memory_error == true && memory_issue == "freshness" && id == "mac" }
  var memoryMessage: String {
    switch memory_issue {
    case "capacity":
      return "Capacité insuffisante. Vérifie la rétention et la date du dernier relevé enregistré."
    case "disk": return "Espace disque insuffisant pour la copie chiffrée."
    case "corrupt": return "Échec du contrôle d’intégrité SQLite."
    case "interrupted": return "Transaction interrompue. Vérifie la dernière génération."
    case "stale": return "La cible ou la mémoire a changé. Actualise puis vérifie la sélection."
    case "permissions": return "Permissions du stockage privé insuffisantes ou non conformes."
    case "busy":
      return
        "Une autre opération utilise la mémoire de sécurité. Attends quelques instants puis actualise. L’état de la supervision reste à vérifier."
    case "keychain":
      let item =
        keychain_stage == "key"
        ? "Clé de la mémoire" : (keychain_stage == "anchor" ? "Ancre de fraîcheur" : "Trousseau")
      let prefix = item + (keychain_status.map { " · OSStatus " + String($0) } ?? "") + " · "
      switch keychain_status {
      case -25300:
        return prefix
          + "Élément introuvable. Vérifie le compte et le trousseau d’origine. Aucune clé ne sera recréée."
      case -25308, -25315:
        return prefix
          + "Une autorisation macOS peut être nécessaire. Déverrouille le Trousseau et vérifie l’accès depuis le Mac local."
      case -128, -25293:
        return prefix
          + "Autorisation annulée ou refusée. Vérifie l’identité de l’application avant de réessayer."
      default:
        return prefix
          + "Lecture impossible. Vérifie la session, le Trousseau et les droits d’accès du moteur."
      }
    case "authentication":
      return
        "Authentification de la mémoire impossible. Vérifie la clé et l’intégrité du fichier avant de poursuivre."
    case "freshness":
      return
        "Génération non reconnue. Une migration, une interruption ou une ancienne copie peut être en cause. Vérifie la provenance de l’image avant de la réautoriser."
    default:
      return
        "Lecture impossible. Vérifie la disponibilité du stockage et les permissions. La supervision n’a pas pu être vérifiée."
    }
  }
  let memory_error: Bool?, sequence: Int?, relations: [Relation]?, delivery: String?
  struct Observation: Decodable {
    let admission: [String: String]?
    let at: Int, raw: [String: Double], context: String, learned: Bool
  }
  let schema: Int, agent: Bool, policy: MonitorPolicy, machines: [Machine]
  let asset: Status?, inventory: Review?, incidents: [Incident]?, events: [Incident]?,
    versions: [Version]?, decisions: [Decision]?, exceptions: [Decision]?, profile: [String: Stat]?,
    metrics: Quality?, observations: [Observation]?
}
func monitorDate(_ value: Int?) -> String {
  guard let value, value > 0 else { return "Non vérifié" }
  let date = Date(timeIntervalSince1970: Double(value))
  return UserDefaults.standard.bool(forKey: "isoDates")
    ? date.ISO8601Format() : date.formatted(date: .abbreviated, time: .standard)
}
@MainActor final class MonitorModel: ObservableObject {
  @Published var snapshot: MonitorState?
  @Published private(set) var asset = "mac"
  @Published private(set) var machines: [MonitorState.Machine] = []
  var machine: MonitorState.Machine? { machines.first { $0.id == asset } }
  var local: Bool { asset == "mac" && snapshot?.id == "mac" }
  var canProbe: Bool { local || machine?.probe == true }
  var targetName: String { machine?.name ?? "Sélection requise" }
  @discardableResult func resetTarget(_ id: String) -> UUID {
    lock()
    snapshot = nil
    policy = MonitorPolicy()
    timeout = 180
    message = nil
    asset = id
    return generation
  }
  func select(_ id: String) {
    resetTarget(id)
    run()
  }
  @discardableResult func accept(_ state: MonitorState, target: String, ticket: UUID) -> Bool {
    guard ticket == generation, asset == target else { return false }
    machines = state.machines
    guard state.schema == 1, state.id == target, state.target_changed != true, machine != nil else {
      resetTarget("")
      message = "Profil absent ou modifié. Sélectionne à nouveau une machine."
      return false
    }
    snapshot = state
    policy = state.policy
    timeout = policy.idle
    return true
  }
  @Published var policy = MonitorPolicy()
  @Published var report: ConfidentialReport?
  @Published var selected = Set<String>()
  @Published var archived = false
  @Published var files = [String]()
  @Published var busy = false
  @Published var message: String?
  private var generation = UUID()
  private var timer: Task<Void, Never>?
  private var transfer: Task<(ConfidentialReport?, [String]), Error>?
  private var timeout = 180
  func lock() {
    generation = UUID()
    timer?.cancel()
    transfer?.cancel()
    transfer = nil
    report = nil
    files = []
    selected = []
    archived = false
    busy = false
  }
  func touch() {
    timer?.cancel()
    let delay = timeout
    timer = Task { [weak self] in
      try? await Task.sleep(for: .seconds(delay))
      if !Task.isCancelled { self?.lock() }
    }
  }
  func run(_ op: String = "read", _ fields: [String: Any] = [:], afterRead: (() -> Void)? = nil) {
    guard !busy else { return }
    guard !asset.isEmpty || op == "read" else { return }
    if op != "read" { lock() }
    let ticket = generation
    busy = true
    message = nil
    var payload = fields
    payload["asset"] =
      op == "recover-memory" ? "mac" : (asset.isEmpty ? String(repeating: "0", count: 64) : asset)
    payload["schema"] = 1
    payload["op"] = op
    let target = asset
    Task {
      defer { if ticket == generation { busy = false } }
      do {
        let request = payload
        var data = try await Task.detached { try MonitorAPI.call(request) }.value
        defer { data.resetBytes(in: data.indices) }
        guard generation == ticket else { return }
        var pendingReport: ConfidentialReport?
        if op == "audit" {
          guard NSApp.isActive else {
            throw VaultFailure("Reviens dans Eclipse et relance l’audit.")
          }
          let item = try JSONDecoder().decode(ConfidentialReport.self, from: data)
          try item.validate()
          guard item.asset == asset else { throw VaultFailure("Machine différente.") }
          data.resetBytes(in: data.indices)
          pendingReport = item
        } else if op != "read" && op != "authorize-memory" {
          message = "Modification enregistrée."
        }
        if op != "read" && op != "authorize-memory" {
          data = try await Task.detached {
            try MonitorAPI.call(["schema": 1, "asset": target, "op": "read"])
          }.value
        }
        guard ticket == generation else { return }
        let state = try await Task.detached { [data] in
          try JSONDecoder().decode(MonitorState.self, from: data)
        }.value
        guard accept(state, target: target, ticket: ticket) else { return }
        if op == "authorize-memory", state.memory_error != true, state.sequence != nil {
          message =
            "Mémoire vérifiée pour cette lecture. Actualise pour tester l’accès sans dialogue."
        }
        if op == "read", state.memory_error != true { afterRead?() }
        if let item = pendingReport, NSApp.isActive, state.memory_error != true {
          report = item
          touch()
        }
      } catch {
        if generation == ticket {
          if target != "mac" {
            if op == "read" {
              resetTarget("")
            } else {
              resetTarget(target)
              run()
            }
          }
          message =
            (error as? VaultFailure)?.errorDescription
            ?? "Lecture impossible. Actualise les données."
        }
      }
    }
  }
  func save() {
    var submission = policy
    submission.categories.removeAll { $0.isEmpty }
    guard let data = try? JSONEncoder().encode(submission),
      let obj = try? JSONSerialization.jsonObject(with: data)
    else { return }
    run("configure", ["policy": obj])
  }
  func archive(export: Bool = false, name: String? = nil) {
    guard !busy else { return }
    let item = export ? report : nil
    guard !export || item != nil else { return }
    let ticket = generation
    let target = asset
    busy = true
    message = nil
    let work = Task.detached { try await ReportVault.transfer(item, name: name, asset: target) }
    transfer = work
    Task {
      defer {
        if ticket == generation {
          busy = false
          transfer = nil
        }
      }
      do {
        let (restored, paths) = try await work.value
        guard ticket == generation, NSApp.isActive else { return }
        if let restored {
          report = restored
          archived = true
          files = []
          touch()
        } else if export {
          message = "Rapport chiffré vérifié dans Bureau/Eclipse.noindex."
        } else {
          files = paths
          message = paths.isEmpty ? "Aucune copie chiffrée." : nil
          touch()
        }
      } catch {
        if ticket == generation {
          message =
            (error as? VaultFailure)?.errorDescription
            ?? "Opération refusée. Vérifie Touch ID, le Bureau et le fichier."
        }
      }
    }
  }
}
