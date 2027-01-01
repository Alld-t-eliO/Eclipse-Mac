import SwiftUI

struct InspectionResult: Decodable {
  let items: [Record]?
  let text, error, token: String?
  let pid: Int?
}

@MainActor final class Inspection: ObservableObject {
  @Published var busy = false
  @Published var failure: String?
  @Published var result: InspectionResult?
  private var generation = UUID()
  private var worker: Task<InspectionResult, Error>?
  func invalidate() {
    worker?.cancel()
    worker = nil
    generation = UUID()
    result = nil
    busy = false
    failure = nil
  }
  func hideReceipt() { invalidate() }
  func run(_ args: [String], completion: @escaping (InspectionResult) -> Void = { _ in }) {
    guard !busy else { return }
    let ticket = generation
    busy = true
    failure = nil
    result = nil
    let task = Task.detached {
      let bytes = try Backend.execute(["--inspect"] + args)
      let reply = try JSONDecoder().decode(InspectionResult.self, from: bytes)
      guard reply.error != nil || reply.text != nil || reply.items != nil else {
        throw VaultFailure("Réponse d’inspection incomplète.")
      }
      return reply
    }
    worker = task
    Task {
      defer { if generation == ticket { worker = nil } }
      do {
        let reply = try await task.value
        guard generation == ticket else { return }
        if args.first == "result" && !NSApp.isActive { hideReceipt(); return }
        busy = false
        if let message = reply.error {
          failure = message
        } else {
          result = reply
          completion(reply)
        }
      } catch {
        guard generation == ticket else { return }
        busy = false
        failure = error.localizedDescription
      }
    }
  }
}

extension Record {
  var severityLabel: String {
    [
      "REVIEW": "À examiner", "WARNING": "Attention", "UNKNOWN": "Non vérifié",
      "INFO": "Information",
      "CRITICAL": "Critique", "ERROR": "Erreur",
    ][status] ?? status
  }
  var event: String { title.hasSuffix("-begin") ? String(title.dropLast(6)) : title }
  var category: String {
    if let finding {
      if finding == "filesystem" { return "Fichiers" }
      if finding == "persistence" { return "Démarrage" }
      switch title {
      case "network", "firewall", "stealth", "sharing": return "Réseau"
      case "services", "processes": return "Processus"
      case "docker": return "Docker"
      default: return "Système"
      }
    }
    if title.hasPrefix("docker-")
      || [
        "infra-list", "infra-start", "infra-stop", "infra-restart", "infra-logs", "infra-top",
        "infra-stats",
      ].contains(event)
    {
      return "Docker"
    }
    if title.hasPrefix("infra-") || ["add", "edit", "remove"].contains(event) { return "Serveurs" }
    if title.hasPrefix("preferences") || title.hasPrefix("ui-") || title.hasPrefix("favorites") {
      return "Réglages"
    }
    if ["scan", "touch-id", "process-term", "journal-export", "support-export"].contains(event) {
      return "Sécurité"
    }
    if ["snapshot", "archive", "restore", "snapshot-test", "restore-test", "rescue-kit", "policy"]
      .contains(event)
    {
      return "Sauvegardes"
    }
    if ["script", "scripts"].contains(event) { return "Scripts" }
    if ["automation", "job", "job-skipped", "plugin"].contains(event) { return "Automatisation" }
    if ["notes", "files", "cache"].contains(event) { return "Fichiers" }
    return "Autres"
  }
  var displayTitle: String {
    if finding != nil {
      return [
        "network": "Écoutes TCP", "services": "Services", "processes": "Processus",
        "filevault": "FileVault", "sip": "Intégrité du système", "gatekeeper": "Gatekeeper",
        "firewall": "Pare-feu", "stealth": "Mode furtif", "sharing": "Connexion à distance",
        "updates": "Mises à jour automatiques", "available-updates": "Mises à jour disponibles",
        "docker": "Privilèges Docker",
      ][title] ?? title
    }
    if ["job", "job-skipped", "script"].contains(event) {
      let name =
        context?.first(where: { $0.hasPrefix("Nom · ") || $0.hasPrefix("Tâche · ") })?.components(
          separatedBy: " · "
        ).last ?? ""
      let kind =
        event == "script"
        ? (context?.contains("Mode · Simulation") == true ? "Simulation" : "Script")
        : "Automatisation"
      return name.isEmpty ? kind : kind + " · " + name
    }
    return [
      "scripts": "Registre des scripts", "automation": "Planification modifiée",
      "touch-id": "Authentification Touch ID", "infra-probe": "Relevé système",
      "infra-inventory": "Inventaire distant", "infra-volumes": "Volumes distants",
      "infra-ssh": "Session SSH", "infra-list": "Liste des conteneurs",
      "process-term": "Demande de fermeture", "add": "Ajout de profil",
      "edit": "Modification de profil", "remove": "Retrait de profil", "scan": "Analyse du Mac",
      "preferences-change": "Modification des préférences", "snapshot": "Copie de récupération",
    ][event] ?? label
  }
  var processAlert: Bool {
    finding != nil
      && ((status == "WARNING" && ["network", "processes"].contains(title))
        || (status == "REVIEW" && title == "network"))
  }
  var summaryLine: String {
    if title == "network", processAlert, let evidence {
      let fields = evidence.split(whereSeparator: { $0.isWhitespace })
      if fields.count >= 4 { return "\(fields[0]) · PID \(fields[1]) · \(fields[fields.count-2])" }
    }
    if finding != nil { return evidence ?? detail }
    return [subtitle, context?.first].compactMap { $0 }.joined(separator: " · ")
  }
}

struct InspectionList: View {
  let group: GroupData
  let security: Bool
  var monitor: MonitorModel? = nil
  @EnvironmentObject var store: Store
  @LocalState var query = ""
  @LocalState var category = ""
  @LocalState var status = ""
  @LocalState var order = 0
  @StateObject var scan = Inspection()
  var filtered: [Record] {
    var rows = group.items.filter { item in
      (category.isEmpty || item.category == category) && (status.isEmpty || item.status == status)
        && (query.isEmpty
          || ([
            item.title, item.displayTitle, item.category, item.detail, item.evidence ?? "",
            item.status, item.severityLabel,
          ] + (item.context ?? [])).joined(separator: " ").localizedCaseInsensitiveContains(query))
    }
    if order == 1 { rows.sort { $0.category < $1.category } }
    if order == 2 { rows.reverse() }
    return rows
  }
  var body: some View {
    let rows = filtered
    Panel(security ? "Contrôles du Mac" : "Journal des événements") {
      if security {
        HStack {
          Text(
            group.at.map(Record.dateLabel)
              ?? (group.error == nil ? "Aucun rapport" : "Rapport indisponible")
          ).secondary()
          Spacer()
          Button(scan.busy ? "Analyse en cours…" : "Analyser ce Mac") {
            scan.run(["scan"]) { _ in store.refresh() }
          }.disabled(scan.busy)
        }
        if let error = scan.failure { Text(error).foregroundStyle(Ink.red) }
      }
      Field(
        placeholder: security ? "Processus, port ou contrôle" : "Événement, profil ou action",
        query: $query)
      HStack {
        Picker("Catégorie", selection: $category) {
          Text("Toutes les catégories").tag("")
          ForEach(Set(group.items.map(\.category)).sorted(), id: \.self) { Text($0).tag($0) }
        }
        Picker("État", selection: $status) {
          Text("Tous les états").tag("")
          ForEach(Set(group.items.map(\.status)).sorted(), id: \.self) { key in
            Text(group.items.first(where: { $0.status == key })?.severityLabel ?? key).tag(key)
          }
        }
        Picker("Tri", selection: $order) {
          Text(security ? "Ordre du rapport" : "Plus récents").tag(0)
          Text("Par catégorie").tag(1)
          Text(security ? "Ordre inverse" : "Plus anciens").tag(2)
        }
        Text("\(rows.count) / \(group.items.count)").secondary().fixedSize()
      }.labelsHidden().controlSize(.small)
      InspectorRows(
        items: rows, error: group.error, date: group.at, monitor: monitor,
        states: monitor?.snapshot?.scan_states ?? [:])
    }
  }
}

struct SelectedRecord: Identifiable {
  let id = UUID()
  let row: Record
  let date: String?
}

struct InspectorRows: View {
  let items: [Record]
  let error, date: String?
  var monitor: MonitorModel? = nil, states: [String: String] = [:]
  @LocalState var selection: SelectedRecord?
  var body: some View {
    LazyVStack(spacing: 4) {
      if let error {
        Text(error).foregroundStyle(Ink.amber)
      } else if items.isEmpty {
        Text("Aucun résultat").secondary().padding()
      }
      ForEach(items.indices, id: \.self) { i in
        let item = items[i]
        Button {
          selection = SelectedRecord(row: item, date: date)
        } label: {
          HStack(spacing: 12) {
            Image(systemName: item.finding == nil ? "clock" : "shield").foregroundStyle(Ink.cyan)
              .frame(width: 30, height: 30).background(
                Ink.active, in: RoundedRectangle(cornerRadius: 8))
            VStack(alignment: .leading, spacing: 4) {
              Text(verbatim: item.displayTitle).foregroundStyle(Ink.text).lineLimit(1)
                .truncationMode(.middle)
              Text(verbatim: item.summaryLine).secondary().lineLimit(1).truncationMode(.middle)
            }
            Spacer()
            if date != nil || items.count > 3 { Text(item.category).secondary() }
            if let id = item.revision, let state = states[id] {
              Text(reviewLabel(state)).secondary()
            }
            Badge(text: item.severityLabel, color: Ink.tone(item.tone))
            Image(systemName: "chevron.right").foregroundStyle(Ink.cyan)
          }.padding(.vertical, 7)
        }.buttonStyle(SignatureButton(kind: .plain))
      }
    }.sheet(item: $selection) { selected in
      RecordDetail(item: selected.row, date: selected.date, monitor: monitor)
    }
  }
}

struct RecordDetail: View {
  @AppStorage("technical") private var technical = false
  @Environment(\.dismiss) var dismiss
  @EnvironmentObject var store: Store
  let item: Record
  let date: String?
  var monitor: MonitorModel? = nil
  @LocalState var decision = "watch"
  @LocalState var note = ""
  @StateObject var request = Inspection()
  @LocalState var phrase = ""
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack {
        Text(item.category).foregroundStyle(Ink.cyan)
        Badge(text: item.severityLabel, color: Ink.tone(item.tone))
        Spacer()
        Button("Fermer") { dismiss() }.keyboardShortcut(.cancelAction)
      }
      ScrollView {
        VStack(alignment: .leading, spacing: 14) {
          Text(verbatim: item.displayTitle).font(.system(size: 21, weight: .semibold))
          Text(date.map(Record.dateLabel) ?? item.subtitle).secondary()
          if let d = item.diagnostic { DiagnosticText(info: d) }
          if item.finding == nil {
            Text(
              item.context?.first(where: { $0.hasPrefix("Profil · ") })
                ?? "Cible non précisée dans cette entrée."
            ).secondary()
          }
          if let model = monitor, model.local, let revision = item.revision,
            ["REVIEW", "WARNING"].contains(item.status), item.finding != nil
          {
            let previous = model.snapshot?.scan_states?[revision] ?? "pending"
            Text("Qualification · " + reviewLabel(previous)).heading()
            Text(
              "Cette décision vise uniquement le constat enregistré. La prochaine analyse réexamine le composant. Les références et la surveillance restent inchangées."
            ).secondary()
            Picker("Décision", selection: $decision) {
              ForEach(
                ["legitimate", "false_positive", "watch", "later", "confirmed", "revoke"],
                id: \.self
              ) { key in Text(reviewLabel(key)).tag(key) }
            }
            TextField("Justification sans données sensibles", text: $note)
            Button("Enregistrer avec Touch ID") {
              guard model.local else { return }
              model.run(
                "scan-decision",
                ["id": revision, "previous": previous, "decision": decision, "note": note])
              dismiss()
            }.disabled(
              note.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || note.utf8.count > 512
                || model.busy)
          }
          if let finding = item.finding {
            if technical { Text("Constat · " + finding).heading() }
            Text(verbatim: item.evidence ?? "Détail indisponible").font(
              .system(.body, design: .monospaced)
            ).textSelection(.enabled).card()
            Text(item.detail).foregroundStyle(Ink.cyan)
            if let guide = setting {
              Text(guide.0).secondary()
              Button("Ouvrir " + guide.1) {
                if let url = URL(string: "x-apple.systempreferences:" + guide.2),
                  NSWorkspace.shared.open(url)
                {
                  return
                }
                openApp("com.apple.systempreferences")
              }
            }
            if item.processAlert {
              Text(item.summaryLine).heading()
              if item.title == "network" {
                Text(
                  "Une adresse * indique une écoute sur toutes les interfaces de cette famille réseau. Le pare-feu peut limiter l’accès."
                ).secondary()
              }
              if request.busy { ProgressView("Vérification…") }
              if let error = request.failure { Text(error).foregroundStyle(Ink.amber) }
              if let reply = request.result {
                Text(verbatim: reply.text ?? "").textSelection(.enabled).font(
                  .system(.body, design: .monospaced))
                if let pid = reply.pid, let token = reply.token {
                  Text(
                    "La fermeture peut interrompre des connexions et perdre des données non enregistrées. Saisis ARRÊTER \(pid) pour confirmer."
                  ).foregroundStyle(Ink.amber)
                  TextField("ARRÊTER \(pid)", text: $phrase).textFieldStyle(.roundedBorder)
                  Button("Demander l’arrêt avec Touch ID") {
                    request.run(["process", item.revision ?? "", token, phrase]) { _ in
                      store.refresh()
                    }
                    phrase = ""
                  }.disabled(phrase != "ARRÊTER \(pid)")
                }
              }
              Button("Revérifier le processus") { verify() }.disabled(request.busy)
            }
            shortcuts
          } else {
            Text("Événement vérifié").heading()
            Text(verbatim: item.title + "\n" + item.detail).font(
              .system(.body, design: .monospaced)
            ).textSelection(.enabled)
            VStack(alignment: .leading, spacing: 10) {
              ForEach(item.context ?? [], id: \.self) { Text(verbatim: $0).textSelection(.enabled) }
              if (item.context ?? []).isEmpty {
                Text("Aucune cible supplémentaire consignée.").secondary()
              }
            }.card()
            if let id = item.output {
              Text("Résultat de l’exécution").heading()
              if request.busy { ProgressView("Lecture du compte rendu…") }
              if let message = request.failure {
                Text(message).foregroundStyle(Ink.amber)
                Button("Réessayer") { request.run(["result", id]) }
              }
              if let output = request.result?.text {
                RunOutput(value: output)
                Button("Masquer") { request.hideReceipt() }
              } else if !request.busy && request.failure == nil {
                Button("Consulter avec Touch ID") { request.run(["result", id]) }
              }
            } else if item.status == "Début" {
              Text(
                "Lancement enregistré. Le résultat apparaît dans une entrée distincte à la fin de l’action."
              ).secondary()
            } else if item.status == "En attente" {
              Text("La tâche n’a pas été exécutée.").foregroundStyle(Ink.amber)
            } else if ["script", "job"].contains(item.event) {
              Text("Aucune sortie archivée pour cette exécution.").secondary()
            } else if item.status == "Échec" {
              Text(
                "L’action a échoué. Le journal ne conserve pas systématiquement le message d’erreur."
              ).secondary()
            }
            if let page = related {
              Button("Ouvrir " + page.title) {
                if let field = item.context?.first(where: { $0.hasPrefix("Profil · ") }) {
                  store.selectedServer = String(field.dropFirst("Profil · ".count))
                }
                dismiss()
                store.page = page
              }
            }
          }
        }.frame(maxWidth: .infinity, alignment: .leading).padding(.bottom, 12)
      }
    }.padding(22).frame(width: 550, height: 488).background(Ink.bg).foregroundStyle(Ink.text)
      .buttonStyle(SignatureButton()).onAppear {
        if item.processAlert {
          verify()
        }
      }
      .onDisappear { request.invalidate() }
      .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in
        if item.output != nil && request.result != nil { request.hideReceipt() }
      }
      .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.willSleepNotification)) { _ in
        if item.output != nil { request.hideReceipt() }
      }
      .onReceive(DistributedNotificationCenter.default().publisher(for: Notification.Name("com.apple.screenIsLocked"))) { _ in
        if item.output != nil { request.hideReceipt() }
      }
  }
  var related: Page? {
    switch item.category {
    case "Serveurs": return .servers
    case "Docker": return .docker
    case "Sauvegardes": return .backups
    case "Réglages": return .settings
    case "Sécurité": return .security
    case "Automatisation", "Fichiers", "Scripts": return .terminal
    default: return nil
    }
  }
  func verify() {
    phrase = ""
    request.run(["process", item.revision ?? "", "", ""])
  }
  @ViewBuilder var shortcuts: some View {
    if item.title == "docker" {
      Button("Ouvrir Docker") {
        dismiss()
        store.page = .docker
      }
    } else if ["processes", "services", "network"].contains(item.title) {
      Button("Ouvrir le Moniteur d’activité") { openApp("com.apple.ActivityMonitor") }
    } else if ["filesystem", "persistence"].contains(item.finding ?? "") {
      if item.title.hasPrefix("/") && item.title.count < 240 {
        Button("Afficher dans le Finder") {
          NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: item.title)])
        }
      }
    } else if setting == nil {
      Button("Ouvrir Réglages Système") { openApp("com.apple.systempreferences") }
    }
  }
  var setting: (String, String, String)? {
    switch item.title {
    case "stealth", "firewall":
      return (
        "Réseau → Pare-feu → Options. Vérifie les exceptions et le mode furtif.", "Réseau",
        "com.apple.Network-Settings.extension"
      )
    case "sharing":
      return (
        "Dans Partage, examine la connexion à distance et les utilisateurs autorisés. La désactiver interrompt l’accès SSH à ce Mac.",
        "Partage", "com.apple.Sharing-Settings.extension"
      )
    case "updates", "available-updates", "XProtect":
      return (
        "Consulte les mises à jour disponibles et les options de mise à jour automatique.",
        "Mise à jour de logiciels", "com.apple.Software-Update-Settings.extension"
      )
    case "filevault", "gatekeeper":
      return (
        "Consulte les réglages de sécurité de ce Mac.", "Confidentialité et sécurité",
        "com.apple.settings.PrivacySecurity.extension"
      )
    case "services":
      return (
        "Examine les éléments autorisés à fonctionner en arrière-plan.", "Ouverture et extensions",
        "com.apple.LoginItems-Settings.extension"
      )
    default: return nil
    }
  }
  func openApp(_ id: String) {
    if let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: id) {
      NSWorkspace.shared.open(url)
    }
  }
}
