import AppKit
import SwiftUI

struct SecurityCenter<LocalControls: View>: View {
  @ViewBuilder let localControls: (MonitorModel) -> LocalControls
  @EnvironmentObject var store: Store
  @StateObject private var model = MonitorModel()
  @LocalState private var section = 0
  @LocalState private var recovering = false
  var body: some View {
    Panel("Centre de sécurité") {
      HStack {
        Picker(
          "Machine",
          selection: Binding(
            get: { model.asset },
            set: { id in
              recovering = false
              model.select(id)
            })
        ) {
          if model.machine == nil {
            Text(model.asset.isEmpty ? "Choisir une machine" : "Chargement…").tag(model.asset)
          }
          ForEach(model.machines) { m in Text(m.name).tag(m.id) }
        }.frame(maxWidth: 280)
        Spacer()
        if model.busy { ProgressView().controlSize(.small) }
        if model.report != nil || model.busy {
          Button("Fermer") { model.lock() }
        } else {
          Button("Actualiser") { reload() }
        }
      }
      if let msg = model.message { Text(msg).foregroundStyle(Ink.amber) }
      if let r = model.report, r.asset == model.asset {
        PrivateReview(model: model, report: r)
      } else if let s = model.snapshot, s.memory_error == true {
        Text(s.memory_issue == "busy" ? "Mémoire momentanément occupée" : "Mémoire non vérifiée")
          .foregroundStyle(Ink.amber)
        Text(s.memoryMessage).secondary()
        if model.local && s.canAuthorizeMemory {
          Text(
            "macOS peut demander séparément l’accès à la clé et à l’ancre. Cette vérification ne remplace ni la clé ni la mémoire."
          ).secondary()
          Button("Vérifier l’accès au Trousseau · Touch ID") { model.run("authorize-memory") }
            .disabled(model.busy)
        } else if !model.local && s.memory_issue == "keychain" {
          Text("Sélectionne le Mac local pour vérifier l’accès au Trousseau.").secondary()
        }
        if model.local && s.canRecover {
          Button("Migration ou récupération…") { recovering = true }.disabled(model.busy)
            .confirmationDialog(
              "Réautoriser cette image sur toutes les machines ? Vérifie son origine avant de poursuivre. La collecte automatique et les notifications seront désactivées.",
              isPresented: $recovering
            ) {
              Button("Réautoriser avec Touch ID") { model.run("recover-memory") }
              Button("Annuler", role: .cancel) {}
            }
        } else if !model.local && s.memory_issue == "freshness" {
          Text("Sélectionne le Mac local pour vérifier la mémoire.").secondary()
        }
      } else if let s = model.snapshot {
        if s.capacity_info?.pressure == true {
          Text(
            "Mémoire proche de la limite · les prochains relevés peuvent être refusés. Vérifie la rétention et la dernière collecte."
          ).foregroundStyle(Ink.amber)
        }
        if let n = s.sequence { Text("Mémoire authentifiée · génération " + String(n)).secondary() }
        HStack {
          Badge(
            text: ["available": "Disponible", "partial": "Partiel", "unverified": "Non vérifié"][
              s.asset?.state ?? ""] ?? s.asset?.state ?? "Non vérifié",
            color: s.asset?.state == "available" && s.asset?.stale == false ? Ink.green : Ink.amber)
          Text("Dernier contrôle · " + monitorDate(s.asset?.last)).secondary()
          if s.asset?.stale == true { Text("Ancien ou absent").foregroundStyle(Ink.amber) }
        }
        Picker("", selection: $section) {
          ForEach(
            Array(
              ["Incidents", "Références", "Profils", "Décisions", "Qualité", "Réglages"]
                .enumerated()), id: \.offset
          ) { i, v in Text(v).tag(i) }
        }.pickerStyle(.menu).labelsHidden()
        Group {
          switch section {
          case 0: IncidentBrowser(snapshot: s, model: model)
          case 1: Versions(snapshot: s, model: model)
          case 2: Profiles(snapshot: s, model: model)
          case 3: Decisions(snapshot: s, model: model)
          case 4: Quality(snapshot: s)
          default: MonitorOptions(model: model)
          }
        }.id(model.asset).disabled(model.busy)
      }
    }.buttonStyle(SignatureButton(kind: .plain))
      .onAppear {
        section = store.monitorSection
        store.monitorSection = 0
        let target = store.monitorTarget ?? "mac"
        store.monitorTarget = nil
        model.select(target)
      }
      .onChange(of: store.monitorRefresh) {
        if store.monitorManual
          || (section != 5 && model.policy == model.snapshot?.policy && !model.asset.isEmpty)
        {
          reload()
        }
      }
      .onDisappear { model.lock() }
      .onReceive(
        NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)
      ) { _ in if model.report != nil || !model.files.isEmpty { model.lock() } }
      .onReceive(NotificationCenter.default.publisher(for: NSWindow.willMiniaturizeNotification)) {
        _ in model.lock()
      }
      .onReceive(
        NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.willSleepNotification)
      ) { _ in model.lock() }
      .onReceive(
        NSWorkspace.shared.notificationCenter.publisher(
          for: NSWorkspace.screensDidSleepNotification)
      ) { _ in model.lock() }
      .onReceive(
        NSWorkspace.shared.notificationCenter.publisher(
          for: NSWorkspace.sessionDidResignActiveNotification)
      ) { _ in model.lock() }
      .onReceive(
        DistributedNotificationCenter.default().publisher(
          for: Notification.Name("com.apple.screenIsLocked"))
      ) { _ in model.lock() }
    if model.report == nil, model.snapshot != nil, model.snapshot?.memory_issue != "busy" {
      if model.local {
        localControls(model).id("mac")
      } else if model.snapshot?.memory_error != true {
        RemoteChecks(model: model).id(model.asset)
      }
    }
  }
  func reload() {
    guard !model.busy, model.report == nil else { return }
    if model.local {
      guard !store.busy else { return }
      // The dashboard also reads the sealed memory. Wait for the scoped read to finish.
      model.run(afterRead: { store.refreshSection("security") })
    } else {
      model.run()
    }
  }
}
private struct RemoteChecks: View {
  @ObservedObject var model: MonitorModel
  var body: some View {
    Panel("Contrôles · " + model.targetName) {
      Text(
        (model.machine?.kind == "nas" ? "NAS · SSH · " : "SSH · ")
          + (model.machine?.role ?? "Rôle inconnu") + " · Sonde Linux en lecture seule"
      ).secondary()
      if !model.canProbe {
        Text("Sonde non autorisée sans compte SSH explicite non privilégié.").secondary()
      } else {
        Button("Contrôler " + model.targetName + " · Touch ID") { model.run("audit") }.buttonStyle(
          SignatureButton()
        ).disabled(model.busy)
        Text(
          "Lance un audit ponctuel. Un NAS sans les commandes Linux nécessaires peut fournir des résultats partiels."
        ).secondary()
      }
      if let state = model.snapshot?.asset {
        Text("Dernière tentative · " + monitorDate(state.attempt)).secondary()
        if state.state != "available" {
          Text("Les données conservées ne confirment pas la disponibilité actuelle.").secondary()
        }
      }
      if let observation = model.snapshot?.observations?.first {
        Text("Cache · " + monitorDate(observation.at)).heading()
        ForEach(["cpu", "ram", "disk"], id: \.self) { k in
          Text(
            k.uppercased() + " · "
              + (observation.raw[k].map { String(format: "%.1f %%", $0) } ?? "Mesure indisponible"))
        }
      }
      if let review = model.snapshot?.inventory {
        Text("Inventaire enregistré · " + monitorDate(review.at)).heading()
        ForEach(review.status.keys.sorted(), id: \.self) { k in
          Text(
            k + " · "
              + reviewLabel(
                review.missing?.contains(k) == true
                  ? "UNAVAILABLE" : (review.status[k] ?? "UNKNOWN"))
          ).secondary()
        }
      } else {
        Text("Aucun inventaire enregistré pour cette cible.").secondary()
      }
      if !["operator", "admin"].contains(model.machine?.role ?? "") {
        Text("Inventaire Docker non autorisé pour ce rôle.").secondary()
      }
      Text(
        "Les outils macOS et les interventions sur des processus locaux ne sont pas disponibles ici."
      ).secondary()
    }
  }
}
private struct PrivateReview: View {
  @ObservedObject var model: MonitorModel
  let report: ConfidentialReport
  @LocalState private var group = ""
  var body: some View {
    Text((model.archived ? "Archive · " : "Audit confidentiel · ") + monitorDate(report.at))
      .heading()
    Text("Aucun élément n’est approuvé automatiquement. Une empreinte couvre la catégorie entière.")
      .secondary()
    if !report.missing.isEmpty {
      Text("Incomplet · " + report.missing.joined(separator: ", ")).foregroundStyle(Ink.amber)
    }
    ForEach(report.metrics.keys.sorted(), id: \.self) { k in
      Text(k + " · " + String(format: "%.2f", report.metrics[k] ?? 0)).secondary()
    }
    ForEach(report.facts.keys.sorted(), id: \.self) { k in
      HStack {
        if !model.archived, report.review.hashes?[k] != nil {
          Toggle(
            "",
            isOn: Binding(
              get: { model.selected.contains(k) },
              set: { v in
                if v { model.selected.insert(k) } else { model.selected.remove(k) }
                model.touch()
              })
          ).labelsHidden()
        }
        Button {
          group = group == k ? "" : k
          model.touch()
        } label: {
          Label(k, systemImage: group == k ? "chevron.down" : "chevron.right")
        }
        Spacer()
        Text(report.review.status[k] ?? "UNKNOWN").secondary()
      }
      if group == k {
        ScrollView {
          LazyVStack(alignment: .leading) {
            ForEach(Array((report.facts[k] ?? []).enumerated()), id: \.offset) { _, line in
              Text(verbatim: line).font(.system(size: 12, design: .monospaced)).textSelection(
                .disabled)
            }
          }
        }.frame(height: 190).onContinuousHover { _ in model.touch() }
      }
    }
    if !model.archived {
      HStack {
        Button("Tout sélectionner") {
          model.selected = Set(report.review.hashes?.keys.map { $0 } ?? [])
          model.touch()
        }
        Button("Valider la sélection") {
          model.run("approve", ["id": report.review.id, "keys": model.selected.sorted()])
        }.disabled(model.selected.isEmpty)
      }.disabled(model.busy)
    }
    HStack {
      Button("Exporter avec Touch ID") { model.archive(export: true) }.disabled(model.busy)
      Spacer()
      Button("Verrouiller") { model.lock() }
    }
  }
}
private struct Versions: View {
  let snapshot: MonitorState
  @ObservedObject var model: MonitorModel
  var body: some View {
    Text(
      model.local
        ? "Inventaire local du Mac."
        : "Un audit distant lance une sonde SSH en lecture seule sur le profil sélectionné."
    )
    .secondary()
    HStack {
      Button("Nouvel audit · Touch ID") { model.run("audit") }.buttonStyle(SignatureButton())
        .disabled(!model.canProbe)
      Button("Ouvrir une copie") { model.archive() }
    }
    ForEach(model.files, id: \.self) { file in Button(file) { model.archive(name: file) } }
    if let review = snapshot.inventory {
      Text("Observation · " + monitorDate(review.at)).heading()
      ForEach(review.status.keys.sorted(), id: \.self) { k in
        Text(
          k + " · "
            + reviewLabel(
              review.missing?.contains(k) == true ? "UNAVAILABLE" : (review.status[k] ?? "UNKNOWN"))
        ).secondary()
      }
    }
    if (snapshot.versions ?? []).isEmpty { Text("Aucune référence validée.").secondary() }
    ForEach(snapshot.versions ?? []) { v in
      VStack(alignment: .leading, spacing: 8) {
        Text("v\(v.version) · \(v.action) · " + monitorDate(v.at)).heading()
        Text("Validé · " + v.approved.joined(separator: ", ")).secondary()
        Text("Modifié · " + v.changed.joined(separator: ", ")).secondary()
        if v.id == snapshot.versions?.first?.id {
          Menu("Révoquer…") {
            ForEach(v.approved, id: \.self) { k in
              Button(k) { model.run("revoke", ["id": v.id, "keys": [k]]) }
            }
          }.disabled(v.approved.isEmpty)
        } else {
          Button("Restaurer cette version") { model.run("restore", ["id": v.id, "keys": []]) }
        }
      }.card()
    }
  }
}
private struct Profiles: View {
  let snapshot: MonitorState
  @ObservedObject var model: MonitorModel
  var body: some View {
    Text("Médiane et dispersion robustes · 12 observations fiables minimum par contexte.")
      .secondary()
    if let states = snapshot.observations?.first?.admission {
      ForEach(states.keys.sorted(), id: \.self) { k in
        Text(k + " · " + (states[k] ?? "")).secondary()
      }
    }
    ForEach((snapshot.profile ?? [:]).keys.sorted(), id: \.self) { k in
      if let v = snapshot.profile?[k] {
        Text(
          k + " · \(v.count) mesures · "
            + (v.median.map { String(format: "médiane %.1f · tolérance %.1f", $0, v.distance ?? 0) }
              ?? v.anchor.map { String(format: "repère conservé %.1f · médiane en attente", $0) }
              ?? "données insuffisantes"))
      }
    }
    HStack {
      Button("Réinitialiser") { model.run("reset") }
      Button("Restaurer le profil") { model.run("undo") }
    }
    ForEach(snapshot.observations ?? [], id: \.at) { v in
      Text(monitorDate(v.at) + " · " + v.context + (v.learned ? " · appris" : " · exclu")).heading()
      Text(
        v.raw.keys.sorted().map { $0 + " " + String(format: "%.1f", v.raw[$0] ?? 0) }.joined(
          separator: "   ")
      ).secondary()
    }
  }
}
private struct Quality: View {
  let snapshot: MonitorState
  var body: some View {
    if let m = snapshot.metrics, m.events > 0 {
      Text("\(m.events) événements conservés · \(m.notifications) notifications remises à macOS")
      if let n = m.mean_seconds { Text("Délai moyen de clôture · \(n) s") }
      ForEach(m.states.keys.sorted(), id: \.self) { k in Text(k + " · \(m.states[k] ?? 0)") }
      ForEach(
        m.rules.keys.sorted(by: {
          (m.rules[$0]?["false_positive"] ?? 0) > (m.rules[$1]?["false_positive"] ?? 0)
        }), id: \.self
      ) { k in
        Text(
          k + " · "
            + (m.rules[k] ?? [:]).map { "\($0.key) \($0.value)" }.sorted().joined(separator: ", ")
        ).secondary()
      }
    } else {
      Text("Données insuffisantes pour évaluer les règles.").secondary()
    }
  }
}
private struct Decisions: View {
  let snapshot: MonitorState
  @ObservedObject var model: MonitorModel
  var body: some View {
    ForEach(snapshot.exceptions ?? []) { d in
      if !d.revoked && Double(d.expires) > Date().timeIntervalSince1970,
        let i = snapshot.incidents?.first(where: {
          $0.id == d.incident && $0.excepted && $0.closed == nil
        })
      {
        HStack {
          Text(d.rule + " · jusqu’au " + monitorDate(d.expires))
          Button("Révoquer") {
            model.run(
              "decision",
              [
                "decision": "revoke", "id": d.incident, "note": "Révocation explicite",
                "revision": i.revision ?? "", "rule": i.rule,
              ])
          }
        }
      }
    }
    if snapshot.decisions?.isEmpty != false { Text("Aucune décision enregistrée.").secondary() }
    ForEach(snapshot.decisions ?? []) { d in
      Text(d.rule + " · " + reviewLabel(d.previous) + " → " + reviewLabel(d.decision))
      Text(d.origin == "adaptive" ? "Réexamen automatique" : "Décision locale").secondary()
      Text(monitorDate(d.at) + " · UID \(d.author)").secondary()
    }
  }
}
