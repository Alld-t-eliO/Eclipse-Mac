import SwiftUI

func reviewLabel(_ key: String) -> String {
  [
    "UNAVAILABLE": "Mesure indisponible ou partielle", "NORMAL": "Conforme à la référence",
    "UNKNOWN": "Non vérifié", "REVIEW": "À examiner", "SUSPICIOUS": "Suspect",
    "CRITICAL": "Critique", "pending": "À vérifier", "watch": "Sous surveillance",
    "legitimate": "Accepté manuellement", "false_positive": "Faux positif",
    "temporary": "Exception temporaire", "confirmed": "Incident confirmé",
    "later": "Réexamen prévu", "resolved": "Résolu", "archived": "Archivé", "revoke": "Révocation",
    "identity_changed": "Identité modifiée", "escalated": "Aggravation · réexamen",
    "superseded": "Remplacé", "recalibrated": "Profil recalibré",
  ][key] ?? key
}
struct DiagnosticText: View {
  let info: DiagnosticInfo
  var body: some View {
    Text(info.source).secondary()
    if let expected = info.expected { Text("Attendu · " + expected) }
    Text(info.explanation)
    if let risk = info.risk { Text("Risque possible · " + risk).secondary() }
    if let next = info.next { Text("Vérification · " + next).foregroundStyle(Ink.cyan) }
  }
}
struct IncidentBrowser: View {
  @AppStorage("technical") private var technical = false
  let snapshot: MonitorState
  @ObservedObject var model: MonitorModel
  @LocalState private var query = ""
  @LocalState private var level = ""
  @LocalState private var status = ""
  @LocalState private var confidence = ""
  @LocalState private var selected = ""
  @LocalState private var selectedRevision: String?
  @LocalState private var note = ""
  @LocalState private var decision = "watch"
  @LocalState private var days = 0
  @LocalState private var hours = 24
  var items: [MonitorState.Incident] {
    (snapshot.incidents ?? []).filter { i in
      (query.isEmpty
        || (i.rule + " " + i.reason + " " + i.id).localizedCaseInsensitiveContains(query))
        && (level.isEmpty || i.level == level) && (status.isEmpty || i.status == status)
        && (confidence.isEmpty || i.confidence == confidence)
        && (days == 0 || Double(i.seen) > Date().timeIntervalSince1970 - Double(days * 86400))
    }
  }
  func filter(_ title: String, _ binding: Binding<String>, _ data: [String]) -> some View {
    Picker(title, selection: binding) {
      Text(title).tag("")
      ForEach(Set(data).sorted(), id: \.self) { k in Text(k).tag(k) }
    }.labelsHidden().fixedSize()
  }
  var body: some View {
    Field(placeholder: "Catégorie, motif ou identifiant", query: $query)
    HStack {
      filter("Gravité", $level, (snapshot.incidents ?? []).map(\.level))
      filter("Confiance", $confidence, ["high", "medium", "low"])
      filter("Statut", $status, (snapshot.incidents ?? []).map(\.status))
      Picker("Période", selection: $days) {
        Text("Tout").tag(0)
        ForEach([1, 7, 30, 90], id: \.self) { n in Text("\(n) j").tag(n) }
      }.labelsHidden()
    }
    ForEach((snapshot.relations ?? []).prefix(12)) { link in
      DisclosureGroup(link.cause + " · " + monitorDate(link.at)) {
        Text("Cause possible · " + link.reason)
        Text(
          link.rules.joined(separator: " · ") + " · " + link.level + " · Confiance "
            + link.confidence.uppercased()
        ).secondary()
        Text(link.members.map { String($0.prefix(8)) }.joined(separator: " · ")).secondary()
      }
    }
    if items.isEmpty {
      Text("Aucun incident correspondant. Les contrôles absents restent inconnus.").secondary()
    }
    LazyVStack(alignment: .leading, spacing: 10) {
      ForEach(items) { i in
        VStack(alignment: .leading, spacing: 8) {
          Button {
            selected = selected == i.id && selectedRevision == i.revision ? "" : i.id
            selectedRevision = i.revision
            note = ""
            decision = "watch"
          } label: {
            HStack {
              Badge(text: i.level, color: i.level == "CRITICAL" ? Ink.red : Ink.amber)
              Text(i.rule).heading()
              Spacer()
              Text(reviewLabel(i.status) + " · ×\(i.count)").secondary()
            }
          }
          Text(i.reason)
          Text(
            monitorDate(i.seen) + " · Confiance " + i.confidence.uppercased() + " · " + i.evidence
          ).secondary()
          Text(i.confidence_reason ?? "Événement antérieur à la RC2, preuves à réexaminer.")
            .secondary()
          if selected == i.id && selectedRevision == i.revision {
            Text(
              model.targetName + " · " + i.rule + " · "
                + (i.evidence == "partial" ? "Preuve partielle" : "Observation enregistrée")
            ).heading()
            if let d = i.diagnostic { DiagnosticText(info: d) }
            Text(i.recommendation).foregroundStyle(Ink.cyan)
            if let context = i.context { Text("Contexte · " + context).secondary() }
            Text("Début · " + monitorDate(i.opened) + (i.stale == true ? " · preuve obsolète" : ""))
              .secondary()
            if technical { Text(i.rule + " · " + i.id).font(.caption.monospaced()) }
            let timeline = (snapshot.events ?? []).filter { $0.id == i.id }
            ForEach(timeline.indices, id: \.self) { n in
              let e = timeline[n]
              Text(
                [monitorDate(e.at), e.level, e.status, e.context].compactMap { $0 }.joined(
                  separator: " · ")
              ).secondary()
            }
            let adjustments =
              i.candidate == true && ["pending", "watch", "later", "legitimate"].contains(i.status)
              ? (i.rule == "disk"
                ? (i.decrease == true
                  ? ["cleanup", "rotation", "uninstall"] : ["installation", "backup"]) : ["habit"])
              : []
            if i.closed == nil {
              Text(
                "Une acceptation qualifie cet état. Un faux positif alimente la qualité de la règle. Une exception expire. La surveillance continue et toute aggravation impose un réexamen. Seule la section Références modifie la confiance."
              ).secondary()
              Picker("Décision", selection: $decision) {
                ForEach(
                  [
                    "watch", "confirmed", "later",
                    "resolved", "archived", "revoke",
                  ]
                    + (i.stale == true || ["CRITICAL", "UNKNOWN"].contains(i.level)
                      || (i.rule == "disk" && i.level == "SUSPICIOUS")
                      ? [] : ["legitimate", "false_positive", "temporary"]) + adjustments,
                  id: \.self
                ) { k in
                  Text(
                    [
                      "watch": "Sous surveillance", "legitimate": "Légitime",
                      "false_positive": "Faux positif", "temporary": "Autorisation temporaire",
                      "confirmed": "Incident confirmé", "later": "Réexaminer", "resolved": "Résolu",
                      "archived": "Archiver", "revoke": "Révoquer",
                      "cleanup": "Recalibrer · Nettoyage vérifié",
                      "rotation": "Recalibrer · Rotation vérifiée",
                      "uninstall": "Recalibrer · Désinstallation",
                      "installation": "Recalibrer · Installation",
                      "backup": "Recalibrer · Sauvegarde",
                      "habit": "Recalibrer · Nouvelle habitude",
                    ][k] ?? k
                  ).tag(k)
                }
              }
              if decision == "temporary" {
                Stepper("Durée · \(hours) h", value: $hours, in: 1...168)
              }
              if adjustments.contains(decision) {
                Text(
                  "Confirmez la cause après vérification. Seule cette métrique sera recalibrée sur trois relevés stables. Le profil précédent reste restaurable."
                ).secondary()
              }
              TextField("Justification sans données sensibles", text: $note)
              Button("Enregistrer avec Touch ID") {
                if adjustments.contains(decision) {
                  model.run(
                    "recalibrate",
                    ["cause": decision, "id": i.id, "seen": i.seen, "rule": i.rule, "note": note])
                } else {
                  model.run(
                    "decision",
                    [
                      "decision": decision, "note": note, "hours": hours, "id": i.id,
                      "revision": i.revision ?? "", "rule": i.rule,
                    ])
                }
                note = ""
              }.disabled(
                note.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                  || note.utf8.count > 512)
            } else if i.status != "archived" {
              Button("Archiver avec Touch ID") {
                model.run(
                  "decision",
                  [
                    "decision": "archived", "id": i.id, "revision": i.revision ?? "",
                    "rule": i.rule, "note": "Archivage explicite",
                  ])
              }
            }
          }
        }.card()
      }
    }
  }
}
struct MonitorOptions: View {
  @LocalState private var reset = false
  @ObservedObject var model: MonitorModel
  func choices(_ title: String, _ options: [String], _ values: Binding<[String]>) -> some View {
    Menu(title + " · " + values.wrappedValue.joined(separator: ", ")) {
      ForEach(options, id: \.self) { value in
        Toggle(
          value,
          isOn: Binding(
            get: { values.wrappedValue.contains(value) },
            set: { on in
              values.wrappedValue.removeAll { $0 == value }
              if on { values.wrappedValue.append(value) }
            }))
      }
    }
  }
  func list(_ v: Binding<[String]>) -> Binding<String> {
    Binding(
      get: { v.wrappedValue.joined(separator: ",") },
      set: {
        v.wrappedValue = $0.split(separator: ",", omittingEmptySubsequences: false).map {
          String($0).trimmingCharacters(in: .whitespaces)
        }
      })
  }
  var body: some View {
    let active = model.snapshot?.agent == true
    if model.local {
      Text(active ? "Agent configuré · activation à la prochaine connexion" : "Agent absent")
        .heading()
      Text(
        "Le Mac doit être allumé et la session ouverte. L’activation d’un profil distant autorise sa collecte SSH périodique."
      ).secondary()
      Button(active ? "Désinstaller l’agent global" : "Installer l’agent global") {
        model.run(active ? "uninstall" : "install")
      }
    } else {
      Text("La collecte distante utilise SSH. L’agent global se configure sur le Mac local.")
        .secondary()
    }
    Toggle("Autoriser cette machine en arrière-plan", isOn: $model.policy.enabled).disabled(
      !model.canProbe && !model.policy.enabled)
    Text(
      "Une indisponibilité espace progressivement les tentatives. Une mesure de plus de deux intervalles est obsolète."
    ).secondary()
    Toggle("Apprendre sur les relevés admissibles", isOn: $model.policy.learning)
    Stepper(
      "Collecte · \(model.policy.interval) min", value: $model.policy.interval, in: 5...1440,
      step: 5)
    Stepper(
      "Inventaire · \(model.policy.deep) min", value: $model.policy.deep, in: 5...10080, step: 5)
    ForEach(["CPU", "RAM", "Stockage"], id: \.self) { name in
      let key: WritableKeyPath<MonitorPolicy, Int?> =
        name == "CPU" ? \.cpu_limit : (name == "RAM" ? \.ram_limit : \.disk_limit)
      let limit = Binding<Int>(
        get: { model.policy[keyPath: key] ?? model.policy.threshold },
        set: { model.policy[keyPath: key] = $0 })
      Stepper(
        "Seuil " + name + " · " + String(limit.wrappedValue) + " %", value: limit, in: 50...100)
    }
    Stepper(
      "Corrélation · \(model.policy.correlation_minutes) min",
      value: $model.policy.correlation_minutes, in: 1...1440)
    Stepper(
      "Conservation · \(model.policy.retention) jours", value: $model.policy.retention,
      in: model.policy.window...365)
    Stepper(
      "Historique · \(model.policy.capacity) relevés maximum", value: $model.policy.capacity,
      in: 256...4096, step: 256
    )
    .onChange(of: model.policy.window) { _, value in
      model.policy.retention = max(value, model.policy.retention)
    }
    if let status = model.snapshot?.asset, let start = status.started, let end = status.finished {
      Text(
        "Dernière sonde · début \(monitorDate(start)) · fin \(monitorDate(end)) · retard \(status.late_seconds ?? 0) s"
      ).secondary()
      if let next = status.next_due {
        Text("Prochaine sonde au plus tôt · \(monitorDate(next))").secondary()
      }
    }
    if let deferred = model.snapshot?.asset?.network_deferred {
      Text("Réseau local indisponible · sonde reportée le \(monitorDate(deferred))").secondary()
    }
    if model.snapshot?.overloaded == true {
      Text(
        "La fréquence globale dépasse les 20 relevés possibles par passage de cinq minutes. Espace les relevés."
      ).foregroundStyle(Ink.amber)
    }
    if let space = model.snapshot?.capacity_info {
      let limit = min(model.policy.capacity, space.share)
      if let size = space.remaining, let count = space.raw, let span = space.span_seconds {
        Text(
          String(
            format:
              "%.1f Mio disponibles · %d relevés bruts sur %.1f j · %d retirés par espacement depuis le début du suivi",
            Double(size) / 1_048_576, count, Double(span) / 86400, space.thinned ?? 0)
        ).secondary()
        let interval = max(1, model.policy.interval)
        if limit * interval < model.policy.retention * 1440 {
          Text(
            String(
              format:
                "À cette cadence, environ %.1f j à pleine résolution au maximum. Les relevés anciens seront espacés ou retirés.",
              Double(limit * interval) / 1440)
          ).foregroundStyle(Ink.amber)
        }
        if let n = space.window_samples, let age = space.oldest_age {
          Text(
            String(
              format:
                "Profil enregistré · %d échantillons distincts, le plus ancien remonte à %.1f j. La couverture varie selon la métrique.",
              n, Double(age) / 86400)
          ).secondary()
        }
      }
      Text(
        String(
          format: "Mémoire globale · %.1f Mio occupés sur %.0f Mio · %d machines",
          Double(space.used) / 1_048_576, Double(space.limit) / 1_048_576, space.machines)
      ).secondary()
      Text(
        "Plafond actuel · \(limit) relevés pour cette machine. Les anciens relevés peuvent être espacés sous pression. Réduire la rétention retire définitivement les relevés hors limite."
      ).secondary()
    }
    Picker("Fenêtre", selection: $model.policy.window) {
      ForEach([1, 7, 30, 90], id: \.self) { n in Text("\(n) j").tag(n) }
    }
    Stepper(
      "Verrouillage du rapport · \(model.policy.idle) s", value: $model.policy.idle, in: 30...900,
      step: 30)
    HStack {
      Button("Pause 1 h") { model.policy.pause = Int(Date().timeIntervalSince1970) + 3600 }
      Button("Maintenance 2 h") {
        model.policy.maintenance = Int(Date().timeIntervalSince1970) + 7200
      }
      Button("Reprendre") {
        model.policy.pause = 0
        model.policy.maintenance = 0
      }
    }
    if model.policy.pause > 0 {
      Text("Suspendu jusqu’au " + monitorDate(model.policy.pause)).secondary()
    }
    if model.policy.maintenance > 0 {
      Text("Maintenance jusqu’au " + monitorDate(model.policy.maintenance)).secondary()
    }
    Text("Notifications de supervision").heading()
    if let status = model.snapshot?.delivery {
      Text(
        "Dernier envoi · "
          + ([
            "planned": "planifié", "failed": "échec", "sent": "transmis au système",
            "cancelled": "annulé",
          ][status] ?? status)
      ).secondary()
    }
    Picker("Mode", selection: $model.policy.mode) {
      Text("Silencieux").tag("silent")
      Text("Minimal").tag("minimal")
      Text("Équilibré").tag("balanced")
      Text("Avancé").tag("advanced")
      Text("Personnalisé").tag("custom")
    }
    if model.policy.mode != "silent" {
      if model.policy.mode == "custom" {
        choices(
          "Gravités", ["CRITICAL", "SUSPICIOUS", "REVIEW", "UNKNOWN", "INFORMATION"],
          $model.policy.levels)
        TextField("Catégories · cpu,ram,listener…", text: list($model.policy.categories))
        choices(
          "Confiance · vide pour toutes", ["low", "medium", "high"], $model.policy.confidence)
        if model.policy.levels.isEmpty {
          Text("Choisis au moins une gravité.").foregroundStyle(Ink.amber)
        }
      }
      Stepper(
        "Silence dès \(model.policy.quiet_from) h", value: $model.policy.quiet_from, in: 0...23)
      Stepper(
        "Fin à \(model.policy.quiet_to) h · heures identiques pour désactiver",
        value: $model.policy.quiet_to, in: 0...23)
      Stepper(
        "Délai · \(model.policy.cooldown) min", value: $model.policy.cooldown, in: 5...10080,
        step: 5)
      Toggle("Récapituler les incidents encore actifs après le silence", isOn: $model.policy.recap)
      Toggle("Notifier le retour à la normale", isOn: $model.policy.recovery)
      Picker("Rappel de synthèse", selection: $model.policy.digest) {
        Text("Aucun").tag(0)
        Text("Quotidien").tag(1)
        Text("Hebdomadaire").tag(7)
      }
      Button("Suspendre les notifications 1 h") {
        model.policy.muted = Int(Date().timeIntervalSince1970) + 3600
      }
    }
    if model.policy.interval > model.policy.deep {
      Text("L’inventaire doit être au moins aussi espacé que la collecte.").foregroundStyle(
        Ink.amber)
    }
    if model.policy.muted > Int(Date().timeIntervalSince1970) {
      Button("Réactiver les notifications suspendues") { model.policy.muted = 0 }
    }
    Button("Appliquer à cette machine · Touch ID") { model.save() }.buttonStyle(SignatureButton())
      .disabled(
        model.policy.interval > model.policy.deep
          || (model.policy.mode == "custom" && model.policy.levels.isEmpty))
    Button("Restaurer les réglages de cette machine…") { reset = true }
      .confirmationDialog(
        "Désactiver les collectes automatiques, rendre les notifications silencieuses et restaurer les seuils et la rétention par défaut ? Les références restent intactes.",
        isPresented: $reset
      ) {
        Button("Restaurer avec Touch ID") {
          model.policy = MonitorPolicy()
          model.save()
        }
        Button("Annuler", role: .cancel) {}
      }
  }
}
