import SwiftUI

enum Page: Int, CaseIterable, Identifiable {
  case home, system, servers, docker, backups, security, activity, terminal, settings, notebooks
  var id: Int { rawValue }
  var title: String {
    [
      "Vue générale", "Système local", "Serveurs", "Docker", "Sauvegardes", "Sécurité", "Activité",
      "Outils", "Réglages", "Bloc-notes",
    ][rawValue]
  }
  var icon: String {
    [
      "square.grid.2x2", "desktopcomputer", "server.rack", "shippingbox", "externaldrive",
      "checkmark.shield", "clock.arrow.circlepath", "square.grid.3x3", "slider.horizontal.3",
      "lock.doc",
    ][rawValue]
  }
  var hint: String {
    [
      "État de tes appareils et services", "Estimations du moteur Eclipse",
      "Profils SSH et derniers relevés enregistrés",
      "Choisis un appareil pour consulter ses conteneurs",
      "Copies de récupération présentes sur ce Mac",
      "Contrôles et décisions de la machine sélectionnée",
      "Journal vérifié · 500 derniers événements",
      "Fichiers, automatisations et consoles intégrées",
      "Personnalisation et préférences", "Notes privées sur ce Mac",
    ][rawValue]
  }
  var tools: [Tool] {
    switch self {
    case .system: return [.processes, .metrics, .health, .maintenance]
    case .servers: return [.live, .infrastructure]
    case .docker: return []
    case .backups: return [.backups, .recovery, .compare, .schedule]
    case .security: return [.protection, .alerts, .diagnostics]
    case .activity: return [.journal, .notifications]
    case .terminal:
      return [.explorer, .files, .scripts, .automations, .plugins, .queue, .doctor, .today]
    case .settings: return [.settings]
    default: return []
    }
  }
}
struct Panel<Content: View>: View {
  @EnvironmentObject var store: Store
  let title: String, link: Page?
  @ViewBuilder var content: () -> Content
  init(_ title: String, _ link: Page? = nil, @ViewBuilder content: @escaping () -> Content) {
    self.title = title
    self.link = link
    self.content = content
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 10) {
      HStack {
        Text(title).heading()
        Spacer()
        if let link {
          Button {
            store.page = link
          } label: {
            HStack(spacing: 4) {
              Text("Ouvrir").foregroundStyle(Ink.cyan)
              Image(systemName: "chevron.right").font(.caption).foregroundStyle(Ink.cyan)
            }
          }.buttonStyle(SignatureButton(kind: .plain)).help(link.title)
        }
      }
      content()
    }.card()
  }
}
struct Metrics: View {
  @EnvironmentObject var store: Store
  let data: Snapshot
  var body: some View {
    let free =
      data.free.map { ByteCountFormatter.string(fromByteCount: $0, countStyle: .file) + " libres" }
      ?? "Volume personnel"
    let descriptions = [
      ProcessInfo.processInfo.processorCount.description + " cœurs logiques",
      ByteCountFormatter.string(
        fromByteCount: Int64(ProcessInfo.processInfo.physicalMemory), countStyle: .memory)
        + " installés", free,
    ]
    return HStack(spacing: 12) {
      ForEach(0..<3, id: \.self) { i in
        Metric(index: i, samples: store.samples, caption: descriptions[i])
      }
    }
  }
}
struct Dashboard: View {
  @EnvironmentObject var store: Store
  let data: Snapshot, width: CGFloat
  var infra: some View {
    Panel("Infrastructure", .servers) {
      Rows(
        data: GroupData(
          items: [Record(title: data.host, detail: "Système local", status: "Ce Mac", tone: "ok")],
          error: nil, at: nil, alerts: nil), icon: "desktopcomputer", empty: "")
      if data.servers.items.isEmpty {
        Rows(data: data.servers, icon: "server.rack", empty: "Aucun serveur configuré")
      } else {
        ForEach(data.servers.items.prefix(3), id: \.title) { server in
          Button {
            store.selectedServer = server.title
            store.page = .servers
          } label: {
            HStack(spacing: 12) {
              Image(systemName: "server.rack").foregroundStyle(Ink.cyan).frame(
                width: 34, height: 34
              ).background(Ink.active, in: RoundedRectangle(cornerRadius: 8))
              VStack(alignment: .leading, spacing: 4) {
                Text(server.title).fontWeight(.medium).foregroundStyle(Ink.text)
                Text("SSH · Port " + String(server.port ?? 22)).secondary()
              }
              Spacer()
              Badge(text: server.status, color: Ink.tone(server.tone))
              Image(systemName: "chevron.right").foregroundStyle(Ink.cyan)
            }.padding(.vertical, 6)
          }.buttonStyle(SignatureButton(kind: .plain)).help("Gérer " + server.title)
        }
      }
    }
  }
  var recent: some View {
    Panel("Activité récente", .activity) {
      InspectorRows(
        items: Array(data.activity.items.prefix(3)), error: data.activity.error, date: nil)
    }
  }
  var docker: some View {
    Panel("Conteneurs", .docker) {
      if data.docker.error != nil || data.docker.items.isEmpty {
        Rows(data: data.docker, icon: "shippingbox", empty: "Aucun conteneur local")
      } else {
        let count = data.docker.items.count
        let active = data.docker.items.filter {
          $0.status.hasPrefix("Up") && !$0.status.contains("Paused")
        }.count
        HStack(alignment: .firstTextBaseline) {
          Text("\(active)").font(.system(size: 26, weight: .semibold))
          Text("/ \(count) actifs").secondary()
        }
        Bar(fraction: Double(active) / Double(count))
      }
    }
  }
  var backups: some View {
    Panel("Sauvegardes", .backups) {
      if let e = data.copies.error {
        Text(e).foregroundStyle(Ink.amber)
      } else {
        Label(
          data.copies.items.count == 1
            ? "1 copie locale" : "\(data.copies.items.count) copies locales",
          systemImage: "externaldrive"
        )
        .foregroundStyle(Ink.cyan)
        Text(data.copies.items.first?.title ?? "Aucune copie de récupération").secondary()
          .lineLimit(1).truncationMode(.middle)
      }
    }
  }
  var protection: some View {
    Panel("Protection", .security) {
      if let badge = data.monitor?["Mac local"] { Text(badge.label).secondary() }
      if let e = data.security.error { Text(e).foregroundStyle(Ink.amber) }
      if let n = data.security.alerts {
        Badge(text: n == 1 ? "1 alerte" : "\(n) alertes", color: n > 0 ? Ink.amber : Ink.muted)
      }
      if let date = data.security.at {
        Text("Rapport du " + Record.dateLabel(date)).secondary().lineLimit(1)
      }
    }
  }
  var body: some View {
    VStack(spacing: 14) {
      Metrics(data: data)
      if width >= 820 {
        HStack(alignment: .top, spacing: 14) {
          VStack(spacing: 14) {
            infra
            docker
            backups
          }
          VStack(spacing: 14) {
            recent
            protection
          }
        }
      } else {
        infra
        recent
        docker
        backups
        protection
      }
    }
  }
}
enum DisplayDefaults {
  static let intervals = [0, 30, 60, 300]
  static let destinations: [Page] = [.home, .system, .servers, .security, .activity, .settings]
  static func start(_ raw: Int) -> Page { destinations.first { $0.rawValue == raw } ?? .home }
  static func refreshDelay(_ value: Int, failed: Bool) -> Int? {
    guard intervals.contains(value), value > 0 else { return nil }
    return failed ? max(120, value) : value
  }
  static func reset(_ defaults: UserDefaults) {
    for key in [
      "compact", "interval", "dense", "startPage", "technical", "isoDates", "refreshWake",
    ] { defaults.removeObject(forKey: key) }
  }
}
struct Options: View {
  @AppStorage("dense") var dense = false
  @AppStorage("technical") var technical = false
  @AppStorage("isoDates") var isoDates = false
  @AppStorage("startPage") var startPage = 0
  @AppStorage("refreshWake") var refreshWake = false
  @LocalState private var restoring = false
  @EnvironmentObject var store: Store
  @AppStorage("compact") var compact = false
  @AppStorage("interval") var interval = 0
  @LocalState private var custom = ""
  let settings: Preferences
  let themes = [
    ("Éclipse", "00E5FF 0091B4 D246FF"), ("Terminal", "72FF82 58BE95 B9FFDF"),
    ("Crépuscule", "FFCD75 B09BCA FF887D"), ("Océan", "56CEFF 8EC5D6 FFD190"),
    ("Ambre", "FFB545 E7CFA9 FFF4DA"),
  ]
  var valid: Bool {
    custom.range(
      of: "^#?[A-Fa-f0-9]{6} #?[A-Fa-f0-9]{6} #?[A-Fa-f0-9]{6}$", options: .regularExpression)
      != nil
  }
  var body: some View {
    Panel("Eclipse") {
      Toggle("Réduire la barre latérale", isOn: $compact).toggleStyle(.switch)
      Toggle("Espacement réduit dans les panneaux", isOn: $dense)
      Toggle("Afficher les identifiants techniques dans les détails", isOn: $technical)
      Toggle("Dates ISO 8601 en UTC dans les diagnostics", isOn: $isoDates)
      Picker("Au lancement", selection: $startPage) {
        ForEach(DisplayDefaults.destinations) { page in Text(page.title).tag(page.rawValue) }
      }
      Picker("Actualisation automatique", selection: $interval) {
        Text("Désactivée").tag(0)
        Text("30 secondes").tag(30)
        Text("1 minute").tag(60)
        Text("5 minutes").tag(300)
      }.pickerStyle(.menu).frame(maxWidth: 350)
      Toggle("Actualiser au retour de veille", isOn: $refreshWake).disabled(interval == 0)
      Text(
        "Fenêtre active uniquement. L’interface relit les caches distants sans ouvrir de connexion SSH. Après un échec, les tentatives sont espacées d’au moins deux minutes."
      ).secondary()
      Button("Restaurer les préférences d’affichage…") { restoring = true }
        .disabled(store.busy)
        .confirmationDialog(
          "Rétablir l’affichage, les couleurs du terminal et désactiver l’actualisation automatique ?",
          isPresented: $restoring
        ) {
          Button("Restaurer les valeurs par défaut") {
            DisplayDefaults.reset(.standard)
            custom = themes[0].1
            if settings.theme != custom { store.refresh(theme: custom) }
          }
          Button("Annuler", role: .cancel) {}
        }
    }.onAppear {
      if !DisplayDefaults.intervals.contains(interval) { interval = 0 }
      startPage = DisplayDefaults.start(startPage).rawValue

    }
    Panel("Couleurs du terminal") {
      ForEach(themes, id: \.1) { name, value in
        Button {
          store.refresh(theme: value)
        } label: {
          HStack {
            ForEach(value.split(separator: " "), id: \.self) { code in
              Circle().fill(Color(rgb: Int(code, radix: 16)!)).frame(width: 12, height: 12)
            }
            Text(name)
            Spacer()
            if settings.theme == value { Image(systemName: "checkmark") }
          }
        }.buttonStyle(SignatureButton(kind: settings.theme == value ? .selected : .nav)).disabled(
          store.busy)
      }
      Text("Titres · texte secondaire · touches").secondary()
      HStack {
        Field(placeholder: "Trois couleurs hexadécimales", query: $custom).font(
          .system(.body, design: .monospaced))
        Button("Appliquer") { store.refresh(theme: custom) }.disabled(!valid || store.busy)
      }
      if !valid { Text("Format attendu  00E5FF 0091B4 D246FF").foregroundStyle(Ink.amber) }
    }.onAppear { custom = settings.theme }.onChange(of: settings.theme) { custom = settings.theme }
  }
}
struct Pages: View {
  @EnvironmentObject var store: Store
  let data: Snapshot, width: CGFloat
  var body: some View {
    if ![.servers, .activity, .security].contains(store.page) { actions }
    switch store.page {
    case .home: Dashboard(data: data, width: width)
    case .system:
      Metrics(data: data)
      Panel(data.host) {
        Text(ProcessInfo.processInfo.operatingSystemVersionString).font(
          .system(.body, design: .monospaced))
        Text(
          "CPU estimé par processus, mémoire active, câblée et compressée, occupation du volume personnel."
        ).secondary()
        Text("Courbes · \(store.samples.count) relevés, historique local puis session en cours")
          .secondary()
      }
    case .servers:
      ServerList(data: data.servers)
    case .docker:
      DockerPage(snapshot: data)
    case .backups:
      Panel("Copies locales") {
        Rows(data: data.copies, icon: "externaldrive", empty: "Aucune copie de récupération")
        Text("La présence d’une copie ne garantit pas sa restauration.").secondary()
      }
    case .security:
      SecurityCenter { model in
        InspectionList(group: data.security, security: true, monitor: model)
        actions
      }
    case .activity:
      Button("Incidents et décisions de sécurité") { store.center(0) }.buttonStyle(
        SignatureButton(kind: .plain))
      InspectionList(group: data.activity, security: false)
    case .settings:
      Panel("Confidentialité et supervision") {
        Button("Notifications générales et historique") {
          store.workspace = WorkspaceAction(.notifications)
        }.buttonStyle(SignatureButton(kind: .plain))
        Text(
          "Les alertes de tâches et les notifications de supervision par machine sont indépendantes. Les notifications Adaptive ne contiennent aucun détail du rapport."
        ).secondary()
        Button("Surveillance, notifications et verrouillage") { store.center(5) }.buttonStyle(
          SignatureButton())
      }
      Options(settings: data.settings)
    case .terminal, .notebooks: EmptyView()
    }
    if [.servers, .activity].contains(store.page) { actions }
  }
  @ViewBuilder private var actions: some View {
    if !store.page.tools.isEmpty {
      Panel(store.page == .servers ? "Consoles intégrées" : "Actions") {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 235), spacing: 10)], spacing: 8) {
          ForEach(store.page.tools) { tool in
            Button {
              store.workspace = WorkspaceAction(tool)
            } label: {
              HStack {
                Image(systemName: WorkspaceAction(tool).console ? "terminal" : "rectangle.stack")
                  .foregroundStyle(Ink.cyan)
                Text(tool.title).foregroundStyle(Ink.text)
                Spacer()
                Image(systemName: "chevron.right").font(.caption).foregroundStyle(Ink.cyan)
              }
            }.buttonStyle(SignatureButton(kind: .nav))
          }
        }
      }
    }
  }
}
