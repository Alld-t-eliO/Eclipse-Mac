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
      "checkmark.shield", "clock.arrow.circlepath", "square.grid.3x3", "slider.horizontal.3", "lock.doc",
    ][rawValue]
  }
  var hint: String {
    [
      "État de tes appareils et services", "Estimations du moteur Eclipse",
      "Profils SSH et derniers relevés enregistrés", "Conteneurs du moteur local",
      "Copies de récupération présentes sur ce Mac", "Résultats du dernier rapport enregistré",
      "Journal vérifié · 80 événements au maximum",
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
      Rows(data: data.activity, icon: "clock.arrow.circlepath", empty: "Aucun événement", limit: 3)
    }
  }
  var docker: some View {
    Panel("Conteneurs", .docker) {
      if data.docker.error != nil || data.docker.items.isEmpty {
        Rows(data: data.docker, icon: "shippingbox", empty: "Aucun conteneur local")
      } else {
        let count = data.docker.items.count
        let active = data.docker.items.filter { $0.status == "running" }.count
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
struct Options: View {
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
      Picker("Actualisation automatique", selection: $interval) {
        Text("Désactivée").tag(0)
        Text("30 secondes").tag(30)
        Text("1 minute").tag(60)
        Text("5 minutes").tag(300)
      }.pickerStyle(.menu).frame(maxWidth: 350)
      Text("Les mesures sont actualisées uniquement lorsque la fenêtre est active.").secondary()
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
  @LocalState var query = ""
  var body: some View {
    if store.page != .servers { actions }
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
      Panel("Conteneurs locaux") {
        Rows(data: data.docker, icon: "shippingbox", empty: "Aucun conteneur local")
      }
      if !data.servers.items.isEmpty {
        Button {
          store.page = .servers
        } label: {
          Label("Gérer Docker sur un serveur", systemImage: "server.rack")
        }
      }
    case .backups:
      Panel("Copies locales") {
        Rows(data: data.copies, icon: "externaldrive", empty: "Aucune copie de récupération")
        Text("La présence d’une copie ne garantit pas sa restauration.").secondary()
      }
    case .security:
      Panel(data.security.at.map(Record.dateLabel) ?? "Rapport de sécurité") {
        Rows(data: data.security, icon: "shield", empty: "Aucun contrôle dans le rapport")
      }
    case .activity:
      Panel("Événements") {
        Field(placeholder: "Filtrer le journal", query: $query)
        let filtered = data.activity.items.filter {
          query.isEmpty
            || [$0.label, $0.title, $0.status, $0.detail].joined(separator: " ")
              .localizedCaseInsensitiveContains(query)
        }
        Rows(
          data: GroupData(items: filtered, error: data.activity.error, at: nil, alerts: nil),
          icon: "clock", empty: "Aucun événement correspondant")
      }
    case .settings: Options(settings: data.settings)
    case .terminal, .notebooks: EmptyView()
    }
    if store.page == .servers { actions }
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
