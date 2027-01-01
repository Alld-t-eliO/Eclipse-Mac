import SwiftUI

struct DockerHost: Identifiable {
  let name: String
  let server: Record?
  var id: String { remote ? "remote:" + (server?.revision ?? "missing") : "local" }
  var remote: Bool { server != nil }
  var permitted: Bool { !remote || (server?.revision?.isEmpty == false && ["operator", "admin"].contains(server?.role ?? "")) }
  func args(_ operation: String, _ cid: String = "", _ phrase: String = "") -> [String] {
    if let server, server.title.isEmpty || server.revision?.isEmpty != false { return [] }
    return ["docker", server?.title ?? "", server?.revision ?? "", operation, cid, phrase]
  }
}

struct DockerPage: View {
  let snapshot: Snapshot
  @LocalState var chosen: DockerHost?
  @LocalState var pending: DockerHost?
  @EnvironmentObject var store: Store
  var body: some View {
    if let host = chosen {
      if !host.remote || (host.permitted && snapshot.servers.error == nil &&
        snapshot.servers.items.contains { $0.revision == host.server?.revision && $0.title == host.server?.title && $0.role == host.server?.role }) {
        DockerMachine(host: host) { chosen = nil }.id(host.id)
      } else {
        Panel("Profil indisponible ou modifié") {
          Button("Relire les appareils") { chosen = nil; store.refresh() }
        }
      }
    } else {
      Panel("Appareils") {
        Text(
          "Sélectionne le Mac ou un profil SSH. Le statut des serveurs correspond au dernier relevé enregistré."
        ).secondary()
        device(DockerHost(name: snapshot.host, server: nil))
        if let message = snapshot.servers.error { Text(message).foregroundStyle(Ink.amber) }
        ForEach(snapshot.servers.items, id: \.title) { server in
          Divider()
          device(DockerHost(name: server.title, server: server))
        }
        Button("Gérer les profils SSH") { store.page = .servers }.buttonStyle(
          SignatureButton(kind: .plain))
      }.alert(
        "Consulter Docker via SSH ?",
        isPresented: Binding(get: { pending != nil }, set: { if !$0 { pending = nil } }),
        presenting: pending
      ) { host in
        Button("Annuler", role: .cancel) {}
        Button("Consulter") { chosen = host }
      } message: { host in
        Text(
          "Eclipse demandera la liste des conteneurs sur " + host.name
            + " via le profil enregistré. Le moteur distant doit fonctionner en mode rootless.")
      }
    }
  }
  func device(_ host: DockerHost) -> some View {
    Button {
      if host.remote { pending = host } else { chosen = host }
    } label: {
      HStack(spacing: 14) {
        Image(systemName: host.remote ? "server.rack" : "desktopcomputer").font(.system(size: 18))
          .foregroundStyle(Ink.cyan).frame(width: 42, height: 42).background(
            Ink.active, in: RoundedRectangle(cornerRadius: 10))
        VStack(alignment: .leading, spacing: 6) {
          Text(verbatim: host.name).foregroundStyle(Ink.text).heading()
          if let server = host.server {
            Text(
              host.permitted
                ? "SSH · \(server.role ?? "") · Docker rootless"
                : "Accès Docker réservé aux opérateurs et administrateurs"
            ).secondary()
          } else {
            Text(
              snapshot.docker.error == nil
                ? "Ce Mac · \(snapshot.docker.items.count) conteneur(s)"
                : "Ce Mac · Vérifier Docker Desktop"
            ).secondary()
          }
        }
        Spacer()
        if let server = host.server {
          Badge(text: server.status, color: Ink.tone(server.tone))
        } else {
          Badge(text: "Local", color: Ink.cyan)
        }
        Image(systemName: "chevron.right").foregroundStyle(Ink.cyan)
      }.padding(.vertical, 10)
    }.disabled(!host.permitted).buttonStyle(SignatureButton(kind: .plain))
  }
}

private struct DockerMachine: View {
  let host: DockerHost
  let back: () -> Void
  @StateObject var listing = Inspection()
  @LocalState var query = ""
  @LocalState var selected: SelectedRecord?
  @LocalState var refreshed: Date?
  var body: some View {
    Panel(host.name) {
      HStack {
        Button(action: back) { Label("Appareils", systemImage: "chevron.left") }.buttonStyle(
          SignatureButton(kind: .plain))
        Spacer()
        if let refreshed { Text(refreshed.formatted(date: .omitted, time: .standard)).secondary() }
        Button(action: reload) { Label("Relire Docker", systemImage: "arrow.clockwise") }.disabled(
          listing.busy)
      }
      if listing.busy { ProgressView("Lecture des conteneurs…").padding() }
      if let error = listing.failure {
        Label(error, systemImage: "exclamationmark.triangle").foregroundStyle(Ink.amber)
        if !host.remote,
          let app = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.docker.docker")
        {
          Button("Ouvrir Docker Desktop") { NSWorkspace.shared.open(app) }
          Text("Attends le démarrage du moteur, puis clique sur Relire Docker.").secondary()
        }
      }
      if let items = listing.result?.items {
        let active = items.filter { $0.status.hasPrefix("Up") && !$0.status.contains("Paused") }
          .count
        HStack {
          Badge(text: "\(active) en cours", color: Ink.green)
          Text("\(items.count - active) autres · \(items.count) au total").secondary()
        }
        if !items.isEmpty { Field(placeholder: "Nom, image ou état", query: $query) }
        let rows = items.filter {
          query.isEmpty
            || [$0.title, $0.detail, $0.status, $0.revision ?? ""].joined(separator: " ")
              .localizedCaseInsensitiveContains(query)
        }
        if rows.isEmpty {
          Text(items.isEmpty ? "Ce moteur ne contient aucun conteneur." : "Aucun résultat")
            .secondary()
        }
        LazyVStack(spacing: 4) {
          ForEach(rows, id: \.revision) { item in
            Button {
              selected = SelectedRecord(row: item, date: nil)
            } label: {
              HStack(spacing: 12) {
                Image(systemName: "shippingbox").foregroundStyle(Ink.cyan)
                VStack(alignment: .leading, spacing: 5) {
                  Text(verbatim: item.title).foregroundStyle(Ink.text)
                  Text(verbatim: item.detail).secondary().lineLimit(1).truncationMode(.middle)
                }
                Spacer()
                Text(verbatim: item.status).font(.system(size: 12)).foregroundStyle(
                  Ink.tone(item.tone)
                ).lineLimit(2).frame(maxWidth: 175, alignment: .trailing)
                Image(systemName: "chevron.right").foregroundStyle(Ink.cyan)
              }.padding(.vertical, 8)
            }.buttonStyle(SignatureButton(kind: .plain))
          }
        }
      }
    }.onAppear { if refreshed == nil { reload() } }
      .onDisappear { listing.invalidate(); refreshed = nil }
      .sheet(item: $selected) { selection in
        ContainerPanel(host: host, item: selection.row, reload: reload)
      }
  }
  func reload() {
    refreshed = nil
    listing.run(host.args("list")) { _ in refreshed = Date() }
  }
}

private struct ContainerPanel: View {
  let host: DockerHost
  let item: Record
  let reload: () -> Void
  @Environment(\.dismiss) var dismiss
  @EnvironmentObject var store: Store
  @StateObject var request = Inspection()
  @LocalState var operation = ""
  @LocalState var phrase = ""
  @LocalState var tab = ""
  var cid: String { item.revision ?? "" }
  var expected: String { "\(operation) \(host.server?.title ?? "Mac") \(cid.prefix(12))" }
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack {
        Image(systemName: "shippingbox").foregroundStyle(Ink.cyan)
        Text(verbatim: host.name + "   /   " + item.title).heading().lineLimit(1)
        Spacer()
        Button("Fermer") { dismiss() }.keyboardShortcut(.cancelAction).disabled(request.busy)
      }
      Text(verbatim: item.detail + " · " + item.status).foregroundStyle(Ink.muted)
      Text(verbatim: cid).font(.system(size: 11, design: .monospaced)).textSelection(.enabled)
      HStack {
        read("stats", "Santé et ressources")
        read("top", "Processus")
        read("logs", "Journaux · 80 lignes")
      }.disabled(request.busy)
      ScrollView([.vertical, .horizontal]) {
        if request.busy {
          ProgressView("Lecture ou opération en cours…").padding()
        } else if let failure = request.failure {
          Text(verbatim: failure).frame(width: 460, alignment: .leading).fixedSize(
            horizontal: false, vertical: true
          ).foregroundStyle(Ink.amber).padding()
        } else if let value = request.result?.text {
          Text(verbatim: value.isEmpty ? "Aucune donnée renvoyée." : value).font(
            .system(size: 12, design: .monospaced)
          ).textSelection(.enabled).padding()
        }
      }.frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading).background(
        Ink.rail, in: RoundedRectangle(cornerRadius: 10))
      if operation.isEmpty {
        HStack {
          change("start", "Démarrer")
          change("stop", "Arrêter")
          change("restart", "Redémarrer")
        }.disabled(request.busy)
      } else {
        Text("Cette opération modifie le conteneur sur " + host.name + ". Pour confirmer, saisis")
          .foregroundStyle(Ink.amber)
        Text(verbatim: expected).font(.system(.body, design: .monospaced)).textSelection(.enabled)
        HStack {
          TextField("Confirmation", text: $phrase).textFieldStyle(.roundedBorder)
          Button("Annuler") {
            operation = ""
            phrase = ""
          }
          Button("Confirmer avec Touch ID") {
            let args = host.args(operation, cid, phrase)
            phrase = ""
            operation = ""
            tab = ""
            request.run(args) { _ in
              reload()
              store.refresh()
              store.toast("Action Docker effectuée")
              dismiss()
            }
          }.disabled(phrase != expected)
        }.disabled(request.busy)
      }
    }.padding(20).frame(width: 590, height: 490).background(Ink.bg).foregroundStyle(Ink.text)
      .buttonStyle(SignatureButton()).interactiveDismissDisabled(request.busy)
      .onAppear { load("stats") }
      .onDisappear { request.invalidate() }
  }
  func read(_ op: String, _ title: String) -> some View {
    Button(title) { load(op) }.buttonStyle(SignatureButton(kind: tab == op ? .selected : .plain))
  }
  func load(_ op: String) {
    operation = ""
    phrase = ""
    tab = op
    request.run(host.args(op, cid))
  }
  func change(_ op: String, _ title: String) -> some View {
    Button(title) {
      operation = op
      phrase = ""
    }.disabled(
      (op == "start" && item.status.hasPrefix("Up"))
        || (op == "stop" && !item.status.hasPrefix("Up") && !item.status.hasPrefix("Restarting")))
  }
}
