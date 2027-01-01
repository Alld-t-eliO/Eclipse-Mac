import SwiftUI

struct ServerList: View {
  @EnvironmentObject var store: Store
  let data: GroupData
  var selection: String { store.selectedServer }
  @LocalState var pending: WorkspaceAction?
  var body: some View {
    VStack(alignment: .leading, spacing: 14) { content }
      .alert(
        "Connexion distante",
        isPresented: Binding(get: { pending != nil }, set: { if !$0 { pending = nil } }),
        presenting: pending
      ) { a in
        Button("Annuler", role: .cancel) {}
        Button("Continuer") { store.workspace = a }
      } message: { a in
        Text(a.title + "\nCette action utilise la connexion SSH du profil sélectionné.")
      }
  }
  @ViewBuilder var content: some View {
    HStack {
      if data.items.count > 1 {
        Picker(
          "Machine",
          selection: Binding(
            get: {
              data.items.contains(where: { $0.title == selection })
                ? selection : data.items[0].title
            }, set: { store.selectedServer = $0 })
        ) {
          ForEach(data.items, id: \.title) { server in Text(server.title).tag(server.title) }
        }.frame(maxWidth: 310, alignment: .leading)
      } else if data.items.count == 1 {
        Text("1 profil enregistré").secondary()
      }
      Spacer()
      Button {
        store.workspace = WorkspaceAction("Ajouter un serveur", "add")
      } label: {
        Label("Ajouter", systemImage: "plus")
      }
    }
    if let error = data.error {
      Label(error, systemImage: "exclamationmark.triangle").foregroundStyle(Ink.amber).card()
    } else if let server = data.items.first(where: { $0.title == selection }) ?? data.items.first {
      let admin = server.role == "admin"
      let operatorRole = admin || server.role == "operator"
      VStack(alignment: .leading, spacing: 18) {
        HStack(spacing: 12) {
          Image(systemName: "server.rack").font(.system(size: 20)).foregroundStyle(Ink.cyan).frame(
            width: 44, height: 44
          ).background(Ink.active, in: RoundedRectangle(cornerRadius: 10))
          VStack(alignment: .leading, spacing: 5) {
            if let badge = store.snapshot?.monitor?[server.title] { Text(badge.label).secondary() }
            Text(server.title).font(.system(size: 19, weight: .semibold))
            Text("SSH · Port \(String(server.port ?? 22)) · \(roleLabel(server.role))").secondary()
          }
          Spacer()
          Badge(text: server.status, color: Ink.tone(server.tone))
          Menu {
            Button("Centre de sécurité") {
              store.center(0, machine: server.target ?? String(repeating: "0", count: 64))
            }
            Button("Modifier le profil") {
              store.workspace = WorkspaceAction("Modifier", "edit", server)
            }
            Button("Retirer de la liste", role: .destructive) {
              store.workspace = WorkspaceAction("Retirer", "remove", server)
            }
          } label: {
            Image(systemName: "ellipsis.circle")
          }.menuStyle(.borderlessButton).fixedSize().help("Gérer le profil")
        }
        HStack(spacing: 12) {
          ForEach(0..<3, id: \.self) { i in
            let value = server.metrics.flatMap { $0.count == 3 ? $0[i] : nil }
            VStack(alignment: .leading, spacing: 6) {
              Text(["CPU", "Mémoire", "Stockage"][i]).secondary()
              Text(
                value.map { $0.formatted(.number.precision(.fractionLength(0...1))) + " %" } ?? "—"
              ).monospacedDigit().font(.system(size: 20, weight: .semibold))
            }.frame(maxWidth: .infinity, alignment: .leading).padding(14).background(
              Ink.rail, in: RoundedRectangle(cornerRadius: 9))
          }
        }
        Text(
          server.detail == "non vérifié"
            ? "Aucun relevé. Lance un contrôle pour mesurer ce serveur." : lastCheck(server)
        ).secondary()
        HStack {
          Button {
            pending = WorkspaceAction("Contrôler le serveur", "status", server)
          } label: {
            Label("Contrôler", systemImage: "waveform.path.ecg")
          }
          if admin {
            Button {
              pending = WorkspaceAction("Session SSH", "ssh", server)
            } label: {
              Label("Ouvrir SSH", systemImage: "terminal")
            }
          }
        }
      }.card()
      Panel("Administration") {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 245), spacing: 12)], spacing: 10) {
          action(server, "Automatisations", "automations", "calendar")
          action(server, "Volumes", "volumes", "internaldrive")
          action(server, "Services et paquets", "inventory", "list.bullet.rectangle")
          if operatorRole { action(server, "Conteneurs Docker", "docker", "shippingbox") }
          if admin {
            action(server, "Fichiers et transferts", "files", "folder")
            action(server, "Console SFTP", "sftp", "arrow.left.arrow.right")
          }
          if operatorRole || server.role == "backup" {
            action(server, "Sauvegardes du serveur", "backups", "externaldrive")
          }
        }
      }
    } else {
      Text("Ajoute ton premier profil pour accéder aux outils du serveur.").secondary().card()
    }
  }
  func lastCheck(_ server: Record) -> String {
    let parts = server.detail.components(separatedBy: " · ")
    guard parts.count > 1 else { return server.detail }
    return (parts[0] == "ERROR" ? "Échec du contrôle du " : "Dernier contrôle le ")
      + Record.dateLabel(parts[1])
  }
  func roleLabel(_ role: String?) -> String {
    switch role {
    case "admin": return "Administrateur"
    case "operator": return "Opérateur"
    case "backup": return "Sauvegarde"
    default: return "Surveillance"
    }
  }
  func action(_ server: Record, _ title: String, _ op: String, _ icon: String) -> some View {
    Button {
      let a = WorkspaceAction(title, op, server)
      if ["files", "backups", "automations"].contains(op) {
        store.workspace = a
      } else {
        pending = a
      }
    } label: {
      HStack {
        Image(systemName: icon).foregroundStyle(Ink.cyan).frame(width: 21)
        Text(title).foregroundStyle(Ink.text)
        Spacer()
        Image(systemName: "chevron.right").font(.caption)
      }.frame(minHeight: 38)
    }.buttonStyle(SignatureButton(kind: .nav)).background(
      Ink.rail, in: RoundedRectangle(cornerRadius: 9))
  }
}
