import LocalAuthentication
import SwiftUI

@MainActor
final class NoteSession: ObservableObject {
  @Published private(set) var notes: [Notebook] = []
  @Published private(set) var selected: UUID?
  @Published private(set) var busy = false
  @Published private(set) var failure: String?
  @Published private(set) var dirty = false
  @Published var notice: String?
  private var vault: NoteVault?
  // One running checkpoint and the editable state. Never queue every keystroke.
  private static let writer = DispatchQueue(label: "Eclipse.notes.writer", qos: .userInitiated)
  private var revision: UInt64 = 0
  private var saving: UInt64?
  private var closing = false
  private static func waitForWriter() async {
    await withCheckedContinuation { done in writer.async { done.resume() } }
  }
  func prepareTransfer() async -> Bool {
    guard !busy, unlocked else { return false }
    let ticket = generation
    let edit = revision
    if dirty {
      checkpoint()
      if let work = job {
        await Self.waitForWriter()
        finish(work)
      }
    }
    return unlocked && !dirty && revision == edit && generation == ticket && !Task.isCancelled
  }
  func publishExport(_ payload: Data, to url: URL) async throws {
    guard unlocked, !busy else { throw VaultFailure("Coffre verrouillé.") }
    let ticket = generation
    try await withCheckedThrowingContinuation { (done: CheckedContinuation<Void, Error>) in
      Self.writer.async { done.resume(with: Result { try NoteRecovery.publish(payload, to: url) }) }
    }
    guard generation == ticket, unlocked else { throw CancellationError() }
  }
  // Only writer mutates the vault and error. The main actor receives ownership
  // after the completion hop or an explicit writer barrier in flush / lock.
  private final class Checkpoint: @unchecked Sendable {
    let store: NoteVault
    init(_ store: NoteVault) { self.store = store }
    var error: String?
    func save(_ items: [Notebook]) {
      do { try store.save(items, checkpoint: true) } catch {
        self.error =
          (error as? VaultFailure)?.errorDescription
          ?? "Enregistrement impossible. Vérifie l’espace libre."
      }
    }
  }
  private var job: Checkpoint?
  static func drain() { writer.sync {} }
  private func finish(_ work: Checkpoint) {
    guard job === work else { return }
    let current = saving == revision
    job = nil
    saving = nil
    if current {
      failure = work.error
      dirty = work.error != nil
    } else if dirty && unlocked {
      checkpoint()
    }
  }
  func checkpoint() {
    guard let store = vault, dirty, job == nil else { return }
    firstEdit = nil
    let work = Checkpoint(store)
    job = work
    saving = revision
    Self.writer.async { [weak self, notes] in
      work.save(notes)
      DispatchQueue.main.async { [weak self] in self?.finish(work) }
    }
  }
  private(set) var generation = UUID()
  private var otherBytes = 0
  private var firstEdit: TimeInterval?
  private func estimate() {
    otherBytes = notes.reduce(0) {
      $0 + ($1.id == selected ? 0 : $1.text.utf16.count * 2) + 512
        + ($1.sourceDigest?.utf8.count ?? 0)
    }
  }
  func activate(_ store: NoteVault, items: [Notebook]) {
    generation = UUID()
    vault = store
    notes = items
    dirty = store.restored
    select(items.first?.id)
    if dirty {
      notice = "Brouillon chiffré récupéré."
      _ = flush()
    }
  }
  private var context: LAContext?
  private var pending: Task<Void, Never>?
  private var idle: Task<Void, Never>?
  var unlocked: Bool { vault != nil }

  func unlock(export: Bool = false) async {
    guard !busy, !unlocked else { return }
    busy = true
    failure = nil
    notice = nil
    let auth = LAContext()
    context = auth
    defer {
      auth.invalidate()
      if context === auth {
        context = nil
        busy = false
      }
    }
    auth.localizedFallbackTitle = ""
    auth.localizedReason =
      export
      ? "Autoriser un export chiffré du bloc-notes" : "Ouvrir le bloc-notes privé dans Eclipse"
    do {
      guard auth.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
        auth.biometryType == .touchID
      else {
        throw VaultFailure("Touch ID indisponible. Vérifie les réglages de ce Mac.")
      }
      guard
        try await auth.evaluatePolicy(
          .deviceOwnerAuthenticationWithBiometrics,
          localizedReason: auth.localizedReason), context === auth
      else { return }
      await Self.waitForWriter()
      guard context === auth, NSApp.isActive else { return }
      let (store, items) = try await Task.detached {
        let store = try NoteVault.open(context: auth)
        return (store, try store.read())
      }.value
      guard context === auth, NSApp.isActive else { return }
      activate(store, items: items)
    } catch {
      guard context === auth else { return }
      failure =
        (error as? VaultFailure)?.errorDescription
        ?? (error is LAError
          ? "Authentification interrompue."
          : "Ouverture impossible. Vérifie Touch ID et le Trousseau. Les données restent intactes.")
    }
  }

  func touch() {
    guard unlocked else { return }
    idle?.cancel()
    idle = Task { [weak self] in
      try? await Task.sleep(for: .seconds(300))
      if !Task.isCancelled { self?.lock(background: true) }
    }
  }

  func select(_ id: UUID?) {
    selected = id
    estimate()
    touch()
  }

  func lock(background: Bool = false) {
    if closing {
      if !background { Self.drain() }
      return
    }
    context?.invalidate()
    context = nil
    busy = false
    idle?.cancel()
    pending?.cancel()
    guard let store = vault else { return }
    generation = UUID()
    let items = notes
    let needsWrite = dirty
    let current = saving == revision ? job : nil
    job = nil
    saving = nil
    firstEdit = nil
    notice = nil
    vault = nil
    selected = nil
    notes = []
    dirty = false
    guard needsWrite else {
      failure = nil
      return
    }
    let work = current ?? Checkpoint(store)
    closing = true
    busy = true
    if current == nil { Self.writer.async { work.save(items) } }
    if background {
      Self.writer.async { [self] in
        DispatchQueue.main.async { [self] in closed(work.store, work.error == nil) }
      }
    } else {
      Self.drain()
      closed(work.store, work.error == nil)
    }
  }
  private func closed(_ store: NoteVault, _ saved: Bool) {
    closing = false
    busy = false
    if saved {
      failure = nil
    } else if store.memoryOnly {
      failure =
        "Brouillon chiffré uniquement en mémoire. Ne quitte pas Eclipse. Libère de l’espace puis déverrouille le coffre."
    } else if store.hasDraft {
      failure = "Brouillon chiffré en attente. Déverrouille le coffre pour réessayer."
    } else {
      failure = "Impossible de confirmer la conservation des dernières modifications."
    }
  }

  @discardableResult
  func flush() -> Bool {
    pending?.cancel()
    firstEdit = nil
    if let work = job {
      Self.drain()
      if saving == revision {
        finish(work)
        return !dirty
      }
      job = nil
      saving = nil
    }
    return !dirty || commit(notes, checkpoint: true)
  }

  private func commit(_ items: [Notebook], checkpoint: Bool = false) -> Bool {
    guard let vault else { return false }
    do {
      try vault.save(items, checkpoint: checkpoint)
      failure = nil
      dirty = false
      return true
    } catch {
      failure =
        (error as? VaultFailure)?.errorDescription
        ?? "Enregistrement impossible. Vérifie l’espace libre."
      return false
    }
  }

  func merge(_ items: [Notebook], legacy: Bool = false) async throws -> Int {
    guard let vault, !busy, !dirty, job == nil else {
      throw VaultFailure("Enregistre le coffre avant de continuer.")
    }
    let ticket = generation
    let edit = revision
    let work = Checkpoint(vault)
    busy = true
    defer { if generation == ticket { busy = false } }
    let verified: [Notebook] = try await withCheckedThrowingContinuation { done in
      Self.writer.async { [notes] in
        done.resume(
          with: Result {
            let merged = try NoteRecovery.merge(items, into: notes, legacy: legacy)
            if merged.count > notes.count {
              try work.store.save(merged)
              guard try work.store.read() == merged else {
                throw VaultFailure("Vérification de l’import impossible.")
              }
            }
            return merged
          })
      }
    }
    guard generation == ticket, revision == edit, unlocked else { throw CancellationError() }
    let added = verified.count - notes.count
    if added > 0 {
      revision += 1
      notes = verified
      select(verified[verified.count - added].id)
    }
    return added
  }
  func create() {
    guard !busy, unlocked, flush() else { return }
    let item = Notebook()
    let next = [item] + notes
    if commit(next) {
      notes = next
      select(item.id)
    }
  }

  func remove(_ id: UUID) {
    guard !busy, id == selected, flush() else { return }
    let next = notes.filter { $0.id != id }
    if commit(next) {
      notes = next
      select(next.first?.id)
    }
  }

  func edit(_ text: String, id: UUID) {
    guard !busy, selected == id, let i = notes.firstIndex(where: { $0.id == id }) else { return }
    var updated = notes[i]
    updated.text = text
    updated.modified = Date()
    if otherBytes + text.utf16.count * 2 >= NoteVault.limit {
      var trial = notes
      trial[i] = updated
      guard text.utf8.count <= NoteVault.limit, (try? NoteVault.encode(trial)) != nil else {
        failure = "Modification refusée · limite de 16 Mio. La version précédente est conservée."
        return
      }
    }
    revision += 1
    notes[i] = updated
    dirty = true
    touch()
    let now = ProcessInfo.processInfo.systemUptime
    if firstEdit == nil { firstEdit = now }
    if now - (firstEdit ?? now) > 1 {
      checkpoint()
      return
    }
    pending?.cancel()
    pending = Task { [weak self] in
      try? await Task.sleep(for: .milliseconds(350))
      if !Task.isCancelled { self?.checkpoint() }
    }
  }
}

struct NotebooksPage: View {
  @StateObject private var session = NoteSession()
  @LocalState private var confirm = false
  @LocalState private var transfer: NoteAction?
  private func start(_ action: NoteAction) {
    Task { @MainActor in
      guard await session.prepareTransfer() else { return }
      if action == .export {
        session.lock(background: true)
        Task {
          await session.unlock(export: true)
          if session.unlocked && !session.dirty { transfer = action }
        }
      } else {
        transfer = action
      }
    }
  }
  var body: some View {
    VStack(spacing: 16) {
      if session.unlocked {
        HStack {
          Text("Bloc-notes").font(.system(size: 26, weight: .semibold)).tracking(-0.7)
          Spacer()
          Button {
            session.create()
          } label: {
            Label("Nouvelle note", systemImage: "plus")
          }
          .keyboardShortcut("n")
          Menu {
            ForEach(NoteAction.allCases) { action in Button(action.title) { start(action) } }
          } label: {
            Image(systemName: "ellipsis.circle")
          }.menuStyle(.borderlessButton).fixedSize().help("Importer ou exporter")
          Button {
            session.lock(background: true)
          } label: {
            Label("Verrouiller", systemImage: "lock")
          }
          .buttonStyle(SignatureButton(kind: .plain)).keyboardShortcut("l")
        }
        HStack(spacing: 0) {
          ScrollView {
            LazyVStack(spacing: 4) {
              ForEach(session.notes) { note in
                Button {
                  session.select(note.id)
                } label: {
                  VStack(alignment: .leading, spacing: 5) {
                    Text(verbatim: note.title).lineLimit(1)
                    Text(note.modified.formatted(date: .abbreviated, time: .shortened))
                      .font(.system(size: 11)).foregroundStyle(Ink.muted)
                  }.frame(maxWidth: .infinity, alignment: .leading).padding(.vertical, 9)
                }.buttonStyle(SignatureButton(kind: session.selected == note.id ? .selected : .nav))
              }
            }.padding(8)
          }.frame(width: 192).background(Ink.rail)
          Rectangle().fill(Ink.edge).frame(width: 1)
          if let note = session.notes.first(where: { $0.id == session.selected }) {
            VStack(spacing: 0) {
              HStack {
                Button {
                  session.checkpoint()
                } label: {
                  Label(
                    session.dirty ? "Enregistrer" : "Enregistré",
                    systemImage: session.dirty ? "square.and.arrow.down" : "checkmark.circle")
                }.keyboardShortcut("s").disabled(!session.dirty)
                Spacer()
                Button {
                  confirm = true
                } label: {
                  Image(systemName: "trash").foregroundStyle(Ink.red)
                }
                .help("Supprimer la note")
                .alert("Supprimer cette note ?", isPresented: $confirm) {
                  Button("Annuler", role: .cancel) {}
                  Button("Supprimer", role: .destructive) { session.remove(note.id) }
                } message: {
                  Text("Cette action est irréversible.")
                }
              }.padding(10).buttonStyle(SignatureButton(kind: .plain))
              Divider()
              NoteEditor(note: note, session: session).id(note.id)
              Text("La première ligne sert de titre.").font(.caption).foregroundStyle(Ink.muted)
                .padding(10)
            }
          } else {
            VStack(spacing: 16) {
              Image(systemName: "square.and.pencil").font(.largeTitle).foregroundStyle(Ink.cyan)
              Text("Aucune note")
              Button("Créer ma première note") { session.create() }
            }.frame(maxWidth: .infinity, maxHeight: .infinity)
          }
        }.background(Ink.card).clipShape(RoundedRectangle(cornerRadius: 14))
          .overlay(RoundedRectangle(cornerRadius: 14).stroke(Ink.edge))
      } else {
        Spacer()
        VStack(spacing: 16) {
          Image(systemName: "lock.doc").font(.system(size: 34)).foregroundStyle(Ink.cyan)
          Text("Bloc-notes privé").font(.system(size: 24, weight: .semibold)).tracking(-0.6)
          Text(
            "Notes chiffrées sur ce Mac. Verrouillage au changement d’application ou de page et après 5 minutes d’inactivité."
          )
          .foregroundStyle(Ink.muted)
          Button {
            Task { await session.unlock() }
          } label: {
            Label(
              session.busy ? "Ouverture…" : "Déverrouiller avec Touch ID", systemImage: "touchid")
          }.disabled(session.busy).keyboardShortcut(.defaultAction)
          Text(
            "Modifier les empreintes enregistrées, perdre ce Mac ou la clé du Trousseau peut rendre tes notes irrécupérables."
          )
          .font(.system(size: 12)).foregroundStyle(Ink.amber)
        }.multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
          .frame(maxWidth: 360).padding(12).card().frame(maxWidth: 420)
        Spacer()
      }
      if let notice = session.notice { Text(notice).foregroundStyle(Ink.cyan) }
      if let error = session.failure { Text(error).foregroundStyle(Ink.red) }
    }.frame(maxWidth: .infinity, maxHeight: .infinity)
      .sheet(item: $transfer) { action in
        TransferPanel(session: session, action: action, generation: session.generation)
      }
      .onChange(of: session.unlocked) {
        if !session.unlocked {
          transfer = nil
          confirm = false
        }
      }
      .onDisappear { session.lock(background: true) }
      .onReceive(NotificationCenter.default.publisher(for: NSWindow.willMiniaturizeNotification)) {
        _ in session.lock(background: true)
      }
      .onReceive(
        NSWorkspace.shared.notificationCenter.publisher(
          for: NSWorkspace.sessionDidResignActiveNotification)
      ) { _ in session.lock(background: true) }
      .onReceive(
        NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)
      ) { _ in
        if session.unlocked { session.lock(background: true) }
      }
      .onReceive(NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification))
    { _ in
      session.lock()
      NoteSession.drain()
    }
      .onReceive(
        NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.willSleepNotification)
      ) { _ in session.lock(background: true) }
      .onReceive(
        NSWorkspace.shared.notificationCenter.publisher(
          for: NSWorkspace.screensDidSleepNotification)
      ) { _ in session.lock(background: true) }
  }
}

private final class PrivateText: NSTextView {
  override func copy(_ sender: Any?) {}
  override func cut(_ sender: Any?) {}
  override func printView(_ sender: Any?) {}
  override func performFindPanelAction(_ sender: Any?) {}
  override func menu(for event: NSEvent) -> NSMenu? { nil }
  override func validRequestor(
    forSendType sendType: NSPasteboard.PasteboardType?,
    returnType: NSPasteboard.PasteboardType?
  ) -> Any? { nil }
  override func writeSelection(to pboard: NSPasteboard, types: [NSPasteboard.PasteboardType])
    -> Bool
  { false }
  override func dragSelection(with event: NSEvent, offset mouseOffset: NSSize, slideBack: Bool)
    -> Bool
  { false }
}

private struct NoteEditor: NSViewRepresentable {
  let note: Notebook
  let session: NoteSession
  class Coordinator: NSObject, NSTextViewDelegate {
    let owner: NoteSession
    let id: UUID
    init(_ owner: NoteSession, _ id: UUID) {
      self.owner = owner
      self.id = id
    }
    func textDidChange(_ notification: Notification) {
      if let view = notification.object as? NSTextView {
        owner.edit(view.string, id: id)
        if let item = owner.notes.first(where: { $0.id == id }), view.string != item.text {
          view.string = item.text
        }
      }
    }
    func textViewDidChangeSelection(_ notification: Notification) { owner.touch() }
  }
  func makeCoordinator() -> Coordinator { Coordinator(session, note.id) }
  func makeNSView(context: Context) -> NSScrollView {
    let scroll = NSScrollView()
    scroll.drawsBackground = false
    scroll.hasVerticalScroller = true
    let view = PrivateText(frame: scroll.bounds)
    view.drawsBackground = false
    view.isRichText = false
    view.allowsUndo = false
    view.isAutomaticSpellingCorrectionEnabled = false
    view.isContinuousSpellCheckingEnabled = false
    view.isAutomaticTextReplacementEnabled = false
    view.isAutomaticTextCompletionEnabled = false
    if #available(macOS 15, *) { view.writingToolsBehavior = .none }
    view.font = .systemFont(ofSize: 15)
    view.textColor = NSColor(Ink.text)
    view.insertionPointColor = NSColor(Ink.cyan)
    view.textContainerInset = NSSize(width: 14, height: 16)
    view.isVerticallyResizable = true
    view.autoresizingMask = [.width]
    view.textContainer?.containerSize = NSSize(
      width: scroll.bounds.width, height: .greatestFiniteMagnitude)
    view.textContainer?.widthTracksTextView = true
    view.string = note.text
    view.delegate = context.coordinator
    scroll.documentView = view
    DispatchQueue.main.async { view.window?.makeFirstResponder(view) }
    return scroll
  }
  func updateNSView(_ scroll: NSScrollView, context: Context) {}
  static func dismantleNSView(_ scroll: NSScrollView, coordinator: Coordinator) {
    let view = scroll.documentView as? NSTextView
    view?.delegate = nil
    view?.string = ""
  }
}

private enum NoteAction: String, Identifiable, CaseIterable {
  case legacy, export, restore
  var id: String { rawValue }
  var title: String {
    switch self {
    case .legacy: return "Importer les anciennes notes JSONL"
    case .export: return "Exporter une copie chiffrée"
    case .restore: return "Restaurer une copie chiffrée"
    }
  }
}
private struct TransferPanel: View {
  @ObservedObject var session: NoteSession
  let action: NoteAction
  let generation: UUID
  @Environment(\.dismiss) var dismiss
  @LocalState private var phrase = ""
  @LocalState private var repeatPhrase = ""
  @LocalState private var error: String?
  @LocalState private var active = true
  @LocalState private var working = false
  var body: some View {
    VStack(alignment: .leading, spacing: 15) {
      Text(action.title).heading()
      if action == .legacy {
        Text(
          "Sélectionne le fichier memory.jsonl. Les anciennes notes seront ajoutées au coffre après vérification. Le fichier d’origine restera en clair et ne sera pas supprimé."
        )
      } else {
        Text(
          action == .export
            ? "Choisis une phrase de récupération unique de 16 caractères minimum. Garde-la séparément de la copie. Si tu la perds, Eclipse ne pourra pas déchiffrer cette copie."
            : "Saisis la phrase de récupération. Les notes différentes seront ajoutées, sans remplacer les notes du coffre."
        )
        SecureField("Phrase de récupération", text: $phrase)
        if action == .export { SecureField("Confirmer la phrase", text: $repeatPhrase) }
      }
      if let error { Text(error).foregroundStyle(Ink.red) }
      HStack {
        if working { ProgressView().controlSize(.small) }
        Spacer()
        Button("Annuler") { dismiss() }.keyboardShortcut(.cancelAction).disabled(working)
        Button(action == .export ? "Choisir la destination…" : "Choisir le fichier…") { choose() }
          .disabled(working)
      }
    }.padding(24).frame(width: 470).background(Ink.bg).foregroundStyle(Ink.text).buttonStyle(
      SignatureButton()
    )
    .interactiveDismissDisabled(working)
    .onDisappear {
      active = false
      phrase = ""
      repeatPhrase = ""
    }
  }
  @MainActor private func choose() {
    guard generation == session.generation, session.unlocked else { return }
    if action != .legacy
      && (phrase.count < 16 || phrase.utf8.count > 1024
        || (action == .export && phrase != repeatPhrase))
    {
      error = "Vérifie la phrase, sa longueur et sa confirmation."
      return
    }
    let panel: NSSavePanel
    if action == .export {
      panel = NSSavePanel()
      panel.nameFieldStringValue = "Eclipse-notes.eclipsevault"
    } else {
      let open = NSOpenPanel()
      open.canChooseDirectories = false
      open.allowsMultipleSelection = false
      open.resolvesAliases = false
      if action == .legacy { open.directoryURL = NoteVault.home.deletingLastPathComponent() }
      panel = open
    }
    guard panel.runModal() == .OK, let url = panel.url, session.unlocked,
      session.generation == generation
    else { return }
    session.touch()
    working = true
    error = nil
    Task { @MainActor in
      guard active, session.unlocked, session.generation == generation else { return }
      defer {
        working = false
        phrase = ""
        repeatPhrase = ""
      }
      do {
        if action == .legacy {
          let rows = try await Task.detached {
            var source = try NoteIO.source(url, limit: 4_194_304, legacy: true)
            defer { source.resetBytes(in: source.indices) }
            return try NoteRecovery.legacy(source)
          }.value
          guard active, session.unlocked, session.generation == generation, !Task.isCancelled else {
            return
          }
          let count = try await session.merge(rows, legacy: true)
          guard active, session.unlocked, session.generation == generation else { return }
          session.notice = "Import vérifié · \(count) ajout(s). Original en clair conservé."
        } else {
          let file =
            action == .restore
            ? try await Task.detached { try NoteIO.source(url, limit: NoteVault.limit + 96) }.value
            : Data()
          guard active, session.unlocked, session.generation == generation, !Task.isCancelled else {
            return
          }
          let salt = try action == .export ? NoteRecovery.newSalt() : NoteRecovery.salt(file)
          let password = phrase
          let key = try await Task.detached(priority: .userInitiated) {
            try NoteRecovery.derive(password, salt: salt)
          }.value
          guard active, session.unlocked, session.generation == generation, !Task.isCancelled else {
            return
          }
          if action == .export {
            let payload = try await Task.detached { [items = session.notes] in
              try NoteRecovery.prepare(items, salt: salt, key: key)
            }.value
            guard active, session.unlocked, session.generation == generation, !Task.isCancelled
            else { return }
            try await session.publishExport(payload, to: url)
            session.notice = "Copie chiffrée vérifiée."
          } else {
            let rows = try await Task.detached { try NoteRecovery.open(file, key: key) }.value
            guard active, session.unlocked, session.generation == generation, !Task.isCancelled
            else { return }
            let count = try await session.merge(rows)
            guard active, session.unlocked, session.generation == generation else { return }
            session.notice = "Restauration vérifiée · \(count) ajout(s)."
          }
        }
        dismiss()
      } catch is CancellationError { return } catch let e as VaultFailure {
        error = e.errorDescription
      } catch {
        self.error = "Opération interrompue. Vérifie le format et les droits du fichier."
      }
    }
  }
}
