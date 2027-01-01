import CryptoKit
import Foundation

func verifyNotes() throws {
  let fm = FileManager.default
  let dir = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  defer { try? fm.removeItem(at: dir) }
  let file = dir.appendingPathComponent("notebooks.sealed")
  let key = SymmetricKey(size: .bits256)
  func rejected<T>(_ operation: () throws -> T) {
    do {
      _ = try operation()
      fatalError("Accès inattendu")
    } catch {}
  }
  var notes = [Notebook("TEMOIN_PRIVE\nCorps"), Notebook("Deuxième note 📝")]
  do {
    let store = try NoteVault(directory: dir) { existing in
      precondition(!existing)
      return key
    }
    let empty = try store.read()
    precondition(empty.isEmpty)
    rejected { try NoteVault(directory: dir) { _ in key } }
    try store.save(notes)
    let bytes = try Data(contentsOf: file)
    precondition(bytes.range(of: Data("TEMOIN_PRIVE".utf8)) == nil)
    try store.save(notes)
    let second = try Data(contentsOf: file)
    precondition(bytes != second)
    let attr = try fm.attributesOfItem(atPath: file.path)
    precondition(attr[.posixPermissions] as? Int == 0o600)
    notes[0].text += "\nModification"
    try store.save(notes)
  }
  do {
    let store = try NoteVault(directory: dir) { existing in
      precondition(existing)
      return key
    }
    let read = try store.read()
    precondition(read == notes && read.first?.title == "TEMOIN_PRIVE")
    notes.removeLast()
    try store.save(notes)
    let after = try store.read()
    precondition(after == notes)
  }
  rejected { try NoteVault(directory: dir) { _ in SymmetricKey(size: .bits256) }.read() }
  var damaged = try Data(contentsOf: file)
  damaged[damaged.count - 1] ^= 1
  try damaged.write(to: file)
  rejected { try NoteVault(directory: dir) { _ in key }.read() }
  try fm.removeItem(at: file)
  try fm.createSymbolicLink(at: file, withDestinationURL: dir)
  rejected { try NoteVault(directory: dir) { _ in key } }
  print("Bloc-notes chiffré, concurrence, droits, modification, suppression et altération OK")
}

@MainActor func verifyVaultProtection() throws {
  let fm = FileManager.default
  let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  try fm.createDirectory(
    at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
  defer { try? fm.removeItem(at: root) }
  let folder = root.appendingPathComponent("vault")
  let main = folder.appendingPathComponent("notebooks.sealed")
  let pending = folder.appendingPathComponent("notebooks.pending")
  let key = SymmetricKey(size: .bits256)
  let original = [Notebook("Témoin d’origine")]
  func open() throws -> NoteVault { try NoteVault(directory: folder) { _ in key } }
  func denied<T>(_ action: () throws -> T) {
    do {
      _ = try action()
      fatalError("Opération inattendue")
    } catch {}
  }
  do {
    let dir = root.appendingPathComponent("async")
    let store = try NoteVault(directory: dir) { _ in key }
    let items = [Notebook("A"), Notebook("B")]
    try store.save(items)
    let editing = NoteSession()
    editing.activate(store, items: items)
    editing.edit("A1", id: items[0].id)
    editing.checkpoint()
    editing.select(items[1].id)
    for i in 1...40 { editing.edit("B\(i)", id: items[1].id) }
    editing.lock(background: true)
    precondition(!editing.unlocked && editing.notes.isEmpty)
    NoteSession.drain()
    let persisted = try store.read()
    precondition(persisted.map(\.text) == ["A1", "B40"])
  }
  let session = NoteSession()
  do {
    let store = try open()
    let prefix = Data("Eclipse.Notes.1".utf8)
    let old = try AES.GCM.seal(NoteVault.encode(original), using: key, authenticating: prefix)
    try (prefix + old.combined!).write(to: main)
    try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: main.path)
    let loaded = try store.read()
    precondition(loaded == original)
    session.activate(store, items: loaded)
    session.edit("Brouillon privé", id: original[0].id)
    // Refuse the checkpoint destination, even when running as a privileged test account.
    try fm.createDirectory(at: pending, withIntermediateDirectories: false)
    precondition(!session.flush())
    session.lock()
    precondition(
      !session.unlocked && session.notes.isEmpty && session.selected == nil && store.memoryOnly)
    try fm.removeItem(at: pending)
  }
  denied {
    try NoteVault(directory: folder) { _ in throw VaultFailure("Authentification refusée") }
  }
  denied { try NoteVault(directory: folder) { _ in SymmetricKey(size: .bits256) }.read() }
  do {
    let store = try open()
    let loaded = try store.read()
    precondition(store.restored && loaded[0].text == "Brouillon privé")
    session.activate(store, items: loaded)
    precondition(!session.dirty)
    session.edit(String(repeating: "x", count: NoteVault.limit + 1), id: loaded[0].id)
    precondition(session.notes == loaded && session.failure != nil)
    session.lock()
  }
  let before = try Data(contentsOf: main)
  do {
    let store = try open()
    let previous = try store.read()
    precondition(previous.first?.text == "Brouillon privé")
    try store.save(original, checkpoint: true)
  }
  // Simulate process death after the staged encrypted file has been synced.
  try fm.moveItem(at: main, to: pending)
  try before.write(to: main)
  try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: main.path)
  do {
    let store = try open()
    let recovered = try store.read()
    precondition(store.restored && recovered == original)
    try store.save(recovered, checkpoint: true)
  }
  precondition(!fm.fileExists(atPath: pending.path))
  let legacy = Data(
    #"{"text":"ANCIEN_TEMOIN","project":"Essai","tags":["test"],"created_at":"2020-01-01T10:00:00Z"}"#
      .utf8)
  let source = root.appendingPathComponent("memory.jsonl")
  try legacy.write(to: source)
  try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: source.path)
  let parsed = try NoteRecovery.legacy(NoteIO.source(source, limit: 4_194_304, legacy: true))
  precondition(parsed.first?.modified == ISO8601DateFormatter().date(from: "2020-01-01T10:00:00Z"))
  precondition(parsed.first?.text.contains("Projet · Essai") == true)
  denied { try NoteRecovery.legacy(legacy + Data("\n{".utf8)) }
  let migrated: [Notebook]
  do {
    let store = try open()
    session.activate(store, items: try store.read())
    func importRows(_ rows: [Notebook]) throws -> Int {
      var result: Result<Int, Error>?
      Task { @MainActor in
        do { result = .success(try await session.merge(rows, legacy: true)) } catch {
          result = .failure(error)
        }
      }
      let deadline = Date().addingTimeInterval(10)
      while result == nil && Date() < deadline {
        RunLoop.main.run(until: Date().addingTimeInterval(0.01))
      }
      guard let result else { fatalError("Expiration de l’import") }
      return try result.get()
    }
    let a = try importRows(parsed)
    let b = try importRows(NoteRecovery.legacy(legacy))
    precondition(a == 1 && b == 0)
    migrated = session.notes
    session.lock()
  }
  let untouched = try Data(contentsOf: source)
  let contents = try Data(contentsOf: main)
  precondition(untouched == legacy && contents.range(of: Data("ANCIEN_TEMOIN".utf8)) == nil)
  let password = "Exemple de récupération unique 123"
  let salt = try NoteRecovery.newSalt()
  let recovery = try NoteRecovery.derive(password, salt: salt)
  let dest = root.appendingPathComponent("notes.eclipsevault")
  try NoteRecovery.export(migrated, to: dest, salt: salt, key: recovery)
  denied { try NoteRecovery.export(original, to: dest, salt: salt, key: recovery) }
  var sealed = try NoteIO.source(dest, limit: NoteVault.limit + 96)
  precondition(sealed.range(of: Data("ANCIEN_TEMOIN".utf8)) == nil)
  let derived = try NoteRecovery.derive(password, salt: NoteRecovery.salt(sealed))
  let restored = try NoteRecovery.open(sealed, key: derived)
  precondition(restored == migrated)
  var local = migrated
  local[0].text = "Modification locale"
  let combined = try NoteRecovery.merge(restored, into: local)
  precondition(combined.count == local.count + 1 && combined.first == local.first)
  let repeated = try NoteRecovery.merge(restored, into: combined)
  precondition(repeated == combined)
  denied { try NoteRecovery.derive("trop court", salt: salt) }
  let second = try NoteVault(directory: root.appendingPathComponent("fresh")) { _ in
    SymmetricKey(size: .bits256)
  }
  try second.save(restored)
  let verified = try second.read()
  precondition(verified == migrated)
  let wrong = try NoteRecovery.derive(password + "!", salt: salt)
  denied { try NoteRecovery.open(sealed, key: wrong) }
  denied { try NoteRecovery.open(Data(sealed.prefix(45)), key: derived) }
  sealed[sealed.count - 1] ^= 1
  denied { try NoteRecovery.open(sealed, key: derived) }
  denied { try NoteVault.encode([original[0], original[0]]) }
  try fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: main.path)
  denied { try open() }
  try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: main.path)
  try fm.linkItem(at: main, to: root.appendingPathComponent("link"))
  denied { try open() }
  print(
    "Coffre · verrouillage en échec, refus, interruption, migration, capacité et restauration indépendante OK"
  )
}
