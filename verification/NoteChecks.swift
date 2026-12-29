import Foundation
import CryptoKit

func verifyNotes() throws {
  let fm = FileManager.default
  let dir = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  defer { try? fm.removeItem(at: dir) }
  let file = dir.appendingPathComponent("notebooks.sealed")
  let key = SymmetricKey(size: .bits256)
  func rejected<T>(_ operation: () throws -> T) {
    do { _ = try operation(); fatalError("Accès inattendu") } catch {}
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
