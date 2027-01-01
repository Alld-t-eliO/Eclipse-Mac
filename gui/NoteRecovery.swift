import CommonCrypto
import CryptoKit
import Foundation

enum NoteRecovery {
  // Fixed parameters per version. Never accept attacker-supplied iteration counts.
  static let header = Data("Eclipse.Recovery.1".utf8)
  static let saltSize = 32
  static func newSalt() throws -> Data {
    var salt = Data(count: saltSize)
    guard
      salt.withUnsafeMutableBytes({
        SecRandomCopyBytes(kSecRandomDefault, saltSize, $0.baseAddress!)
      }) == errSecSuccess
    else { throw VaultFailure("Génération aléatoire indisponible.") }
    return salt
  }
  static func derive(_ password: String, salt: Data) throws -> SymmetricKey {
    guard password.count >= 16, password.utf8.count <= 1024, salt.count == saltSize else {
      throw VaultFailure("Utilise une phrase de 16 caractères minimum, limitée à 1 024 octets.")
    }
    var pass = Array(password.precomposedStringWithCanonicalMapping.utf8)
    var bytes = [UInt8](repeating: 0, count: 32)
    defer {
      pass.resetBytes(in: pass.indices)
      bytes.resetBytes(in: bytes.indices)
    }
    let code = pass.withUnsafeBytes { p in
      salt.withUnsafeBytes { s in
        CCKeyDerivationPBKDF(
          CCPBKDFAlgorithm(kCCPBKDF2), p.baseAddress!.assumingMemoryBound(to: CChar.self), p.count,
          s.baseAddress!.assumingMemoryBound(to: UInt8.self), s.count,
          CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), 600000, &bytes, 32)
      }
    }
    guard code == kCCSuccess else { throw VaultFailure("Dérivation de clé impossible.") }
    return SymmetricKey(data: bytes)
  }
  static func salt(_ data: Data) throws -> Data {
    guard data.starts(with: header), data.count >= header.count + saltSize + 28,
      data.count <= NoteVault.limit + header.count + saltSize + 28
    else { throw VaultFailure("Archive invalide ou incomplète.") }
    return Data(data.dropFirst(header.count).prefix(saltSize))
  }
  static func open(_ data: Data, key: SymmetricKey) throws -> [Notebook] {
    let prefix = header + (try salt(data))
    do {
      let box = try AES.GCM.SealedBox(combined: Data(data.dropFirst(prefix.count)))
      var clear = try AES.GCM.open(box, using: key, authenticating: prefix)
      defer { clear.resetBytes(in: clear.indices) }
      return try NoteVault.decode(clear)
    } catch { throw VaultFailure("Phrase incorrecte ou archive altérée. Aucune restauration.") }
  }
  static func export(_ items: [Notebook], to url: URL, salt: Data, key: SymmetricKey) throws {
    try publish(prepare(items, salt: salt, key: key), to: url)
  }
  static func prepare(_ items: [Notebook], salt: Data, key: SymmetricKey) throws -> Data {
    guard salt.count == saltSize else { throw VaultFailure("Sel incorrect.") }
    var clear = try NoteVault.encode(items)
    defer { clear.resetBytes(in: clear.indices) }
    let prefix = header + salt
    guard let box = try AES.GCM.seal(clear, using: key, authenticating: prefix).combined else {
      throw VaultFailure("Chiffrement impossible.")
    }
    let payload = prefix + box
    guard try open(payload, key: key) == items else {
      throw VaultFailure("Vérification de l’archive impossible.")
    }
    return payload
  }
  static func publish(_ payload: Data, to url: URL) throws {
    let dir = try NoteIO.directory(url.deletingLastPathComponent())
    defer { Darwin.close(dir) }
    try NoteIO.write(payload, to: url.lastPathComponent, in: dir, exclusive: true)
    guard try NoteIO.read(dir, url.lastPathComponent, limit: payload.count) == payload else {
      throw VaultFailure("Relecture de l’archive impossible.")
    }
  }
  static func legacy(_ data: Data) throws -> [Notebook] {
    struct Old: Decodable {
      let text: String
      let project, createdAt: String?
      let tags: [String]?
    }
    let decoder = JSONDecoder()
    decoder.keyDecodingStrategy = .convertFromSnakeCase
    let fractional = ISO8601DateFormatter()
    fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    let normal = ISO8601DateFormatter()
    var ids = [Data: Int]()
    var items = [Notebook]()
    guard data.count <= 4_194_304 else { throw VaultFailure("Ancien fichier trop volumineux.") }
    for line in data.split(separator: 10) {
      guard items.count < 50000, let old = try? decoder.decode(Old.self, from: Data(line)),
        !old.text.isEmpty
      else {
        throw VaultFailure("Ligne JSONL invalide. Import annulé en totalité.")
      }
      var body = old.text
      if let project = old.project, !project.isEmpty { body += "\n\nProjet · " + project }
      if let tags = old.tags, !tags.isEmpty { body += "\nTags · " + tags.joined(separator: ", ") }
      var item = Notebook(body)
      if let date = old.createdAt {
        if let parsed = fractional.date(from: date) ?? normal.date(from: date) {
          item.modified = parsed
        } else {
          item.text += "\nDate d’origine · " + date
        }
      }
      let digest = Data(SHA256.hash(data: line))
      let index = ids[digest, default: 0]
      ids[digest] = index + 1
      item.sourceDigest = digest.base64EncodedString() + "-" + String(index)
      items.append(item)
    }
    guard !items.isEmpty else { throw VaultFailure("Aucune note à importer.") }
    return items
  }
  static func merge(_ incoming: [Notebook], into current: [Notebook], legacy: Bool = false) throws
    -> [Notebook]
  {
    try NoteVault.validate(incoming)
    var merged = current
    var ids = Dictionary(uniqueKeysWithValues: current.map { ($0.id, $0) })
    var known = Set(current.compactMap(\.sourceDigest))
    for var note in incoming {
      if legacy, let tag = note.sourceDigest,
        known.contains(tag) && !tag.isEmpty && ids[note.id] == nil
      {
        continue
      }
      if let existing = ids[note.id] {
        if existing == note { continue }
        // Retain both versions without replacing an edited local note.
        let digest = Data(SHA256.hash(data: try NoteVault.encode([note]))).base64EncodedString()
        let marker = "conflict-" + digest
        if known.contains(marker) { continue }
        note.id = UUID()
        note.sourceDigest = marker
      }
      if let tag = note.sourceDigest { known.insert(tag) }
      ids[note.id] = note
      merged.append(note)
    }
    _ = try NoteVault.encode(merged)
    return merged
  }
}
