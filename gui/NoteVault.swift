import CryptoKit
import Foundation
import LocalAuthentication
import Security

struct Notebook: Codable, Identifiable, Equatable {
  var id: UUID
  var sourceDigest: String? = nil
  var text: String
  var modified: Date
  init(_ text: String = "") {
    id = UUID()
    self.text = text
    modified = Date()
  }
  var title: String {
    let line = text.prefix(100).split(whereSeparator: { $0.isNewline }).first.map(String.init) ?? ""
    return line.trimmingCharacters(in: .whitespaces).isEmpty ? "Sans titre" : line
  }
}

struct VaultFailure: LocalizedError {
  let errorDescription: String?
  init(_ message: String) { errorDescription = message }
}

// Only the GUI owns the protected key reference. The private key never leaves the Secure Enclave.
enum NoteKeys {
  private static let notesService = "local.eclipse.community.private-notebooks.v1"
  private struct Reference: Codable {
    let enclave: Data
    let peer: Data
  }
  static func unlock(existing: Bool, context: LAContext, report: Bool = false) throws
    -> SymmetricKey
  {
    let service = report ? "local.eclipse.reports.enclave.v1" : notesService
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrAccount as String: report ? "reports" : "notebooks",
      kSecAttrService as String: service,
      kSecAttrSynchronizable as String: false,
    ]

    guard context.biometryType == .touchID else { throw VaultFailure("Touch ID requis.") }
    var search = query
    search[kSecReturnData as String] = true
    search[kSecMatchLimit as String] = kSecMatchLimitOne
    var item: CFTypeRef?
    let status = SecItemCopyMatching(search as CFDictionary, &item)
    let secret: SecureEnclave.P256.KeyAgreement.PrivateKey
    let peer: P256.KeyAgreement.PublicKey
    if status == errSecItemNotFound && !existing {
      guard SecureEnclave.isAvailable,
        let policy = SecAccessControlCreateWithFlags(
          nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
          [.biometryCurrentSet, .privateKeyUsage], nil)
      else { throw VaultFailure("Secure Enclave indisponible sur ce Mac.") }
      secret = try SecureEnclave.P256.KeyAgreement.PrivateKey(
        accessControl: policy, authenticationContext: context)
      peer = P256.KeyAgreement.PrivateKey().publicKey
    } else {
      guard status == errSecSuccess, let data = item as? Data else {
        throw VaultFailure("Clé indisponible dans le Trousseau. Le fichier existant est conservé.")
      }
      let reference = try PropertyListDecoder().decode(Reference.self, from: data)
      secret = try SecureEnclave.P256.KeyAgreement.PrivateKey(
        dataRepresentation: reference.enclave, authenticationContext: context)
      peer = try P256.KeyAgreement.PublicKey(x963Representation: reference.peer)
    }
    let shared = try secret.sharedSecretFromKeyAgreement(with: peer)
    let key = shared.hkdfDerivedSymmetricKey(
      using: SHA256.self, salt: peer.x963Representation, sharedInfo: Data(service.utf8),
      outputByteCount: 32)
    if status == errSecItemNotFound {
      var entry = query
      entry[kSecAttrLabel as String] =
        report ? "Eclipse · Rapports confidentiels" : "Eclipse · Bloc-notes privé"
      entry[kSecValueData as String] = try PropertyListEncoder().encode(
        Reference(enclave: secret.dataRepresentation, peer: peer.x963Representation))
      entry[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
      var saved: CFTypeRef?
      guard SecItemAdd(entry as CFDictionary, nil) == errSecSuccess,
        SecItemCopyMatching(search as CFDictionary, &saved) == errSecSuccess,
        let data = saved as? Data, data == (entry[kSecValueData as String] as? Data)
      else {
        throw VaultFailure(
          "Création de la clé impossible. Réessaie après avoir vérifié le Trousseau.")
      }
    }
    return key
  }
}

// Access every vault file relative to the locked directory. Never follow links on input.
enum NoteIO {
  static func directory(_ url: URL, create: Bool = false) throws -> Int32 {
    guard url.isFileURL, url.path.hasPrefix("/") else {
      throw VaultFailure("Dossier local requis.")
    }
    var fd = Darwin.open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
    guard fd >= 0 else { throw VaultFailure("Dossier inaccessible.") }
    do {
      var components = url.pathComponents.dropFirst().map { $0 }
      if let first = components.first, ["tmp", "var"].contains(first) {
        components.insert("private", at: 0)
      }
      for part in components {
        guard ![".", "..", "/"].contains(part), !part.utf8.contains(0) else {
          throw VaultFailure("Chemin invalide.")
        }
        let flags = O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW
        var next = openat(fd, part, flags)
        if next < 0 && errno == ENOENT && create {
          guard mkdirat(fd, part, 0o700) == 0 || errno == EEXIST else {
            throw VaultFailure("Création du dossier impossible.")
          }
          next = openat(fd, part, flags)
        }
        guard next >= 0 else { throw VaultFailure("Dossier inaccessible ou lié.") }
        Darwin.close(fd)
        fd = next
      }
      return fd
    } catch {
      Darwin.close(fd)
      throw error
    }
  }
  static func check(_ fd: Int32, _ name: String, privateMode: Bool = true) throws -> Bool {
    var st = stat()
    if fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0 {
      if errno == ENOENT { return false }
      throw VaultFailure("Fichier inaccessible.")
    }
    try validate(st, privateMode)
    return true
  }
  private static func validate(_ st: stat, _ privateMode: Bool) throws {
    guard st.st_mode & S_IFMT == S_IFREG, st.st_uid == getuid(), st.st_nlink == 1,
      st.st_mode & (privateMode ? 0o077 : 0o022) == 0
    else { throw VaultFailure("Propriétaire, lien ou permissions du fichier non conformes.") }
  }
  static func read(_ dir: Int32, _ name: String, limit: Int, privateMode: Bool = true) throws
    -> Data
  {
    let fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
    guard fd >= 0 else { throw VaultFailure("Lecture impossible.") }
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { try? file.close() }
    var st = stat()
    guard fstat(fd, &st) == 0, st.st_size > 0, st.st_size <= limit else {
      throw VaultFailure("Fichier vide ou trop volumineux.")
    }
    try validate(st, privateMode)
    var data = Data()
    while let chunk = try file.read(upToCount: min(65536, limit + 1 - data.count)), !chunk.isEmpty {
      data.append(chunk)
      guard data.count <= limit else { throw VaultFailure("Fichier trop volumineux.") }
    }
    var end = stat()
    guard fstat(fd, &end) == 0, end.st_size == st.st_size, data.count == st.st_size,
      end.st_mtimespec.tv_sec == st.st_mtimespec.tv_sec,
      end.st_mtimespec.tv_nsec == st.st_mtimespec.tv_nsec
    else { throw VaultFailure("Fichier modifié pendant la lecture.") }
    try validate(end, privateMode)
    return data
  }
  static func source(_ url: URL, limit: Int, legacy: Bool = false) throws -> Data {
    let dir = try directory(url.deletingLastPathComponent())
    defer { Darwin.close(dir) }
    return try read(dir, url.lastPathComponent, limit: limit, privateMode: !legacy)
  }
  // Only encrypted payloads are passed here. Re-read the synced inode before publication.
  static func write(_ data: Data, to name: String, in dir: Int32, exclusive: Bool = false) throws {
    let temp = ".sealed-" + UUID().uuidString
    let fd = openat(dir, temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard fd >= 0 else {
      throw VaultFailure("Écriture impossible. Vérifie l’espace libre et les droits.")
    }
    defer { unlinkat(dir, temp, 0) }
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    try file.write(contentsOf: data)
    try file.synchronize()
    try file.close()
    guard try read(dir, temp, limit: data.count) == data else {
      throw VaultFailure("Écriture incomplète.")
    }
    let exists = try check(dir, name)
    guard !exclusive || !exists else { throw VaultFailure("Choisis un nouveau fichier.") }
    guard renameatx_np(dir, temp, dir, name, exists ? 0 : UInt32(RENAME_EXCL)) == 0 else {
      throw VaultFailure("Publication du fichier impossible.")
    }
    guard fsync(dir) == 0 else {
      throw VaultFailure("Écriture effectuée, synchronisation incertaine.")
    }
  }
}

final class NoteVault {
  static let home = URL.applicationSupportDirectory.appendingPathComponent(
    "Eclipse/PrivateNotebooksCommunity", isDirectory: true)
  static let limit = 16 * 1024 * 1024
  private static let v1 = Data("Eclipse.Notes.1".utf8)
  private static let v2 = Data("Eclipse.Notes.2".utf8)
  private static let file = "notebooks.sealed", pending = "notebooks.pending"
  private static let cacheLock = NSLock()
  // No plaintext, key or authentication context survives the session in this cache.
  private static var rescue = [String: Data]()
  private let scope: String
  private let fd: Int32
  private let key: SymmetricKey
  private var base = Data()
  var hasDraft: Bool { Self.cacheLock.withLock { Self.rescue[scope] != nil } }
  private(set) var restored = false
  private(set) var memoryOnly = false
  static func open(context: LAContext) throws -> NoteVault {
    try NoteVault(directory: home) { existing in
      try NoteKeys.unlock(existing: existing, context: context)
    }
  }
  init(directory: URL, keyProvider: (Bool) throws -> SymmetricKey) throws {
    scope = directory.standardizedFileURL.path
    let dir = try NoteIO.directory(directory, create: true)
    do {
      var st = stat()
      guard fstat(dir, &st) == 0, st.st_uid == getuid(), st.st_mode & 0o077 == 0,
        flock(dir, LOCK_EX | LOCK_NB) == 0
      else { throw VaultFailure("Dossier non privé ou déjà ouvert.") }
      let exists = try NoteIO.check(dir, Self.file)
      let staged = try NoteIO.check(dir, Self.pending)
      let path = scope
      let cached = Self.cacheLock.withLock { Self.rescue[path] != nil }
      key = try keyProvider(exists || staged || cached)
      fd = dir
    } catch {
      Darwin.close(dir)
      throw error
    }
  }
  deinit { Darwin.close(fd) }
  static func encode(_ notes: [Notebook]) throws -> Data {
    try validate(notes)
    let enc = PropertyListEncoder()
    enc.outputFormat = .binary
    let data = try enc.encode(notes)
    guard data.count <= limit else {
      throw VaultFailure("Limite de 16 Mio atteinte. Réduis le contenu.")
    }
    return data
  }
  static func validate(_ notes: [Notebook]) throws {
    guard notes.count <= 50000, Set(notes.map(\.id)).count == notes.count,
      notes.allSatisfy({ $0.modified.timeIntervalSinceReferenceDate.isFinite })
    else { throw VaultFailure("Notes invalides ou identifiants en double.") }
  }
  static func decode(_ data: Data) throws -> [Notebook] {
    guard data.count <= limit else { throw VaultFailure("Limite de 16 Mio dépassée.") }
    let items = try PropertyListDecoder().decode([Notebook].self, from: data)
    try validate(items)
    return items
  }
  private func disk(_ name: String) throws -> Data? {
    guard try NoteIO.check(fd, name) else { return nil }
    return try NoteIO.read(fd, name, limit: Self.limit + 96)
  }
  private func openBox(_ data: Data) throws -> [Notebook] {
    let size = data.starts(with: Self.v1) ? Self.v1.count : Self.v2.count + 32
    guard data.count >= size + 28, data.starts(with: Self.v1) || data.starts(with: Self.v2) else {
      throw VaultFailure("Format du coffre invalide.")
    }
    let box = try AES.GCM.SealedBox(combined: Data(data.dropFirst(size)))
    var clear = try AES.GCM.open(box, using: key, authenticating: data.prefix(size))
    defer { clear.resetBytes(in: 0..<clear.count) }
    return try Self.decode(clear)
  }
  func read() throws -> [Notebook] {
    let data = try disk(Self.file)
    base = Data(SHA256.hash(data: data ?? Data()))
    let items = try data.map(openBox) ?? []
    let cached = Self.cacheLock.withLock { Self.rescue[scope] }
    let staged = try disk(Self.pending)
    guard let draft = cached ?? staged else { return items }
    if draft == data {
      Self.cacheLock.withLock { Self.rescue[scope] = nil }
      return items
    }
    guard draft.starts(with: Self.v2 + base) else {
      throw VaultFailure("Le brouillon et le coffre divergent. Originaux préservés.")
    }
    let recovered = try openBox(draft)
    restored = true
    memoryOnly = cached != nil && cached != staged
    return recovered
  }
  private func seal(_ notes: [Notebook]) throws -> Data {
    var clear = try Self.encode(notes)
    defer { clear.resetBytes(in: 0..<clear.count) }
    let prefix = Self.v2 + base
    guard let bytes = try AES.GCM.seal(clear, using: key, authenticating: prefix).combined else {
      throw VaultFailure("Chiffrement impossible.")
    }
    return prefix + bytes
  }
  func save(_ items: [Notebook], checkpoint: Bool = false) throws {
    if base.isEmpty { _ = try read() }
    let data = try seal(items)
    if checkpoint {
      Self.cacheLock.withLock { Self.rescue[scope] = data }
      memoryOnly = true
    }
    guard Data(SHA256.hash(data: try disk(Self.file) ?? Data())) == base else {
      throw VaultFailure("Coffre modifié. Écrasement refusé.")
    }
    if checkpoint {
      try NoteIO.write(data, to: Self.pending, in: fd)
      memoryOnly = false
      guard renameat(fd, Self.pending, fd, Self.file) == 0 else {
        throw VaultFailure("Brouillon chiffré en attente.")
      }
    } else {
      guard try !NoteIO.check(fd, Self.pending) else {
        throw VaultFailure("Enregistre le brouillon avant de continuer.")
      }
      try NoteIO.write(data, to: Self.file, in: fd)
    }
    base = Data(SHA256.hash(data: data))
    guard fsync(fd) == 0, try disk(Self.file) == data else {
      throw VaultFailure("Vérification finale impossible.")
    }
    Self.cacheLock.withLock { Self.rescue[scope] = nil }
    restored = false
    memoryOnly = false
  }
}
