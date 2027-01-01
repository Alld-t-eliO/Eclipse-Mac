import AppKit
import CryptoKit
import Foundation
import LocalAuthentication

struct Review: Codable {
  let id: String
  let at: Int
  let status: [String: String]
  let hashes: [String: String]?
  var missing: [String]? = nil
}
struct ConfidentialReport: Codable {
  let schema: Int, asset: String, at: Int
  let facts: [String: [String]], missing: [String], metrics: [String: Double], review: Review
  func validate() throws {
    guard schema == 1, at > 0, at == review.at,
      asset == "mac" || asset.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
      facts.count <= 80,
      facts.values.allSatisfy({ $0.count <= 4096 && $0.allSatisfy { $0.utf8.count <= 512 } }),
      review.hashes != nil
    else { throw VaultFailure("Rapport invalide.") }
  }
}
enum ReportVault {
  static let domain = Data("Eclipse.Report.1".utf8)
  static let cap = 2 * 1024 * 1024
  static let denied = VaultFailure("Bureau local et privé non vérifiable. Opération refusée.")
  static func seal(_ report: ConfidentialReport, key: SymmetricKey) throws -> Data {
    try report.validate()
    var data = try JSONEncoder().encode(report)
    defer { data.resetBytes(in: data.indices) }
    guard data.count <= cap,
      let sealed = try AES.GCM.seal(data, using: key, authenticating: domain).combined
    else { throw VaultFailure("Rapport trop volumineux.") }
    return domain + sealed
  }
  static func open(_ data: Data, key: SymmetricKey) throws -> ConfidentialReport {
    guard data.starts(with: domain), data.count <= cap + 64 else {
      throw VaultFailure("Format de rapport invalide.")
    }
    let box = try AES.GCM.SealedBox(combined: Data(data.dropFirst(domain.count)))
    var clear = try AES.GCM.open(box, using: key, authenticating: domain)
    defer { clear.resetBytes(in: clear.indices) }
    let report = try JSONDecoder().decode(ConfidentialReport.self, from: clear)
    try report.validate()
    return report
  }
  static func accepts(local: Bool?, internalDisk: Bool?, cloud: Bool?, sync: Bool?, shared: Bool?)
    -> Bool
  {
    local == true && internalDisk == true && cloud == false && sync == false && shared == false
  }
  static func folder(create: Bool) throws -> (URL, Int32) {
    let fm = FileManager.default
    let home = fm.homeDirectoryForCurrentUser
    let desktop = home.appendingPathComponent("Desktop", isDirectory: true)
    guard fm.urls(for: .desktopDirectory, in: .userDomainMask).first?.path == desktop.path,
      desktop.resolvingSymlinksInPath().path == desktop.path,
      ProcessInfo.processInfo.environment["HOME"] == home.path
    else { throw denied }
    let v = try desktop.resourceValues(forKeys: [
      .volumeIsLocalKey, .volumeIsInternalKey, .isUbiquitousItemKey,
    ])
    let finder = UserDefaults.standard.persistentDomain(forName: "com.apple.finder")
    let cloud = finder?["FXICloudDriveDesktop"] as? Bool
    let providers = home.appendingPathComponent("Library/CloudStorage")
    let names = try fm.contentsOfDirectory(atPath: providers.path)
    let syncing =
      names.contains { !$0.hasPrefix(".") }
      || [
        "Dropbox", "OneDrive", "Google Drive",
        "Library/Mobile Documents/com~apple~CloudDocs/Desktop",
      ].contains { fm.fileExists(atPath: home.appendingPathComponent($0).path) }
    guard
      accepts(
        local: v.volumeIsLocal, internalDisk: v.volumeIsInternal, cloud: cloud, sync: syncing,
        shared: v.isUbiquitousItem),
      fm.ubiquityIdentityToken == nil
    else { throw denied }
    var dir = desktop.appendingPathComponent("Eclipse.noindex", isDirectory: true)
    let fd = try NoteIO.directory(dir, create: create)
    do {
      try check(fd, directory: true)
      var parent = stat()
      var opened = stat()
      var current = stat()
      guard lstat(desktop.path, &parent) == 0, parent.st_mode & S_IFMT == S_IFDIR,
        parent.st_uid == getuid(), fstat(fd, &opened) == 0, opened.st_dev == parent.st_dev,
        lstat(dir.path, &current) == 0, current.st_dev == opened.st_dev,
        current.st_ino == opened.st_ino
      else { throw denied }
      if create {
        var attributes = URLResourceValues()
        attributes.isExcludedFromBackup = true
        try dir.setResourceValues(attributes)
        guard
          try dir.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true
        else { throw denied }
      }
      return (dir, fd)
    } catch {
      Darwin.close(fd)
      throw error
    }
  }
  static func check(_ fd: Int32, directory: Bool) throws {
    var st = stat()
    guard fstat(fd, &st) == 0, st.st_uid == getuid(),
      st.st_mode & 0o7777 == (directory ? 0o700 : 0o600),
      st.st_mode & S_IFMT == (directory ? S_IFDIR : S_IFREG), directory || st.st_nlink == 1
    else { throw denied }
    if let list = acl_get_fd_np(fd, ACL_TYPE_EXTENDED) {
      defer { acl_free(UnsafeMutableRawPointer(list)) }
      var entry: acl_entry_t?
      guard acl_get_entry(list, 0, &entry) < 0, errno == EINVAL else { throw denied }
    } else if errno != ENOENT {
      throw denied
    }
  }
  static func valid(_ name: String) -> Bool {
    name.range(of: "^[a-f0-9]{32}\\.eclipsereport$", options: .regularExpression) != nil
  }
  static func load(_ name: String, in fd: Int32) throws -> Data {
    guard valid(name) else { throw denied }
    let f = openat(fd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard f >= 0 else { throw denied }
    defer { Darwin.close(f) }
    try check(f, directory: false)
    var before = stat()
    var after = stat()
    guard fstat(f, &before) == 0 else { throw denied }
    let data = try NoteIO.read(fd, name, limit: cap + 64)
    guard fstatat(fd, name, &after, AT_SYMLINK_NOFOLLOW) == 0, before.st_ino == after.st_ino,
      before.st_dev == after.st_dev
    else { throw denied }
    return data
  }
  static func transfer(_ report: ConfidentialReport?, name: String?, asset: String) async throws
    -> (ConfidentialReport?, [String])
  {
    let auth = LAContext()
    auth.localizedFallbackTitle = ""
    defer { auth.invalidate() }
    guard auth.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
      auth.biometryType == .touchID,
      try await auth.evaluatePolicy(
        .deviceOwnerAuthenticationWithBiometrics,
        localizedReason: report == nil
          ? "Ouvrir les rapports confidentiels" : "Exporter une copie confidentielle")
    else { throw denied }
    try Task.checkCancellation()
    let _ = try MonitorAPI.call([
      "schema": 1, "asset": asset, "op": report == nil ? "report-open" : "report-export",
    ])
    let (url, fd) = try folder(create: report != nil)
    defer { Darwin.close(fd) }
    let files = try FileManager.default.contentsOfDirectory(atPath: url.path).filter(valid).sorted()
    if report == nil && name == nil { return (nil, files) }
    let key = try NoteKeys.unlock(
      existing: report == nil || !files.isEmpty, context: auth, report: true)
    try Task.checkCancellation()
    if let report {
      let data = try seal(report, key: key)
      let file =
        UUID().uuidString.lowercased().replacingOccurrences(of: "-", with: "") + ".eclipsereport"
      try NoteIO.write(data, to: file, in: fd, exclusive: true)
      guard try load(file, in: fd) == data else { throw denied }
      return (nil, [file])
    }
    guard let name, files.contains(name) else { throw denied }
    let restored = try open(load(name, in: fd), key: key)
    guard restored.asset == asset else {
      throw VaultFailure("Cette copie appartient à une autre machine.")
    }
    return (restored, [])
  }
}
