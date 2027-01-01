import CryptoKit
import Foundation

func verifyReports() throws {
  func reject<T>(_ f: () throws -> T) {
    do {
      _ = try f()
      fatalError("Accès inattendu au rapport")
    } catch {}
  }
  let key = SymmetricKey(size: .bits256)
  let record = ConfidentialReport(
    schema: 1, asset: "mac", at: 123, facts: ["system": ["TEST_PRIVATE_FACT"]], missing: [],
    metrics: ["cpu": 20],
    review: Review(id: "review", at: 123, status: ["system": "UNKNOWN"], hashes: ["system": "test"])
  )
  let box = try ReportVault.seal(record, key: key)
  precondition(box.range(of: Data("TEST_PRIVATE_FACT".utf8)) == nil)
  let back = try ReportVault.open(box, key: key)
  precondition(record.facts == back.facts)
  var bad = box
  bad[bad.count - 1] ^= 1
  reject { try ReportVault.open(bad, key: key) }
  reject { try ReportVault.open(Data(box.dropLast()), key: key) }
  reject { try ReportVault.open(box, key: SymmetricKey(size: .bits256)) }
  precondition(
    !ReportVault.accepts(local: true, internalDisk: true, cloud: nil, sync: false, shared: false))
  precondition(
    !ReportVault.accepts(local: true, internalDisk: true, cloud: false, sync: true, shared: false))
  precondition(
    !ReportVault.accepts(local: true, internalDisk: true, cloud: true, sync: false, shared: false))
  precondition(
    !ReportVault.accepts(local: false, internalDisk: true, cloud: false, sync: false, shared: false)
  )
  precondition(
    !ReportVault.accepts(local: true, internalDisk: true, cloud: false, sync: false, shared: true))
  let fm = FileManager.default
  let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  let fd = try NoteIO.directory(root, create: true)
  defer {
    Darwin.close(fd)
    try? fm.removeItem(at: root)
  }
  try ReportVault.check(fd, directory: true)
  let name = String(repeating: "0", count: 32) + ".eclipsereport"
  let file = root.appendingPathComponent(name)
  try NoteIO.write(box, to: name, in: fd, exclusive: true)
  let b = try ReportVault.load(name, in: fd)
  precondition(b == box)
  reject { try ReportVault.load("../" + name, in: fd) }
  reject { try NoteIO.write(bad, to: name, in: fd, exclusive: true) }
  try fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: file.path)
  reject { try ReportVault.load(name, in: fd) }
  try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
  try fm.linkItem(at: file, to: root.appendingPathComponent("alias"))
  reject { try ReportVault.load(name, in: fd) }
  try fm.removeItem(at: file)
  try fm.createSymbolicLink(at: file, withDestinationURL: root.appendingPathComponent("alias"))
  reject { try ReportVault.load(name, in: fd) }
  let channel = try MonitorAPI.call(["schema": 1, "op": "channel"])
  precondition(channel == Data("EAP1".utf8))
  let initial = try JSONDecoder().decode(
    MonitorState.self, from: MonitorAPI.call(["schema": 1, "asset": "mac", "op": "read"]))
  precondition(initial.policy.mode == "silent" && !initial.policy.enabled && !initial.agent)
  precondition(initial.policy.recap && initial.policy.correlation_minutes == 30)
  var policy = initial.policy
  policy.cpu_limit = 70
  policy.ram_limit = 85
  policy.disk_limit = 95
  policy.recap = false
  let roundtrip = try JSONDecoder().decode(MonitorPolicy.self, from: JSONEncoder().encode(policy))
  precondition(
    roundtrip.cpu_limit == 70 && roundtrip.ram_limit == 85 && roundtrip.disk_limit == 95
      && !roundtrip.recap)
  print("Rapports synthétiques · GCM, permissions, partage, liens et contrat initial OK")
}

@MainActor func verifyTargets() throws {
  final class TestPreferences: UserDefaults {
    var removed = Set<String>()
    override func removeObject(forKey key: String) { removed.insert(key) }
  }
  let prefs = TestPreferences()
  DisplayDefaults.reset(prefs)
  precondition(
    prefs.removed == [
      "compact", "interval", "dense", "startPage", "technical", "isoDates", "refreshWake",
    ])
  precondition(
    Record(
      title: "network", detail: "", status: "REVIEW", tone: "", finding: "mac.network.enabled.2"
    ).processAlert)
  precondition(DisplayDefaults.start(-1) == .home)
  precondition(DisplayDefaults.refreshDelay(0, failed: false) == nil)
  precondition(DisplayDefaults.refreshDelay(1, failed: false) == nil)
  precondition(DisplayDefaults.refreshDelay(30, failed: true) == 120)
  let fm = FileManager.default
  precondition(fixtureHome.path.hasPrefix("/private/tmp/eclipse-check-"))
  let infra = fixtureHome.appendingPathComponent(
    "Library/Application Support/Eclipse/infrastructure")
  let ssh = fixtureHome.appendingPathComponent(".ssh")
  for folder in [infra, ssh] {
    try fm.createDirectory(
      at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
  }
  let profiles = infra.appendingPathComponent("profiles.json")
  let known = ssh.appendingPathComponent("known_hosts")
  precondition(!fm.fileExists(atPath: profiles.path) && !fm.fileExists(atPath: known.path))
  try Data("# synthetic".utf8).write(to: known)
  defer {
    try? fm.removeItem(at: known)
    try? fm.removeItem(at: profiles)
  }
  func write(_ host: String) throws {
    let rows = [
      ["name": "alpha", "user": "tester", "host": host, "role": "monitor", "kind": "linux"],
      ["name": "beta", "user": "", "host": "beta.invalid", "role": "monitor", "kind": "nas"],
    ]
    try JSONSerialization.data(withJSONObject: rows).write(to: profiles, options: .atomic)
  }
  func read(_ id: String) throws -> MonitorState {
    try JSONDecoder().decode(
      MonitorState.self, from: MonitorAPI.call(["schema": 1, "op": "read", "asset": id]))
  }
  // Hold a real macOS advisory lock in this disposable HOME. The engine
  // must stop before key lookup, decryption or any attempted migration.
  do {
    let dir = infra.deletingLastPathComponent().appendingPathComponent("Monitoring.noindex")
    precondition(!fm.fileExists(atPath: dir.path))
    try fm.createDirectory(
      at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? fm.removeItem(at: dir) }
    let fd = open(
      dir.appendingPathComponent("session.lock").path, O_RDWR | O_CREAT | O_EXLOCK | O_NONBLOCK,
      0o600)
    precondition(fd >= 0)
    defer { close(fd) }
    let image = dir.appendingPathComponent("memory.sealed")
    let marker = Data("synthetic busy fixture".utf8)
    try marker.write(to: image)
    let busy = try read("mac")
    precondition(busy.memory_error == true && busy.memory_issue == "busy" && !busy.canRecover)
    precondition(busy.inventory == nil && busy.incidents == nil)
    let unchanged = try Data(contentsOf: image)
    precondition(unchanged == marker)
    print("Mémoire occupée · récupération masquée et image intacte OK")
  }
  try write("alpha.invalid")
  let mac = try read("mac")
  let base = try MonitorAPI.call(["schema": 1, "op": "read", "asset": "mac"])
  var simulated = try JSONSerialization.jsonObject(with: base) as! [String: Any]
  precondition(mac.capacity_info == nil)
  simulated["capacity_info"] =
    [
      "used": 29 * 1_048_576, "image": 30 * 1_048_576, "limit": 32 * 1_048_576,
      "machines": 50, "share": 409, "effective": 409, "estimate": 409 * 1024,
      "pressure": true,
    ] as [String: Any]
  let storage = try JSONDecoder().decode(
    MonitorState.self, from: JSONSerialization.data(withJSONObject: simulated))
  precondition(storage.capacity_info?.pressure == true && storage.capacity_info?.effective == 409)
  simulated["memory_error"] = true
  for issue in ["capacity", "disk", "interrupted", "corrupt", "stale", "permissions"] {
    simulated["memory_issue"] = issue
    let failure = try JSONDecoder().decode(
      MonitorState.self, from: JSONSerialization.data(withJSONObject: simulated))
    precondition(!failure.canRecover && !failure.canAuthorizeMemory)
  }
  print("Stockage · contrat optionnel et erreurs sans réautorisation OK")
  simulated["memory_issue"] = "keychain"
  func failure(_ stage: String, _ status: Int, _ id: String = "mac") throws -> MonitorState {
    simulated["id"] = id
    simulated["keychain_stage"] = stage
    simulated["keychain_status"] = status
    return try JSONDecoder().decode(
      MonitorState.self, from: JSONSerialization.data(withJSONObject: simulated))
  }
  let locked = try failure("key", -25308)
  let denied = try failure("anchor", -25293)
  let missing = try failure("key", -25300)
  let remote = try failure("anchor", -25308, "server")
  precondition(
    locked.canAuthorizeMemory && !locked.canRecover && locked.memoryMessage.contains("-25308"))
  precondition(denied.canAuthorizeMemory && denied.memoryMessage.contains("Ancre"))
  precondition(!missing.canAuthorizeMemory && !missing.canRecover && !remote.canAuthorizeMemory)
  print("Trousseau · erreurs synthétiques et restrictions d’accès OK")
  let model = MonitorModel()
  precondition(model.accept(mac, target: "mac", ticket: model.resetTarget("mac")) && model.local)
  let a = mac.machines.first { $0.name == "alpha" }!.id
  let b = mac.machines.first { $0.name == "beta" }!.id
  let first = model.resetTarget(a)
  let va = try read(a)
  let vb = try read(b)
  precondition(model.accept(va, target: a, ticket: first) && !model.local && model.canProbe)
  model.selected = ["test"]
  model.files = ["test"]
  let second = model.resetTarget(b)
  precondition(model.snapshot == nil && model.selected.isEmpty && model.files.isEmpty)
  precondition(!model.accept(va, target: a, ticket: first))
  precondition(model.accept(vb, target: b, ticket: second) && !model.canProbe)
  let third = model.resetTarget(a)
  precondition(!model.accept(va, target: a, ticket: first))
  precondition(model.accept(va, target: a, ticket: third))
  try write("changed.invalid")
  let changed = try read(a)
  precondition(
    changed.target_changed == true && changed.inventory == nil
      && !model.accept(changed, target: a, ticket: third))
  precondition(model.asset.isEmpty && model.snapshot == nil)
  let restored = try read("mac")
  precondition(
    model.accept(restored, target: "mac", ticket: model.resetTarget("mac")) && model.local)
  print("Sécurité · cibles, révisions et retours tardifs OK")
}
