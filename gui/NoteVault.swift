import Foundation
import CryptoKit
import LocalAuthentication
import Security

struct Notebook: Codable, Identifiable, Equatable {
  let id: UUID
  var text: String
  var modified: Date
  init(_ text:String="") {id=UUID();self.text=text;modified=Date()}
  var title:String {
    let line=text.prefix(100).split(whereSeparator:{$0.isNewline}).first.map(String.init) ?? ""
    return line.trimmingCharacters(in:.whitespaces).isEmpty ? "Sans titre" : line
  }
}

struct VaultFailure:LocalizedError {
  let errorDescription:String?
  init(_ message:String){errorDescription=message}
}

// Only the GUI owns the protected key reference. The private key never leaves the Secure Enclave.
enum NoteKeys {
  private static let service="local.eclipse.desktop.private-notebooks.v1"
  private static let query:[String:Any]=[
    kSecClass as String:kSecClassGenericPassword,
    kSecAttrAccount as String:"notebooks",
    kSecAttrService as String:service,
    kSecAttrSynchronizable as String:false
  ]
  private struct Reference:Codable {let enclave:Data;let peer:Data}
  static func unlock(existing:Bool,context:LAContext)throws -> SymmetricKey {
    var search=query
    search[kSecReturnData as String]=true
    search[kSecMatchLimit as String]=kSecMatchLimitOne
    var item:CFTypeRef?
    let status=SecItemCopyMatching(search as CFDictionary,&item)
    let secret:SecureEnclave.P256.KeyAgreement.PrivateKey
    let peer:P256.KeyAgreement.PublicKey
    if status==errSecItemNotFound && !existing {
      guard SecureEnclave.isAvailable,let policy=SecAccessControlCreateWithFlags(nil,kSecAttrAccessibleWhenUnlockedThisDeviceOnly,[.biometryCurrentSet,.privateKeyUsage],nil) else {throw VaultFailure("Secure Enclave indisponible sur ce Mac.")}
      secret=try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl:policy,authenticationContext:context)
      peer=P256.KeyAgreement.PrivateKey().publicKey
    }else{
      guard status==errSecSuccess,let data=item as? Data else {throw VaultFailure("Clé indisponible dans le Trousseau. Le fichier existant est conservé.")}
      let reference=try PropertyListDecoder().decode(Reference.self,from:data)
      secret=try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation:reference.enclave,authenticationContext:context)
      peer=try P256.KeyAgreement.PublicKey(x963Representation:reference.peer)
    }
    let shared=try secret.sharedSecretFromKeyAgreement(with:peer)
    let key=shared.hkdfDerivedSymmetricKey(using:SHA256.self,salt:peer.x963Representation,sharedInfo:Data(service.utf8),outputByteCount:32)
    if status==errSecItemNotFound {
      var entry=query
      entry[kSecAttrLabel as String]="Eclipse · Bloc-notes privé"
      entry[kSecValueData as String]=try PropertyListEncoder().encode(Reference(enclave:secret.dataRepresentation,peer:peer.x963Representation))
      guard SecItemAdd(entry as CFDictionary,nil)==errSecSuccess else {throw VaultFailure("Création de la clé impossible. Réessaie après avoir vérifié le Trousseau.")}
    }
    return key
  }
}

final class NoteVault {
  static let home=URL.applicationSupportDirectory.appendingPathComponent("Eclipse/PrivateNotebooks",isDirectory:true)
  private static let header=Data("Eclipse.Notes.1".utf8)
  private let file:URL
  private let lockFD:Int32
  private let key:SymmetricKey
  private static let limit=16*1024*1024
  static func open(context:LAContext)throws->NoteVault {
    try NoteVault(directory:home){existing in try NoteKeys.unlock(existing:existing,context:context)}
  }
  init(directory:URL,keyProvider:(Bool)throws->SymmetricKey)throws {
    let fm=FileManager.default
    try fm.createDirectory(at:directory,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
    let dir=Darwin.open(directory.path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)
    guard dir>=0 else{throw VaultFailure("Dossier privé inaccessible.")}
    do {
      var st=stat()
      guard fstat(dir,&st)==0,st.st_uid==getuid(),st.st_mode & 0o077==0,flock(dir,LOCK_EX|LOCK_NB)==0 else {throw VaultFailure("Dossier non privé ou déjà ouvert dans une autre fenêtre.")}
      file=directory.appendingPathComponent("notebooks.sealed")
      let exists=lstat(file.path,&st)==0
      guard exists ? (st.st_mode & S_IFMT == S_IFREG && st.st_uid==getuid() && st.st_nlink==1 && st.st_mode & 0o077==0) : errno==ENOENT else {throw VaultFailure("Fichier privé non conforme.")}
      key=try keyProvider(exists)
      lockFD=dir
    }catch{Darwin.close(dir);throw error}
  }
  deinit{Darwin.close(lockFD)}
  func read()throws->[Notebook]{
    let fd=Darwin.open(file.path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)
    if fd<0 && errno==ENOENT {return []}
    guard fd>=0 else{throw VaultFailure("Lecture impossible.")}
    let handle=FileHandle(fileDescriptor:fd,closeOnDealloc:true)
    defer{try? handle.close()}
    var st=stat()
    guard fstat(fd,&st)==0,st.st_mode & S_IFMT == S_IFREG,st.st_size<=Self.limit+64,
      let bytes=try handle.read(upToCount:Self.limit+65),bytes.starts(with:Self.header) else {throw VaultFailure("Fichier illisible. Aucune note remplacée.")}
    let box=try AES.GCM.SealedBox(combined:bytes.dropFirst(Self.header.count))
    var clear=try AES.GCM.open(box,using:key,authenticating:Self.header)
    defer{clear.resetBytes(in:0..<clear.count)}
    return try PropertyListDecoder().decode([Notebook].self,from:clear)
  }
  func save(_ notes:[Notebook])throws {
    let encoder=PropertyListEncoder()
    encoder.outputFormat = .binary
    var clear=try encoder.encode(notes)
    defer{clear.resetBytes(in:0..<clear.count)}
    guard clear.count<=Self.limit else{throw VaultFailure("Limite de 16 Mo atteinte. Réduis le contenu avant de quitter.")}
    guard let sealed=try AES.GCM.seal(clear,using:key,authenticating:Self.header).combined else{throw VaultFailure("Chiffrement impossible.")}
    let temp=UUID().uuidString
    let fd=openat(lockFD,temp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0o600)
    guard fd>=0 else{throw VaultFailure("Impossible de créer le fichier chiffré.")}
    defer{unlinkat(lockFD,temp,0)}
    let handle=FileHandle(fileDescriptor:fd,closeOnDealloc:true)
    try handle.write(contentsOf:Self.header+sealed)
    try handle.synchronize()
    try handle.close()
    guard renameat(lockFD,temp,lockFD,file.lastPathComponent)==0 else{throw VaultFailure("Enregistrement impossible.")}
  }
}
