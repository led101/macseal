import CryptoKit
import Darwin
import Foundation
import LocalAuthentication

let dir = URL(fileURLWithPath: ProcessInfo.processInfo.environment["HOME"] ?? NSHomeDirectory())
    .appendingPathComponent(".config/vault")
let seKeyURL = dir.appendingPathComponent("se.key")
let sePubURL = dir.appendingPathComponent("se.pub")
let recPubURL = dir.appendingPathComponent("recovery.pub")
let magic = Data("VLT1".utf8)
let pubLen = 65
let wrapLen = 60
let headerLen = 4 + pubLen + 2 * wrapLen
let recoveryPrefix = "VAULT-RECOVERY-"

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("vault: \(message)\n".utf8))
    exit(1)
}

func save(_ data: Data, _ url: URL) throws {
    try data.write(to: url, options: .atomic)
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
}

func wrapKey(_ shared: SharedSecret, eph: Data, recipient: Data) -> SymmetricKey {
    shared.hkdfDerivedSymmetricKey(
        using: SHA256.self, salt: eph + recipient, sharedInfo: Data("vault-wrap".utf8), outputByteCount: 32)
}

func unwrap(_ shared: SharedSecret, eph: Data, recipient: Data, wrap: Data) throws -> SymmetricKey {
    let key = wrapKey(shared, eph: eph, recipient: recipient)
    return SymmetricKey(data: try AES.GCM.open(AES.GCM.SealedBox(combined: wrap), using: key))
}

func parse(_ input: Data) -> (header: Data, eph: Data, seWrap: Data, recWrap: Data, body: Data) {
    let d = Data(input)
    guard d.count > headerLen, d.prefix(4) == magic else { fail("not a vault file") }
    return (
        d.subdata(in: 0..<headerLen),
        d.subdata(in: 4..<4 + pubLen),
        d.subdata(in: 4 + pubLen..<4 + pubLen + wrapLen),
        d.subdata(in: 4 + pubLen + wrapLen..<headerLen),
        d.subdata(in: headerLen..<d.count)
    )
}

func openBody(_ v: (header: Data, eph: Data, seWrap: Data, recWrap: Data, body: Data), _ dek: SymmetricKey) throws {
    FileHandle.standardOutput.write(try AES.GCM.open(AES.GCM.SealedBox(combined: v.body), using: dek, authenticating: v.header))
}

func initKeys() throws {
    guard !FileManager.default.fileExists(atPath: seKeyURL.path) else { fail("already initialized: \(dir.path)") }
    guard let tty = FileHandle(forWritingAtPath: "/dev/tty") else { fail("run init in a terminal") }
    var error: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], &error)
    else { fail("access control: \(error!.takeRetainedValue())") }
    let se = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
    let recovery = P256.KeyAgreement.PrivateKey()
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    try save(se.dataRepresentation, seKeyURL)
    try save(se.publicKey.x963Representation, sePubURL)
    try save(recovery.publicKey.x963Representation, recPubURL)
    tty.write(Data("""
        Recovery code (save it in Apple Passwords now; it is not shown again):
        \(recoveryPrefix)\(recovery.rawRepresentation.base64EncodedString())

        """.utf8))
}

func seal() throws {
    let sePub = try P256.KeyAgreement.PublicKey(x963Representation: Data(contentsOf: sePubURL))
    let recPub = try P256.KeyAgreement.PublicKey(x963Representation: Data(contentsOf: recPubURL))
    let plain = FileHandle.standardInput.readDataToEndOfFile()
    let dek = SymmetricKey(size: .bits256)
    let dekBytes = dek.withUnsafeBytes { Data($0) }
    let eph = P256.KeyAgreement.PrivateKey()
    let ephPub = eph.publicKey.x963Representation
    var header = magic + ephPub
    for recipient in [sePub, recPub] {
        let key = wrapKey(try eph.sharedSecretFromKeyAgreement(with: recipient), eph: ephPub, recipient: recipient.x963Representation)
        header += try AES.GCM.seal(dekBytes, using: key).combined!
    }
    FileHandle.standardOutput.write(header + (try AES.GCM.seal(plain, using: dek, authenticating: header).combined!))
}

func open(reason: String) throws {
    let v = parse(FileHandle.standardInput.readDataToEndOfFile())
    let context = LAContext()
    context.localizedReason = reason
    let se = try SecureEnclave.P256.KeyAgreement.PrivateKey(
        dataRepresentation: Data(contentsOf: seKeyURL), authenticationContext: context)
    let shared = try se.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: v.eph))
    try openBody(v, try unwrap(shared, eph: v.eph, recipient: se.publicKey.x963Representation, wrap: v.seWrap))
}

func recover() throws {
    let v = parse(FileHandle.standardInput.readDataToEndOfFile())
    var buffer = [CChar](repeating: 0, count: 512)
    guard readpassphrase("Recovery code: ", &buffer, buffer.count, RPP_REQUIRE_TTY) != nil else { fail("recover needs a terminal") }
    let code = String(cString: buffer).trimmingCharacters(in: .whitespacesAndNewlines)
    guard code.hasPrefix(recoveryPrefix), let raw = Data(base64Encoded: String(code.dropFirst(recoveryPrefix.count)))
    else { fail("invalid recovery code") }
    let recovery = try P256.KeyAgreement.PrivateKey(rawRepresentation: raw)
    let shared = try recovery.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: v.eph))
    try openBody(v, try unwrap(shared, eph: v.eph, recipient: recovery.publicKey.x963Representation, wrap: v.recWrap))
}

let args = Array(CommandLine.arguments.dropFirst())
do {
    switch args.first {
    case "init": try initKeys()
    case "seal": try seal()
    case "open": try open(reason: args.count > 1 ? args[1] : "decrypt a vault file")
    case "recover": try recover()
    default: fail("usage: vault init | seal < plain > file.vault | open [reason] < file.vault | recover < file.vault")
    }
} catch {
    fail("\(error)")
}
