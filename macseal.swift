import CryptoKit
import Darwin
import Foundation
import LocalAuthentication

let dir = URL(fileURLWithPath: ProcessInfo.processInfo.environment["HOME"] ?? NSHomeDirectory())
    .appendingPathComponent(".config/macseal")
let seKeyURL = dir.appendingPathComponent("se.key")
let sePubURL = dir.appendingPathComponent("se.pub")
let recPubURL = dir.appendingPathComponent("recovery.pub")
let magic = Data("MSL1".utf8)
let pubLen = 65
let wrapLen = 60
let headerLen = 4 + pubLen + 2 * wrapLen
let recoveryPrefix = "MACSEAL-"
let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

func encodeCode(_ data: Data) -> String {
    var bits = 0, value = 0, chars: [Character] = []
    for byte in data {
        value = (value << 8) | Int(byte)
        bits += 8
        while bits >= 5 {
            chars.append(alphabet[(value >> (bits - 5)) & 31])
            bits -= 5
        }
    }
    if bits > 0 { chars.append(alphabet[(value << (5 - bits)) & 31]) }
    let groups = stride(from: 0, to: chars.count, by: 4).map { String(chars[$0..<min($0 + 4, chars.count)]) }
    return recoveryPrefix + groups.joined(separator: "-")
}

func decodeCode(_ code: String) -> Data? {
    let body = code.uppercased().replacingOccurrences(of: "-", with: "").replacingOccurrences(of: " ", with: "")
    guard body.hasPrefix("MACSEAL") else { return nil }
    var bits = 0, value = 0, bytes = Data()
    for c in body.dropFirst(7) {
        guard let i = alphabet.firstIndex(of: c) else { return nil }
        value = (value << 5) | i
        bits += 5
        if bits >= 8 {
            bytes.append(UInt8((value >> (bits - 8)) & 255))
            bits -= 8
        }
    }
    return bytes.count == 32 ? bytes : nil
}

func ask(_ prompt: String, echo: Bool) -> String? {
    var buffer = [CChar](repeating: 0, count: 512)
    let flags = RPP_REQUIRE_TTY | (echo ? RPP_ECHO_ON : 0)
    guard readpassphrase(prompt, &buffer, buffer.count, flags) != nil else { return nil }
    return String(cString: buffer).trimmingCharacters(in: .whitespacesAndNewlines)
}

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("macseal: \(message)\n".utf8))
    exit(1)
}

func save(_ data: Data, _ url: URL) throws {
    try data.write(to: url, options: .atomic)
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
}

func wrapKey(_ shared: SharedSecret, eph: Data, recipient: Data) -> SymmetricKey {
    shared.hkdfDerivedSymmetricKey(
        using: SHA256.self, salt: eph + recipient, sharedInfo: Data("macseal-wrap".utf8), outputByteCount: 32)
}

func unwrap(_ shared: SharedSecret, eph: Data, recipient: Data, wrap: Data) throws -> SymmetricKey {
    let key = wrapKey(shared, eph: eph, recipient: recipient)
    return SymmetricKey(data: try AES.GCM.open(AES.GCM.SealedBox(combined: wrap), using: key))
}

func parse(_ input: Data) -> (header: Data, eph: Data, seWrap: Data, recWrap: Data, body: Data) {
    let d = Data(input)
    guard d.count > headerLen, d.prefix(4) == magic else { fail("not a macseal file") }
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
    let code = encodeCode(recovery.rawRepresentation)
    tty.write(Data("\nRecovery code (save it in Passwords, opening it now; it is not shown again):\n\(code)\n\n".utf8))
    _ = try? Process.run(URL(fileURLWithPath: "/usr/bin/open"), arguments: ["-a", "Passwords"])
    let last = String(code.split(separator: "-").last!)
    while true {
        guard let answer = ask("Type the last group to confirm you saved it: ", echo: true) else { fail("cancelled; nothing was saved") }
        if answer.uppercased() == last { break }
        tty.write(Data("That does not match. Check the saved code and try again.\n".utf8))
    }
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    try save(se.dataRepresentation, seKeyURL)
    try save(se.publicKey.x963Representation, sePubURL)
    try save(recovery.publicKey.x963Representation, recPubURL)
    tty.write(Data("Saved. macseal is ready.\n".utf8))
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
    guard let code = ask("Recovery code: ", echo: false) else { fail("recover needs a terminal") }
    guard let raw = decodeCode(code) else { fail("invalid recovery code") }
    let recovery = try P256.KeyAgreement.PrivateKey(rawRepresentation: raw)
    let shared = try recovery.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: v.eph))
    try openBody(v, try unwrap(shared, eph: v.eph, recipient: recovery.publicKey.x963Representation, wrap: v.recWrap))
}

let args = Array(CommandLine.arguments.dropFirst())
do {
    switch args.first {
    case "init": try initKeys()
    case "seal": try seal()
    case "open": try open(reason: args.count > 1 ? args[1] : "decrypt a macseal file")
    case "recover": try recover()
    default: fail("usage: macseal init | seal < plain > file.macseal | open [reason] < file.macseal | recover < file.macseal")
    }
} catch {
    fail("\(error)")
}
