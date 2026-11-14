import AppKit
import CryptoKit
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
let headerLen = magic.count + pubLen + 2 * wrapLen
let minBodyLen = 28
let codePrefix = "MACSEAL"
let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
let usage = """
    macseal init                                   set up (once per Mac)
    macseal seal < secrets.json > secrets.macseal  encrypt
    macseal open "why" < secrets.macseal           decrypt (Touch ID), print the contents
    macseal recover < secrets.macseal              decrypt with the recovery code instead

    """

func die(_ text: String) -> Never {
    FileHandle.standardError.write(Data(text.utf8))
    exit(1)
}

func fail(_ message: String) -> Never { die("macseal: \(message)\n") }

func showUsage(_ problem: String? = nil) -> Never { die((problem.map { "macseal: \($0)\n\n" } ?? "") + usage) }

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
    return ([codePrefix] + groups).joined(separator: "-")
}

func decodeCode(_ code: String) -> Data? {
    let cleaned = code.uppercased().filter { $0.isLetter || $0.isNumber }
    guard cleaned.hasPrefix(codePrefix) else { return nil }
    var bits = 0, value = 0, bytes = Data()
    for c in cleaned.dropFirst(codePrefix.count) {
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

func requirePipedInput(_ what: String) {
    if isatty(0) != 0 { showUsage("nothing to \(what)") }
}

func requireInit() {
    if !FileManager.default.fileExists(atPath: seKeyURL.path) { fail("not set up yet. Run: macseal init") }
}

func inputName() -> String {
    var path = [CChar](repeating: 0, count: Int(MAXPATHLEN))
    guard path.withUnsafeMutableBytes({ fcntl(0, F_GETPATH, $0.baseAddress!) }) == 0 else { return "piped input" }
    return String(cString: path).replacingOccurrences(of: NSHomeDirectory(), with: "~")
}

func save(_ data: Data, _ url: URL) throws {
    try data.write(to: url, options: .atomic)
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
}

func wrapKey(_ shared: SharedSecret, eph: Data, recipient: Data) -> SymmetricKey {
    shared.hkdfDerivedSymmetricKey(
        using: SHA256.self, salt: eph + recipient, sharedInfo: Data("macseal-wrap".utf8), outputByteCount: 32)
}

struct Sealed {
    let header: Data
    let eph: P256.KeyAgreement.PublicKey
    let ephData: Data
    let seWrap: Data
    let recWrap: Data
    let body: Data

    init(_ d: Data) throws {
        guard d.count >= headerLen + minBodyLen, d.prefix(magic.count) == magic else { fail("not a macseal file") }
        let wraps = magic.count + pubLen
        header = d.subdata(in: 0..<headerLen)
        ephData = d.subdata(in: magic.count..<wraps)
        eph = try P256.KeyAgreement.PublicKey(x963Representation: ephData)
        seWrap = d.subdata(in: wraps..<wraps + wrapLen)
        recWrap = d.subdata(in: wraps + wrapLen..<headerLen)
        body = d.subdata(in: headerLen..<d.count)
    }

    func decrypt(with key: P256.KeyAgreement.PublicKey, shared: SharedSecret, wrap: Data) throws {
        let wrapping = wrapKey(shared, eph: ephData, recipient: key.x963Representation)
        let dek = try SymmetricKey(data: AES.GCM.open(AES.GCM.SealedBox(combined: wrap), using: wrapping))
        FileHandle.standardOutput.write(try AES.GCM.open(AES.GCM.SealedBox(combined: body), using: dek, authenticating: header))
    }
}

func installEditMenu() {
    let edit = NSMenu(title: "Edit")
    edit.addItem(NSMenuItem(title: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c"))
    edit.addItem(NSMenuItem(title: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v"))
    edit.addItem(NSMenuItem(title: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a"))
    let item = NSMenuItem()
    item.submenu = edit
    let main = NSMenu()
    main.addItem(item)
    NSApp.mainMenu = main
}

final class CopyButtonTarget: NSObject {
    let code: String
    init(_ code: String) { self.code = code }
    @objc func copyCode(_ sender: NSButton) {
        let board = NSPasteboard.general
        board.prepareForNewContents(with: .currentHostOnly)
        board.setString(code, forType: .string)
        board.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        board.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        sender.title = "Copied"
        sender.image = NSImage(systemSymbolName: "checkmark", accessibilityDescription: nil)
    }
}

func lockIcon() -> NSImage? {
    let config = NSImage.SymbolConfiguration(pointSize: 44, weight: .regular)
        .applying(NSImage.SymbolConfiguration(hierarchicalColor: .controlAccentColor))
    return NSImage(systemSymbolName: "lock.shield.fill", accessibilityDescription: "macseal")?.withSymbolConfiguration(config)
}

func displayLines(_ code: String) -> String {
    let groups = code.split(separator: "-").map(String.init)
    return [
        groups[0..<4].joined(separator: "-") + "-",
        groups[4..<9].joined(separator: "-") + "-",
        groups[9...].joined(separator: "-"),
    ].joined(separator: "\n")
}

func codeAlert(_ code: String, _ target: CopyButtonTarget) -> NSAlert {
    let alert = NSAlert()
    alert.icon = lockIcon()
    alert.messageText = "Save your recovery code"
    alert.informativeText = "Store it in Apple Passwords. It unlocks your sealed files if this Mac is lost."
    let width: CGFloat = 300
    let box = NSBox(frame: NSRect(x: 0, y: 40, width: width, height: 84))
    box.boxType = .custom
    box.borderWidth = 0
    box.cornerRadius = 8
    box.fillColor = .quaternarySystemFill
    box.contentViewMargins = .zero
    let codeField = NSTextField(labelWithString: displayLines(code))
    codeField.isSelectable = true
    codeField.font = .monospacedSystemFont(ofSize: 15, weight: .medium)
    codeField.alignment = .center
    codeField.frame = NSRect(x: 0, y: 12, width: width, height: 60)
    box.contentView?.addSubview(codeField)
    let copyButton = NSButton(title: "Copy code", target: target, action: #selector(CopyButtonTarget.copyCode(_:)))
    copyButton.image = NSImage(systemSymbolName: "doc.on.doc", accessibilityDescription: nil)
    copyButton.imagePosition = .imageLeading
    copyButton.bezelStyle = .rounded
    copyButton.sizeToFit()
    copyButton.frame.origin = NSPoint(x: (width - copyButton.frame.width) / 2, y: 0)
    let accessory = NSView(frame: NSRect(x: 0, y: 0, width: width, height: 124))
    accessory.addSubview(box)
    accessory.addSubview(copyButton)
    alert.accessoryView = accessory
    alert.addButton(withTitle: "I saved it")
    alert.addButton(withTitle: "Cancel")
    alert.window.sharingType = .none
    return alert
}

func checkAlert(_ note: String) -> (NSAlert, NSTextField) {
    let alert = NSAlert()
    alert.icon = lockIcon()
    alert.messageText = "Confirm you saved it"
    alert.informativeText = note + "Type the last group of your recovery code."
    let input = NSTextField(frame: NSRect(x: 0, y: 0, width: 120, height: 28))
    input.font = .monospacedSystemFont(ofSize: 15, weight: .medium)
    input.alignment = .center
    input.placeholderString = "XXXX"
    alert.accessoryView = input
    alert.window.initialFirstResponder = input
    alert.addButton(withTitle: "Confirm")
    alert.addButton(withTitle: "Back").keyEquivalent = "\u{1b}"
    return (alert, input)
}

func confirmSaved(_ code: String) -> Bool {
    NSApplication.shared.setActivationPolicy(.accessory)
    installEditMenu()
    let last = String(code.split(separator: "-").last!)
    let target = CopyButtonTarget(code)
    var note = ""
    while true {
        NSApp.activate(ignoringOtherApps: true)
        guard codeAlert(code, target).runModal() == .alertFirstButtonReturn else { return false }
        let (check, input) = checkAlert(note)
        if check.runModal() == .alertFirstButtonReturn {
            if input.stringValue.trimmingCharacters(in: .whitespaces).uppercased() == last { return true }
            note = "That does not match. "
        } else {
            note = ""
        }
    }
}

func initKeys() throws {
    guard !FileManager.default.fileExists(atPath: seKeyURL.path) else { fail("already initialized: \(dir.path)") }
    guard SecureEnclave.isAvailable else { fail("this Mac has no Secure Enclave") }
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    var error: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], &error)
    else { fail("access control: \(error!.takeRetainedValue())") }
    let se = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
    let recovery = P256.KeyAgreement.PrivateKey()
    let code = encodeCode(recovery.rawRepresentation)
    print("Your recovery code is in a dialog on screen.")
    let saved = confirmSaved(code)
    if NSPasteboard.general.string(forType: .string) == code { NSPasteboard.general.clearContents() }
    guard saved else { fail("cancelled; nothing was saved") }
    try save(recovery.publicKey.x963Representation, recPubURL)
    try save(se.publicKey.x963Representation, sePubURL)
    try save(se.dataRepresentation, seKeyURL)
    print("Saved. macseal is ready.")
}

func seal() throws {
    requireInit()
    requirePipedInput("seal")
    if isatty(1) != 0 { showUsage() }
    let sePub = try P256.KeyAgreement.PublicKey(x963Representation: Data(contentsOf: sePubURL))
    let recPub = try P256.KeyAgreement.PublicKey(x963Representation: Data(contentsOf: recPubURL))
    let plain = FileHandle.standardInput.readDataToEndOfFile()
    let dek = SymmetricKey(size: .bits256)
    let dekBytes = dek.withUnsafeBytes { Data($0) }
    let eph = P256.KeyAgreement.PrivateKey()
    let ephPub = eph.publicKey.x963Representation
    var header = magic + ephPub
    for recipient in [sePub, recPub] {
        let key = try wrapKey(eph.sharedSecretFromKeyAgreement(with: recipient), eph: ephPub, recipient: recipient.x963Representation)
        header += try AES.GCM.seal(dekBytes, using: key).combined!
    }
    FileHandle.standardOutput.write(try header + AES.GCM.seal(plain, using: dek, authenticating: header).combined!)
}

func openSealed(reason: String?) throws {
    requireInit()
    requirePipedInput("open")
    let name = inputName()
    let v = try Sealed(FileHandle.standardInput.readDataToEndOfFile())
    let context = LAContext()
    context.localizedReason = "decrypt \(name)" + (reason.map { " for \"\($0)\"" } ?? "")
    let se = try SecureEnclave.P256.KeyAgreement.PrivateKey(
        dataRepresentation: Data(contentsOf: seKeyURL), authenticationContext: context)
    try v.decrypt(with: se.publicKey, shared: se.sharedSecretFromKeyAgreement(with: v.eph), wrap: v.seWrap)
}

func recover() throws {
    requirePipedInput("recover")
    let v = try Sealed(FileHandle.standardInput.readDataToEndOfFile())
    var buffer = [CChar](repeating: 0, count: 512)
    guard readpassphrase("Recovery code: ", &buffer, buffer.count, RPP_REQUIRE_TTY) != nil else { fail("recover needs a terminal") }
    guard let raw = decodeCode(String(cString: buffer)) else { fail("invalid recovery code") }
    let recovery = try P256.KeyAgreement.PrivateKey(rawRepresentation: raw)
    try v.decrypt(with: recovery.publicKey, shared: recovery.sharedSecretFromKeyAgreement(with: v.eph), wrap: v.recWrap)
}

let args = Array(CommandLine.arguments.dropFirst())
do {
    switch args.first {
    case "init": try initKeys()
    case "seal": try seal()
    case "open": try openSealed(reason: args.count > 1 ? args[1] : nil)
    case "recover": try recover()
    default: showUsage()
    }
} catch CryptoKitError.authenticationFailure {
    fail("could not decrypt: wrong key or recovery code, or the file was modified")
} catch let error as LAError where [.userCancel, .appCancel, .systemCancel].contains(error.code) {
    fail("cancelled")
} catch {
    fail("\(error)")
}
