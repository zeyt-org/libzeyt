// An independent reading of zeyt-content's vectors with CryptoKit: HKDF, AES-GCM and Ed25519 are Apple's, the layout by hand.
import CryptoKit
import Foundation

func unhex(_ s: String) -> Data {
    var out = Data(); var i = s.startIndex
    while i < s.endIndex { let j = s.index(i, offsetBy: 2); out.append(UInt8(s[i..<j], radix: 16)!); i = j }
    return out
}
func be<T: FixedWidthInteger>(_ v: T) -> Data { withUnsafeBytes(of: v.bigEndian) { Data($0) } }
let dir = CommandLine.arguments[1]
func file(_ name: String) -> String { try! String(contentsOfFile: dir + "/" + name).trimmingCharacters(in: .whitespacesAndNewlines) }
let ring = Data(repeating: 0x11, count: 32)
let group = Data("chat-generation-1".utf8), entry = Data("0b8f3c0e-6f0a-4c56-9d1e-2f7a5c1d9e10".utf8)
func hkdf(_ secret: Data, _ salt: Data, _ info: String) -> SymmetricKey {
    HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: secret), salt: salt, info: Data(info.utf8), outputByteCount: 32)
}
func check(_ name: String, _ label: String, _ secret: Data, _ expect: Data) throws {
    let block = unhex(file(name))
    precondition(block[0] == 1)
    let version = block[1..<5]
    var bound = Data(label.utf8) + [0, 1] + be(UInt16(group.count)) + group + be(Int64(7001))
    bound += be(UInt16(entry.count)) + entry + version
    let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: block[5..<17]), ciphertext: block[17..<(block.count - 16)], tag: block.suffix(16))
    let plain = Data(try AES.GCM.open(box, using: hkdf(secret, entry, label), authenticating: bound))
    let sig = plain[0..<64], n = Int(plain[64]) << 8 | Int(plain[65])
    let cert = Data(plain[66..<(66 + n)]), padded = Data(plain[(66 + n)...])
    precondition([256, 1024, 4096, 16384, 65536].contains(padded.count))
    let length = Int(padded[0]) << 24 | Int(padded[1]) << 16 | Int(padded[2]) << 8 | Int(padded[3])
    let content = padded[4..<(4 + length)]
    precondition(padded[(4 + length)...].allSatisfy { $0 == 0 })
    let idlen = Int(cert[1]), off = 2 + idlen + 4
    let accountKey = cert[off..<(off + 32)], sigKey = cert[(off + 48)..<(off + 80)]
    let deviceOk = try Curve25519.Signing.PublicKey(rawRepresentation: sigKey).isValidSignature(sig, for: bound + Data(SHA256.hash(data: padded)))
    precondition(deviceOk)
    let certOk = try Curve25519.Signing.PublicKey(rawRepresentation: accountKey).isValidSignature(cert.suffix(64), for: Data("zeyt-device-cert-v1".utf8) + [0] + cert.dropLast(64))
    precondition(certOk)
    precondition(Data(content) == expect)
    print(name, "ok: block", block.count, "bytes, certificate", n, "bytes, padded", padded.count)
}
let hello = Data("Привет".utf8)
try check("vector.hex", "zeyt-message-v1", ring, unhex("0880909282e7331a0c") + hello)
let root = hkdf(ring, Data(), "zeyt-notice-root-v1").withUnsafeBytes { Data($0) }
precondition(root.map { String(format: "%02x", $0) }.joined() == file("notice-root.hex"))
try check("notice.hex", "zeyt-notice-v1", root, unhex("0880909282e733a2010c") + hello)
print("notice root ok")
