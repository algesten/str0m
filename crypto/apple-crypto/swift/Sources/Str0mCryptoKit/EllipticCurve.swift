import CryptoKit
import Foundation
import Security

// Only Rust-created handles cross this boundary. Keys are immutable, retained
// for the handle's lifetime, and never retain the caller's borrowed buffers.
private final class EcKey {
    enum Key {
        case signing256(P256.Signing.PrivateKey)
        case signing384(P384.Signing.PrivateKey)
        case agreement256(P256.KeyAgreement.PrivateKey)
        case agreement384(P384.KeyAgreement.PrivateKey)
    }

    let key: Key

    init(_ key: Key) { self.key = key }
}

@_cdecl("str0m_cryptokit_ec_key_new")
public func ecKeyNew(
    _ curve: Int, _ agreement: Int32, _ scalar: UnsafeRawPointer, _ count: Int
) -> UnsafeMutableRawPointer? {
    let bytes = UnsafeRawBufferPointer(start: scalar, count: count)
    do {
        let key: EcKey.Key
        switch (curve, agreement != 0) {
        case (32, false):
            key = .signing256(
                count == 0 ? P256.Signing.PrivateKey(compactRepresentable: false) :
                    try P256.Signing.PrivateKey(rawRepresentation: bytes))
        case (48, false):
            key = .signing384(
                count == 0 ? P384.Signing.PrivateKey(compactRepresentable: false) :
                    try P384.Signing.PrivateKey(rawRepresentation: bytes))
        case (32, true):
            key = .agreement256(P256.KeyAgreement.PrivateKey(compactRepresentable: false))
        case (48, true):
            key = .agreement384(P384.KeyAgreement.PrivateKey(compactRepresentable: false))
        default: return nil
        }
        return Unmanaged.passRetained(EcKey(key)).toOpaque()
    } catch {
        return nil
    }
}

private func borrowedEcKey(_ context: UnsafeMutableRawPointer) -> EcKey.Key {
    Unmanaged<EcKey>.fromOpaque(context).takeUnretainedValue().key
}

@_cdecl("str0m_cryptokit_ec_key_public")
public func ecKeyPublic(_ context: UnsafeMutableRawPointer, _ output: UnsafeMutablePointer<UInt8>) {
    let bytes: Data
    switch borrowedEcKey(context) {
    case .signing256(let key): bytes = key.publicKey.x963Representation
    case .signing384(let key): bytes = key.publicKey.x963Representation
    case .agreement256(let key): bytes = key.publicKey.x963Representation
    case .agreement384(let key): bytes = key.publicKey.x963Representation
    }
    bytes.copyBytes(to: output, count: bytes.count)
}

@_cdecl("str0m_cryptokit_ec_key_scalar")
public func ecKeyScalar(_ context: UnsafeMutableRawPointer, _ output: UnsafeMutableRawPointer) {
    var bytes: Data
    switch borrowedEcKey(context) {
    case .signing256(let key): bytes = key.rawRepresentation
    case .signing384(let key): bytes = key.rawRepresentation
    case .agreement256(let key): bytes = key.rawRepresentation
    case .agreement384(let key): bytes = key.rawRepresentation
    }
    // CryptoKit's public API exports through Data, not borrowed key storage.
    // Erase the bridge's temporary after copying to Rust's zeroizing buffer.
    defer { bytes.resetBytes(in: 0..<bytes.count) }
    bytes.withUnsafeBytes {
        output.copyMemory(from: $0.baseAddress!, byteCount: $0.count)
    }
}

@_cdecl("str0m_cryptokit_ec_key_free")
public func ecKeyFree(_ context: UnsafeMutableRawPointer) {
    Unmanaged<EcKey>.fromOpaque(context).release()
}

// Rust reserves the maximum DER signature size (2 * scalar size + 8).
// Hash selection is independent of the curve, including during verification.
@_cdecl("str0m_cryptokit_ec_sign")
public func ecSign(
    _ context: UnsafeMutableRawPointer, _ hash: Int,
    _ input: UnsafeRawPointer, _ count: Int,
    _ output: UnsafeMutablePointer<UInt8>, _ written: UnsafeMutablePointer<Int>
) -> Int32 {
    let data = UnsafeRawBufferPointer(start: input, count: count)
    do {
        let signature: Data
        switch (borrowedEcKey(context), hash) {
        case (.signing256(let key), 32):
            signature = try key.signature(for: SHA256.hash(data: data)).derRepresentation
        case (.signing256(let key), 48):
            signature = try key.signature(for: SHA384.hash(data: data)).derRepresentation
        case (.signing384(let key), 32):
            signature = try key.signature(for: SHA256.hash(data: data)).derRepresentation
        case (.signing384(let key), 48):
            signature = try key.signature(for: SHA384.hash(data: data)).derRepresentation
        default: return 1
        }
        signature.copyBytes(to: output, count: signature.count)
        written.pointee = signature.count
        return 0
    } catch {
        return 1
    }
}

// Status 2 distinguishes a malformed public key from an invalid DER signature
// or failed verification (3), preserving the provider's error categories.
@_cdecl("str0m_cryptokit_ec_verify")
public func ecVerify(
    _ curve: Int, _ hash: Int, _ publicKey: UnsafeRawPointer, _ publicCount: Int,
    _ input: UnsafeRawPointer, _ count: Int,
    _ signature: UnsafeRawPointer, _ signatureCount: Int
) -> Int32 {
    let publicBytes = UnsafeRawBufferPointer(start: publicKey, count: publicCount)
    let data = UnsafeRawBufferPointer(start: input, count: count)
    let signatureBytes = UnsafeRawBufferPointer(start: signature, count: signatureCount)
    switch curve {
    case 32:
        guard let key = try? P256.Signing.PublicKey(x963Representation: publicBytes) else { return 2 }
        guard let sig = try? P256.Signing.ECDSASignature(derRepresentation: signatureBytes) else {
            return 3
        }
        switch hash {
        case 32: return key.isValidSignature(sig, for: SHA256.hash(data: data)) ? 0 : 3
        case 48: return key.isValidSignature(sig, for: SHA384.hash(data: data)) ? 0 : 3
        default: return 1
        }
    case 48:
        guard let key = try? P384.Signing.PublicKey(x963Representation: publicBytes) else { return 2 }
        guard let sig = try? P384.Signing.ECDSASignature(derRepresentation: signatureBytes) else {
            return 3
        }
        switch hash {
        case 32: return key.isValidSignature(sig, for: SHA256.hash(data: data)) ? 0 : 3
        case 48: return key.isValidSignature(sig, for: SHA384.hash(data: data)) ? 0 : 3
        default: return 1
        }
    default: return 2
    }
}

@_cdecl("str0m_cryptokit_ec_agree")
public func ecAgree(
    _ context: UnsafeMutableRawPointer, _ peer: UnsafeRawPointer, _ count: Int,
    _ output: UnsafeMutableRawPointer
) -> Int32 {
    let bytes = UnsafeRawBufferPointer(start: peer, count: count)
    do {
        let secret: SharedSecret
        switch borrowedEcKey(context) {
        case .agreement256(let key):
            guard let peer = try? P256.KeyAgreement.PublicKey(x963Representation: bytes) else {
                return 2
            }
            secret = try key.sharedSecretFromKeyAgreement(with: peer)
        case .agreement384(let key):
            guard let peer = try? P384.KeyAgreement.PublicKey(x963Representation: bytes) else {
                return 2
            }
            secret = try key.sharedSecretFromKeyAgreement(with: peer)
        default: return 1
        }
        secret.withUnsafeBytes {
            output.copyMemory(from: $0.baseAddress!, byteCount: $0.count)
        }
        return 0
    } catch {
        return 1
    }
}

@_cdecl("str0m_cryptokit_random")
public func random(_ output: UnsafeMutableRawPointer, _ count: Int) -> Int32 {
    SecRandomCopyBytes(kSecRandomDefault, count, output) == errSecSuccess ? 0 : 1
}
