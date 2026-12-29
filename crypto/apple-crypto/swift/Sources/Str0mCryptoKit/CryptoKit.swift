import CryptoKit
import Foundation

// Borrowed regions never escape a bridge call. CryptoKit consumes DataProtocol
// regions directly, without an intermediate Data allocation in the bridge.
private struct BorrowedRegions: RandomAccessCollection {
    let pointers: UnsafePointer<UnsafeRawPointer>
    let counts: UnsafePointer<Int>
    let endIndex: Int
    var startIndex: Int { 0 }

    subscript(index: Int) -> UnsafeRawBufferPointer {
        UnsafeRawBufferPointer(start: pointers[index], count: counts[index])
    }
}

private struct BorrowedData: DataProtocol {
    let regions: BorrowedRegions
    let endIndex: Int
    var startIndex: Int { 0 }

    init(_ pointers: UnsafePointer<UnsafeRawPointer>, _ counts: UnsafePointer<Int>, _ count: Int) {
        regions = BorrowedRegions(pointers: pointers, counts: counts, endIndex: count)
        endIndex = regions.reduce(0) { $0 + $1.count }
    }

    subscript(index: Int) -> UInt8 {
        precondition(index >= 0 && index < endIndex)
        var offset = index
        for region in regions {
            if offset < region.count {
                return region[offset]
            }
            offset -= region.count
        }
        preconditionFailure("Invalid borrowed data index")
    }
}

// All pointers are borrowed for the call, except explicitly retained contexts.
@_cdecl("str0m_cryptokit_hash")
public func hash(
    _ size: Int, _ input: UnsafeRawPointer, _ count: Int, _ output: UnsafeMutableRawPointer
) {
    let data = UnsafeRawBufferPointer(start: input, count: count)
    switch size {
    case 20:
        Insecure.SHA1.hash(data: data).withUnsafeBytes {
            output.copyMemory(from: $0.baseAddress!, byteCount: 20)
        }
    case 32:
        SHA256.hash(data: data).withUnsafeBytes {
            output.copyMemory(from: $0.baseAddress!, byteCount: 32)
        }
    case 48:
        SHA384.hash(data: data).withUnsafeBytes {
            output.copyMemory(from: $0.baseAddress!, byteCount: 48)
        }
    default:
        preconditionFailure("Unsupported hash size")
    }
}

@_cdecl("str0m_cryptokit_hmac")
public func hmac(
    _ size: Int, _ key: UnsafeRawPointer, _ keyCount: Int,
    _ inputs: UnsafePointer<UnsafeRawPointer>, _ counts: UnsafePointer<Int>, _ count: Int,
    _ output: UnsafeMutableRawPointer
) {
    let key = SymmetricKey(data: UnsafeRawBufferPointer(start: key, count: keyCount))
    let data = BorrowedData(inputs, counts, count)
    switch size {
    case 20:
        HMAC<Insecure.SHA1>.authenticationCode(for: data, using: key).withUnsafeBytes {
            output.copyMemory(from: $0.baseAddress!, byteCount: 20)
        }
    case 32:
        HMAC<SHA256>.authenticationCode(for: data, using: key).withUnsafeBytes {
            output.copyMemory(from: $0.baseAddress!, byteCount: 32)
        }
    case 48:
        HMAC<SHA384>.authenticationCode(for: data, using: key).withUnsafeBytes {
            output.copyMemory(from: $0.baseAddress!, byteCount: 48)
        }
    default:
        preconditionFailure("Unsupported HMAC size")
    }
}

private protocol HashContext: AnyObject {
    func update(_ data: UnsafeRawBufferPointer)
    func snapshot(_ output: UnsafeMutableRawPointer)
}

private final class HashBox<H: HashFunction>: HashContext {
    private var hash = H()

    func update(_ data: UnsafeRawBufferPointer) {
        hash.update(bufferPointer: data)
    }

    func snapshot(_ output: UnsafeMutableRawPointer) {
        hash.finalize().withUnsafeBytes {
            output.copyMemory(from: $0.baseAddress!, byteCount: $0.count)
        }
    }
}

@_cdecl("str0m_cryptokit_hash_new")
public func hashNew(_ size: Int) -> UnsafeMutableRawPointer {
    let context: any HashContext
    switch size {
    case 32: context = HashBox<SHA256>()
    case 48: context = HashBox<SHA384>()
    default: preconditionFailure("Unsupported hash size")
    }
    return Unmanaged.passRetained(context as AnyObject).toOpaque()
}

private func borrowedHashContext(_ pointer: UnsafeMutableRawPointer) -> any HashContext {
    // Rust only passes live handles returned by hashNew.
    Unmanaged<AnyObject>.fromOpaque(pointer).takeUnretainedValue() as! any HashContext
}

@_cdecl("str0m_cryptokit_hash_update")
public func hashUpdate(_ context: UnsafeMutableRawPointer, _ input: UnsafeRawPointer, _ count: Int)
{
    borrowedHashContext(context).update(UnsafeRawBufferPointer(start: input, count: count))
}

@_cdecl("str0m_cryptokit_hash_snapshot")
public func hashSnapshot(_ context: UnsafeMutableRawPointer, _ output: UnsafeMutableRawPointer) {
    borrowedHashContext(context).snapshot(output)
}

@_cdecl("str0m_cryptokit_hash_free")
public func hashFree(_ context: UnsafeMutableRawPointer) {
    Unmanaged<AnyObject>.fromOpaque(context).release()
}

private final class AesGcmKey {
    let key: SymmetricKey

    init(_ bytes: UnsafeRawBufferPointer) {
        key = SymmetricKey(data: bytes)
    }
}

@_cdecl("str0m_cryptokit_aes_gcm_key_new")
public func aesGcmKeyNew(_ key: UnsafeRawPointer, _ count: Int) -> UnsafeMutableRawPointer {
    Unmanaged.passRetained(AesGcmKey(UnsafeRawBufferPointer(start: key, count: count))).toOpaque()
}

@_cdecl("str0m_cryptokit_aes_gcm_key_free")
public func aesGcmKeyFree(_ context: UnsafeMutableRawPointer) {
    Unmanaged<AesGcmKey>.fromOpaque(context).release()
}

// Rust validates nonce sizes, input length and output capacity before calling.
// The wire format is ciphertext || tag; the nonce is passed separately.
// Input and output may alias: all input is consumed before any output is written.
@_cdecl("str0m_cryptokit_aes_gcm")
public func aesGcm(
    _ encrypt: Int32, _ context: UnsafeMutableRawPointer,
    _ nonce: UnsafeRawPointer, _ nonceCount: Int,
    _ input: UnsafeRawPointer, _ count: Int,
    _ aads: UnsafePointer<UnsafeRawPointer>, _ aadCounts: UnsafePointer<Int>, _ aadCount: Int,
    _ output: UnsafeMutablePointer<UInt8>
) -> Int32 {
    do {
        let key = Unmanaged<AesGcmKey>.fromOpaque(context).takeUnretainedValue().key
        let nonce = try AES.GCM.Nonce(data: UnsafeRawBufferPointer(start: nonce, count: nonceCount))
        let data = UnsafeRawBufferPointer(start: input, count: count)
        let aad = BorrowedData(aads, aadCounts, aadCount)
        if encrypt != 0 {
            let sealed = try AES.GCM.seal(data, using: key, nonce: nonce, authenticating: aad)
            // A 12-byte nonce always has a combined representation. Copy just
            // ciphertext || tag, avoiding separate ciphertext/tag Data slices.
            guard let combined = sealed.combined else { return 1 }
            combined.withUnsafeBytes {
                UnsafeMutableRawPointer(output).copyMemory(
                    from: $0.baseAddress!.advanced(by: 12), byteCount: count + 16
                )
            }
        } else {
            let sealed = try AES.GCM.SealedBox(
                nonce: nonce, ciphertext: data.dropLast(16), tag: data.suffix(16)
            )
            let plaintext = try AES.GCM.open(sealed, using: key, authenticating: aad)
            plaintext.copyBytes(to: output, count: plaintext.count)
        }
        return 0
    } catch CryptoKitError.authenticationFailure {
        return 2
    } catch {
        return 1
    }
}

@_cdecl("str0m_cryptokit_hybrid_kx_available")
public func hybridKxAvailable() -> Int32 {
    #if compiler(>=6.2)
    if #available(macOS 26.0, iOS 26.0, *) {
        return 1
    }
    #endif
    return 0
}

#if compiler(>=6.2)
@available(macOS 26.0, iOS 26.0, *)
private final class HybridKeyExchange {
    let kem: MLKEM768.PrivateKey
    let x25519: Curve25519.KeyAgreement.PrivateKey

    init() throws {
        kem = try MLKEM768.PrivateKey()
        x25519 = Curve25519.KeyAgreement.PrivateKey()
    }

    var publicKey: Data {
        kem.publicKey.rawRepresentation + x25519.publicKey.rawRepresentation
    }

    func complete(_ peer: UnsafeRawPointer, _ output: UnsafeMutableRawPointer) throws {
        let kemSecret = try kem.decapsulate(Data(bytes: peer, count: 1088))
        let x25519Key = try Curve25519.KeyAgreement.PublicKey(
            rawRepresentation: UnsafeRawBufferPointer(start: peer.advanced(by: 1088), count: 32)
        )
        let x25519Secret = try x25519.sharedSecretFromKeyAgreement(with: x25519Key)
        Self.copySecret(kemSecret, x25519Secret, output)
    }

    private static func copySecret(
        _ kem: SymmetricKey, _ x25519: SharedSecret, _ output: UnsafeMutableRawPointer
    ) {
        // RFC 10024 concatenates the raw secrets, unlike CryptoKit's X-Wing KEM.
        kem.withUnsafeBytes { output.copyMemory(from: $0.baseAddress!, byteCount: 32) }
        x25519.withUnsafeBytes {
            output.advanced(by: 32).copyMemory(from: $0.baseAddress!, byteCount: 32)
        }
    }

    static func encapsulate(
        _ peer: UnsafeRawPointer, _ publicKey: UnsafeMutablePointer<UInt8>,
        _ secret: UnsafeMutableRawPointer
    ) throws {
        let kem = try MLKEM768.PublicKey(rawRepresentation: Data(bytes: peer, count: 1184))
        let x25519Key = try Curve25519.KeyAgreement.PublicKey(
            rawRepresentation: UnsafeRawBufferPointer(start: peer.advanced(by: 1184), count: 32)
        )
        let x25519 = Curve25519.KeyAgreement.PrivateKey()
        let x25519Secret = try x25519.sharedSecretFromKeyAgreement(with: x25519Key)
        let result = try kem.encapsulate()
        let share = result.encapsulated + x25519.publicKey.rawRepresentation
        share.copyBytes(to: publicKey, count: 1120)
        copySecret(result.sharedSecret, x25519Secret, secret)
    }
}
#endif

// Rust checks the fixed share/secret sizes before calling these entry points.
// New CryptoKit types stay behind both compiler and runtime availability checks.
@_cdecl("str0m_cryptokit_hybrid_kx_new")
public func hybridKxNew(_ publicKey: UnsafeMutablePointer<UInt8>) -> UnsafeMutableRawPointer? {
    #if compiler(>=6.2)
    if #available(macOS 26.0, iOS 26.0, *) {
        do {
            let context = try HybridKeyExchange()
            context.publicKey.copyBytes(to: publicKey, count: 1216)
            return Unmanaged.passRetained(context).toOpaque()
        } catch {
            return nil
        }
    }
    #endif
    return nil
}

@_cdecl("str0m_cryptokit_hybrid_kx_complete")
public func hybridKxComplete(
    _ context: UnsafeMutableRawPointer, _ peer: UnsafeRawPointer, _ secret: UnsafeMutableRawPointer
) -> Int32 {
    #if compiler(>=6.2)
    if #available(macOS 26.0, iOS 26.0, *) {
        do {
            let key = Unmanaged<HybridKeyExchange>.fromOpaque(context).takeUnretainedValue()
            try key.complete(peer, secret)
            return 0
        } catch {
            return 1
        }
    }
    #endif
    return 1
}

@_cdecl("str0m_cryptokit_hybrid_kx_encapsulate")
public func hybridKxEncapsulate(
    _ peer: UnsafeRawPointer, _ publicKey: UnsafeMutablePointer<UInt8>,
    _ secret: UnsafeMutableRawPointer
) -> Int32 {
    #if compiler(>=6.2)
    if #available(macOS 26.0, iOS 26.0, *) {
        do {
            try HybridKeyExchange.encapsulate(peer, publicKey, secret)
            return 0
        } catch {
            return 1
        }
    }
    #endif
    return 1
}

@_cdecl("str0m_cryptokit_hybrid_kx_free")
public func hybridKxFree(_ context: UnsafeMutableRawPointer) {
    Unmanaged<AnyObject>.fromOpaque(context).release()
}
