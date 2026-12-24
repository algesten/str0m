import CommonCrypto

// Rust validates key size, block alignment and output capacity before calling.
@_cdecl("str0m_cryptokit_aes_ecb")
public func aesEcb(
    _ key: UnsafeRawPointer, _ keyCount: Int,
    _ input: UnsafeRawPointer, _ count: Int,
    _ output: UnsafeMutableRawPointer, _ outputCount: Int
) -> Int32 {
    var written = 0
    let status = CCCrypt(
        CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode),
        key, keyCount, nil, input, count, output, outputCount, &written
    )
    guard status == kCCSuccess else { return status }
    return written == count ? 0 : 1
}
