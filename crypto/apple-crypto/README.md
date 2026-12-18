# str0m-apple-crypto

Apple CryptoKit/CommonCrypto/Security framework backend for [str0m](https://github.com/algesten/str0m).

## Building

Requires macOS 10.15+ or iOS 13+, and an Apple Swift toolchain (Swift 5.7+
with the target SDK installed). Cargo compiles the local [Swift bridge](swift/)
with `swiftc` and uses `swift-rs` to link the Swift runtime. There are no
external Swift package dependencies. Cross-compiling for older macOS versions
may require Swift compatibility libraries for the target architecture; the
Command Line Tools may include only the host architecture.

Hashes, HMAC, AES-GCM, P256/P384 ECDSA and ECDH call CryptoKit through the
bridge. Certificate generation uses CryptoKit P256 keys and signatures, with
X.509, PKCS#8 and SEC1 encoding/parsing in Rust. ECDSA signatures use DER and
EC public keys use uncompressed X9.63 points. Signing keeps the P256/SHA256
and P384/SHA384 policy; verification accepts either hash with either curve.
Retained immutable key contexts are released by Rust RAII; exported private
scalars and ECDH secrets use zeroizing Rust buffers.
Generated EC keys do not require compact representation. Public keys, private
scalars, signatures and ECDH secrets use bounded caller buffers without temporary
Rust heap allocations; key purpose and signature hashes use typed Rust selectors.
Private keys may be SEC1 or PKCS#8 (DER or PEM), including keys without an
embedded public point; supplied public points must match the private scalar.

CommonCrypto supplies AES-ECB through the Swift bridge for SRTP key derivation
and DTLS record number protection because CryptoKit has no public AES-ECB API.
All platform API calls live in Swift behind the private C ABI in
[`platform_crypto.rs`](src/platform_crypto.rs). Secure random
bytes use Security's `SecRandomCopyBytes` from Swift. There are no direct Rust
`security-framework` or `core-foundation` dependencies; Apple frameworks and
the Swift runtime remain required.

On macOS 26+ and iOS 26+, builds using Swift 6.2+ prefer X25519MLKEM768 hybrid
post-quantum key exchange for DTLS 1.3, using CryptoKit's ML-KEM-768 and X25519
primitives with the TLS wire format (not X-Wing). Swift availability checks
exclude the hybrid group on older OS versions; older Swift toolchains compile
only the classical implementation. Minimum deployment targets are unchanged.
Classical fallback prefers P384 over P256.

The bridge borrows input buffers directly, including fragmented HMAC messages
and SRTP associated data. AES-GCM ciphers retain their CryptoKit key between
packets. DTLS writes results back into its existing buffers after successful
encryption or authentication. CryptoKit's public AES-GCM API still produces
owned output, which the bridge copies into the caller's buffer.

### Two copies in one binary

The bridge's Swift module and C symbols are named after a hash of its source,
so two different versions of this crate can be linked into one binary. Two
static libraries that each embed the same version still produce the same
names, and an app that links both with `-ObjC` or `-all_load` fails with
duplicate symbols. When you build such a library, set
`STR0M_APPLE_CRYPTO_NAMESPACE` to a value unique to it, such as its crate
name, and its bridge gets a Swift module and C symbols of its own.

## Usage

The primary way to use this backend is via the `apple-crypto` feature flag in `str0m`:

```toml
[dependencies]
str0m = { version = "0.14", features = ["apple-crypto"] }
```

## Advanced: Direct usage

For advanced use cases, you can use this crate directly without enabling the feature flag:

```rust
use str0m::Rtc;
use std::sync::Arc;

// Set as process-wide default
str0m_apple_crypto::default_provider().install_process_default();

// Or configure per-instance
let rtc = Rtc::builder()
    .set_crypto_provider(Arc::new(str0m_apple_crypto::default_provider()))
    .build();
```
