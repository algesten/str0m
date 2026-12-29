# str0m-wincrypto

Windows CNG crypto backend with DTLS 1.2 and 1.3 provided by dimpl for [str0m](https://github.com/algesten/str0m).

## Usage

The primary way to use this backend is via the `wincrypto` feature flag in `str0m`:

```toml
[dependencies]
str0m = { version = "0.23", default-features = false, features = ["wincrypto"] }
```

The `wincrypto-dimpl` feature in str0m remains an alias for `wincrypto`.
The `dimpl` feature in this crate is retained for compatibility; dimpl is always enabled.

## Hybrid key exchange

When Windows CNG exposes `BCryptEncapsulate` and `BCryptDecapsulate` and
the provider can generate both ML-KEM-768 and X25519 keys, DTLS 1.3
prefers X25519MLKEM768 (RFC 10024): ML-KEM-768 and X25519 with concatenated raw
shares and secrets. The KEM entry points are resolved dynamically, so older
Windows versions can still load the library and use classical key exchange.
If ML-KEM-768 is unavailable, the provider offers only classical groups. If
X25519 is unavailable, it offers only P384 and P256. Once an exchange starts,
errors are returned without retrying with a weaker group.

The preference order is hybrid, X25519, P384, then P256. Standalone X25519 is
excluded by `fips140`, but hybrid remains enabled when available. ML-KEM is
standardized in FIPS 203; the hybrid's X25519 component is not FIPS-approved.
RFC 10024 section 5 explains how the hybrid can permit FIPS-approved derivation
when the ML-KEM implementation is certified. The `fips140` flag alone does not
establish compliance, and Windows cryptographic policy may reject the operation.

## Advanced: Direct usage

For advanced use cases, you can use this crate directly without enabling the feature flag:

```rust
use str0m::Rtc;
use std::sync::Arc;

// Set as process-wide default
str0m_wincrypto::default_provider().install_process_default();

// Or configure per-instance
let rtc = Rtc::builder()
    .set_crypto_provider(Arc::new(str0m_wincrypto::default_provider()))
    .build();
```
