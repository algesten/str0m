//! The random source behind sctp-proto's verification tags, initial TSNs and state cookies.
//!
//! sctp-proto holds a single random fill for the whole process (`sctp_proto::set_fill`). str0m
//! installs it from the [`SecureRandom`] of the first crypto provider that has one. Without one,
//! sctp-proto falls back to its own RNG when the `sctp-rand` feature is on, and panics on a draw
//! when it is off.

use std::sync::OnceLock;

use super::{ProtoError, SctpError};
use crate::crypto::{CryptoProvider, SecureRandom};

/// The source installed by str0m, or `None` if sctp-proto already had one.
static SECURE_RANDOM: OnceLock<Option<&'static dyn SecureRandom>> = OnceLock::new();

/// Point sctp-proto at the first configured source.
pub(crate) fn install(random: Option<&'static dyn SecureRandom>) {
    if let Some(random) = random {
        SECURE_RANDOM.get_or_init(|| sctp_proto::set_fill(fill).then_some(random));
    }
}

/// The fill installed into sctp-proto.
fn fill(buf: &mut [u8]) {
    // A draw can arrive after sctp-proto accepts the callback and before installation returns.
    let random = SECURE_RANDOM
        .wait()
        .expect("SCTP callback has a random source");
    if let Err(e) = random.fill(buf) {
        panic!("SCTP random fill failed: {e}");
    }
}

/// Point sctp-proto at the random source of the process default crypto provider, or of the one
/// selected by feature flags, unless a source is already installed.
pub(crate) fn install_default() {
    if SECURE_RANDOM.get().is_some() {
        return;
    }

    if let Some(provider) = CryptoProvider::get_default() {
        install(provider.secure_random);
    } else {
        install_from_feature_flags();
    }
}

#[cfg(any(
    feature = "aws-lc-rs",
    feature = "rust-crypto",
    feature = "openssl",
    feature = "openssl-dimpl",
    all(feature = "apple-crypto", target_vendor = "apple"),
    all(feature = "wincrypto", target_os = "windows")
))]
fn install_from_feature_flags() {
    install(crate::crypto::from_feature_flags().secure_random);
}

/// No crypto backend is compiled in: leave sctp-proto on its own fallback.
#[cfg(not(any(
    feature = "aws-lc-rs",
    feature = "rust-crypto",
    feature = "openssl",
    feature = "openssl-dimpl",
    all(feature = "apple-crypto", target_vendor = "apple"),
    all(feature = "wincrypto", target_os = "windows")
)))]
fn install_from_feature_flags() {}

/// Check the source that will actually supply SCTP randomness.
pub(super) fn check() -> Result<(), SctpError> {
    if let Some(Some(random)) = SECURE_RANDOM.get() {
        random.fill(&mut [0; 4]).map_err(|e| {
            SctpError::Proto(ProtoError::Other(format!("SCTP random source failed: {e}")))
        })?;
    }
    Ok(())
}
