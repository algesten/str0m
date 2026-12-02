//! The random source behind ICE credentials, STUN transaction ids, SSRCs and other ids.
//!
//! str0m-proto holds a single random fill for the whole process (`str0m_proto::set_fill`). str0m
//! installs it from the [`SecureRandom`] of the first crypto provider that has one. Without one,
//! draws fall back to fastrand when the `fastrand` feature is on, and panic when it is off.

use std::sync::OnceLock;

use super::SecureRandom;

/// Point str0m-proto at the first configured source.
pub(crate) fn install(random: Option<&'static dyn SecureRandom>) {
    if let Some(random) = random {
        SECURE_RANDOM.get_or_init(|| str0m_proto::set_fill(fill).then_some(random));
    }
}

/// The source installed by str0m, or `None` if str0m-proto already had one.
static SECURE_RANDOM: OnceLock<Option<&'static dyn SecureRandom>> = OnceLock::new();

/// The fill installed into str0m-proto.
fn fill(buf: &mut [u8]) {
    // A draw can arrive after str0m-proto accepts the callback and before installation returns.
    let random = SECURE_RANDOM
        .wait()
        .expect("random fill has a random source");
    if let Err(e) = random.fill(buf) {
        panic!("random fill failed: {e}");
    }
}
