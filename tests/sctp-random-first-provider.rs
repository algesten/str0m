use jiff::Timestamp;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use str0m::Rtc;
use str0m::crypto::{CryptoError, CryptoProvider, SecureRandom, from_feature_flags};

const T0: Timestamp = Timestamp::UNIX_EPOCH;

// sctp-proto holds one random source per process, so this is the only test in this file.
#[test]
fn only_the_selected_provider_is_called() {
    let now = T0;
    let _first = Rtc::builder().build(now);
    let mut second = Rtc::builder()
        .set_crypto_provider(Arc::new(CryptoProvider {
            secure_random: Some(&UNUSED_RANDOM),
            ..from_feature_flags()
        }))
        .build(now);

    second.direct_api().start_sctp(true).unwrap();
    assert_eq!(DRAWS.load(Ordering::SeqCst), 0);
}

#[derive(Debug)]
struct UnusedRandom;

static UNUSED_RANDOM: UnusedRandom = UnusedRandom;
static DRAWS: AtomicUsize = AtomicUsize::new(0);

impl SecureRandom for UnusedRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), CryptoError> {
        DRAWS.fetch_add(1, Ordering::SeqCst);
        from_feature_flags()
            .secure_random
            .expect("feature flag provider has a random source")
            .fill(buf)
    }
}
