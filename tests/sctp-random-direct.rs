use std::sync::Arc;
use std::time::Instant;

use str0m::Rtc;
use str0m::crypto::{CryptoError, CryptoProvider, SecureRandom, from_feature_flags};

// sctp-proto holds one random source per process, so this is the only test in this file.
#[test]
fn direct_sctp_start_reports_unavailable_random() {
    // Only SCTP should see the failing source. str0m's other draws, such as the ICE credentials
    // made while building the `Rtc`, use a working fill installed first.
    str0m_proto::set_fill(fastrand::fill);

    let mut rtc = Rtc::builder()
        .set_crypto_provider(Arc::new(CryptoProvider {
            secure_random: Some(&FAILING_RANDOM),
            ..from_feature_flags()
        }))
        .build(Instant::now());

    for client in [true, false] {
        let error = rtc.direct_api().start_sctp(client).unwrap_err();
        assert!(error.to_string().contains("no entropy"));
    }
}

#[derive(Debug)]
struct FailingRandom;

static FAILING_RANDOM: FailingRandom = FailingRandom;

impl SecureRandom for FailingRandom {
    fn fill(&self, _buf: &mut [u8]) -> Result<(), CryptoError> {
        Err(CryptoError::Other("no entropy".into()))
    }
}
