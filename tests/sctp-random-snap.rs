use str0m::channel::SctpInitData;
use str0m::crypto::{CryptoError, CryptoProvider, SecureRandom, from_feature_flags};

// sctp-proto holds one random source per process, so this is the only test in this file.
#[test]
fn snap_init_returns_error_when_random_is_unavailable() {
    CryptoProvider::install_default(CryptoProvider {
        secure_random: Some(&FAILING_RANDOM),
        ..from_feature_flags()
    });

    let err = SctpInitData::new().local_init_chunk().unwrap_err();
    assert!(err.to_string().contains("no entropy"), "{err}");
}

#[derive(Debug)]
struct FailingRandom;

static FAILING_RANDOM: FailingRandom = FailingRandom;

impl SecureRandom for FailingRandom {
    fn fill(&self, _buf: &mut [u8]) -> Result<(), CryptoError> {
        Err(CryptoError::Other("no entropy".into()))
    }
}
