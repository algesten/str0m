use jiff::Timestamp;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use str0m::Rtc;
use str0m::crypto::{CryptoError, CryptoProvider, SecureRandom, from_feature_flags};
use str0m::media::{Direction, MediaKind};

const T0: Timestamp = Timestamp::UNIX_EPOCH;

// The process-wide source is shared by both peers and isolated in this test binary.
#[test]
fn sdp_entropy_error_does_not_apply_media_changes() {
    let now = T0;
    let mut caller = Rtc::builder()
        .set_crypto_provider(Arc::new(CryptoProvider {
            secure_random: Some(&CONTROLLED_RANDOM),
            ..from_feature_flags()
        }))
        .build(now);
    let mut callee = Rtc::new(now);

    let mut change = caller.sdp_api();
    let mid = change.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None);
    change.add_channel("data".into());
    let (offer, pending) = change.apply().unwrap();

    let mut failing_callee = Rtc::new(now);
    RNG_AVAILABLE.store(false, Ordering::SeqCst);
    let offer_err = failing_callee
        .sdp_api()
        .accept_offer(offer.clone().into())
        .unwrap_err();

    RNG_AVAILABLE.store(true, Ordering::SeqCst);
    let answer = callee.sdp_api().accept_offer(offer).unwrap();

    RNG_AVAILABLE.store(false, Ordering::SeqCst);
    let answer_err = caller.sdp_api().accept_answer(pending, answer).unwrap_err();

    assert!(offer_err.to_string().contains("no entropy"));
    assert!(answer_err.to_string().contains("no entropy"));
    assert_eq!(
        (
            failing_callee.media(mid).is_some(),
            caller.media(mid).is_some()
        ),
        (false, false),
        "entropy failures must not apply offer or answer media changes"
    );
}

static RNG_AVAILABLE: AtomicBool = AtomicBool::new(true);
static CONTROLLED_RANDOM: ControlledRandom = ControlledRandom;

#[derive(Debug)]
struct ControlledRandom;

impl SecureRandom for ControlledRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), CryptoError> {
        if !RNG_AVAILABLE.load(Ordering::SeqCst) {
            return Err(CryptoError::Other("no entropy".into()));
        }
        from_feature_flags().secure_random.unwrap().fill(buf)
    }
}
