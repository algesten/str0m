use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use str0m::crypto::{CryptoError, CryptoProvider, SecureRandom, from_feature_flags};
use str0m::{IceCreds, Rtc};

// str0m-proto holds one random source per process, so this is the only test in this file.
#[test]
fn ice_credentials_and_ids_come_from_the_first_provider() {
    let now = Instant::now();
    let _first = Rtc::builder()
        .set_crypto_provider(Arc::new(CryptoProvider {
            secure_random: Some(&ONES_RANDOM),
            ..from_feature_flags()
        }))
        .build(now);
    assert!(
        DRAWS.load(Ordering::SeqCst) > 0,
        "the first Rtc draws its ICE credentials from its provider"
    );

    let _second = Rtc::builder()
        .set_crypto_provider(Arc::new(CryptoProvider {
            secure_random: Some(&UNUSED_RANDOM),
            ..from_feature_flags()
        }))
        .build(now);

    // Every byte the first provider gives is 1, which picks the first ICE character.
    let creds = IceCreds::new();
    assert!(creds.ufrag.bytes().all(|b| b == b'a'), "{}", creds.ufrag);
    assert!(creds.pass.bytes().all(|b| b == b'a'), "{}", creds.pass);
}

static DRAWS: AtomicUsize = AtomicUsize::new(0);
static ONES_RANDOM: OnesRandom = OnesRandom;
static UNUSED_RANDOM: UnusedRandom = UnusedRandom;

/// Counts the draws and fills with 1, so that numeric ids are never 0.
#[derive(Debug)]
struct OnesRandom;

impl SecureRandom for OnesRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), CryptoError> {
        DRAWS.fetch_add(1, Ordering::SeqCst);
        buf.fill(1);
        Ok(())
    }
}

#[derive(Debug)]
struct UnusedRandom;

impl SecureRandom for UnusedRandom {
    fn fill(&self, _buf: &mut [u8]) -> Result<(), CryptoError> {
        panic!("only the first configured random source is used");
    }
}
