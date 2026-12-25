//! A DTLS output larger than the poll buffer makes `Rtc` grow the buffer and poll again.
#![cfg(any(
    feature = "aws-lc-rs",
    feature = "rust-crypto",
    feature = "openssl",
    feature = "openssl-dimpl",
    feature = "wincrypto",
    feature = "apple-crypto",
))]

use std::sync::Arc;
use std::time::{Duration, Instant};

use str0m::crypto::dtls::{DtlsCert, DtlsImplError, DtlsInstance, DtlsOutput};
use str0m::crypto::dtls::{DtlsProvider, DtlsVersion, ProtocolVersion};
use str0m::crypto::{CryptoError, Fingerprint};
use str0m::{Output, Rtc, RtcError};

#[test]
fn peer_certificate_larger_than_poll_buffer_is_verified() {
    let (mut rtc, expected) = rtc_with_dtls(&HINTS_CERT_LEN);

    assert!(matches!(rtc.poll_output(), Ok(Output::Timeout(_))));
    assert!(rtc.is_alive());
    assert_eq!(rtc.direct_api().remote_dtls_fingerprint(), Some(&expected));
}

#[test]
fn size_hint_that_does_not_grow_the_buffer_is_an_error() {
    let (mut rtc, _) = rtc_with_dtls(&HINTS_BUFFER_LEN);

    let error = rtc.poll_output().unwrap_err();
    assert!(matches!(error, RtcError::Dtls(_)));
    assert!(error.to_string().contains("BufferTooSmall"));
}

/// Builds an `Rtc` in the passive DTLS role whose DTLS backend is a `FakeDtls`, and
/// returns it with the fingerprint of the certificate that backend reports.
fn rtc_with_dtls(dtls_provider: &'static FakeDtlsProvider) -> (Rtc, Fingerprint) {
    let mut crypto = str0m::crypto::from_feature_flags();
    crypto.dtls_provider = dtls_provider;
    let expected = Fingerprint {
        hash_func: "sha-256".into(),
        bytes: crypto
            .sha256_provider
            .sha256(&[CERT_BYTE; CERT_LEN])
            .to_vec(),
    };

    let mut rtc = Rtc::builder()
        .set_crypto_provider(Arc::new(crypto))
        .build(Instant::now());
    rtc.direct_api().set_remote_fingerprint(expected.clone());
    rtc.direct_api().start_dtls(false).unwrap();

    (rtc, expected)
}

#[derive(Debug)]
struct FakeDtlsProvider(SizeHint);

/// What `FakeDtls` asks for when the peer certificate does not fit the poll buffer.
#[derive(Debug, Clone, Copy)]
enum SizeHint {
    /// The certificate length, as a correct backend does.
    CertLen,
    /// The length the buffer already has, which can never make progress.
    BufferLen,
}

impl DtlsProvider for FakeDtlsProvider {
    fn generate_certificate(&self) -> Option<DtlsCert> {
        Some(DtlsCert {
            certificate: vec![0],
            private_key: vec![0],
        })
    }

    fn new_dtls(
        &self,
        _cert: &DtlsCert,
        _now: Instant,
        _dtls_version: DtlsVersion,
        _mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        Ok(Box::new(FakeDtls {
            size_hint: self.0,
            too_small_at: None,
            cert_delivered: false,
        }))
    }
}

/// A DTLS backend that has one output: a peer certificate of `CERT_LEN` bytes.
#[derive(Debug)]
struct FakeDtls {
    size_hint: SizeHint,
    /// Length of the poll buffer when it last was too small for the certificate.
    too_small_at: Option<usize>,
    cert_delivered: bool,
}

impl DtlsInstance for FakeDtls {
    fn set_active(&mut self, _active: bool) {}

    fn handle_packet(&mut self, _packet: &[u8]) -> Result<(), DtlsImplError> {
        Ok(())
    }

    fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> DtlsOutput<'a> {
        if self.cert_delivered {
            return DtlsOutput::Timeout(Instant::now() + Duration::from_secs(3600));
        }

        if buf.len() < CERT_LEN {
            let same_buffer_again = self.too_small_at == Some(buf.len());
            assert!(!same_buffer_again, "polled again without a larger buffer");
            self.too_small_at = Some(buf.len());

            let needed = match self.size_hint {
                SizeHint::CertLen => CERT_LEN,
                SizeHint::BufferLen => buf.len(),
            };
            return DtlsOutput::BufferTooSmall { needed };
        }

        let grew = self.too_small_at.is_some();
        assert!(
            grew,
            "the poll buffer fits CERT_LEN from the start; raise CERT_LEN"
        );

        self.cert_delivered = true;
        buf[..CERT_LEN].fill(CERT_BYTE);
        DtlsOutput::PeerCert(&buf[..CERT_LEN])
    }

    fn handle_timeout(&mut self, _now: Instant) -> Result<(), DtlsImplError> {
        Ok(())
    }

    fn send_application_data(&mut self, data: &[u8]) -> Result<usize, DtlsImplError> {
        Ok(data.len())
    }

    fn is_active(&self) -> bool {
        false
    }

    fn protocol_version(&self) -> Option<ProtocolVersion> {
        None
    }

    fn close(&mut self) -> Result<(), DtlsImplError> {
        Ok(())
    }
}

/// Larger than the 2000 bytes `Rtc` starts its DTLS poll buffer with.
const CERT_LEN: usize = 3000;

const CERT_BYTE: u8 = 0x41;

static HINTS_CERT_LEN: FakeDtlsProvider = FakeDtlsProvider(SizeHint::CertLen);

static HINTS_BUFFER_LEN: FakeDtlsProvider = FakeDtlsProvider(SizeHint::BufferLen);
