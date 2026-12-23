//! DTLS implementation using dimpl with Apple CryptoKit backend.

use dimpl::{Config, Dtls, DtlsCertificate};
use std::sync::Arc;
use std::time::Instant;
use str0m_proto::crypto::CryptoError;
use str0m_proto::crypto::DtlsVersion;
use str0m_proto::crypto::dtls::ProtocolVersion;
use str0m_proto::crypto::dtls::{DtlsCert, DtlsImplError, DtlsInstance, DtlsOutput, DtlsProvider};

use crate::cert;
use crate::dimpl_provider;
use crate::platform_crypto;

// Certificate Generation

fn generate_certificate_impl() -> Result<DtlsCert, CryptoError> {
    let private_key = platform_crypto::EcKey::generate(
        platform_crypto::EcCurve::P256,
        platform_crypto::EcKeyPurpose::Signing,
    )
    .map_err(|e| CryptoError::Other(format!("Failed to generate key pair: {e:?}")))?;
    let mut public_key = [0; 65];
    let public_key = private_key
        .public_key(&mut public_key)
        .map_err(|e| CryptoError::Other(format!("Failed to export public key: {e:?}")))?;

    let mut serial = [0u8; 16];
    platform_crypto::random(&mut serial)
        .map_err(|_| CryptoError::Other("Failed to generate random serial".into()))?;
    serial[0] &= 0x7F; // Ensure positive

    let mut signature = [0; 72];
    let signature = &mut signature;
    let signing_key = &private_key;
    let certificate = cert::build_self_signed_certificate(
        "WebRTC",
        serial,
        public_key,
        move |tbs_certificate| {
            signing_key
                .sign(platform_crypto::EcHash::Sha256, tbs_certificate, signature)
                .map_err(|e| CryptoError::Other(format!("Failed to sign: {e:?}")))
        },
    )?;

    let mut private_scalar = zeroize::Zeroizing::new([0; 32]);
    let private_scalar = private_key
        .private_scalar(private_scalar.as_mut())
        .map_err(|e| CryptoError::Other(format!("Failed to export private scalar: {e:?}")))?;
    let private_scalar = private_scalar.try_into().map_err(|err| {
        CryptoError::Other(format!(
            "Unexpected CryptoKit private key contents: {err:?}"
        ))
    })?;
    let private_key_der = cert::build_pkcs8(private_scalar, public_key)?;

    Ok(DtlsCert {
        certificate,
        private_key: private_key_der,
    })
}

// DTLS Provider Implementation
#[derive(Debug)]
pub(crate) struct AppleCryptoDtlsProvider;

impl DtlsProvider for AppleCryptoDtlsProvider {
    fn generate_certificate(&self) -> Option<DtlsCert> {
        generate_certificate_impl().ok()
    }

    fn new_dtls(
        &self,
        cert: &DtlsCert,
        now: Instant,
        dtls_version: DtlsVersion,
        mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        let dimpl_cert = DtlsCertificate {
            certificate: cert.certificate.clone(),
            private_key: cert.private_key.clone(),
        };

        // Create a dimpl Config with Apple CryptoKit crypto provider
        // ICE verifies return routability before DTLS, making server cookies redundant.
        let mut builder = Config::builder().use_server_cookie(false);
        if let Some(mtu) = mtu {
            builder = builder.mtu(mtu);
        }
        if self.is_test() {
            // We need the DTLS impl to be deterministic for the BWE tests.
            builder = builder.dangerously_set_rng_seed(42);
        }

        let config = builder
            .with_crypto_provider(dimpl_provider::default_provider())
            .build()
            .map_err(|e| CryptoError::Other(format!("dimpl config creation failed: {e}")))?;

        let config = Arc::new(config);
        let dtls = match dtls_version {
            DtlsVersion::Dtls12 => Dtls::new_12(config, dimpl_cert, now),
            DtlsVersion::Dtls13 => Dtls::new_13(config, dimpl_cert, now),
            DtlsVersion::Auto => Dtls::new_auto(config, dimpl_cert, now),
            _ => {
                return Err(CryptoError::Other(format!(
                    "Unsupported DTLS version: {dtls_version}"
                )));
            }
        };

        Ok(Box::new(AppleCryptoDtlsInstance { dtls }))
    }
}

// DTLS Instance Wrapper

struct AppleCryptoDtlsInstance {
    dtls: Dtls,
}

impl std::fmt::Debug for AppleCryptoDtlsInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppleCryptoDtlsInstance").finish()
    }
}

impl DtlsInstance for AppleCryptoDtlsInstance {
    fn set_active(&mut self, active: bool) {
        self.dtls.set_active(active);
    }

    fn handle_packet(&mut self, packet: &[u8]) -> Result<(), DtlsImplError> {
        self.dtls.handle_packet(packet)
    }

    fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> DtlsOutput<'a> {
        self.dtls.poll_output(buf)
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsImplError> {
        self.dtls.handle_timeout(now)
    }

    fn send_application_data(&mut self, data: &[u8]) -> Result<usize, DtlsImplError> {
        self.dtls.send_application_data(data)
    }

    fn is_active(&self) -> bool {
        self.dtls.is_active()
    }

    fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.dtls.protocol_version()
    }

    fn is_closing(&self) -> bool {
        self.dtls.is_closing()
    }

    fn is_closed(&self) -> bool {
        self.dtls.is_closed()
    }

    fn close(&mut self) -> Result<(), DtlsImplError> {
        self.dtls.close()
    }
}

#[cfg(test)]
mod tests {
    use crate::dimpl_provider;

    #[test]
    fn generate_self_signed_certificate() {
        use der::{Decode, Reader};
        use dimpl::crypto::{Buf, HashAlgorithm, SignatureAlgorithm};

        let cert = super::generate_certificate_impl().unwrap();
        assert_eq!(150, cert.private_key.len());
        let parsed = x509_cert::Certificate::from_der(&cert.certificate).unwrap();
        // Verify the original signed encoding, not X.509's normalized times.
        let sequence = der::asn1::AnyRef::from_der(&cert.certificate).unwrap();
        let tbs = der::SliceReader::new(sequence.value())
            .unwrap()
            .tlv_bytes()
            .unwrap();
        let provider = dimpl_provider::default_provider();
        provider
            .signature_verification
            .verify_signature(
                &cert.certificate,
                tbs,
                parsed.signature().as_bytes().unwrap(),
                HashAlgorithm::SHA256,
                SignatureAlgorithm::ECDSA,
            )
            .unwrap();
        let mut key = provider
            .key_provider
            .load_private_key(&cert.private_key)
            .unwrap();
        let mut signature = Buf::new();
        key.sign(b"roundtrip", HashAlgorithm::SHA256, &mut signature)
            .unwrap();
        provider
            .signature_verification
            .verify_signature(
                &cert.certificate,
                b"roundtrip",
                &signature,
                HashAlgorithm::SHA256,
                SignatureAlgorithm::ECDSA,
            )
            .unwrap();
    }
}
