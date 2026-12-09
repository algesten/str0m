//! DTLS implementation using dimpl with Apple CommonCrypto backend.

use dimpl::{Config, Dtls, DtlsCertificate};
use security_framework::access_control::SecAccessControl;
use security_framework::key::{GenerateKeyOptions, KeyType, SecKey};
use std::sync::Arc;
use std::time::Instant;
use str0m_proto::crypto::CryptoError;
use str0m_proto::crypto::DtlsVersion;
use str0m_proto::crypto::dtls::ProtocolVersion;
use str0m_proto::crypto::dtls::{DtlsCert, DtlsImplError, DtlsInstance, DtlsOutput, DtlsProvider};

// Certificate Generation

fn generate_certificate_impl() -> Result<DtlsCert, CryptoError> {
    // Generate EC P-256 key pair using Security framework
    let mut options = GenerateKeyOptions::default();
    options.set_key_type(KeyType::ec());
    options.set_size_in_bits(256);
    let access_control = SecAccessControl::create_with_flags(0)
        .map_err(|e| CryptoError::Other(format!("Failed to create access control: {e}")))?;
    options.set_access_control(access_control);

    let private_key = SecKey::new(&options)
        .map_err(|e| CryptoError::Other(format!("Failed to generate key pair: {e}")))?;

    // Get the public key
    let public_key = private_key
        .public_key()
        .ok_or_else(|| CryptoError::Other("Failed to get public key".to_string()))?;

    // Export the private key using the safe wrapper.
    // For EC P-256, Apple exports: 04 || X (32 bytes) || Y (32 bytes) || D (32 bytes) = 97 bytes
    let private_key_data = private_key
        .external_representation()
        .ok_or_else(|| CryptoError::Other("Failed to export private key".into()))?;

    // Export the public key using the safe wrapper.
    // For EC P-256, Apple exports: 04 || X (32 bytes) || Y (32 bytes) = 65 bytes
    let public_key_data = public_key
        .external_representation()
        .ok_or_else(|| CryptoError::Other("Failed to export public key".into()))?;

    let mut serial = [0u8; 16];
    security_framework::random::SecRandom::default()
        .copy_bytes(&mut serial)
        .map_err(|_| CryptoError::Other("Failed to generate random serial".into()))?;
    serial[0] &= 0x7F; // Ensure positive

    let certificate = crate::cert::build_self_signed_certificate(
        "WebRTC",
        serial,
        public_key_data.bytes(),
        |tbs_certificate| {
            // Sign using ECDSA with SHA-256 directly with the generated key
            private_key
                .create_signature(
                    security_framework::key::Algorithm::ECDSASignatureMessageX962SHA256,
                    tbs_certificate,
                )
                .map_err(|e| CryptoError::Other(format!("Failed to sign: {e}")))
        },
    )?;

    // Apple exports private key as: 04 || X (32 bytes) || Y (32 bytes) || D (32 bytes) = 97 bytes for P-256
    // Apple exports public key as: 04 || X (32 bytes) || Y (32 bytes) = 65 bytes for P-256
    // We need just the D (private scalar) for SEC1 format
    let private_scalar = &private_key_data.bytes()[65..].try_into().map_err(|err| {
        CryptoError::Other(format!("Unexpected Apple private key contents: {err:?}"))
    })?;
    let private_key_der = crate::cert::build_pkcs8(private_scalar, public_key_data.bytes())?;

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

        // Create a dimpl Config with Apple CommonCrypto crypto provider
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
            .with_crypto_provider(crate::dimpl_provider::default_provider())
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

    fn new_dtls_psk(
        &self,
        psk: &[u8],
        now: Instant,
        mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        str0m_proto::crypto::dtls::new_dtls13_psk(
            crate::dimpl_provider::default_provider(),
            psk,
            now,
            mtu,
        )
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
    use super::*;

    #[test]
    fn generate_self_signed_certificate() {
        let cert = super::generate_certificate_impl().unwrap();
        assert_eq!(150, cert.private_key.len());
    }

    #[test]
    fn apple_crypto_dtls13_psk_handshake() {
        let now = Instant::now();
        let psk = [0x61u8; 32];
        let provider = AppleCryptoDtlsProvider;
        let mut client = provider.new_dtls_psk(&psk, now, Some(1150)).unwrap();
        let mut server = provider.new_dtls_psk(&psk, now, Some(1150)).unwrap();
        client.set_active(true);
        server.set_active(false);
        client.handle_timeout(now).unwrap();
        server.handle_timeout(now).unwrap();

        let (mut c_conn, mut s_conn) = (false, false);
        let mut buf = [0u8; 2048];
        for _ in 0..8 {
            let mut to_server = Vec::new();
            loop {
                match client.poll_output(&mut buf) {
                    DtlsOutput::Packet(p) => to_server.push(p.to_vec()),
                    DtlsOutput::Connected => c_conn = true,
                    DtlsOutput::Timeout(_) => break,
                    _ => {}
                }
            }
            for pkt in to_server {
                server.handle_packet(&pkt).unwrap();
            }

            let mut to_client = Vec::new();
            loop {
                match server.poll_output(&mut buf) {
                    DtlsOutput::Packet(p) => to_client.push(p.to_vec()),
                    DtlsOutput::Connected => s_conn = true,
                    DtlsOutput::Timeout(_) => break,
                    _ => {}
                }
            }
            for pkt in to_client {
                client.handle_packet(&pkt).unwrap();
            }
            if c_conn && s_conn {
                break;
            }
        }
        assert!(c_conn && s_conn);
        assert_eq!(client.protocol_version(), Some(ProtocolVersion::DTLS1_3));
        assert_eq!(server.protocol_version(), Some(ProtocolVersion::DTLS1_3));
    }
}
