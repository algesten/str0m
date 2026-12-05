//! Self-signed DTLS certificates, made with RustCrypto.

use std::str::FromStr;
use std::time::Duration;

use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::EncodePrivateKey;
use str0m_proto::crypto::SecureRandom;
use str0m_proto::crypto::dtls::DtlsCert;
use x509_cert::TbsCertificate;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::der::Encode;
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::time::Validity;

use crate::RustCryptoSecureRandom;

const SUBJECT: &str = "CN=DTLS Peer,O=DTLS";
const VALIDITY: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// Makes an ECDSA P-256 key and a self-signed certificate for it, valid for a
/// year: the certificate DER and the PKCS#8 DER of the key.
pub(crate) fn self_signed_certificate() -> Option<DtlsCert> {
    let key = signing_key()?;
    let serial = serial_number()?;
    let validity = Validity::from_now(VALIDITY).ok()?;
    let subject = Name::from_str(SUBJECT).ok()?;
    let public_key = SubjectPublicKeyInfoOwned::from_key(key.verifying_key()).ok()?;
    let certificate = CertificateBuilder::new(SelfSigned(subject), serial, validity, public_key)
        .ok()?
        .build::<_, DerSignature>(&key)
        .ok()?;

    Some(DtlsCert {
        certificate: certificate.to_der().ok()?,
        private_key: key.to_pkcs8_der().ok()?.as_bytes().to_vec(),
    })
}

/// A key from random bytes. Those are a valid P-256 secret key unless they are
/// zero or not below the group order, which almost never happens: then it
/// draws again.
fn signing_key() -> Option<SigningKey> {
    for _ in 0..8 {
        let mut secret = [0; 32];
        RustCryptoSecureRandom.fill(&mut secret).ok()?;
        if let Ok(key) = SigningKey::from_slice(&secret) {
            return Some(key);
        }
    }
    None
}

/// A random positive 16-byte serial number. It must be unique across
/// processes and machines for Firefox. See: https://github.com/algesten/str0m/issues/517
fn serial_number() -> Option<SerialNumber> {
    let mut serial = [0; 16];
    RustCryptoSecureRandom.fill(&mut serial).ok()?;
    // Clear the sign bit, and set the next one so the encoding keeps all 16 bytes.
    serial[0] = (serial[0] & 0x7f) | 0x40;
    SerialNumber::new(&serial).ok()
}

/// A certificate that is its own issuer, with no extensions.
struct SelfSigned(Name);

impl BuilderProfile for SelfSigned {
    fn get_issuer(&self, subject: &Name) -> Name {
        subject.clone()
    }

    fn get_subject(&self) -> Name {
        self.0.clone()
    }

    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        _tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        Ok(vec![])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::pkcs8::DecodePrivateKey;
    use x509_cert::Certificate;
    use x509_cert::der::Decode;

    #[test]
    fn makes_a_certificate_for_its_key() {
        let cert = self_signed_certificate().unwrap();
        let parsed = Certificate::from_der(&cert.certificate).unwrap();
        let tbs = parsed.tbs_certificate();
        let key = SigningKey::from_pkcs8_der(&cert.private_key).unwrap();
        let public_key = SubjectPublicKeyInfoOwned::from_key(key.verifying_key()).unwrap();
        assert_eq!(tbs.subject_public_key_info(), &public_key);
        assert_eq!(tbs.issuer(), tbs.subject());
        assert_eq!(tbs.serial_number().as_bytes().len(), 16);

        let other = self_signed_certificate().unwrap();
        assert_ne!(cert.certificate, other.certificate);
    }
}
