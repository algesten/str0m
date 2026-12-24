//! ECDSA signing and key loading using CryptoKit, with ASN.1 parsing in Rust.

use der::Decode;
use dimpl::crypto::{Buf, HashAlgorithm, KeyProvider};
use dimpl::crypto::{SignatureAlgorithm, SignatureVerifier, SigningKey as SigningKeyTrait};
use dimpl::{CryptoError, CryptoOperation};
use spki::ObjectIdentifier;
use x509_cert::Certificate as X509Certificate;

use crate::platform_crypto;

struct EcdsaSigningKey {
    key: platform_crypto::EcKey,
    curve: platform_crypto::EcCurve,
}

impl std::fmt::Debug for EcdsaSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcdsaSigningKey")
            .field("curve", &self.curve)
            .finish_non_exhaustive()
    }
}

impl SigningKeyTrait for EcdsaSigningKey {
    fn sign(
        &mut self,
        data: &[u8],
        hash_alg: HashAlgorithm,
        out: &mut Buf,
    ) -> Result<(), CryptoError> {
        let key_hash = self.hash_algorithm();
        if hash_alg != key_hash {
            return Err(CryptoError::SigningKeyHashMismatch {
                key_hash,
                requested: hash_alg,
            });
        }
        let hash = match hash_alg {
            HashAlgorithm::SHA256 => platform_crypto::EcHash::Sha256,
            HashAlgorithm::SHA384 => platform_crypto::EcHash::Sha384,
            _ => unreachable!("signing policy only permits SHA-256 or SHA-384"),
        };
        let mut signature = [0; 104];
        let signature = self
            .key
            .sign(hash, data, &mut signature)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::Sign))?;
        out.clear();
        out.extend_from_slice(signature);
        Ok(())
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        match self.curve {
            platform_crypto::EcCurve::P256 => HashAlgorithm::SHA256,
            platform_crypto::EcCurve::P384 => HashAlgorithm::SHA384,
        }
    }

    fn supported_hash_algorithms(&self) -> &[HashAlgorithm] {
        // Keep the provider's existing curve/hash signing policy.
        match self.curve {
            platform_crypto::EcCurve::P256 => &[HashAlgorithm::SHA256],
            platform_crypto::EcCurve::P384 => &[HashAlgorithm::SHA384],
        }
    }
}

#[derive(Debug)]
pub(super) struct AppleCryptoKeyProvider;

impl KeyProvider for AppleCryptoKeyProvider {
    fn load_private_key(&self, key_der: &[u8]) -> Result<Box<dyn SigningKeyTrait>, CryptoError> {
        if let Ok(pem) = std::str::from_utf8(key_der) {
            if pem.contains("-----BEGIN") {
                let (_, doc) = pkcs8::SecretDocument::from_pem(pem)
                    .map_err(|_| CryptoError::InvalidPrivateKey)?;
                return self.load_private_key(doc.as_bytes());
            }
        }

        let (curve, key) = load_ec_key(key_der).map_err(|_| CryptoError::InvalidPrivateKey)?;
        Ok(Box::new(EcdsaSigningKey { key, curve }))
    }
}

fn load_ec_key(key_der: &[u8]) -> Result<(platform_crypto::EcCurve, platform_crypto::EcKey), ()> {
    let pkcs8 = pkcs8::PrivateKeyInfoRef::from_der(key_der).ok();
    let (sec1_der, outer_curve) = if let Some(info) = &pkcs8 {
        if info.algorithm.oid != OID_EC_PUBLIC_KEY {
            return Err(());
        }
        let curve = info
            .algorithm
            .parameters
            .map(|p| p.decode_as::<ObjectIdentifier>().map_err(|_| ()))
            .transpose()?;
        (info.private_key.as_bytes(), curve)
    } else {
        (key_der, None)
    };
    let ec_key = sec1::EcPrivateKey::try_from(sec1_der).map_err(|_| ())?;
    let inner_curve = ec_key.parameters.map(|p| match p {
        sec1::EcParameters::NamedCurve(oid) => oid,
    });
    if let (Some(outer), Some(inner)) = (outer_curve, inner_curve) {
        if outer != inner {
            return Err(());
        }
    }

    let curve = match outer_curve.or(inner_curve) {
        Some(OID_P256) => platform_crypto::EcCurve::P256,
        Some(OID_P384) => platform_crypto::EcCurve::P384,
        Some(_) => return Err(()),
        None => match ec_key.private_key.len() {
            32 => platform_crypto::EcCurve::P256,
            48 => platform_crypto::EcCurve::P384,
            _ => return Err(()),
        },
    };
    let key = platform_crypto::EcKey::import(curve, ec_key.private_key).map_err(|_| ())?;
    // PKCS#8 v2 and the nested SEC1 key can each carry a public point.
    let outer_public = pkcs8.and_then(|info| info.public_key);
    if ec_key.public_key.is_some() || outer_public.is_some() {
        let mut derived_public = [0; 97];
        let derived = key.public_key(&mut derived_public).map_err(|_| ())?;
        let inner_mismatch = ec_key.public_key.is_some_and(|point| point != derived);
        let outer_mismatch = outer_public.is_some_and(|point| point.as_bytes() != Some(derived));
        if inner_mismatch || outer_mismatch {
            return Err(());
        }
    }
    Ok((curve, key))
}

const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");

#[derive(Debug)]
pub(super) struct AppleCryptoSignatureVerifier;

impl SignatureVerifier for AppleCryptoSignatureVerifier {
    fn verify_signature(
        &self,
        cert_der: &[u8],
        data: &[u8],
        signature: &[u8],
        hash_alg: HashAlgorithm,
        sig_alg: SignatureAlgorithm,
    ) -> Result<(), CryptoError> {
        if sig_alg != SignatureAlgorithm::ECDSA {
            return Err(CryptoError::UnsupportedSignatureAlgorithm(sig_alg));
        }
        let cert =
            X509Certificate::from_der(cert_der).map_err(|_| CryptoError::CertificateParseFailed)?;
        let spki = cert.tbs_certificate().subject_public_key_info();
        if spki.algorithm.oid != OID_EC_PUBLIC_KEY {
            return Err(CryptoError::UnsupportedPublicKeyAlgorithm);
        }
        let public = spki
            .subject_public_key
            .as_bytes()
            .ok_or(CryptoError::InvalidSubjectPublicKey)?;
        let (curve, group) = match public.len() {
            65 => (platform_crypto::EcCurve::P256, dimpl::NamedGroup::Secp256r1),
            97 => (platform_crypto::EcCurve::P384, dimpl::NamedGroup::Secp384r1),
            _ => return Err(CryptoError::InvalidSubjectPublicKey),
        };
        let hash = match hash_alg {
            HashAlgorithm::SHA256 => platform_crypto::EcHash::Sha256,
            HashAlgorithm::SHA384 => platform_crypto::EcHash::Sha384,
            _ => {
                return Err(CryptoError::UnsupportedSignaturePair {
                    signature: sig_alg,
                    hash: hash_alg,
                });
            }
        };
        platform_crypto::ec_verify(curve, hash, public, data, signature).map_err(
            |error| match error {
                platform_crypto::Error::InvalidKey => CryptoError::InvalidSubjectPublicKey,
                _ => CryptoError::SignatureVerificationFailed {
                    signature: sig_alg,
                    hash: hash_alg,
                    group,
                },
            },
        )
    }
}

pub(super) static KEY_PROVIDER: AppleCryptoKeyProvider = AppleCryptoKeyProvider;
pub(super) static SIGNATURE_VERIFIER: AppleCryptoSignatureVerifier = AppleCryptoSignatureVerifier;

#[cfg(test)]
mod tests {
    use crate::cert;

    use super::*;
    use der::Encode;

    #[test]
    fn loads_sec1_pkcs8_and_pem_for_both_curves() {
        for (curve, oid, hash) in [
            (
                platform_crypto::EcCurve::P256,
                OID_P256,
                HashAlgorithm::SHA256,
            ),
            (
                platform_crypto::EcCurve::P384,
                OID_P384,
                HashAlgorithm::SHA384,
            ),
        ] {
            let original =
                platform_crypto::EcKey::generate(curve, platform_crypto::EcKeyPurpose::Signing)
                    .unwrap();
            let mut scalar_buffer = zeroize::Zeroizing::new([0; 48]);
            let scalar = original.private_scalar(scalar_buffer.as_mut()).unwrap();
            let mut public_buffer = [0; 97];
            let public = original.public_key(&mut public_buffer).unwrap();
            for include_public in [false, true] {
                let sec1 = zeroize::Zeroizing::new(
                    sec1::EcPrivateKey {
                        private_key: scalar,
                        parameters: Some(sec1::EcParameters::NamedCurve(oid)),
                        public_key: include_public.then_some(public),
                    }
                    .to_der()
                    .unwrap(),
                );
                let info = pkcs8::PrivateKeyInfo::<_, _, der::asn1::BitStringRef<'_>>::new(
                    spki::AlgorithmIdentifier {
                        oid: OID_EC_PUBLIC_KEY,
                        parameters: Some(oid),
                    },
                    der::asn1::OctetStringRef::new(&sec1).unwrap(),
                );
                let pkcs8 = zeroize::Zeroizing::new(info.to_der().unwrap());
                let doc = pkcs8::SecretDocument::try_from(pkcs8.as_slice()).unwrap();
                let pem = doc.to_pem("PRIVATE KEY", der::pem::LineEnding::LF).unwrap();
                for encoded in [sec1.as_slice(), pkcs8.as_slice(), pem.as_bytes()] {
                    let mut key = KEY_PROVIDER.load_private_key(encoded).unwrap();
                    assert_eq!(key.hash_algorithm(), hash);
                    assert_eq!(key.supported_hash_algorithms(), &[hash]);
                    let mut signature = Buf::new();
                    key.sign(b"message", hash, &mut signature).unwrap();
                    platform_crypto::ec_verify(
                        curve,
                        match hash {
                            HashAlgorithm::SHA256 => platform_crypto::EcHash::Sha256,
                            HashAlgorithm::SHA384 => platform_crypto::EcHash::Sha384,
                            _ => unreachable!(),
                        },
                        public,
                        b"message",
                        &signature,
                    )
                    .unwrap();
                    let wrong_hash = if hash == HashAlgorithm::SHA256 {
                        HashAlgorithm::SHA384
                    } else {
                        HashAlgorithm::SHA256
                    };
                    let saved = signature.to_vec();
                    assert_eq!(
                        key.sign(b"message", wrong_hash, &mut signature),
                        Err(CryptoError::SigningKeyHashMismatch {
                            key_hash: hash,
                            requested: wrong_hash,
                        })
                    );
                    assert_eq!(signature.as_ref(), saved);
                }
            }
        }
    }

    #[test]
    fn rejects_invalid_private_keys_and_inconsistent_components() {
        assert!(matches!(
            KEY_PROVIDER.load_private_key(b"not a private key"),
            Err(CryptoError::InvalidPrivateKey)
        ));
        assert!(matches!(
            KEY_PROVIDER.load_private_key(b"-----BEGIN PRIVATE KEY-----\ninvalid"),
            Err(CryptoError::InvalidPrivateKey)
        ));
        for (curve, oid) in [
            (platform_crypto::EcCurve::P256, OID_P256),
            (platform_crypto::EcCurve::P384, OID_P384),
        ] {
            let key =
                platform_crypto::EcKey::generate(curve, platform_crypto::EcKeyPurpose::Signing)
                    .unwrap();
            let mut scalar_buffer = zeroize::Zeroizing::new([0; 48]);
            let scalar = key.private_scalar(scalar_buffer.as_mut()).unwrap();
            let mut public_buffer = [0; 97];
            let public = key.public_key(&mut public_buffer).unwrap();
            let mut other_public_buffer = [0; 97];
            let other_public =
                platform_crypto::EcKey::generate(curve, platform_crypto::EcKeyPurpose::Signing)
                    .unwrap()
                    .public_key(&mut other_public_buffer)
                    .unwrap();
            // PKCS#8 v2 can carry a public point outside the SEC1 key.
            let sec1 = zeroize::Zeroizing::new(
                sec1::EcPrivateKey {
                    private_key: scalar,
                    parameters: None,
                    public_key: None,
                }
                .to_der()
                .unwrap(),
            );
            let mut info = pkcs8::PrivateKeyInfo::new(
                spki::AlgorithmIdentifier {
                    oid: OID_EC_PUBLIC_KEY,
                    parameters: Some(oid),
                },
                der::asn1::OctetStringRef::new(&sec1).unwrap(),
            );
            info.public_key = Some(der::asn1::BitStringRef::from_bytes(public).unwrap());
            let matching = zeroize::Zeroizing::new(info.to_der().unwrap());
            assert!(KEY_PROVIDER.load_private_key(&matching).is_ok());
            info.public_key = Some(der::asn1::BitStringRef::from_bytes(other_public).unwrap());
            let conflicting = zeroize::Zeroizing::new(info.to_der().unwrap());
            assert!(matches!(
                KEY_PROVIDER.load_private_key(&conflicting),
                Err(CryptoError::InvalidPrivateKey)
            ));

            let mut off_curve = vec![0; public.len()];
            off_curve[0] = 4;
            let mut wrong_prefix = public.to_vec();
            wrong_prefix[0] = 2;
            for invalid_public in [other_public, &off_curve, &wrong_prefix] {
                let der = zeroize::Zeroizing::new(
                    sec1::EcPrivateKey {
                        private_key: scalar,
                        parameters: Some(sec1::EcParameters::NamedCurve(oid)),
                        public_key: Some(invalid_public),
                    }
                    .to_der()
                    .unwrap(),
                );
                assert!(matches!(
                    KEY_PROVIDER.load_private_key(&der),
                    Err(CryptoError::InvalidPrivateKey)
                ));
            }
            for invalid_scalar in [
                vec![0; curve.scalar_len()],
                vec![0xff; curve.scalar_len()],
                vec![1; curve.scalar_len() - 1],
            ] {
                let der = sec1::EcPrivateKey {
                    private_key: &invalid_scalar,
                    parameters: Some(sec1::EcParameters::NamedCurve(oid)),
                    public_key: Some(public),
                }
                .to_der()
                .unwrap();
                assert!(matches!(
                    KEY_PROVIDER.load_private_key(&der),
                    Err(CryptoError::InvalidPrivateKey)
                ));
            }
        }
    }

    #[test]
    fn rejects_conflicting_or_unsupported_curve_metadata() {
        let key = platform_crypto::EcKey::generate(
            platform_crypto::EcCurve::P256,
            platform_crypto::EcKeyPurpose::Signing,
        )
        .unwrap();
        let mut scalar_buffer = zeroize::Zeroizing::new([0; 32]);
        let scalar = key.private_scalar(scalar_buffer.as_mut()).unwrap();
        let mut public_buffer = [0; 97];
        let public = key.public_key(&mut public_buffer).unwrap();
        for (outer_algorithm, outer_curve, inner_curve) in [
            (OID_EC_PUBLIC_KEY, OID_P256, OID_P384),
            (OID_EC_PUBLIC_KEY, OID_EC_PUBLIC_KEY, OID_P256),
            (OID_P256, OID_P256, OID_P256),
        ] {
            let sec1 = zeroize::Zeroizing::new(
                sec1::EcPrivateKey {
                    private_key: scalar,
                    parameters: Some(sec1::EcParameters::NamedCurve(inner_curve)),
                    public_key: Some(public),
                }
                .to_der()
                .unwrap(),
            );
            let info = pkcs8::PrivateKeyInfo::<_, _, der::asn1::BitStringRef<'_>>::new(
                spki::AlgorithmIdentifier {
                    oid: outer_algorithm,
                    parameters: Some(outer_curve),
                },
                der::asn1::OctetStringRef::new(&sec1).unwrap(),
            );
            let encoded = zeroize::Zeroizing::new(info.to_der().unwrap());
            assert!(matches!(
                KEY_PROVIDER.load_private_key(&encoded),
                Err(CryptoError::InvalidPrivateKey)
            ));
        }
    }

    #[test]
    fn verification_maps_invalid_keys_and_signatures() {
        let key = platform_crypto::EcKey::generate(
            platform_crypto::EcCurve::P256,
            platform_crypto::EcKeyPurpose::Signing,
        )
        .unwrap();
        let mut public_buffer = [0; 97];
        let public = key.public_key(&mut public_buffer).unwrap();
        for hash in [HashAlgorithm::SHA256, HashAlgorithm::SHA384] {
            let ec_hash = if hash == HashAlgorithm::SHA256 {
                platform_crypto::EcHash::Sha256
            } else {
                platform_crypto::EcHash::Sha384
            };
            let mut signature_buffer = [0; 104];
            let signature = key
                .sign(ec_hash, b"message", &mut signature_buffer)
                .unwrap();
            let cert = cert::build_self_signed_certificate("test", [1; 16], public, |tbs| {
                Ok(key
                    .sign(platform_crypto::EcHash::Sha256, tbs, &mut [0; 72])
                    .unwrap()
                    .to_vec())
            })
            .unwrap();
            SIGNATURE_VERIFIER
                .verify_signature(
                    &cert,
                    b"message",
                    signature,
                    hash,
                    SignatureAlgorithm::ECDSA,
                )
                .unwrap();
            for invalid in [&[][..], &[0; 8], &signature[..signature.len() - 1]] {
                assert_eq!(
                    SIGNATURE_VERIFIER.verify_signature(
                        &cert,
                        b"message",
                        invalid,
                        hash,
                        SignatureAlgorithm::ECDSA,
                    ),
                    Err(CryptoError::SignatureVerificationFailed {
                        signature: SignatureAlgorithm::ECDSA,
                        hash,
                        group: dimpl::NamedGroup::Secp256r1,
                    })
                );
            }
            let mut off_curve = [0; 65];
            off_curve[0] = 4;
            let invalid_cert =
                cert::build_self_signed_certificate("test", [1; 16], &off_curve, |tbs| {
                    Ok(key
                        .sign(platform_crypto::EcHash::Sha256, tbs, &mut [0; 72])
                        .unwrap()
                        .to_vec())
                })
                .unwrap();
            assert_eq!(
                SIGNATURE_VERIFIER.verify_signature(
                    &invalid_cert,
                    b"message",
                    signature,
                    hash,
                    SignatureAlgorithm::ECDSA,
                ),
                Err(CryptoError::InvalidSubjectPublicKey)
            );
        }
    }
}
