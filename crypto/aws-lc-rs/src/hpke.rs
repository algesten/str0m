//! X-Wing hybrid PQ/T KEM (ML-KEM-768 + X25519) and HMAC-SHA256 for WARP + HPKE.
//!
//! Implements `draft-connolly-cfrg-xwing-kem` using AWS-LC-RS primitives:
//! - ML-KEM-768 (`aws_lc_rs::kem::ML_KEM_768`)
//! - X25519 (`aws_lc_rs::agreement::X25519`)
//! - SHA3-256 (`aws_lc_rs::digest::SHA3_256`) for the X-Wing combiner
//! - HMAC-SHA256 (`aws_lc_rs::hmac::HMAC_SHA256`) for RFC 9180 HKDF-SHA256

use std::fmt;
use std::panic::{RefUnwindSafe, UnwindSafe};

use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::digest::{Context as DigestContext, SHA3_256};
use aws_lc_rs::hmac;
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use str0m_proto::crypto::{CryptoError, HpkeDecapsulationKey, HpkeKem, HpkeProvider};

const ML_KEM_768_PK_LEN: usize = 1184;
const ML_KEM_768_CT_LEN: usize = 1088;
const X25519_KEY_LEN: usize = 32;
const XWING_PK_LEN: usize = ML_KEM_768_PK_LEN + X25519_KEY_LEN; // 1216
const XWING_CT_LEN: usize = ML_KEM_768_CT_LEN + X25519_KEY_LEN; // 1120

/// 6-byte X-Wing combiner label: `concat("\./", "/^\")` = `0x5c2e2f2f5e5c`.
const XWING_LABEL: &[u8; 6] = b"\\.//^\\";

const SUPPORTED_KEMS: &[HpkeKem] = &[HpkeKem::XWing];

#[derive(Debug)]
pub(super) struct AwsLcRsHpkeProvider;

impl HpkeProvider for AwsLcRsHpkeProvider {
    fn supported_kems(&self) -> &'static [HpkeKem] {
        SUPPORTED_KEMS
    }

    fn generate_keypair(&self, kem: HpkeKem) -> Result<Box<dyn HpkeDecapsulationKey>, CryptoError> {
        ensure_xwing(kem)?;

        let mlkem_dk = DecapsulationKey::generate(&ML_KEM_768)
            .map_err(|_| CryptoError::Other("ML-KEM-768 keygen failed".into()))?;
        let mlkem_ek = mlkem_dk
            .encapsulation_key()
            .map_err(|_| CryptoError::Other("ML-KEM-768 encapsulation key failed".into()))?;
        let mlkem_pk = mlkem_ek
            .key_bytes()
            .map_err(|_| CryptoError::Other("ML-KEM-768 public key bytes failed".into()))?;

        let x25519_sk = PrivateKey::generate(&X25519)
            .map_err(|_| CryptoError::Other("X25519 keygen failed".into()))?;
        let x25519_pk = x25519_sk
            .compute_public_key()
            .map_err(|_| CryptoError::Other("X25519 public key failed".into()))?;

        let mut pk = Vec::with_capacity(XWING_PK_LEN);
        pk.extend_from_slice(mlkem_pk.as_ref());
        pk.extend_from_slice(x25519_pk.as_ref());
        debug_assert_eq!(pk.len(), XWING_PK_LEN);

        let mut pk_x = [0u8; X25519_KEY_LEN];
        pk_x.copy_from_slice(x25519_pk.as_ref());

        Ok(Box::new(AwsLcRsXWingKey {
            mlkem_dk,
            x25519_sk,
            pk_x,
            pk,
        }))
    }

    fn encapsulate(
        &self,
        kem: HpkeKem,
        peer_pk: &[u8],
    ) -> Result<(Vec<u8>, [u8; 32]), CryptoError> {
        ensure_xwing(kem)?;

        if peer_pk.len() != XWING_PK_LEN {
            return Err(CryptoError::Other(format!(
                "invalid X-Wing public key length: expected {XWING_PK_LEN}, got {}",
                peer_pk.len()
            )));
        }

        let pk_m = &peer_pk[..ML_KEM_768_PK_LEN];
        let pk_x = &peer_pk[ML_KEM_768_PK_LEN..XWING_PK_LEN];

        let mlkem_ek = EncapsulationKey::new(&ML_KEM_768, pk_m)
            .map_err(|_| CryptoError::Other("invalid ML-KEM-768 encapsulation key".into()))?;
        let (ct_m, ss_m) = mlkem_ek
            .encapsulate()
            .map_err(|_| CryptoError::Other("ML-KEM-768 encapsulate failed".into()))?;

        let ek_x = PrivateKey::generate(&X25519)
            .map_err(|_| CryptoError::Other("X25519 ephemeral keygen failed".into()))?;
        let ct_x = ek_x
            .compute_public_key()
            .map_err(|_| CryptoError::Other("X25519 ephemeral public key failed".into()))?;
        let ss_x = agreement::agree(
            &ek_x,
            UnparsedPublicKey::new(&X25519, pk_x),
            CryptoError::Other("X25519 key agreement failed".into()),
            |secret| {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(secret);
                Ok(arr)
            },
        )?;

        let ss = xwing_combiner(ss_m.as_ref(), &ss_x, ct_x.as_ref(), pk_x);

        let mut ct = Vec::with_capacity(XWING_CT_LEN);
        ct.extend_from_slice(ct_m.as_ref());
        ct.extend_from_slice(ct_x.as_ref());
        debug_assert_eq!(ct.len(), XWING_CT_LEN);

        Ok((ct, ss))
    }

    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> Result<[u8; 32], CryptoError> {
        let k = hmac::Key::new(hmac::HMAC_SHA256, key);
        let tag = hmac::sign(&k, data);
        let mut out = [0u8; 32];
        out.copy_from_slice(tag.as_ref());
        Ok(out)
    }
}

struct AwsLcRsXWingKey {
    mlkem_dk: DecapsulationKey,
    x25519_sk: PrivateKey,
    pk_x: [u8; X25519_KEY_LEN],
    pk: Vec<u8>,
}

// Immutable AWS-LC key handles cannot observe broken invariants across panic boundaries.
impl UnwindSafe for AwsLcRsXWingKey {}
impl RefUnwindSafe for AwsLcRsXWingKey {}

impl fmt::Debug for AwsLcRsXWingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsLcRsXWingKey")
            .field("pk_len", &self.pk.len())
            .finish_non_exhaustive()
    }
}

impl HpkeDecapsulationKey for AwsLcRsXWingKey {
    fn kem(&self) -> HpkeKem {
        HpkeKem::XWing
    }

    fn public_key(&self) -> &[u8] {
        &self.pk
    }

    fn decapsulate(&self, enc: &[u8]) -> Result<[u8; 32], CryptoError> {
        if enc.len() != XWING_CT_LEN {
            return Err(CryptoError::Other(format!(
                "invalid X-Wing encapsulation length: expected {XWING_CT_LEN}, got {}",
                enc.len()
            )));
        }

        let ct_m = &enc[..ML_KEM_768_CT_LEN];
        let ct_x = &enc[ML_KEM_768_CT_LEN..XWING_CT_LEN];

        let ss_m = self
            .mlkem_dk
            .decapsulate(Ciphertext::from(ct_m))
            .map_err(|_| CryptoError::Other("ML-KEM-768 decapsulate failed".into()))?;

        let ss_x = agreement::agree(
            &self.x25519_sk,
            UnparsedPublicKey::new(&X25519, ct_x),
            CryptoError::Other("X25519 decapsulation agreement failed".into()),
            |secret| {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(secret);
                Ok(arr)
            },
        )?;

        Ok(xwing_combiner(ss_m.as_ref(), &ss_x, ct_x, &self.pk_x))
    }
}

fn ensure_xwing(kem: HpkeKem) -> Result<(), CryptoError> {
    match kem {
        HpkeKem::XWing => Ok(()),
        _ => Err(CryptoError::Other(format!("unsupported HPKE KEM: {kem}"))),
    }
}

/// X-Wing combiner (`draft-connolly-cfrg-xwing-kem` §5.3):
/// `SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)`.
fn xwing_combiner(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> [u8; 32] {
    let mut ctx = DigestContext::new(&SHA3_256);
    ctx.update(ss_m);
    ctx.update(ss_x);
    ctx.update(ct_x);
    ctx.update(pk_x);
    ctx.update(XWING_LABEL);
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xwing_label_matches_spec_hex() {
        assert_eq!(XWING_LABEL, &[0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]);
    }

    #[test]
    fn xwing_roundtrip_and_tamper() {
        let provider = AwsLcRsHpkeProvider;
        let dk = provider.generate_keypair(HpkeKem::XWing).unwrap();
        assert_eq!(dk.public_key().len(), 1216);

        let (enc, ss_sender) = provider
            .encapsulate(HpkeKem::XWing, dk.public_key())
            .unwrap();
        assert_eq!(enc.len(), 1120);

        let ss_receiver = dk.decapsulate(&enc).unwrap();
        assert_eq!(ss_sender, ss_receiver);

        // Flip a bit in ML-KEM ciphertext -> implicit rejection yields different shared secret.
        let mut tampered_m = enc.clone();
        tampered_m[0] ^= 0x01;
        let ss_tampered_m = dk.decapsulate(&tampered_m).unwrap();
        assert_ne!(ss_sender, ss_tampered_m);

        // Flip a bit in X25519 ciphertext -> different shared secret.
        let mut tampered_x = enc.clone();
        tampered_x[ML_KEM_768_CT_LEN] ^= 0x01;
        let ss_tampered_x = dk.decapsulate(&tampered_x).unwrap();
        assert_ne!(ss_sender, ss_tampered_x);
    }

    #[test]
    fn xwing_rejects_wrong_lengths() {
        let provider = AwsLcRsHpkeProvider;
        let dk = provider.generate_keypair(HpkeKem::XWing).unwrap();
        assert!(provider.encapsulate(HpkeKem::XWing, &[0u8; 32]).is_err());
        assert!(dk.decapsulate(&[0u8; 32]).is_err());
    }
}
