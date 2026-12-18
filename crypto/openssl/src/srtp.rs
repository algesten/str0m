//! SRTP cipher implementations using OpenSSL.

use openssl::cipher;
use openssl::cipher_ctx::CipherCtx;
use openssl::symm::{Cipher, Crypter, Mode};

use str0m_proto::crypto::CryptoError;
use str0m_proto::crypto::{AeadAes128Gcm, AeadAes128GcmCipher, AeadAes256Gcm};
use str0m_proto::crypto::{AeadAes256GcmCipher, Aes128CmSha1_80Cipher};
use str0m_proto::crypto::{SrtpProvider, SupportedAeadAes128Gcm};
use str0m_proto::crypto::{SupportedAeadAes256Gcm, SupportedAes128CmSha1_80};

// ============================================================================
// AES-128-CM-SHA1-80 Cipher
// ============================================================================

struct OsslAes128CmSha1_80Cipher {
    ctx: CipherCtx,
}

impl std::fmt::Debug for OsslAes128CmSha1_80Cipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsslAes128CmSha1_80Cipher").finish()
    }
}

impl Aes128CmSha1_80Cipher for OsslAes128CmSha1_80Cipher {
    fn encrypt(
        &mut self,
        iv: &[u8; 16],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        self.ctx.encrypt_init(None, None, Some(iv))?;
        let count = self.ctx.cipher_update(input, Some(output))?;
        self.ctx.cipher_final(&mut output[count..])?;
        Ok(())
    }

    fn decrypt(
        &mut self,
        iv: &[u8; 16],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        self.ctx.decrypt_init(None, None, Some(iv))?;
        let count = self.ctx.cipher_update(input, Some(output))?;
        self.ctx.cipher_final(&mut output[count..])?;
        Ok(())
    }
}

// ============================================================================
// AEAD-AES-128-GCM Cipher
// ============================================================================

struct OsslAeadAes128GcmCipher {
    ctx: CipherCtx,
}

impl std::fmt::Debug for OsslAeadAes128GcmCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsslAeadAes128GcmCipher").finish()
    }
}

impl AeadAes128GcmCipher for OsslAeadAes128GcmCipher {
    fn encrypt(
        &mut self,
        iv: &[u8; AeadAes128Gcm::IV_LEN],
        aad: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        assert!(
            aad.len() >= 12,
            "Associated data length MUST be at least 12 octets"
        );

        self.ctx.encrypt_init(None, None, Some(iv))?;
        let aad_c = self.ctx.cipher_update(aad, None)?;
        assert!(aad_c == aad.len());

        let count = self.ctx.cipher_update(input, Some(output))?;
        let final_count = self.ctx.cipher_final(&mut output[count..])?;

        let tag_offset = count + final_count;
        self.ctx
            .tag(&mut output[tag_offset..tag_offset + AeadAes128Gcm::TAG_LEN])?;

        Ok(())
    }

    fn decrypt(
        &mut self,
        iv: &[u8; AeadAes128Gcm::IV_LEN],
        aads: &[&[u8]],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        // Caller contract: `SrtpContext::unprotect_rtp` and `unprotect_rtcp` guarantee
        // the input holds at least the auth tag. A shorter buffer is a bug in str0m,
        // not bad input, so fail fast rather than hiding it in an error.
        assert!(input.len() >= AeadAes128Gcm::TAG_LEN);

        let (cipher_text, tag) = input.split_at(input.len() - AeadAes128Gcm::TAG_LEN);

        self.ctx.decrypt_init(None, None, Some(iv))?;

        for aad in aads {
            self.ctx.cipher_update(aad, None)?;
        }

        self.ctx.set_tag(tag)?;

        let count = self.ctx.cipher_update(cipher_text, Some(output))?;
        let final_count = self.ctx.cipher_final(&mut output[count..])?;

        Ok(count + final_count)
    }
}

// ============================================================================
// AEAD-AES-256-GCM Cipher
// ============================================================================

struct OsslAeadAes256GcmCipher {
    ctx: CipherCtx,
}

impl std::fmt::Debug for OsslAeadAes256GcmCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsslAeadAes256GcmCipher").finish()
    }
}

impl AeadAes256GcmCipher for OsslAeadAes256GcmCipher {
    fn encrypt(
        &mut self,
        iv: &[u8; AeadAes256Gcm::IV_LEN],
        aad: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        assert!(
            aad.len() >= 12,
            "Associated data length MUST be at least 12 octets"
        );

        self.ctx.encrypt_init(None, None, Some(iv))?;
        let aad_c = self.ctx.cipher_update(aad, None)?;
        assert!(aad_c == aad.len());

        let count = self.ctx.cipher_update(input, Some(output))?;
        let final_count = self.ctx.cipher_final(&mut output[count..])?;

        let tag_offset = count + final_count;
        self.ctx
            .tag(&mut output[tag_offset..tag_offset + AeadAes256Gcm::TAG_LEN])?;

        Ok(())
    }

    fn decrypt(
        &mut self,
        iv: &[u8; AeadAes256Gcm::IV_LEN],
        aads: &[&[u8]],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        // Caller contract: `SrtpContext::unprotect_rtp` and `unprotect_rtcp` guarantee
        // the input holds at least the auth tag. A shorter buffer is a bug in str0m,
        // not bad input, so fail fast rather than hiding it in an error.
        assert!(input.len() >= AeadAes256Gcm::TAG_LEN);

        let (cipher_text, tag) = input.split_at(input.len() - AeadAes256Gcm::TAG_LEN);

        self.ctx.decrypt_init(None, None, Some(iv))?;

        for aad in aads {
            self.ctx.cipher_update(aad, None)?;
        }

        self.ctx.set_tag(tag)?;

        let count = self.ctx.cipher_update(cipher_text, Some(output))?;
        let final_count = self.ctx.cipher_final(&mut output[count..])?;

        Ok(count + final_count)
    }
}

// ============================================================================
// SRTP Profile Support Implementations
// ============================================================================

struct OsslSupportedAes128CmSha1_80;

impl std::fmt::Debug for OsslSupportedAes128CmSha1_80 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsslSupportedAes128CmSha1_80").finish()
    }
}

impl SupportedAes128CmSha1_80 for OsslSupportedAes128CmSha1_80 {
    fn create_cipher(&self, key: [u8; 16], encrypt: bool) -> Box<dyn Aes128CmSha1_80Cipher> {
        let t = cipher::Cipher::aes_128_ctr();
        let mut ctx = CipherCtx::new().expect("a reusable cipher context");

        if encrypt {
            ctx.encrypt_init(Some(t), Some(&key[..]), None)
                .expect("enc init");
        } else {
            ctx.decrypt_init(Some(t), Some(&key[..]), None)
                .expect("dec init");
        }

        Box::new(OsslAes128CmSha1_80Cipher { ctx })
    }
}

struct OsslSupportedAeadAes128Gcm;

impl std::fmt::Debug for OsslSupportedAeadAes128Gcm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsslSupportedAeadAes128Gcm").finish()
    }
}

impl SupportedAeadAes128Gcm for OsslSupportedAeadAes128Gcm {
    fn create_cipher(&self, key: [u8; 16], encrypt: bool) -> Box<dyn AeadAes128GcmCipher> {
        let t = cipher::Cipher::aes_128_gcm();
        let mut ctx = CipherCtx::new().expect("a reusable cipher context");

        // GCM does not pad. Calling `set_padding(false)` makes OpenSSL 3 re-apply the
        // padding option through a provider lookup on every per-packet `encrypt_init`.
        if encrypt {
            ctx.encrypt_init(Some(t), Some(&key), None)
                .expect("enc init");
            ctx.set_iv_length(AeadAes128Gcm::IV_LEN).expect("IV length");
        } else {
            ctx.decrypt_init(Some(t), Some(&key), None)
                .expect("dec init");
        }

        Box::new(OsslAeadAes128GcmCipher { ctx })
    }
}

struct OsslSupportedAeadAes256Gcm;

impl std::fmt::Debug for OsslSupportedAeadAes256Gcm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsslSupportedAeadAes256Gcm").finish()
    }
}

impl SupportedAeadAes256Gcm for OsslSupportedAeadAes256Gcm {
    fn create_cipher(&self, key: [u8; 32], encrypt: bool) -> Box<dyn AeadAes256GcmCipher> {
        let t = cipher::Cipher::aes_256_gcm();
        let mut ctx = CipherCtx::new().expect("a reusable cipher context");

        // GCM does not pad; see `OsslSupportedAeadAes128Gcm` above.
        if encrypt {
            ctx.encrypt_init(Some(t), Some(&key), None)
                .expect("enc init");
            ctx.set_iv_length(AeadAes256Gcm::IV_LEN).expect("IV length");
        } else {
            ctx.decrypt_init(Some(t), Some(&key), None)
                .expect("dec init");
        }

        Box::new(OsslAeadAes256GcmCipher { ctx })
    }
}

// ============================================================================
// SRTP Provider Implementation
// ============================================================================

pub(super) struct OsslSrtpProvider;

impl std::fmt::Debug for OsslSrtpProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsslSrtpProvider").finish()
    }
}

impl SrtpProvider for OsslSrtpProvider {
    fn aes_128_cm_sha1_80(&self) -> &'static dyn SupportedAes128CmSha1_80 {
        &OsslSupportedAes128CmSha1_80
    }

    fn aead_aes_128_gcm(&self) -> &'static dyn SupportedAeadAes128Gcm {
        &OsslSupportedAeadAes128Gcm
    }

    fn aead_aes_256_gcm(&self) -> &'static dyn SupportedAeadAes256Gcm {
        &OsslSupportedAeadAes256Gcm
    }

    fn srtp_aes_128_ecb_round(&self, key: &[u8], input: &[u8], output: &mut [u8]) {
        let mut aes =
            Crypter::new(Cipher::aes_128_ecb(), Mode::Encrypt, key, None).expect("AES deriver");

        let count = aes.update(input, output).expect("AES update");
        let rest = aes.finalize(&mut output[count..]).expect("AES finalize");

        assert_eq!(count + rest, 16 + 16);
    }

    fn srtp_aes_256_ecb_round(&self, key: &[u8], input: &[u8], output: &mut [u8]) {
        let mut aes =
            Crypter::new(Cipher::aes_256_ecb(), Mode::Encrypt, key, None).expect("AES deriver");

        let count = aes.update(input, output).expect("AES update");
        let rest = aes.finalize(&mut output[count..]).expect("AES finalize");

        assert_eq!(count + rest, 16 + 16);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_gcm_roundtrip_unaligned_lengths() {
        let aad = [0x80_u8; 12];
        let iv = [0x42_u8; 12];
        let mut enc128 = OsslSupportedAeadAes128Gcm.create_cipher([0x11; 16], true);
        let mut dec128 = OsslSupportedAeadAes128Gcm.create_cipher([0x11; 16], false);
        let mut enc256 = OsslSupportedAeadAes256Gcm.create_cipher([0x22; 32], true);
        let mut dec256 = OsslSupportedAeadAes256Gcm.create_cipher([0x22; 32], false);

        for len in [0_usize, 1, 13, 15, 16, 17, 160] {
            let plain: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(31)).collect();
            let mut ct = vec![0_u8; len + AeadAes128Gcm::TAG_LEN];
            let mut pt = vec![0_u8; len];

            enc128.encrypt(&iv, &aad, &plain, &mut ct).unwrap();
            let n = dec128.decrypt(&iv, &[&aad], &ct, &mut pt).unwrap();
            assert_eq!(n, len);
            assert_eq!(pt, plain);

            enc256.encrypt(&iv, &aad, &plain, &mut ct).unwrap();
            let n = dec256.decrypt(&iv, &[&aad], &ct, &mut pt).unwrap();
            assert_eq!(n, len);
            assert_eq!(pt, plain);
        }
    }
}
