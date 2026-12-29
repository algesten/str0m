//! X25519MLKEM768 key exchange using OpenSSL 3.0+ provider APIs.

use std::sync::OnceLock;

use dimpl::crypto::{ActiveKeyExchange, Buf, NamedGroup, SupportedKxGroup};
use dimpl::{CryptoError, CryptoOperation};
use foreign_types::ForeignType;
use openssl::pkey::{KeyType, PKey, Private};
use openssl::pkey_ctx::PkeyCtx;
use zeroize::Zeroizing;

use super::x25519::KX_GROUP_X25519;

pub(super) static KX_GROUP_X25519_MLKEM768: X25519MlKem768 = X25519MlKem768;

#[derive(Debug)]
pub(super) struct X25519MlKem768;

const ENCAPSULATION_KEY_LEN: usize = 1184;
const CIPHERTEXT_LEN: usize = 1088;
const SECRET_LEN: usize = 32;
const X25519_LEN: usize = 32;

impl SupportedKxGroup for X25519MlKem768 {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn start_exchange(&self, mut buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        let decapsulation_key = generate_decapsulation_key()
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::GenerateEphemeralKey))?;
        let encapsulation_key = decapsulation_key
            .raw_public_key()
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::ComputePublicKey))?;
        if encapsulation_key.len() != ENCAPSULATION_KEY_LEN {
            return Err(CryptoError::OperationFailed(
                CryptoOperation::ComputePublicKey,
            ));
        }
        let x25519 = KX_GROUP_X25519.start_exchange(Buf::new())?;

        buf.clear();
        buf.extend_from_slice(&encapsulation_key);
        buf.extend_from_slice(x25519.pub_key());
        Ok(Box::new(HybridKeyExchange {
            decapsulation_key,
            x25519,
            public_key: buf,
        }))
    }

    fn complete_exchange(
        &self,
        peer_pub: &[u8],
        public_key: &mut Buf,
        shared_secret: &mut Buf,
    ) -> Result<(), CryptoError> {
        let (kem_key, x25519_key) = split_share(peer_pub, ENCAPSULATION_KEY_LEN)?;
        let key = PKey::public_key_from_raw_bytes_ex(None, KeyType::ML_KEM_768, None, kem_key)
            .map_err(|_| CryptoError::InvalidPublicKey(self.name()))?;
        let ctx = PkeyCtx::new(&key)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::CompleteKeyExchange))?;
        let mut ciphertext = [0; CIPHERTEXT_LEN];
        let mut kem_secret = Zeroizing::new([0; SECRET_LEN]);
        let mut ciphertext_len = ciphertext.len();
        let mut secret_len = kem_secret.len();
        // The fixed-size buffers match ML-KEM-768's ciphertext and shared secret sizes.
        let result = unsafe {
            let initialized =
                openssl_sys::EVP_PKEY_encapsulate_init(ctx.as_ptr(), std::ptr::null());
            if initialized > 0 {
                openssl_sys::EVP_PKEY_encapsulate(
                    ctx.as_ptr(),
                    ciphertext.as_mut_ptr(),
                    &mut ciphertext_len,
                    kem_secret.as_mut_ptr(),
                    &mut secret_len,
                )
            } else {
                initialized
            }
        };
        check_kem_result(
            result,
            ciphertext_len == CIPHERTEXT_LEN && secret_len == SECRET_LEN,
        )?;

        let x25519 = KX_GROUP_X25519.start_exchange(Buf::new())?;
        let x25519_public = x25519.pub_key().to_vec();
        complete_x25519(x25519, x25519_key, kem_secret.as_ref(), shared_secret)?;
        public_key.clear();
        public_key.extend_from_slice(&ciphertext);
        public_key.extend_from_slice(&x25519_public);
        Ok(())
    }
}

fn generate_decapsulation_key() -> Result<PKey<Private>, openssl::error::ErrorStack> {
    openssl::init();
    let ctx = unsafe {
        openssl_sys::EVP_PKEY_CTX_new_from_name(
            std::ptr::null_mut(),
            c"ML-KEM-768".as_ptr(),
            std::ptr::null(),
        )
    };
    if ctx.is_null() {
        return Err(openssl::error::ErrorStack::get());
    }
    // Own the context before any fallible operation so early returns free it.
    let mut ctx = unsafe { PkeyCtx::<Private>::from_ptr(ctx) };
    ctx.keygen_init()?;
    ctx.keygen()
}

pub(super) fn is_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| match check_available() {
        Ok(()) => true,
        Err(error) => {
            tracing::debug!(%error, "OpenSSL hybrid key exchange unavailable");
            false
        }
    })
}

fn check_available() -> Result<(), CryptoError> {
    // A fetch alone does not establish support for key generation, import, or KEM operations.
    let client = KX_GROUP_X25519_MLKEM768.start_exchange(Buf::new())?;
    let mut server_share = Buf::new();
    let mut server_secret = Buf::new();
    KX_GROUP_X25519_MLKEM768.complete_exchange(
        client.pub_key(),
        &mut server_share,
        &mut server_secret,
    )?;
    let mut client_secret = Buf::new();
    client.complete(&server_share, &mut client_secret)?;
    if client_secret.len() != 2 * SECRET_LEN || client_secret.as_ref() != server_secret.as_ref() {
        return Err(CryptoError::OperationFailed(
            CryptoOperation::CompleteKeyExchange,
        ));
    }
    Ok(())
}

struct HybridKeyExchange {
    decapsulation_key: PKey<Private>,
    x25519: Box<dyn ActiveKeyExchange>,
    public_key: Buf,
}

fn split_share(share: &[u8], kem_len: usize) -> Result<(&[u8], &[u8]), CryptoError> {
    if share.len() != kem_len + X25519_LEN {
        return Err(CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768));
    }
    Ok(share.split_at(kem_len))
}

fn check_kem_result(result: i32, valid_lengths: bool) -> Result<(), CryptoError> {
    if result <= 0 {
        let _ = openssl::error::ErrorStack::get();
        return Err(CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768));
    }
    if !valid_lengths {
        return Err(CryptoError::OperationFailed(
            CryptoOperation::CompleteKeyExchange,
        ));
    }
    Ok(())
}

fn complete_x25519(
    x25519: Box<dyn ActiveKeyExchange>,
    peer: &[u8],
    kem_secret: &[u8],
    out: &mut Buf,
) -> Result<(), CryptoError> {
    let mut secret = Buf::new();
    x25519
        .complete(peer, &mut secret)
        .map_err(|_| CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768))?;
    // RFC 10024 places ML-KEM first in both shares and the combined secret.
    out.clear();
    out.extend_from_slice(kem_secret);
    out.extend_from_slice(&secret);
    Ok(())
}

impl ActiveKeyExchange for HybridKeyExchange {
    fn pub_key(&self) -> &[u8] {
        &self.public_key
    }

    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        let (ciphertext, x25519_key) = split_share(peer_pub, CIPHERTEXT_LEN)?;
        let ctx = PkeyCtx::new(&self.decapsulation_key)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::CompleteKeyExchange))?;
        let mut kem_secret = Zeroizing::new([0; SECRET_LEN]);
        let mut secret_len = kem_secret.len();
        // The ciphertext length is checked above; the output holds one ML-KEM secret.
        let result = unsafe {
            let initialized =
                openssl_sys::EVP_PKEY_decapsulate_init(ctx.as_ptr(), std::ptr::null());
            if initialized > 0 {
                openssl_sys::EVP_PKEY_decapsulate(
                    ctx.as_ptr(),
                    kem_secret.as_mut_ptr(),
                    &mut secret_len,
                    ciphertext.as_ptr(),
                    ciphertext.len(),
                )
            } else {
                initialized
            }
        };
        check_kem_result(result, secret_len == SECRET_LEN)?;
        complete_x25519(self.x25519, x25519_key, kem_secret.as_ref(), out)
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

impl std::fmt::Debug for HybridKeyExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridKeyExchange")
            .field("public_key_len", &self.public_key.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hybrid_available() -> bool {
        super::super::kx_group::key_type_available(c"X25519")
            && super::super::kx_group::key_type_available(c"ML-KEM-768")
    }

    #[test]
    fn availability_is_cached() {
        const CHILD_ENV: &str = "STR0M_TEST_HYBRID_CACHE";
        if let Ok(mode) = std::env::var(CHILD_ENV) {
            unsafe extern "C" {
                fn EVP_set_default_properties(
                    ctx: *mut openssl_sys::OSSL_LIB_CTX,
                    properties: *const std::ffi::c_char,
                ) -> std::ffi::c_int;
            }
            let set_properties = |properties: &std::ffi::CStr| {
                assert_eq!(
                    unsafe {
                        EVP_set_default_properties(std::ptr::null_mut(), properties.as_ptr())
                    },
                    1
                );
            };
            openssl::init();
            let initially_available = mode == "available";
            if !initially_available {
                set_properties(c"provider=str0m-nonexistent-provider");
            }
            assert_eq!(is_available(), initially_available);
            set_properties(if initially_available {
                c"provider=str0m-nonexistent-provider"
            } else {
                c""
            });
            assert_eq!(check_available().is_ok(), !initially_available);
            assert_eq!(is_available(), initially_available);
            return;
        }
        if !hybrid_available() {
            return;
        }
        // Provider properties are process-global; isolate changes from parallel tests.
        for mode in ["available", "unavailable"] {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "dimpl_provider::x25519_mlkem768::tests::availability_is_cached",
                ])
                .env(CHILD_ENV, mode)
                .status()
                .unwrap();
            assert!(status.success(), "cache test failed for {mode}");
        }
    }

    #[test]
    fn provider_key_generation() {
        if !hybrid_available() {
            return;
        }
        let first = generate_decapsulation_key()
            .unwrap()
            .raw_public_key()
            .unwrap();
        let second = generate_decapsulation_key()
            .unwrap()
            .raw_public_key()
            .unwrap();
        assert_eq!(first.len(), ENCAPSULATION_KEY_LEN);
        assert_ne!(first, second);
        check_available().unwrap();
    }

    #[test]
    fn roundtrip() {
        if !hybrid_available() {
            return;
        }
        let client = KX_GROUP_X25519_MLKEM768.start_exchange(Buf::new()).unwrap();
        assert_eq!(client.pub_key().len(), ENCAPSULATION_KEY_LEN + X25519_LEN);
        let mut server_share = Buf::new();
        let mut server_secret = Buf::new();
        KX_GROUP_X25519_MLKEM768
            .complete_exchange(client.pub_key(), &mut server_share, &mut server_secret)
            .unwrap();
        assert_eq!(server_share.len(), CIPHERTEXT_LEN + X25519_LEN);
        let mut client_secret = Buf::new();
        client.complete(&server_share, &mut client_secret).unwrap();
        assert_eq!(client_secret.len(), 2 * SECRET_LEN);
        assert_eq!(client_secret.as_ref(), server_secret.as_ref());
    }

    #[test]
    fn invalid_shares_leave_outputs_unchanged() {
        if !hybrid_available() {
            return;
        }
        for len in [
            0,
            ENCAPSULATION_KEY_LEN + X25519_LEN - 1,
            ENCAPSULATION_KEY_LEN + X25519_LEN,
            ENCAPSULATION_KEY_LEN + X25519_LEN + 1,
        ] {
            let mut public = Buf::new();
            public.extend_from_slice(b"public");
            let mut secret = Buf::new();
            secret.extend_from_slice(b"secret");
            assert!(
                KX_GROUP_X25519_MLKEM768
                    .complete_exchange(&vec![0; len], &mut public, &mut secret)
                    .is_err()
            );
            assert_eq!(public.as_ref(), b"public");
            assert_eq!(secret.as_ref(), b"secret");
        }
        for len in [
            0,
            CIPHERTEXT_LEN + X25519_LEN - 1,
            CIPHERTEXT_LEN + X25519_LEN,
            CIPHERTEXT_LEN + X25519_LEN + 1,
        ] {
            let client = KX_GROUP_X25519_MLKEM768.start_exchange(Buf::new()).unwrap();
            let mut secret = Buf::new();
            secret.extend_from_slice(b"secret");
            assert!(client.complete(&vec![0; len], &mut secret).is_err());
            assert_eq!(secret.as_ref(), b"secret");
        }
    }

    #[test]
    fn noncanonical_kem_key_is_rejected() {
        if !hybrid_available() {
            return;
        }
        let client = KX_GROUP_X25519_MLKEM768.start_exchange(Buf::new()).unwrap();
        let mut share = client.pub_key().to_vec();
        share[..ENCAPSULATION_KEY_LEN].fill(0xff);
        assert!(
            KX_GROUP_X25519_MLKEM768
                .complete_exchange(&share, &mut Buf::new(), &mut Buf::new())
                .is_err()
        );
    }
}
