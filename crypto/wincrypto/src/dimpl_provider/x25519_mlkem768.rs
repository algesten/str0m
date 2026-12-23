//! X25519MLKEM768 using Windows CNG and the RFC 10024 wire format.
//!
//! Native KEM exports are resolved at runtime so older Windows versions can load.
//! API and blob layout: <https://learn.microsoft.com/windows/win32/seccng/cng-mlkem-examples>.

use std::sync::LazyLock;

use dimpl::crypto::{ActiveKeyExchange, Buf, NamedGroup, SupportedKxGroup};
use dimpl::{CryptoError, CryptoOperation};
use windows::Win32::Foundation::NTSTATUS;
use windows::Win32::Security::Cryptography::{BCRYPT_ALG_HANDLE, BCRYPT_HANDLE};
use windows::Win32::Security::Cryptography::{BCRYPT_KEY_HANDLE, BCryptExportKey};
use windows::Win32::Security::Cryptography::{BCryptFinalizeKeyPair, BCryptGenerateKeyPair};
use windows::Win32::Security::Cryptography::{BCryptImportKeyPair, BCryptSetProperty};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::core::{Owned, s, w};
use zeroize::Zeroizing;

use super::x25519::KX_GROUP_X25519;
use crate::WinCryptoError;

pub(super) fn mlkem_available() -> bool {
    KEM_API.is_some() && generate_key().is_ok()
}

static KEM_API: LazyLock<Option<KemApi>> = LazyLock::new(|| {
    // SAFETY: bcrypt.dll is kept loaded by our static BCrypt imports. The named
    // exports have the signatures documented by the BCrypt KEM API.
    unsafe {
        let module = GetModuleHandleW(w!("bcrypt.dll")).expect("statically imported bcrypt.dll");
        let encapsulate = GetProcAddress(module, s!("BCryptEncapsulate"))?;
        let decapsulate = GetProcAddress(module, s!("BCryptDecapsulate"))?;
        Some(KemApi {
            encapsulate: std::mem::transmute::<unsafe extern "system" fn() -> isize, Encapsulate>(
                encapsulate,
            ),
            decapsulate: std::mem::transmute::<unsafe extern "system" fn() -> isize, Decapsulate>(
                decapsulate,
            ),
        })
    }
});

struct KemApi {
    encapsulate: Encapsulate,
    decapsulate: Decapsulate,
}

// https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptencapsulate
type Encapsulate = unsafe extern "system" fn(
    BCRYPT_KEY_HANDLE,
    *mut u8,
    u32,
    *mut u32,
    *mut u8,
    u32,
    *mut u32,
    u32,
) -> NTSTATUS;

// https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptdecapsulate
type Decapsulate = unsafe extern "system" fn(
    BCRYPT_KEY_HANDLE,
    *const u8,
    u32,
    *mut u8,
    u32,
    *mut u32,
    u32,
) -> NTSTATUS;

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
        kem_api()?;
        let key = generate_key()?;
        let public_key = export_encapsulation_key(*key)?;
        let x25519 = KX_GROUP_X25519.start_exchange(Buf::new())?;
        buf.clear();
        buf.extend_from_slice(&public_key);
        buf.extend_from_slice(x25519.pub_key());
        Ok(Box::new(HybridKeyExchange {
            key,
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
        let api = kem_api()?;
        let (kem_key, x25519_key) = split_share(peer_pub, ENCAPSULATION_KEY_LEN)?;
        let key = import_encapsulation_key(kem_key)?;
        let mut ciphertext = [0; CIPHERTEXT_LEN];
        let mut kem_secret = Zeroizing::new([0; SECRET_LEN]);
        let mut secret_len = 0;
        let mut ciphertext_len = 0;
        // SAFETY: The live key contains ML-KEM-768 public material. Both output
        // buffers have the exact algorithm sizes, with writable length outputs.
        let status = unsafe {
            (api.encapsulate)(
                *key,
                kem_secret.as_mut_ptr(),
                SECRET_LEN as u32,
                &mut secret_len,
                ciphertext.as_mut_ptr(),
                CIPHERTEXT_LEN as u32,
                &mut ciphertext_len,
                0,
            )
        };
        check_operation(status)?;
        if secret_len != SECRET_LEN as u32 || ciphertext_len != CIPHERTEXT_LEN as u32 {
            return Err(CryptoError::OperationFailed(
                CryptoOperation::CompleteKeyExchange,
            ));
        }
        let x25519 = KX_GROUP_X25519.start_exchange(Buf::new())?;
        let x25519_public = x25519.pub_key().to_vec();
        complete_x25519(x25519, x25519_key, kem_secret.as_ref(), shared_secret)?;
        public_key.clear();
        public_key.extend_from_slice(&ciphertext);
        public_key.extend_from_slice(&x25519_public);
        Ok(())
    }
}

fn kem_api() -> Result<&'static KemApi, CryptoError> {
    KEM_API
        .as_ref()
        .ok_or(CryptoError::UnsupportedKeyExchangeGroup(
            NamedGroup::X25519MLKEM768,
        ))
}

// Constants from bcrypt.h, not yet exposed by windows 0.62.
const MLKEM_ALG_HANDLE: BCRYPT_ALG_HANDLE = BCRYPT_ALG_HANDLE(0x481usize as *mut std::ffi::c_void);
const MLKEM_PUBLIC_MAGIC: u32 = 0x504b_4c4d;
const PARAMETER_SET_768: [u8; 8] = [b'7', 0, b'6', 0, b'8', 0, 0, 0];
const BLOB_HEADER_LEN: usize = 12;
const BLOB_LEN: usize = BLOB_HEADER_LEN + PARAMETER_SET_768.len() + ENCAPSULATION_KEY_LEN;

fn generate_key() -> Result<Owned<BCRYPT_KEY_HANDLE>, CryptoError> {
    // SAFETY: An empty handle owns no resource; CNG initializes it below.
    let mut key = unsafe { Owned::new(BCRYPT_KEY_HANDLE::default()) };
    // SAFETY: The pseudo-handle is the SDK's ML-KEM algorithm handle. CNG creates
    // an owned key, copies the NUL-terminated UTF-16 parameter set, and finalizes it.
    let result = unsafe {
        WinCryptoError::from_ntstatus(BCryptGenerateKeyPair(MLKEM_ALG_HANDLE, &mut *key, 0, 0))
            .and_then(|()| {
                WinCryptoError::from_ntstatus(BCryptSetProperty(
                    BCRYPT_HANDLE(key.0),
                    w!("ParameterSetName"),
                    &PARAMETER_SET_768,
                    0,
                ))
            })
            .and_then(|()| WinCryptoError::from_ntstatus(BCryptFinalizeKeyPair(*key, 0)))
    };
    result.map_err(|_| CryptoError::OperationFailed(CryptoOperation::GenerateEphemeralKey))?;
    Ok(key)
}

fn export_encapsulation_key(
    key: BCRYPT_KEY_HANDLE,
) -> Result<[u8; ENCAPSULATION_KEY_LEN], CryptoError> {
    let mut blob = [0; BLOB_LEN];
    let mut written = 0;
    // SAFETY: CNG borrows the live key and bounded output buffer for this call.
    let status = unsafe {
        BCryptExportKey(
            key,
            None,
            w!("MLKEMPUBLICBLOB"),
            Some(&mut blob),
            &mut written,
            0,
        )
    };
    WinCryptoError::from_ntstatus(status)
        .map_err(|_| CryptoError::OperationFailed(CryptoOperation::ComputePublicKey))?;
    if written as usize != blob.len() {
        return Err(CryptoError::OperationFailed(
            CryptoOperation::ComputePublicKey,
        ));
    }
    decode_encapsulation_blob(&blob)
}

fn decode_encapsulation_blob(blob: &[u8]) -> Result<[u8; ENCAPSULATION_KEY_LEN], CryptoError> {
    let valid_header = blob.len() == BLOB_LEN
        && blob[..4] == MLKEM_PUBLIC_MAGIC.to_le_bytes()
        && blob[4..8] == (PARAMETER_SET_768.len() as u32).to_le_bytes()
        && blob[8..12] == (ENCAPSULATION_KEY_LEN as u32).to_le_bytes()
        && blob[BLOB_HEADER_LEN..BLOB_HEADER_LEN + PARAMETER_SET_768.len()] == PARAMETER_SET_768;
    if !valid_header {
        return Err(CryptoError::OperationFailed(
            CryptoOperation::ComputePublicKey,
        ));
    }
    Ok(blob[BLOB_HEADER_LEN + PARAMETER_SET_768.len()..]
        .try_into()
        .expect("validated ML-KEM encapsulation key size"))
}

fn import_encapsulation_key(peer: &[u8]) -> Result<Owned<BCRYPT_KEY_HANDLE>, CryptoError> {
    let blob = encode_encapsulation_blob(peer)?;
    // SAFETY: An empty handle owns no resource; CNG initializes it below.
    let mut key = unsafe { Owned::new(BCRYPT_KEY_HANDLE::default()) };
    // SAFETY: The blob has the SDK-defined ML-KEM-768 header and public key size.
    // CNG copies its contents into the newly owned key.
    let status = unsafe {
        BCryptImportKeyPair(
            MLKEM_ALG_HANDLE,
            None,
            w!("MLKEMPUBLICBLOB"),
            &mut *key,
            &blob,
            0,
        )
    };
    WinCryptoError::from_ntstatus(status)
        .map_err(|_| CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768))?;
    Ok(key)
}

fn encode_encapsulation_blob(peer: &[u8]) -> Result<[u8; BLOB_LEN], CryptoError> {
    validate_encapsulation_key(peer)?;
    let mut blob = [0; BLOB_LEN];
    blob[..4].copy_from_slice(&MLKEM_PUBLIC_MAGIC.to_le_bytes());
    blob[4..8].copy_from_slice(&(PARAMETER_SET_768.len() as u32).to_le_bytes());
    blob[8..12].copy_from_slice(&(ENCAPSULATION_KEY_LEN as u32).to_le_bytes());
    blob[BLOB_HEADER_LEN..BLOB_HEADER_LEN + PARAMETER_SET_768.len()]
        .copy_from_slice(&PARAMETER_SET_768);
    blob[BLOB_HEADER_LEN + PARAMETER_SET_768.len()..].copy_from_slice(peer);
    Ok(blob)
}

fn validate_encapsulation_key(peer: &[u8]) -> Result<(), CryptoError> {
    let invalid = CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768);
    if peer.len() != ENCAPSULATION_KEY_LEN {
        return Err(invalid);
    }
    // FIPS 203 section 7.2: the encoded 12-bit coefficients must be below q.
    // The final 32 bytes are the unrestricted matrix seed rho.
    for pair in peer[..ENCAPSULATION_KEY_LEN - 32].as_chunks::<3>().0 {
        let first = u16::from(pair[0]) | (u16::from(pair[1] & 0x0f) << 8);
        let second = u16::from(pair[1] >> 4) | (u16::from(pair[2]) << 4);
        if first >= 3329 || second >= 3329 {
            return Err(invalid);
        }
    }
    Ok(())
}

fn split_share(share: &[u8], kem_len: usize) -> Result<(&[u8], &[u8]), CryptoError> {
    if share.len() != kem_len + X25519_LEN {
        return Err(CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768));
    }
    Ok(share.split_at(kem_len))
}

fn check_operation(status: NTSTATUS) -> Result<(), CryptoError> {
    WinCryptoError::from_ntstatus(status)
        .map_err(|_| CryptoError::OperationFailed(CryptoOperation::CompleteKeyExchange))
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
    if secret.len() != X25519_LEN {
        return Err(CryptoError::OperationFailed(
            CryptoOperation::CompleteKeyExchange,
        ));
    }
    out.clear();
    out.extend_from_slice(kem_secret);
    out.extend_from_slice(&secret);
    Ok(())
}

struct HybridKeyExchange {
    key: Owned<BCRYPT_KEY_HANDLE>,
    x25519: Box<dyn ActiveKeyExchange>,
    public_key: Buf,
}

// SAFETY: CNG key handles have no thread affinity. Completion consumes this
// exchange, and no borrowed method exposes concurrent operations on its key.
unsafe impl Send for HybridKeyExchange {}
unsafe impl Sync for HybridKeyExchange {}

impl ActiveKeyExchange for HybridKeyExchange {
    fn pub_key(&self) -> &[u8] {
        &self.public_key
    }

    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        let api = kem_api()?;
        let (ciphertext, x25519_key) = split_share(peer_pub, CIPHERTEXT_LEN)?;
        let mut kem_secret = Zeroizing::new([0; SECRET_LEN]);
        let mut secret_len = 0;
        // SAFETY: The owned key is finalized ML-KEM-768. The ciphertext has the
        // checked algorithm length, and the bounded output holds one raw secret.
        let status = unsafe {
            (api.decapsulate)(
                *self.key,
                ciphertext.as_ptr(),
                CIPHERTEXT_LEN as u32,
                kem_secret.as_mut_ptr(),
                SECRET_LEN as u32,
                &mut secret_len,
                0,
            )
        };
        check_operation(status)?;
        if secret_len != SECRET_LEN as u32 {
            return Err(CryptoError::OperationFailed(
                CryptoOperation::CompleteKeyExchange,
            ));
        }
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

    fn is_available() -> bool {
        super::super::default_provider()
            .kx_groups
            .iter()
            .any(|group| group.name() == NamedGroup::X25519MLKEM768)
    }

    #[test]
    fn hybrid_roundtrip_or_unavailable() {
        let group = &KX_GROUP_X25519_MLKEM768;
        assert_eq!(is_available(), group.start_exchange(Buf::new()).is_ok());
        for group in super::super::default_provider().kx_groups {
            let client = group.start_exchange(Buf::new()).unwrap();
            let mut server_share = Buf::new();
            let mut server_secret = Buf::new();
            if group.name() == NamedGroup::X25519MLKEM768 {
                assert_eq!(client.pub_key().len(), ENCAPSULATION_KEY_LEN + X25519_LEN);
                group
                    .complete_exchange(client.pub_key(), &mut server_share, &mut server_secret)
                    .unwrap();
                assert_eq!(server_share.len(), CIPHERTEXT_LEN + X25519_LEN);
                assert_eq!(server_secret.len(), 2 * SECRET_LEN);
            } else {
                let server = group.start_exchange(Buf::new()).unwrap();
                server_share.extend_from_slice(server.pub_key());
                server
                    .complete(client.pub_key(), &mut server_secret)
                    .unwrap();
            }
            let client_secret = std::thread::spawn(move || {
                let mut secret = Buf::new();
                client.complete(&server_share, &mut secret).unwrap();
                secret
            })
            .join()
            .unwrap();
            assert!(!client_secret.is_empty());
            assert_eq!(client_secret.as_ref(), server_secret.as_ref());
        }
    }

    #[test]
    fn cng_encapsulation_blob_layout_and_validation() {
        let public = [0x42; ENCAPSULATION_KEY_LEN];
        let blob = encode_encapsulation_blob(&public).unwrap();
        assert_eq!(
            &blob[..20],
            &[
                0x4d, 0x4c, 0x4b, 0x50, 8, 0, 0, 0, 0xa0, 4, 0, 0, b'7', 0, b'6', 0, b'8', 0, 0, 0
            ]
        );
        assert_eq!(decode_encapsulation_blob(&blob).unwrap(), public);
        for offset in [0, 4, 8, 12, 18] {
            let mut invalid = blob;
            invalid[offset] ^= 0xff;
            assert!(decode_encapsulation_blob(&invalid).is_err());
        }
        for len in [0, BLOB_HEADER_LEN - 1, BLOB_LEN - 1] {
            assert!(decode_encapsulation_blob(&blob[..len]).is_err());
        }
        let mut oversized = blob.to_vec();
        oversized.push(0);
        assert!(decode_encapsulation_blob(&oversized).is_err());
        assert!(encode_encapsulation_blob(&public[..ENCAPSULATION_KEY_LEN - 1]).is_err());
        assert!(encode_encapsulation_blob(&[0; ENCAPSULATION_KEY_LEN + 1]).is_err());
    }

    #[test]
    fn encapsulation_key_requires_canonical_coefficients() {
        let mut public = [0; ENCAPSULATION_KEY_LEN];
        public[ENCAPSULATION_KEY_LEN - 32..].fill(0xff);
        public[..3].copy_from_slice(&[0x00, 0x0d, 0xd0]); // Both coefficients are q - 1.
        assert!(encode_encapsulation_blob(&public).is_ok());
        public[0] = 1; // First coefficient is q.
        assert!(encode_encapsulation_blob(&public).is_err());
        public[..3].copy_from_slice(&[0x00, 0x1d, 0xd0]); // Second coefficient is q.
        assert!(encode_encapsulation_blob(&public).is_err());
    }

    #[test]
    fn modified_ciphertext_uses_implicit_rejection() {
        if !is_available() {
            eprintln!("Skipping implicit rejection test: CNG KEM is unavailable");
            return;
        }
        let client = KX_GROUP_X25519_MLKEM768.start_exchange(Buf::new()).unwrap();
        let mut server_share = Buf::new();
        let mut server_secret = Buf::new();
        KX_GROUP_X25519_MLKEM768
            .complete_exchange(client.pub_key(), &mut server_share, &mut server_secret)
            .unwrap();
        server_share[0] ^= 1;
        let mut client_secret = Buf::new();
        client.complete(&server_share, &mut client_secret).unwrap();
        assert_ne!(&client_secret[..SECRET_LEN], &server_secret[..SECRET_LEN]);
        assert_eq!(&client_secret[SECRET_LEN..], &server_secret[SECRET_LEN..]);
    }

    #[test]
    fn rejected_shares_preserve_outputs() {
        if !is_available() {
            eprintln!("Skipping native ML-KEM rejection tests: CNG KEM is unavailable");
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
        let client = KX_GROUP_X25519_MLKEM768.start_exchange(Buf::new()).unwrap();
        let mut invalid = client.pub_key().to_vec();
        invalid[..ENCAPSULATION_KEY_LEN].fill(0xff);
        assert!(
            KX_GROUP_X25519_MLKEM768
                .complete_exchange(&invalid, &mut Buf::new(), &mut Buf::new())
                .is_err()
        );
    }
}
