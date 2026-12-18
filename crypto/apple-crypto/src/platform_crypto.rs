//! Private, slice-checked C ABI to Apple's platform cryptography through Swift.

use std::ffi::c_void;
use std::ptr::NonNull;

unsafe extern "C" {
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "ec_key_new")]
    fn str0m_cryptokit_ec_key_new(
        curve: usize,
        agreement: i32,
        scalar: *const u8,
        count: usize,
    ) -> *mut c_void;
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "ec_key_public")]
    fn str0m_cryptokit_ec_key_public(context: *mut c_void, output: *mut u8);
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "ec_key_scalar")]
    fn str0m_cryptokit_ec_key_scalar(context: *mut c_void, output: *mut u8);
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "ec_key_free")]
    fn str0m_cryptokit_ec_key_free(context: *mut c_void);
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "ec_sign")]
    fn str0m_cryptokit_ec_sign(
        context: *mut c_void,
        hash: usize,
        input: *const u8,
        count: usize,
        output: *mut u8,
        written: *mut usize,
    ) -> i32;
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "ec_verify")]
    fn str0m_cryptokit_ec_verify(
        curve: usize,
        hash: usize,
        public: *const u8,
        public_count: usize,
        input: *const u8,
        count: usize,
        signature: *const u8,
        signature_count: usize,
    ) -> i32;
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "ec_agree")]
    fn str0m_cryptokit_ec_agree(
        context: *mut c_void,
        peer: *const u8,
        count: usize,
        output: *mut u8,
    ) -> i32;
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "random")]
    fn str0m_cryptokit_random(output: *mut u8, count: usize) -> i32;
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "hash")]
    fn str0m_cryptokit_hash(size: usize, input: *const u8, count: usize, output: *mut u8);
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "hmac")]
    fn str0m_cryptokit_hmac(
        size: usize,
        key: *const u8,
        key_count: usize,
        inputs: *const *const u8,
        counts: *const usize,
        count: usize,
        output: *mut u8,
    );
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "hash_new")]
    fn str0m_cryptokit_hash_new(size: usize) -> *mut c_void;
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "hash_update")]
    fn str0m_cryptokit_hash_update(context: *mut c_void, input: *const u8, count: usize);
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "hash_snapshot")]
    fn str0m_cryptokit_hash_snapshot(context: *mut c_void, output: *mut u8);
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "hash_free")]
    fn str0m_cryptokit_hash_free(context: *mut c_void);
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "aes_ecb")]
    fn str0m_cryptokit_aes_ecb(
        key: *const u8,
        key_count: usize,
        input: *const u8,
        count: usize,
        output: *mut u8,
        output_count: usize,
    ) -> i32;
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "aes_gcm_key_new")]
    fn str0m_cryptokit_aes_gcm_key_new(key: *const u8, count: usize) -> *mut c_void;
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "aes_gcm_key_free")]
    fn str0m_cryptokit_aes_gcm_key_free(context: *mut c_void);
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "aes_gcm")]
    fn str0m_cryptokit_aes_gcm(
        encrypt: i32,
        context: *mut c_void,
        nonce: *const u8,
        nonce_count: usize,
        input: *const u8,
        count: usize,
        aads: *const *const u8,
        aad_counts: *const usize,
        aad_count: usize,
        output: *mut u8,
    ) -> i32;
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "hybrid_kx_available")]
    fn str0m_cryptokit_hybrid_kx_available() -> i32;
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "hybrid_kx_new")]
    fn str0m_cryptokit_hybrid_kx_new(public_key: *mut u8) -> *mut c_void;
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "hybrid_kx_complete")]
    fn str0m_cryptokit_hybrid_kx_complete(
        context: *mut c_void,
        peer: *const u8,
        secret: *mut u8,
    ) -> i32;
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "hybrid_kx_encapsulate")]
    fn str0m_cryptokit_hybrid_kx_encapsulate(
        peer: *const u8,
        public_key: *mut u8,
        secret: *mut u8,
    ) -> i32;
    #[link_name = concat!(env!("STR0M_CRYPTOKIT_PREFIX"), "hybrid_kx_free")]
    fn str0m_cryptokit_hybrid_kx_free(context: *mut c_void);
}

fn digest<const N: usize>(data: &[u8]) -> [u8; N] {
    assert!(matches!(N, 20 | 32 | 48));
    let mut output = [0; N];
    // SAFETY: The bridge reads the borrowed input and writes exactly N digest bytes.
    unsafe { str0m_cryptokit_hash(N, data.as_ptr(), data.len(), output.as_mut_ptr()) };
    output
}

pub(crate) fn sha1(data: &[u8]) -> [u8; 20] {
    digest(data)
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    digest(data)
}

// Common STUN/SRTP inputs need only a few descriptors, not a joined payload.
fn with_segments<T>(
    slices: &[&[u8]],
    call: impl FnOnce(*const *const u8, *const usize, usize) -> T,
) -> T {
    slices
        .iter()
        .try_fold(0usize, |total, slice| total.checked_add(slice.len()))
        .filter(|&total| total <= isize::MAX as usize)
        .expect("CryptoKit input length overflow");

    if slices.len() <= 4 {
        let mut pointers = [std::ptr::null(); 4];
        let mut counts = [0; 4];
        for (i, slice) in slices.iter().enumerate() {
            pointers[i] = slice.as_ptr();
            counts[i] = slice.len();
        }
        call(pointers.as_ptr(), counts.as_ptr(), slices.len())
    } else {
        let pointers: Vec<_> = slices.iter().map(|s| s.as_ptr()).collect();
        let counts: Vec<_> = slices.iter().map(|s| s.len()).collect();
        call(pointers.as_ptr(), counts.as_ptr(), slices.len())
    }
}

pub(crate) fn hmac<const N: usize>(key: &[u8], data: &[&[u8]]) -> [u8; N] {
    let mut output = [0; N];
    hmac_into::<N>(key, data, &mut output).expect("fixed-size HMAC output");
    output
}

pub(crate) fn hmac_into<const N: usize>(
    key: &[u8],
    data: &[&[u8]],
    output: &mut [u8],
) -> Result<usize, Error> {
    assert!(matches!(N, 20 | 32 | 48));
    if output.len() < N {
        return Err(Error::OutputTooSmall);
    }
    with_segments(data, |inputs, counts, count| unsafe {
        // SAFETY: All inputs and their descriptors live through the call.
        // The output has room for N authentication bytes.
        str0m_cryptokit_hmac(
            N,
            key.as_ptr(),
            key.len(),
            inputs,
            counts,
            count,
            output.as_mut_ptr(),
        );
    });
    Ok(N)
}

pub(crate) struct Hash<const N: usize>(NonNull<c_void>);

// SAFETY: Swift owns a value-type hash state with no thread affinity. Mutation requires
// &mut self; snapshot only reads/copies the state. Rust prevents concurrent writes.
unsafe impl<const N: usize> Send for Hash<N> {}
unsafe impl<const N: usize> Sync for Hash<N> {}

impl<const N: usize> Hash<N> {
    pub(crate) fn new() -> Self {
        assert!(matches!(N, 32 | 48));
        // SAFETY: Supported size; the bridge returns a retained object owned by this handle.
        let context = unsafe { str0m_cryptokit_hash_new(N) };
        Self(NonNull::new(context).expect("CryptoKit hash allocation failed"))
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        // SAFETY: The context is live and exclusively borrowed; input is valid for this call.
        unsafe { str0m_cryptokit_hash_update(self.0.as_ptr(), data.as_ptr(), data.len()) };
    }

    pub(crate) fn snapshot(&self) -> [u8; N] {
        let mut output = [0; N];
        // SAFETY: Snapshot does not mutate the context and writes exactly N bytes.
        unsafe { str0m_cryptokit_hash_snapshot(self.0.as_ptr(), output.as_mut_ptr()) };
        output
    }
}

impl<const N: usize> Drop for Hash<N> {
    fn drop(&mut self) {
        // SAFETY: This handle owns the sole retained reference and releases it exactly once.
        unsafe { str0m_cryptokit_hash_free(self.0.as_ptr()) };
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error {
    InvalidKeyLength,
    InvalidInputLength,
    InvalidNonceLength,
    CiphertextTooShort,
    OutputTooSmall,
    AuthenticationFailed,
    OperationFailed,
    InvalidKey,
    InvalidSignature,
}

pub(crate) struct EcKey {
    context: NonNull<c_void>,
    curve: EcCurve,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum EcCurve {
    P256,
    P384,
}

impl EcCurve {
    pub(crate) const fn scalar_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
        }
    }

    pub(crate) const fn public_len(self) -> usize {
        1 + 2 * self.scalar_len()
    }
}

// SAFETY: The Swift context holds an immutable CryptoKit key with no thread
// affinity. Operations only read it and use call-local signing/agreement state.
unsafe impl Send for EcKey {}
unsafe impl Sync for EcKey {}

impl EcKey {
    pub(crate) fn generate(curve: EcCurve, purpose: EcKeyPurpose) -> Result<Self, Error> {
        Self::new(curve, purpose, &[])
    }

    fn new(curve: EcCurve, purpose: EcKeyPurpose, scalar: &[u8]) -> Result<Self, Error> {
        // SAFETY: Valid curve and borrowed scalar; Swift copies the scalar and
        // returns one retained context, or null on invalid input.
        let context = unsafe {
            str0m_cryptokit_ec_key_new(
                curve.scalar_len(),
                match purpose {
                    EcKeyPurpose::Signing => 0,
                    EcKeyPurpose::Agreement => 1,
                },
                scalar.as_ptr(),
                scalar.len(),
            )
        };
        Ok(Self {
            context: NonNull::new(context).ok_or(Error::InvalidKey)?,
            curve,
        })
    }

    pub(crate) fn import(curve: EcCurve, scalar: &[u8]) -> Result<Self, Error> {
        if scalar.len() != curve.scalar_len() {
            return Err(Error::InvalidKeyLength);
        }
        Self::new(curve, EcKeyPurpose::Signing, scalar)
    }

    pub(crate) fn public_key<'a>(&self, output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let output = output
            .get_mut(..self.curve.public_len())
            .ok_or(Error::OutputTooSmall)?;
        // SAFETY: The live context writes exactly the selected curve's X9.63 point.
        unsafe {
            str0m_cryptokit_ec_key_public(self.context.as_ptr(), output.as_mut_ptr());
        }
        Ok(output)
    }

    pub(crate) fn private_scalar<'a>(&self, output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let output = output
            .get_mut(..self.curve.scalar_len())
            .ok_or(Error::OutputTooSmall)?;
        // SAFETY: The live context writes exactly scalar_len bytes into the
        // borrowed output. Callers use zeroizing storage; no Swift key storage escapes.
        unsafe {
            str0m_cryptokit_ec_key_scalar(self.context.as_ptr(), output.as_mut_ptr());
        }
        Ok(output)
    }

    pub(crate) fn sign<'a>(
        &self,
        hash: EcHash,
        data: &[u8],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let output = output
            .get_mut(..2 * self.curve.scalar_len() + 8)
            .ok_or(Error::OutputTooSmall)?;
        let mut written = 0;
        // SAFETY: The context is live; borrowed input and maximum-size DER
        // output are disjoint and remain valid for the call.
        let status = unsafe {
            str0m_cryptokit_ec_sign(
                self.context.as_ptr(),
                hash.digest_len(),
                data.as_ptr(),
                data.len(),
                output.as_mut_ptr(),
                &mut written,
            )
        };
        if status != 0 || written > output.len() {
            return Err(Error::OperationFailed);
        }
        Ok(&output[..written])
    }

    pub(crate) fn agree<'a>(&self, peer: &[u8], output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        if peer.len() != self.curve.public_len() || peer.first() != Some(&4) {
            return Err(Error::InvalidKey);
        }
        let output = output
            .get_mut(..self.curve.scalar_len())
            .ok_or(Error::OutputTooSmall)?;
        // SAFETY: The context is live; Swift validates the borrowed point and
        // writes exactly scalar_len secret bytes only on success. Callers use
        // zeroizing storage for the returned secret.
        let status = unsafe {
            str0m_cryptokit_ec_agree(
                self.context.as_ptr(),
                peer.as_ptr(),
                peer.len(),
                output.as_mut_ptr(),
            )
        };
        match status {
            0 => Ok(output),
            2 => Err(Error::InvalidKey),
            _ => Err(Error::OperationFailed),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum EcKeyPurpose {
    Signing,
    Agreement,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum EcHash {
    Sha256,
    Sha384,
}

impl EcHash {
    const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }
}

impl Drop for EcKey {
    fn drop(&mut self) {
        // SAFETY: This handle owns and releases exactly one retained reference.
        unsafe { str0m_cryptokit_ec_key_free(self.context.as_ptr()) };
    }
}

pub(crate) fn ec_verify(
    curve: EcCurve,
    hash: EcHash,
    public_key: &[u8],
    data: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    if public_key.len() != curve.public_len() || public_key.first() != Some(&4) {
        return Err(Error::InvalidKey);
    }
    // SAFETY: All inputs are borrowed, disjoint from any output, and live for
    // the call. Swift validates public key and DER signature without trapping.
    let status = unsafe {
        str0m_cryptokit_ec_verify(
            curve.scalar_len(),
            hash.digest_len(),
            public_key.as_ptr(),
            public_key.len(),
            data.as_ptr(),
            data.len(),
            signature.as_ptr(),
            signature.len(),
        )
    };
    match status {
        0 => Ok(()),
        2 => Err(Error::InvalidKey),
        3 => Err(Error::InvalidSignature),
        _ => Err(Error::OperationFailed),
    }
}

pub(crate) fn random(output: &mut [u8]) -> Result<(), Error> {
    if output.is_empty() {
        return Ok(());
    }
    // SAFETY: Swift Security writes only to the exclusively borrowed slice.
    let status = unsafe { str0m_cryptokit_random(output.as_mut_ptr(), output.len()) };
    if status != 0 {
        return Err(Error::OperationFailed);
    }
    Ok(())
}

pub(crate) fn aes_ecb_round(key: &[u8], input: &[u8], output: &mut [u8]) -> Result<(), Error> {
    if !matches!(key.len(), 16 | 24 | 32) {
        return Err(Error::InvalidKeyLength);
    }
    if !input.len().is_multiple_of(16) {
        return Err(Error::InvalidInputLength);
    }
    if output.len() < input.len() {
        return Err(Error::OutputTooSmall);
    }
    if input.is_empty() {
        return Ok(());
    }
    // SAFETY: Valid AES key, aligned input and sufficient output capacity.
    // All buffers are disjoint and borrowed only for this call.
    let status = unsafe {
        str0m_cryptokit_aes_ecb(
            key.as_ptr(),
            key.len(),
            input.as_ptr(),
            input.len(),
            output.as_mut_ptr(),
            output.len(),
        )
    };
    if status != 0 {
        return Err(Error::OperationFailed);
    }
    Ok(())
}

pub(crate) struct AesGcm(NonNull<c_void>);

// SAFETY: The retained Swift context holds an immutable SymmetricKey, with no
// thread affinity. Each operation uses its own local encryption/decryption state.
unsafe impl Send for AesGcm {}
unsafe impl Sync for AesGcm {}

impl AesGcm {
    pub(crate) fn new(key: &[u8]) -> Result<Self, Error> {
        if !matches!(key.len(), 16 | 32) {
            return Err(Error::InvalidKeyLength);
        }
        // SAFETY: Supported key size; Swift copies the key into owned secure storage.
        let context = unsafe { str0m_cryptokit_aes_gcm_key_new(key.as_ptr(), key.len()) };
        Ok(Self(
            NonNull::new(context).expect("CryptoKit AES key allocation failed"),
        ))
    }

    pub(crate) fn encrypt(
        &self,
        nonce: &[u8],
        input: &[u8],
        aad: &[u8],
        output: &mut [u8],
    ) -> Result<usize, Error> {
        // SAFETY: All slices are borrowed for the call and input/output are disjoint.
        unsafe { self.crypt(true, nonce, input, &[aad], output) }
    }

    pub(crate) fn decrypt(
        &self,
        nonce: &[u8],
        input: &[u8],
        aads: &[&[u8]],
        output: &mut [u8],
    ) -> Result<usize, Error> {
        // SAFETY: All slices are borrowed for the call and input/output are disjoint.
        unsafe { self.crypt(false, nonce, input, aads, output) }
    }

    /// The final 16 bytes of buffer are reserved for the authentication tag.
    pub(crate) fn encrypt_in_place(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<usize, Error> {
        let input_len = buffer.len().checked_sub(16).ok_or(Error::OutputTooSmall)?;
        self.crypt_in_place(true, nonce, aad, input_len, buffer)
    }

    pub(crate) fn decrypt_in_place(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<usize, Error> {
        self.crypt_in_place(false, nonce, aad, buffer.len(), buffer)
    }

    fn crypt_in_place(
        &self,
        encrypt: bool,
        nonce: &[u8],
        aad: &[u8],
        input_len: usize,
        buffer: &mut [u8],
    ) -> Result<usize, Error> {
        let pointer = buffer.as_mut_ptr();
        let input = std::ptr::slice_from_raw_parts(pointer.cast_const(), input_len);
        let output = std::ptr::slice_from_raw_parts_mut(pointer, buffer.len());
        // SAFETY: Both pointers derive from one exclusive borrow, without creating
        // aliased Rust references. Swift consumes all input before writing output.
        unsafe { self.crypt(encrypt, nonce, input, &[aad], output) }
    }

    // Both raw slices must remain valid for the call. They may alias each other,
    // but output must not overlap nonce, AAD or the retained key context.
    unsafe fn crypt(
        &self,
        encrypt: bool,
        nonce: &[u8],
        input: *const [u8],
        aads: &[&[u8]],
        output: *mut [u8],
    ) -> Result<usize, Error> {
        if nonce.len() != 12 {
            return Err(Error::InvalidNonceLength);
        }
        let len = if encrypt {
            input.len().checked_add(16).ok_or(Error::OutputTooSmall)?
        } else {
            input
                .len()
                .checked_sub(16)
                .ok_or(Error::CiphertextTooShort)?
        };
        if output.len() < len {
            return Err(Error::OutputTooSmall);
        }
        let status = with_segments(aads, |pointers, counts, count| unsafe {
            // SAFETY: Caller guarantees valid buffers. Sizes/capacity are checked
            // above; all descriptors and borrowed AAD live through this call.
            str0m_cryptokit_aes_gcm(
                i32::from(encrypt),
                self.0.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                input.cast(),
                input.len(),
                pointers,
                counts,
                count,
                output.cast(),
            )
        });
        match status {
            0 => Ok(len),
            2 => Err(Error::AuthenticationFailed),
            _ => Err(Error::OperationFailed),
        }
    }
}

impl Drop for AesGcm {
    fn drop(&mut self) {
        // SAFETY: This handle owns the retained context and releases it exactly once.
        unsafe { str0m_cryptokit_aes_gcm_key_free(self.0.as_ptr()) };
    }
}

pub(crate) const HYBRID_CLIENT_SHARE_LEN: usize = 1216;
pub(crate) const HYBRID_SERVER_SHARE_LEN: usize = 1120;
pub(crate) const HYBRID_SECRET_LEN: usize = 64;

pub(crate) struct HybridKeyExchange(NonNull<c_void>);

// SAFETY: CryptoKit keys have no thread affinity. Completion consumes this
// handle, and no borrowed operation exposes concurrent access to the context.
unsafe impl Send for HybridKeyExchange {}
unsafe impl Sync for HybridKeyExchange {}

impl HybridKeyExchange {
    pub(crate) fn is_available() -> bool {
        // SAFETY: The bridge checks OS availability without creating or accessing keys.
        unsafe { str0m_cryptokit_hybrid_kx_available() == 1 }
    }

    pub(crate) fn new(public_key: &mut [u8; HYBRID_CLIENT_SHARE_LEN]) -> Result<Self, Error> {
        // SAFETY: Swift writes exactly one 1216-byte client share and returns an owned context.
        let context = unsafe { str0m_cryptokit_hybrid_kx_new(public_key.as_mut_ptr()) };
        NonNull::new(context)
            .map(Self)
            .ok_or(Error::OperationFailed)
    }

    pub(crate) fn complete(
        self,
        peer: &[u8],
        secret: &mut [u8; HYBRID_SECRET_LEN],
    ) -> Result<(), Error> {
        if peer.len() != HYBRID_SERVER_SHARE_LEN {
            return Err(Error::InvalidKeyLength);
        }
        // SAFETY: The context is live; Swift reads a 1120-byte share and writes 64 secret bytes.
        let status = unsafe {
            str0m_cryptokit_hybrid_kx_complete(self.0.as_ptr(), peer.as_ptr(), secret.as_mut_ptr())
        };
        if status != 0 {
            return Err(Error::OperationFailed);
        }
        Ok(())
    }

    pub(crate) fn encapsulate(
        peer: &[u8],
        public_key: &mut [u8; HYBRID_SERVER_SHARE_LEN],
        secret: &mut [u8; HYBRID_SECRET_LEN],
    ) -> Result<(), Error> {
        if peer.len() != HYBRID_CLIENT_SHARE_LEN {
            return Err(Error::InvalidKeyLength);
        }
        // SAFETY: Swift reads a 1216-byte client share and writes a 1120-byte server
        // share and 64-byte secret. All three buffers are disjoint and live for the call.
        let status = unsafe {
            str0m_cryptokit_hybrid_kx_encapsulate(
                peer.as_ptr(),
                public_key.as_mut_ptr(),
                secret.as_mut_ptr(),
            )
        };
        if status != 0 {
            return Err(Error::OperationFailed);
        }
        Ok(())
    }
}

impl Drop for HybridKeyExchange {
    fn drop(&mut self) {
        // SAFETY: This handle owns the retained context and releases it exactly once.
        unsafe { str0m_cryptokit_hybrid_kx_free(self.0.as_ptr()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_ecb_preserves_block_format_and_output_bounds() {
        // FIPS 197 AES-128/192/256 examples, repeated to exercise multiple blocks.
        let input = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ]
        .repeat(2);
        let cases = [
            (
                16,
                [
                    0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70,
                    0xb4, 0xc5, 0x5a,
                ],
            ),
            (
                24,
                [
                    0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec,
                    0x0d, 0x71, 0x91,
                ],
            ),
            (
                32,
                [
                    0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b,
                    0x49, 0x60, 0x89,
                ],
            ),
        ];
        for (size, expected) in cases {
            let key: Vec<u8> = (0..size).collect();
            let mut output = [0xaa; 40];
            aes_ecb_round(&key, &input, &mut output).unwrap();
            assert_eq!(output[..32], expected.repeat(2));
            assert_eq!(output[32..], [0xaa; 8]);
            aes_ecb_round(&key, &[], &mut []).unwrap();
        }
    }

    #[test]
    fn aes_ecb_rejects_invalid_buffers_without_writing() {
        let mut output = [0xaa; 16];
        for size in [0, 15, 17, 31, 33] {
            assert_eq!(
                aes_ecb_round(&vec![0; size], &[0; 16], &mut output),
                Err(Error::InvalidKeyLength)
            );
        }
        for size in [1, 15, 17] {
            assert_eq!(
                aes_ecb_round(&[0; 16], &vec![0; size], &mut output),
                Err(Error::InvalidInputLength)
            );
        }
        assert_eq!(
            aes_ecb_round(&[0; 16], &[0; 16], &mut output[..15]),
            Err(Error::OutputTooSmall)
        );
        assert_eq!(output, [0xaa; 16]);
    }

    #[test]
    fn ec_output_buffers_are_bounded_and_failures_preserve_contents() {
        for curve in [EcCurve::P256, EcCurve::P384] {
            let signing = EcKey::generate(curve, EcKeyPurpose::Signing).unwrap();
            let agreement = EcKey::generate(curve, EcKeyPurpose::Agreement).unwrap();
            let peer = EcKey::generate(curve, EcKeyPurpose::Agreement).unwrap();
            let mut peer_buffer = [0; 97];
            let peer_public = peer.public_key(&mut peer_buffer).unwrap();
            let mut public = [0xa5; 100];
            assert_eq!(
                signing.public_key(&mut public).unwrap().len(),
                curve.public_len()
            );
            assert!(public[curve.public_len()..].iter().all(|&b| b == 0xa5));
            let mut signature = [0xa5; 108];
            let signed = signing
                .sign(EcHash::Sha256, b"message", &mut signature)
                .unwrap();
            let signature_len = signed.len();
            ec_verify(
                curve,
                EcHash::Sha256,
                &public[..curve.public_len()],
                b"message",
                signed,
            )
            .unwrap();
            assert!(signature[signature_len..].iter().all(|&b| b == 0xa5));
            let mut secret = zeroize::Zeroizing::new([0xa5; 52]);
            assert_eq!(
                agreement.agree(peer_public, secret.as_mut()).unwrap().len(),
                curve.scalar_len()
            );
            assert!(secret[curve.scalar_len()..].iter().all(|&b| b == 0xa5));
            let mut scalar_buffer = zeroize::Zeroizing::new([0xa5; 52]);
            let scalar = signing.private_scalar(scalar_buffer.as_mut()).unwrap();
            assert_eq!(scalar.len(), curve.scalar_len());
            let imported = EcKey::import(curve, scalar).unwrap();
            assert_eq!(
                imported.public_key(&mut [0; 97]).unwrap(),
                &public[..curve.public_len()]
            );
            assert!(
                scalar_buffer[curve.scalar_len()..]
                    .iter()
                    .all(|&b| b == 0xa5)
            );
            for length in [0, curve.scalar_len() - 1] {
                scalar_buffer.fill(0xa5);
                assert_eq!(
                    signing.private_scalar(&mut scalar_buffer[..length]),
                    Err(Error::OutputTooSmall)
                );
                assert_eq!(scalar_buffer.as_ref(), &[0xa5; 52]);
            }

            let mut output = [0xa5; 108];
            for length in [0, curve.public_len() - 1] {
                assert_eq!(
                    signing.public_key(&mut output[..length]),
                    Err(Error::OutputTooSmall)
                );
            }
            for length in [0, 2 * curve.scalar_len() + 7] {
                assert_eq!(
                    signing.sign(EcHash::Sha256, b"message", &mut output[..length]),
                    Err(Error::OutputTooSmall)
                );
            }
            for length in [0, curve.scalar_len() - 1] {
                assert_eq!(
                    agreement.agree(peer_public, &mut output[..length]),
                    Err(Error::OutputTooSmall)
                );
            }
            assert_eq!(
                agreement.sign(EcHash::Sha256, b"message", &mut output),
                Err(Error::OperationFailed)
            );
            assert_eq!(
                signing.agree(peer_public, &mut output),
                Err(Error::OperationFailed)
            );
            let mut invalid_peer = [0; 97];
            invalid_peer[0] = 4;
            assert_eq!(
                agreement.agree(&invalid_peer[..curve.public_len()], &mut output),
                Err(Error::InvalidKey)
            );
            assert_eq!(output, [0xa5; 108]);
        }
    }

    #[test]
    fn ec_keys_preserve_formats_hash_choices_and_thread_safety() {
        for curve in [EcCurve::P256, EcCurve::P384] {
            let key = EcKey::generate(curve, EcKeyPurpose::Signing).unwrap();
            let mut scalar_buffer = zeroize::Zeroizing::new([0; 48]);
            let scalar = key.private_scalar(scalar_buffer.as_mut()).unwrap();
            let imported = EcKey::import(curve, scalar).unwrap();
            let mut public_buffer = [0; 97];
            let public = key.public_key(&mut public_buffer).unwrap();
            assert_eq!(public.len(), curve.public_len());
            assert_eq!(public[0], 4);
            assert_eq!(imported.public_key(&mut [0; 97]).unwrap(), public);
            drop(scalar_buffer);
            drop(key);

            std::thread::scope(|scope| {
                for hash in [EcHash::Sha256, EcHash::Sha384] {
                    let key = &imported;
                    scope.spawn(move || {
                        for data in [b"".as_slice(), b"message"] {
                            let mut signature_buffer = [0; 104];
                            let signature = key.sign(hash, data, &mut signature_buffer).unwrap();
                            assert_eq!(signature[0], 0x30);
                            ec_verify(curve, hash, public, data, signature).unwrap();
                            assert_eq!(
                                ec_verify(curve, hash, public, b"tampered", signature),
                                Err(Error::InvalidSignature)
                            );
                            for invalid in [&[][..], &[0; 8], &signature[..signature.len() - 1]] {
                                assert_eq!(
                                    ec_verify(curve, hash, public, data, invalid),
                                    Err(Error::InvalidSignature)
                                );
                            }
                        }
                    });
                }
            });
            std::thread::scope(|scope| {
                scope.spawn(move || {
                    let mut signature_buffer = [0; 104];
                    let signature = imported
                        .sign(EcHash::Sha256, b"moved key", &mut signature_buffer)
                        .unwrap();
                    ec_verify(curve, EcHash::Sha256, public, b"moved key", signature).unwrap();
                });
            });
        }
    }

    #[test]
    fn ec_rejects_invalid_scalars_and_points() {
        for curve in [EcCurve::P256, EcCurve::P384] {
            for len in [0, curve.scalar_len() - 1, curve.scalar_len() + 1] {
                assert!(matches!(
                    EcKey::import(curve, &vec![1; len]),
                    Err(Error::InvalidKeyLength)
                ));
            }
            for byte in [0, 0xff] {
                assert!(matches!(
                    EcKey::import(curve, &vec![byte; curve.scalar_len()]),
                    Err(Error::InvalidKey)
                ));
            }
            let key = EcKey::generate(curve, EcKeyPurpose::Signing).unwrap();
            let mut signature_buffer = [0; 104];
            let signature = key
                .sign(EcHash::Sha256, b"message", &mut signature_buffer)
                .unwrap();
            let mut off_curve = vec![0; curve.public_len()];
            off_curve[0] = 4;
            let mut public_buffer = [0; 97];
            let mut wrong_prefix = key.public_key(&mut public_buffer).unwrap().to_vec();
            wrong_prefix[0] = 2;
            for point in [&[][..], &[0; 8], &off_curve, &wrong_prefix] {
                assert_eq!(
                    ec_verify(curve, EcHash::Sha256, point, b"message", signature),
                    Err(Error::InvalidKey)
                );
            }
        }
    }

    #[test]
    fn verifies_rfc6979_signatures() {
        fn decode(hex: &str) -> Vec<u8> {
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect()
        }
        // RFC 6979 A.2.5: ECDSA P-256, SHA-256, message "sample".
        let public = decode(concat!(
            "04",
            "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
            "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299"
        ));
        let signature = decode(concat!(
            "3046022100",
            "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
            "022100",
            "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"
        ));
        ec_verify(
            EcCurve::P256,
            EcHash::Sha256,
            &public,
            b"sample",
            &signature,
        )
        .unwrap();

        // RFC 6979 A.2.6: ECDSA P-384, SHA-384, message "sample".
        let public = decode(concat!(
            "04",
            "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13",
            "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720"
        ));
        let signature = decode(concat!(
            "3066023100",
            "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46",
            "023100",
            "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8"
        ));
        ec_verify(
            EcCurve::P384,
            EcHash::Sha384,
            &public,
            b"sample",
            &signature,
        )
        .unwrap();
    }

    #[test]
    fn secure_random_supports_empty_and_nonempty_buffers() {
        random(&mut []).unwrap();
        let mut a = [0; 32];
        let mut b = [0; 32];
        random(&mut a).unwrap();
        random(&mut b).unwrap();
        assert_ne!(a, [0; 32]);
        assert_ne!(a, b);
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha384_vectors() {
        assert_eq!(
            hex(&digest::<48>(b"")),
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        );
        assert_eq!(
            hex(&digest::<48>(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
    }

    #[test]
    fn hmac_rfc4231() {
        let key = [0x0b; 20];
        assert_eq!(
            hex(&hmac::<32>(&key, &[b"Hi There"])),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(&hmac::<48>(&key, &[b"Hi There"])),
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"
        );
        assert_eq!(
            hex(&hmac::<32>(b"", &[])),
            "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad"
        );
    }

    #[test]
    fn hmac_writes_only_the_digest_and_checks_output_capacity() {
        fn check<const N: usize>() {
            let mut output = vec![0xa5; N + 3];
            for size in 0..N {
                assert_eq!(
                    hmac_into::<N>(b"key", &[b"data"], &mut output[..size]),
                    Err(Error::OutputTooSmall)
                );
                assert!(output.iter().all(|&b| b == 0xa5));
            }
            assert_eq!(hmac_into::<N>(b"key", &[b"data"], &mut output), Ok(N));
            assert_eq!(&output[..N], &hmac::<N>(b"key", &[b"data"]));
            assert_eq!(&output[N..], &[0xa5; 3]);
        }
        check::<20>();
        check::<32>();
        check::<48>();
    }

    fn check_snapshots<const N: usize>() {
        let mut hash = Hash::<N>::new();
        assert_eq!(hash.snapshot(), digest::<N>(b""));
        hash.update(b"");
        hash.update(b"a");
        hash.update(b"b");
        assert_eq!(hash.snapshot(), digest::<N>(b"ab"));
        assert_eq!(hash.snapshot(), digest::<N>(b"ab"));
        hash.update(b"c");
        assert_eq!(hash.snapshot(), digest::<N>(b"abc"));

        std::thread::scope(|scope| {
            for _ in 0..4 {
                let hash = &hash;
                scope.spawn(move || assert_eq!(hash.snapshot(), digest::<N>(b"abc")));
            }
        });
        std::thread::spawn(move || {
            hash.update(b"d");
            assert_eq!(hash.snapshot(), digest::<N>(b"abcd"));
        })
        .join()
        .unwrap();
    }

    #[test]
    fn incremental_hash_snapshots_and_cross_thread_ownership() {
        check_snapshots::<32>();
        check_snapshots::<48>();
    }

    #[test]
    fn aes_gcm_empty_plaintext() {
        for key in [&[0; 16][..], &[0; 32][..]] {
            let cipher = AesGcm::new(key).unwrap();
            let mut ciphertext = [0; 17];
            assert_eq!(cipher.encrypt(&[0; 12], b"", b"", &mut ciphertext), Ok(16));
            assert_eq!(ciphertext[16], 0);
            assert_eq!(
                cipher.decrypt(&[0; 12], &ciphertext[..16], &[], &mut []),
                Ok(0)
            );
        }
    }

    #[test]
    fn aes_gcm_rejects_invalid_buffers_without_writing() {
        for size in [0, 15, 17, 24, 31, 33] {
            assert!(matches!(
                AesGcm::new(&vec![0; size]),
                Err(Error::InvalidKeyLength)
            ));
        }
        let cipher = AesGcm::new(&[0; 16]).unwrap();
        let mut output = [0xa5; 32];
        assert_eq!(
            cipher.encrypt(&[0; 11], &[0; 16], b"", &mut output),
            Err(Error::InvalidNonceLength)
        );
        assert_eq!(
            cipher.decrypt(&[0; 11], &[0; 16], &[], &mut output),
            Err(Error::InvalidNonceLength)
        );
        assert_eq!(
            cipher.encrypt(&[0; 12], b"x", b"", &mut output[..16]),
            Err(Error::OutputTooSmall)
        );
        assert_eq!(
            cipher.decrypt(&[0; 12], &[0; 17], &[], &mut []),
            Err(Error::OutputTooSmall)
        );
        for len in 0..16 {
            assert_eq!(
                cipher.decrypt(&[0; 12], &[0; 16][..len], &[], &mut output),
                Err(Error::CiphertextTooShort)
            );
        }
        assert_eq!(output, [0xa5; 32]);
    }

    #[test]
    fn aes_gcm_authenticates_all_inputs_before_writing() {
        for key in [&[0; 16][..], &[0; 32][..]] {
            let cipher = AesGcm::new(key).unwrap();
            let mut ciphertext = [0; 21];
            cipher
                .encrypt(&[0; 12], b"hello", b"aad", &mut ciphertext)
                .unwrap();
            let mut output = [0xa5; 6];
            assert_eq!(
                cipher.decrypt(&[0; 12], &ciphertext, &[b"aad"], &mut output),
                Ok(5)
            );
            assert_eq!(&output, b"hello\xa5");
            let wrong_key = AesGcm::new(&vec![1; key.len()]).unwrap();
            let mut output = [0xa5; 5];
            assert_eq!(
                wrong_key.decrypt(&[0; 12], &ciphertext, &[b"aad"], &mut output),
                Err(Error::AuthenticationFailed)
            );
            assert_eq!(output, [0xa5; 5]);
            for index in 0..ciphertext.len() {
                let mut tampered = ciphertext;
                tampered[index] ^= 1;
                let mut output = [0xa5; 5];
                assert_eq!(
                    cipher.decrypt(&[0; 12], &tampered, &[b"aad"], &mut output),
                    Err(Error::AuthenticationFailed)
                );
                assert_eq!(output, [0xa5; 5]);
            }
            for (nonce, aad) in [([1; 12], &b"aad"[..]), ([0; 12], &b"bad"[..])] {
                let mut output = [0xa5; 5];
                assert_eq!(
                    cipher.decrypt(&nonce, &ciphertext, &[aad], &mut output),
                    Err(Error::AuthenticationFailed)
                );
                assert_eq!(output, [0xa5; 5]);
            }
        }
    }

    #[test]
    fn fragmented_inputs_match_contiguous_inputs() {
        for parts in [
            &[][..],
            &[&b""[..]][..],
            &[&b"Hi "[..], &b""[..], &b"There"[..]][..],
            &[
                &b""[..],
                &b"H"[..],
                &b"i "[..],
                &b""[..],
                &b"T"[..],
                &b"here"[..],
            ][..],
        ] {
            let joined = parts.concat();
            assert_eq!(hmac::<20>(b"key", parts), hmac::<20>(b"key", &[&joined]));
            assert_eq!(hmac::<32>(b"key", parts), hmac::<32>(b"key", &[&joined]));
            assert_eq!(hmac::<48>(b"key", parts), hmac::<48>(b"key", &[&joined]));
            for key in [&[0; 16][..], &[0; 32][..]] {
                let cipher = AesGcm::new(key).unwrap();
                let mut ciphertext = [0; 21];
                cipher
                    .encrypt(&[0; 12], b"hello", &joined, &mut ciphertext)
                    .unwrap();
                let mut plaintext = [0; 5];
                assert_eq!(
                    cipher.decrypt(&[0; 12], &ciphertext, parts, &mut plaintext),
                    Ok(5)
                );
                assert_eq!(&plaintext, b"hello");
            }
        }
    }

    #[test]
    fn in_place_aes_gcm_preserves_buffers_on_failure() {
        for key in [&[0; 16][..], &[0; 32][..]] {
            let cipher = AesGcm::new(key).unwrap();
            for size in [0, 1, 16, 1023, 1024, 1200, 65535] {
                let mut buffer = vec![0xab; size + 16];
                let pointer = buffer.as_ptr();
                let mut expected = vec![0; buffer.len()];
                cipher
                    .encrypt(&[0; 12], &buffer[..size], b"aad", &mut expected)
                    .unwrap();
                assert_eq!(
                    cipher.encrypt_in_place(&[0; 12], b"aad", &mut buffer),
                    Ok(size + 16)
                );
                assert_eq!(buffer, expected);
                assert_eq!(buffer.as_ptr(), pointer);

                assert_eq!(
                    cipher.decrypt_in_place(&[0; 11], b"aad", &mut buffer),
                    Err(Error::InvalidNonceLength)
                );
                assert_eq!(buffer, expected);
                assert_eq!(
                    cipher.decrypt_in_place(&[0; 12], b"bad", &mut buffer),
                    Err(Error::AuthenticationFailed)
                );
                assert_eq!(buffer, expected);
                assert_eq!(
                    cipher.encrypt_in_place(&[0; 11], b"aad", &mut buffer),
                    Err(Error::InvalidNonceLength)
                );
                assert_eq!(buffer, expected);

                assert_eq!(
                    cipher.decrypt_in_place(&[0; 12], b"aad", &mut buffer),
                    Ok(size)
                );
                assert_eq!(&buffer[..size], &vec![0xab; size]);
                assert_eq!(buffer.as_ptr(), pointer);
            }
            for size in 0..16 {
                let mut buffer = [0xa5; 16];
                assert_eq!(
                    cipher.decrypt_in_place(&[0; 12], b"", &mut buffer[..size]),
                    Err(Error::CiphertextTooShort)
                );
                assert_eq!(
                    cipher.encrypt_in_place(&[0; 12], b"", &mut buffer[..size]),
                    Err(Error::OutputTooSmall)
                );
                assert_eq!(buffer, [0xa5; 16]);
            }
        }
    }

    #[test]
    fn aes_key_owns_its_bytes_and_can_move_between_threads() {
        let mut bytes = [0; 16];
        let cipher = AesGcm::new(&bytes).unwrap();
        let mut expected = [0; 16];
        cipher.encrypt(&[0; 12], b"", b"", &mut expected).unwrap();
        bytes.fill(1);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                let cipher = &cipher;
                scope.spawn(move || {
                    let mut output = [0; 16];
                    cipher.encrypt(&[0; 12], b"", b"", &mut output).unwrap();
                    assert_eq!(output, expected);
                });
            }
        });
        std::thread::spawn(move || {
            assert_eq!(cipher.decrypt(&[0; 12], &expected, &[], &mut []), Ok(0));
        })
        .join()
        .unwrap();
    }
}
