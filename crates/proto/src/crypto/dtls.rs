//! DTLS values exchanged with a [`DtlsProvider`], independent of any DTLS engine.

use std::error::Error;
use std::fmt;
use std::ops::Deref;
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::time::Instant;

use zeroize::Zeroize;

pub use super::provider::{DtlsInstance, DtlsProvider};

#[cfg(feature = "dtls-dimpl")]
pub use dimpl::{CryptoError as DtlsCryptoError, CryptoOperation as DtlsCryptoOperation};

/// Certificate and private key in DER format.
#[derive(Clone)]
pub struct DtlsCert {
    /// Certificate in DER format.
    pub certificate: Vec<u8>,
    /// Private key in DER format.
    pub private_key: Vec<u8>,
}

impl fmt::Debug for DtlsCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DtlsCert")
            .field("certificate", &self.certificate.len())
            .field("private_key", &self.private_key.len())
            .finish()
    }
}

/// Output from a DTLS instance. Payload slices borrow the buffer passed to `poll_output`.
#[non_exhaustive]
pub enum DtlsOutput<'a> {
    /// A DTLS record to transmit.
    Packet(&'a [u8]),
    /// The buffer is too small for the next output, which the instance keeps.
    ///
    /// Poll again with a buffer of at least `needed` bytes.
    BufferTooSmall {
        /// Minimum buffer length for the pending output.
        needed: usize,
    },
    /// Call `handle_timeout` at this instant. This is the last output of a poll cycle.
    Timeout(Instant),
    /// The handshake completed.
    Connected,
    /// The peer's leaf certificate in DER format.
    PeerCert(&'a [u8]),
    /// Exported DTLS-SRTP keying material and the selected SRTP profile.
    KeyingMaterial(KeyingMaterial, SrtpProfile),
    /// Received application data.
    ApplicationData(&'a [u8]),
    /// The peer sent a `close_notify` alert.
    CloseNotify,
}

impl fmt::Debug for DtlsOutput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Packet(v) => f.debug_tuple("Packet").field(&v.len()).finish(),
            Self::BufferTooSmall { needed } => f
                .debug_struct("BufferTooSmall")
                .field("needed", needed)
                .finish(),
            Self::Timeout(t) => f.debug_tuple("Timeout").field(t).finish(),
            Self::Connected => f.write_str("Connected"),
            Self::PeerCert(v) => f.debug_tuple("PeerCert").field(&v.len()).finish(),
            Self::KeyingMaterial(v, p) => f
                .debug_tuple("KeyingMaterial")
                .field(&v.len())
                .field(p)
                .finish(),
            Self::ApplicationData(v) => f.debug_tuple("ApplicationData").field(&v.len()).finish(),
            Self::CloseNotify => f.write_str("CloseNotify"),
        }
    }
}

/// DTLS-SRTP keying material, erased from memory when dropped.
pub struct KeyingMaterial(Vec<u8>);

impl KeyingMaterial {
    /// Copy exported keying material.
    pub fn new(material: &[u8]) -> Self {
        Self(material.to_vec())
    }

    /// Overwrite the whole allocation, including any spare capacity, with zeros.
    fn erase(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for KeyingMaterial {
    fn drop(&mut self) {
        self.erase();
    }
}

impl Deref for KeyingMaterial {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for KeyingMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyingMaterial")
    }
}

/// SRTP protection profiles negotiated by DTLS-SRTP (RFC 5764, RFC 7714).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(non_camel_case_types)]
#[non_exhaustive]
pub enum SrtpProfile {
    /// SRTP_AES128_CM_HMAC_SHA1_80.
    AES128_CM_SHA1_80,
    /// SRTP_AEAD_AES_128_GCM.
    AEAD_AES_128_GCM,
    /// SRTP_AEAD_AES_256_GCM.
    AEAD_AES_256_GCM,
}

impl SrtpProfile {
    /// All supported profiles, most preferred first.
    pub const ALL: &'static [SrtpProfile] = &[
        SrtpProfile::AEAD_AES_256_GCM,
        SrtpProfile::AEAD_AES_128_GCM,
        SrtpProfile::AES128_CM_SHA1_80,
    ];

    /// The length of the keying material to export, in bytes: master keys and salts for both
    /// directions.
    pub fn keying_material_len(&self) -> usize {
        match self {
            SrtpProfile::AES128_CM_SHA1_80 => 16 * 2 + 14 * 2,
            SrtpProfile::AEAD_AES_128_GCM => 16 * 2 + 12 * 2,
            SrtpProfile::AEAD_AES_256_GCM => 32 * 2 + 12 * 2,
        }
    }
}

impl fmt::Display for SrtpProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SrtpProfile::AES128_CM_SHA1_80 => "SRTP_AES128_CM_SHA1_80",
            SrtpProfile::AEAD_AES_128_GCM => "SRTP_AEAD_AES_128_GCM",
            SrtpProfile::AEAD_AES_256_GCM => "SRTP_AEAD_AES_256_GCM",
        })
    }
}

/// DTLS protocol version, as its wire value.
#[repr(transparent)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct ProtocolVersion(u16);

impl ProtocolVersion {
    /// DTLS 1.0.
    pub const DTLS1_0: Self = Self(0xfeff);
    /// DTLS 1.2.
    pub const DTLS1_2: Self = Self(0xfefd);
    /// DTLS 1.3.
    pub const DTLS1_3: Self = Self(0xfefc);

    /// The version with this wire value, known or not.
    pub const fn from_u16(value: u16) -> Self {
        Self(value)
    }

    /// The wire value.
    pub const fn as_u16(&self) -> u16 {
        self.0
    }

    /// Whether this is not a known DTLS version.
    pub const fn is_unknown(&self) -> bool {
        !matches!(self.0, 0xfeff | 0xfefd | 0xfefc)
    }
}

impl fmt::Debug for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::DTLS1_0 => f.write_str("DTLS1_0"),
            Self::DTLS1_2 => f.write_str("DTLS1_2"),
            Self::DTLS1_3 => f.write_str("DTLS1_3"),
            _ => f.debug_tuple("Unknown").field(&self.0).finish(),
        }
    }
}

/// An error from a DTLS instance.
#[derive(Debug)]
#[non_exhaustive]
pub enum DtlsImplError {
    /// The connection is closed.
    ConnectionClosed,
    /// The DTLS engine produced an output this provider cannot represent as [`DtlsOutput`].
    UnsupportedProviderOutput,
    /// The DTLS engine selected an SRTP profile that is not a [`SrtpProfile`].
    UnsupportedSrtpProfile,
    /// Any other error from the provider, available through [`Error::source`].
    Other(Box<dyn Error + Send + Sync + RefUnwindSafe + UnwindSafe>),
}

impl fmt::Display for DtlsImplError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConnectionClosed => f.write_str("DTLS connection closed"),
            Self::UnsupportedProviderOutput => f.write_str("unsupported DTLS provider output"),
            Self::UnsupportedSrtpProfile => f.write_str("unsupported DTLS-SRTP profile"),
            Self::Other(error) => fmt::Display::fmt(error, f),
        }
    }
}

impl Error for DtlsImplError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Other(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keying_material_is_erased_on_drop() {
        assert!(std::mem::needs_drop::<KeyingMaterial>());

        let mut material = KeyingMaterial::new(&[0xa5; 60]);
        material.0.reserve(32);
        let ptr = material.0.as_ptr();
        let capacity = material.0.capacity();

        material.erase();

        assert!(material.is_empty());
        assert_eq!(material.0.as_ptr(), ptr);
        // SAFETY: the allocation is still owned by `material`, and `erase` wrote zeros to all of
        // its `capacity` bytes, so every byte is initialized.
        let allocation = unsafe { std::slice::from_raw_parts(ptr, capacity) };
        assert!(allocation.iter().all(|byte| *byte == 0));
    }
}
