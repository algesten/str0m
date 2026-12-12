//! Key exchange groups for Apple platforms using Security.framework and CryptoKit.

use core_foundation::base::{CFType, TCFType};
use core_foundation::data::CFData;
use core_foundation::dictionary::CFMutableDictionary;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use dimpl::crypto::Buf;
use dimpl::{CryptoError, CryptoOperation};
use security_framework::key::{GenerateKeyOptions, KeyType, SecKey};

use dimpl::crypto::{ActiveKeyExchange, NamedGroup, SupportedKxGroup};

use crate::cryptokit::{self, HybridKeyExchange};

// Security framework key exchange algorithm
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecKeyAlgorithmECDHKeyExchangeStandard: *const std::ffi::c_void;

    fn SecKeyCopyKeyExchangeResult(
        private_key: *const std::ffi::c_void,
        algorithm: *const std::ffi::c_void,
        public_key: *const std::ffi::c_void,
        parameters: *const std::ffi::c_void,
        error: *mut *const std::ffi::c_void,
    ) -> *const std::ffi::c_void;

    fn SecKeyCreateWithData(
        key_data: *const std::ffi::c_void,
        attributes: *const std::ffi::c_void,
        error: *mut *const std::ffi::c_void,
    ) -> *mut std::ffi::c_void;

    // Key attribute constants
    static kSecAttrKeyType: core_foundation::string::CFStringRef;
    static kSecAttrKeyTypeECSECPrimeRandom: core_foundation::string::CFStringRef;
    static kSecAttrKeyClass: core_foundation::string::CFStringRef;
    static kSecAttrKeyClassPublic: core_foundation::string::CFStringRef;
    static kSecAttrKeySizeInBits: core_foundation::string::CFStringRef;
}

/// ECDHE key exchange implementation using Security framework.
struct EcdhKeyExchange {
    private_key: SecKey,
    public_key_bytes: Buf,
    group: NamedGroup,
}

impl std::fmt::Debug for EcdhKeyExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.group {
            NamedGroup::Secp256r1 => f
                .debug_struct("EcdhKeyExchange::P256")
                .field("public_key_len", &self.public_key_bytes.len())
                .finish_non_exhaustive(),
            NamedGroup::Secp384r1 => f
                .debug_struct("EcdhKeyExchange::P384")
                .field("public_key_len", &self.public_key_bytes.len())
                .finish_non_exhaustive(),
            _ => f
                .debug_struct("EcdhKeyExchange::Unknown")
                .finish_non_exhaustive(),
        }
    }
}

impl EcdhKeyExchange {
    fn new(group: NamedGroup, mut buf: Buf) -> Result<Self, CryptoError> {
        let key_size = match group {
            NamedGroup::Secp256r1 => 256,
            NamedGroup::Secp384r1 => 384,
            _ => return Err(CryptoError::UnsupportedKeyExchangeGroup(group)),
        };

        // Generate ephemeral EC key pair using Security framework
        let mut options = GenerateKeyOptions::default();
        options.set_key_type(KeyType::ec());
        options.set_size_in_bits(key_size);

        let private_key = SecKey::new(&options)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::GenerateEphemeralKey))?;

        let public_key = private_key
            .public_key()
            .ok_or(CryptoError::OperationFailed(
                CryptoOperation::ComputePublicKey,
            ))?;

        // Export public key as SEC1 uncompressed point format
        let public_key_data =
            public_key
                .external_representation()
                .ok_or(CryptoError::OperationFailed(
                    CryptoOperation::ComputePublicKey,
                ))?;

        buf.clear();
        buf.extend_from_slice(&public_key_data);

        Ok(Self {
            private_key,
            public_key_bytes: buf,
            group,
        })
    }
}

impl ActiveKeyExchange for EcdhKeyExchange {
    fn pub_key(&self) -> &[u8] {
        &self.public_key_bytes
    }

    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        // Import the peer's public key
        let peer_key_data = CFData::from_buffer(peer_pub);

        let key_size = match self.group {
            NamedGroup::Secp256r1 => 256,
            NamedGroup::Secp384r1 => 384,
            _ => return Err(CryptoError::UnsupportedKeyExchangeGroup(self.group)),
        };

        // Build attributes dictionary using CFMutableDictionary
        let attributes = unsafe {
            let mut dict: CFMutableDictionary<CFString, CFType> = CFMutableDictionary::new();

            let key_type_key = CFString::wrap_under_get_rule(kSecAttrKeyType);
            let key_type_value = CFString::wrap_under_get_rule(kSecAttrKeyTypeECSECPrimeRandom);
            dict.set(key_type_key, key_type_value.as_CFType());

            let key_class_key = CFString::wrap_under_get_rule(kSecAttrKeyClass);
            let key_class_value = CFString::wrap_under_get_rule(kSecAttrKeyClassPublic);
            dict.set(key_class_key, key_class_value.as_CFType());

            let key_size_key = CFString::wrap_under_get_rule(kSecAttrKeySizeInBits);
            let key_size_value = CFNumber::from(key_size);
            dict.set(key_size_key, key_size_value.as_CFType());

            dict
        };

        // Create peer public key from data
        let mut error: core_foundation::error::CFErrorRef = std::ptr::null_mut();
        let peer_public_key = unsafe {
            SecKeyCreateWithData(
                peer_key_data.as_concrete_TypeRef() as *const _,
                attributes.as_concrete_TypeRef() as *const _,
                &mut error as *mut _ as *mut *const std::ffi::c_void,
            )
        };

        if peer_public_key.is_null() {
            return Err(CryptoError::InvalidPublicKey(self.group));
        }

        let peer_public_key = unsafe { SecKey::wrap_under_create_rule(peer_public_key as *mut _) };

        // Perform ECDH key exchange
        let mut error: core_foundation::error::CFErrorRef = std::ptr::null_mut();

        let shared_secret = unsafe {
            SecKeyCopyKeyExchangeResult(
                self.private_key.as_concrete_TypeRef() as *const _,
                kSecKeyAlgorithmECDHKeyExchangeStandard,
                peer_public_key.as_concrete_TypeRef() as *const _,
                std::ptr::null(),
                &mut error as *mut _ as *mut *const std::ffi::c_void,
            )
        };

        if shared_secret.is_null() {
            return Err(CryptoError::OperationFailed(
                CryptoOperation::CompleteKeyExchange,
            ));
        }

        let shared_secret_data =
            unsafe { CFData::wrap_under_create_rule(shared_secret as *const _) };

        out.clear();
        out.extend_from_slice(&shared_secret_data);

        Ok(())
    }

    fn group(&self) -> NamedGroup {
        self.group
    }
}

/// P-256 (secp256r1) key exchange group.
#[derive(Debug)]
struct P256;

impl SupportedKxGroup for P256 {
    fn name(&self) -> NamedGroup {
        NamedGroup::Secp256r1
    }

    fn start_exchange(&self, buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        Ok(Box::new(EcdhKeyExchange::new(NamedGroup::Secp256r1, buf)?))
    }
}

/// P-384 (secp384r1) key exchange group.
#[derive(Debug)]
struct P384;

impl SupportedKxGroup for P384 {
    fn name(&self) -> NamedGroup {
        NamedGroup::Secp384r1
    }

    fn start_exchange(&self, buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        Ok(Box::new(EcdhKeyExchange::new(NamedGroup::Secp384r1, buf)?))
    }
}

#[derive(Debug)]
struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn start_exchange(&self, mut buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        if !HybridKeyExchange::is_available() {
            return Err(CryptoError::UnsupportedKeyExchangeGroup(self.name()));
        }
        let mut public_key = [0; cryptokit::HYBRID_CLIENT_SHARE_LEN];
        let key = HybridKeyExchange::new(&mut public_key)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::GenerateEphemeralKey))?;
        buf.clear();
        buf.extend_from_slice(&public_key);
        Ok(Box::new(ActiveHybridKeyExchange {
            key,
            public_key: buf,
        }))
    }

    fn complete_exchange(
        &self,
        peer_pub: &[u8],
        public_key: &mut Buf,
        shared_secret: &mut Buf,
    ) -> Result<(), CryptoError> {
        if !HybridKeyExchange::is_available() {
            return Err(CryptoError::UnsupportedKeyExchangeGroup(self.name()));
        }
        let mut share = [0; cryptokit::HYBRID_SERVER_SHARE_LEN];
        let mut secret = zeroize::Zeroizing::new([0; cryptokit::HYBRID_SECRET_LEN]);
        HybridKeyExchange::encapsulate(peer_pub, &mut share, &mut secret)
            .map_err(|_| CryptoError::InvalidPublicKey(self.name()))?;
        public_key.clear();
        public_key.extend_from_slice(&share);
        shared_secret.clear();
        shared_secret.extend_from_slice(secret.as_ref());
        Ok(())
    }
}

struct ActiveHybridKeyExchange {
    key: HybridKeyExchange,
    public_key: Buf,
}

impl ActiveKeyExchange for ActiveHybridKeyExchange {
    fn pub_key(&self) -> &[u8] {
        &self.public_key
    }

    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        let mut secret = zeroize::Zeroizing::new([0; cryptokit::HYBRID_SECRET_LEN]);
        self.key
            .complete(peer_pub, &mut secret)
            .map_err(|_| CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768))?;
        out.clear();
        out.extend_from_slice(secret.as_ref());
        Ok(())
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

impl std::fmt::Debug for ActiveHybridKeyExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveHybridKeyExchange")
            .field("public_key_len", &self.public_key.len())
            .finish_non_exhaustive()
    }
}

static KX_GROUP_X25519_MLKEM768: X25519MlKem768 = X25519MlKem768;
static KX_GROUP_P256: P256 = P256;
static KX_GROUP_P384: P384 = P384;

pub(super) fn kx_groups() -> &'static [&'static dyn SupportedKxGroup] {
    if !HybridKeyExchange::is_available() {
        return CLASSICAL_KX_GROUPS;
    }
    ALL_KX_GROUPS
}

static CLASSICAL_KX_GROUPS: &[&dyn SupportedKxGroup] = &[&KX_GROUP_P384, &KX_GROUP_P256];
static ALL_KX_GROUPS: &[&dyn SupportedKxGroup] =
    &[&KX_GROUP_X25519_MLKEM768, &KX_GROUP_P384, &KX_GROUP_P256];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advertised_groups_complete_exchanges() {
        for group in super::super::default_provider().kx_groups {
            let client = group.start_exchange(Buf::new()).unwrap();
            let mut server_share = Buf::new();
            let mut server_secret = Buf::new();
            if group.name() == NamedGroup::X25519MLKEM768 {
                group
                    .complete_exchange(client.pub_key(), &mut server_share, &mut server_secret)
                    .unwrap();
            } else {
                let server = group.start_exchange(Buf::new()).unwrap();
                server_share.extend_from_slice(server.pub_key());
                server
                    .complete(client.pub_key(), &mut server_secret)
                    .unwrap();
            }
            let mut client_secret = Buf::new();
            client.complete(&server_share, &mut client_secret).unwrap();
            assert!(!client_secret.is_empty());
            assert_eq!(client_secret.as_ref(), server_secret.as_ref());
        }
    }

    #[test]
    fn malformed_hybrid_shares_preserve_outputs() {
        if !HybridKeyExchange::is_available() {
            return;
        }
        for len in [
            0,
            cryptokit::HYBRID_CLIENT_SHARE_LEN - 1,
            cryptokit::HYBRID_CLIENT_SHARE_LEN,
            cryptokit::HYBRID_CLIENT_SHARE_LEN + 1,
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
            cryptokit::HYBRID_SERVER_SHARE_LEN - 1,
            cryptokit::HYBRID_SERVER_SHARE_LEN,
            cryptokit::HYBRID_SERVER_SHARE_LEN + 1,
        ] {
            let client = KX_GROUP_X25519_MLKEM768.start_exchange(Buf::new()).unwrap();
            let mut secret = Buf::new();
            secret.extend_from_slice(b"secret");
            assert!(client.complete(&vec![0; len], &mut secret).is_err());
            assert_eq!(secret.as_ref(), b"secret");
        }
        let client = KX_GROUP_X25519_MLKEM768.start_exchange(Buf::new()).unwrap();
        let mut share = client.pub_key().to_vec();
        share[..1184].fill(0xff);
        assert!(
            KX_GROUP_X25519_MLKEM768
                .complete_exchange(&share, &mut Buf::new(), &mut Buf::new())
                .is_err()
        );
    }
}
