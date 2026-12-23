//! Key exchange groups for Apple platforms using CryptoKit.

use dimpl::crypto::Buf;
use dimpl::{CryptoError, CryptoOperation};

use dimpl::crypto::{ActiveKeyExchange, NamedGroup, SupportedKxGroup};

use crate::platform_crypto;

/// platform_crypto::EcDHE key exchange implementation using CryptoKit.
struct EcdhKeyExchange {
    private_key: platform_crypto::EcKey,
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
        let curve = match group {
            NamedGroup::Secp256r1 => platform_crypto::EcCurve::P256,
            NamedGroup::Secp384r1 => platform_crypto::EcCurve::P384,
            _ => return Err(CryptoError::UnsupportedKeyExchangeGroup(group)),
        };

        let private_key =
            platform_crypto::EcKey::generate(curve, platform_crypto::EcKeyPurpose::Agreement)
                .map_err(|_| CryptoError::OperationFailed(CryptoOperation::GenerateEphemeralKey))?;
        let mut public = [0; 97];
        let public = private_key
            .public_key(&mut public)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::ComputePublicKey))?;
        buf.clear();
        buf.extend_from_slice(public);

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
        let mut secret = zeroize::Zeroizing::new([0; 48]);
        let secret =
            self.private_key
                .agree(peer_pub, secret.as_mut())
                .map_err(|error| match error {
                    platform_crypto::Error::InvalidKey => CryptoError::InvalidPublicKey(self.group),
                    _ => CryptoError::OperationFailed(CryptoOperation::CompleteKeyExchange),
                })?;

        out.clear();
        out.extend_from_slice(secret);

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
        if !platform_crypto::HybridKeyExchange::is_available() {
            return Err(CryptoError::UnsupportedKeyExchangeGroup(self.name()));
        }
        let mut public_key = [0; platform_crypto::HYBRID_CLIENT_SHARE_LEN];
        let key = platform_crypto::HybridKeyExchange::new(&mut public_key)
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
        if !platform_crypto::HybridKeyExchange::is_available() {
            return Err(CryptoError::UnsupportedKeyExchangeGroup(self.name()));
        }
        let mut share = [0; platform_crypto::HYBRID_SERVER_SHARE_LEN];
        let mut secret = zeroize::Zeroizing::new([0; platform_crypto::HYBRID_SECRET_LEN]);
        platform_crypto::HybridKeyExchange::encapsulate(peer_pub, &mut share, &mut secret)
            .map_err(|_| CryptoError::InvalidPublicKey(self.name()))?;
        public_key.clear();
        public_key.extend_from_slice(&share);
        shared_secret.clear();
        shared_secret.extend_from_slice(secret.as_ref());
        Ok(())
    }
}

struct ActiveHybridKeyExchange {
    key: platform_crypto::HybridKeyExchange,
    public_key: Buf,
}

impl ActiveKeyExchange for ActiveHybridKeyExchange {
    fn pub_key(&self) -> &[u8] {
        &self.public_key
    }

    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        let mut secret = zeroize::Zeroizing::new([0; platform_crypto::HYBRID_SECRET_LEN]);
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
    if !platform_crypto::HybridKeyExchange::is_available() {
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
    fn malformed_classical_shares_preserve_outputs() {
        for (group, length) in [(NamedGroup::Secp256r1, 65), (NamedGroup::Secp384r1, 97)] {
            let mut off_curve = vec![0; length];
            off_curve[0] = 4;
            let mut wrong_prefix = EcdhKeyExchange::new(group, Buf::new())
                .unwrap()
                .public_key_bytes
                .to_vec();
            wrong_prefix[0] = 2;
            let mut other_curve = vec![0; if length == 65 { 97 } else { 65 }];
            other_curve[0] = 4;
            for peer in [
                vec![],
                vec![0; length - 1],
                vec![0; length + 1],
                off_curve,
                wrong_prefix,
                other_curve,
            ] {
                let exchange = EcdhKeyExchange::new(group, Buf::new()).unwrap();
                let mut out = Buf::new();
                out.extend_from_slice(b"unchanged");
                assert_eq!(
                    Box::new(exchange).complete(&peer, &mut out),
                    Err(CryptoError::InvalidPublicKey(group))
                );
                assert_eq!(out.as_ref(), b"unchanged");
            }
        }
    }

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
        if !platform_crypto::HybridKeyExchange::is_available() {
            return;
        }
        for len in [
            0,
            platform_crypto::HYBRID_CLIENT_SHARE_LEN - 1,
            platform_crypto::HYBRID_CLIENT_SHARE_LEN,
            platform_crypto::HYBRID_CLIENT_SHARE_LEN + 1,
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
            platform_crypto::HYBRID_SERVER_SHARE_LEN - 1,
            platform_crypto::HYBRID_SERVER_SHARE_LEN,
            platform_crypto::HYBRID_SERVER_SHARE_LEN + 1,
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
