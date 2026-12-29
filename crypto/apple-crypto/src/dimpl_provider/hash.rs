//! Hash implementations using Apple CryptoKit.

use dimpl::crypto::Buf;
use dimpl::crypto::{HashAlgorithm, HashContext, HashProvider};

#[derive(Debug)]
pub(super) struct AppleHashProvider;

impl HashProvider for AppleHashProvider {
    fn create_hash(&self, algorithm: HashAlgorithm) -> Box<dyn HashContext> {
        match algorithm {
            HashAlgorithm::SHA256 => Box::new(AppleHashContext::<32>::new()),
            HashAlgorithm::SHA384 => Box::new(AppleHashContext::<48>::new()),
            _ => panic!("Unsupported hash algorithm: {algorithm:?}"),
        }
    }
}

pub(super) static HASH_PROVIDER: AppleHashProvider = AppleHashProvider;

struct AppleHashContext<const N: usize>(super::platform_crypto::Hash<N>);

impl<const N: usize> AppleHashContext<N> {
    fn new() -> Self {
        Self(super::platform_crypto::Hash::new())
    }
}

impl<const N: usize> std::fmt::Debug for AppleHashContext<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppleHashContext")
            .field("digest_len", &N)
            .finish_non_exhaustive()
    }
}

impl<const N: usize> HashContext for AppleHashContext<N> {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn clone_and_finalize(&self, out: &mut Buf) {
        let digest = self.0.snapshot();
        out.clear();
        out.extend_from_slice(&digest);
    }
}
