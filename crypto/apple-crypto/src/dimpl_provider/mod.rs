//! Apple CryptoKit cryptographic provider for dimpl.
//!
//! This module implements the dimpl crypto provider traits using
//! Apple's platform cryptography through the Swift bridge.

#![allow(unsafe_code)]

mod cipher_suite;
mod hash;
mod hmac;
mod kx_group;
mod sign;

use dimpl::crypto::{CryptoProvider, SecureRandom};

use crate::platform_crypto;

/// Get the Apple CryptoKit based crypto provider for dimpl.
pub fn default_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: cipher_suite::ALL_CIPHER_SUITES,
        dtls13_cipher_suites: cipher_suite::ALL_DTLS13_CIPHER_SUITES,
        kx_groups: kx_group::kx_groups(),
        signature_verification: &sign::SIGNATURE_VERIFIER,
        key_provider: &sign::KEY_PROVIDER,
        secure_random: &SECURE_RANDOM,
        hash_provider: &hash::HASH_PROVIDER,
        hmac_provider: &hmac::HMAC_PROVIDER,
    }
}

#[derive(Debug)]
pub(crate) struct AppleSecureRandom;

impl SecureRandom for AppleSecureRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), dimpl::CryptoError> {
        platform_crypto::random(buf)
            .map_err(|_| dimpl::CryptoError::OperationFailed(dimpl::CryptoOperation::FillRandom))
    }
}

impl str0m_proto::crypto::SecureRandom for AppleSecureRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), str0m_proto::crypto::CryptoError> {
        SecureRandom::fill(self, buf).map_err(|e| {
            str0m_proto::crypto::CryptoError::Other(format!("random fill failed: {e}"))
        })
    }
}

pub(crate) static SECURE_RANDOM: AppleSecureRandom = AppleSecureRandom;
