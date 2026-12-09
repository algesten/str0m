//! WARP + HPKE key exchange and RFC 9180 Export-Only key derivation.
//!
//! Derives per-direction SRTP keying material and a 32-byte DTLS 1.3 external PSK
//! directly from an SDP `a=hpke:pk` / `a=hpke:enc` exchange (or the Direct API
//! equivalent), binding the KEM, offered SRTP suite list, and chosen SRTP suite
//! into the HPKE `info` context against downgrade attacks.

use std::fmt;
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::time::Duration;

use base64ct::{Base64, Encoding};
use str0m_proto::crypto::dtls::{KeyingMaterial, SrtpProfile};
use str0m_proto::crypto::{CryptoError, HpkeDecapsulationKey, HpkeKem, HpkeProvider};

/// Default SRTP suites offered for WARP + HPKE in preference order.
pub(crate) const DEFAULT_HPKE_SRTP_PROFILES: &[SrtpProfile] = &[
    SrtpProfile::AEAD_AES_256_GCM,
    SrtpProfile::AEAD_AES_128_GCM,
    SrtpProfile::AES128_CM_SHA1_80,
];

const HPKE_MODE_BASE: u8 = 0x00;
const HPKE_KDF_HKDF_SHA256: u16 = 0x0001;
const HPKE_AEAD_EXPORT_ONLY: u16 = 0xFFFF;
const HPKE_NH: usize = 32;
const DTLS_PSK_LEN: usize = 32;

const HPKE_INFO_PREFIX: &[u8] = b"webrtc-hpke-v1";
const EXPORT_LABEL_SRTP_OFFERER: &[u8] = b"webrtc-hpke-srtp-offerer";
const EXPORT_LABEL_SRTP_ANSWERER: &[u8] = b"webrtc-hpke-srtp-answerer";
const EXPORT_LABEL_DTLS_PSK: &[u8] = b"webrtc-hpke-dtls-psk";

/// HPKE offer parameters (`a=hpke:pk <kem> <base64-pk> <suite1> [<suite2> ...]`).
///
/// Created by the offerer (via SDP or [`crate::change::DirectApi::create_hpke_offer`])
/// and sent to the answerer over signaling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HpkeOffer {
    /// KEM algorithm (e.g. [`HpkeKem::XWing`]).
    pub kem: HpkeKem,
    /// Serialized KEM public key (`kem.pk_len()` bytes; 1216 bytes for X-Wing).
    pub pk: Vec<u8>,
    /// Offered SRTP protection suites in order of preference.
    pub suites: Vec<SrtpProfile>,
}

impl HpkeOffer {
    /// Base64-encoded public key.
    pub fn pk_base64(&self) -> String {
        b64_encode(&self.pk)
    }

    /// Offered SRTP suite names from the `a=crypto` registry, in offered order.
    pub fn suite_names(&self) -> Vec<&'static str> {
        self.suites
            .iter()
            .filter_map(|p| srtp_profile_to_crypto_name(*p))
            .collect()
    }

    /// Format as the SDP `a=hpke:` attribute value (`pk <kem> <base64-pk> <suites...>`).
    pub fn to_attribute_value(&self) -> String {
        let suites = self.suite_names().join(" ");
        format!("pk {} {} {}", self.kem.as_str(), self.pk_base64(), suites)
    }

    /// Parse from an SDP `a=hpke:` attribute value (`pk <kem> <base64-pk> <suites...>`).
    pub fn from_attribute_value(value: &str) -> Result<Self, String> {
        let mut parts = value.split(' ');
        if parts.next() != Some("pk") {
            return Err("expected `pk` prefix in a=hpke offer".into());
        }
        let kem_str = parts.next().ok_or("missing KEM in a=hpke:pk")?;
        let kem = HpkeKem::from_name(kem_str)
            .ok_or_else(|| format!("unsupported HPKE KEM: {kem_str}"))?;
        let pk_b64 = parts.next().ok_or("missing public key in a=hpke:pk")?;
        let pk = b64_decode(pk_b64).ok_or("invalid base64 public key in a=hpke:pk")?;
        if pk.len() != kem.pk_len() {
            return Err(format!(
                "invalid {kem} public key length: expected {}, got {}",
                kem.pk_len(),
                pk.len()
            ));
        }

        let mut suites = Vec::new();
        for token in parts {
            let profile = srtp_profile_from_crypto_name(token)
                .ok_or_else(|| format!("unsupported SRTP suite in a=hpke:pk: {token}"))?;
            suites.push(profile);
        }
        if suites.is_empty() {
            return Err("no supported SRTP suite in a=hpke:pk".into());
        }

        Ok(HpkeOffer { kem, pk, suites })
    }
}

/// HPKE answer parameters (`a=hpke:enc <kem> <base64-enc> <suite>`).
///
/// Created by the answerer (via SDP or [`crate::change::DirectApi::accept_hpke_offer`])
/// and returned to the offerer over signaling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HpkeAnswer {
    /// KEM algorithm (must match the offer).
    pub kem: HpkeKem,
    /// Serialized KEM encapsulation (`kem.enc_len()` bytes; 1120 bytes for X-Wing).
    pub enc: Vec<u8>,
    /// Chosen SRTP protection suite (must be one of the offered suites).
    pub suite: SrtpProfile,
}

impl HpkeAnswer {
    /// Base64-encoded encapsulation.
    pub fn enc_base64(&self) -> String {
        b64_encode(&self.enc)
    }

    /// Chosen SRTP suite name from the `a=crypto` registry.
    pub fn suite_name(&self) -> &'static str {
        srtp_profile_to_crypto_name(self.suite).expect("valid HPKE SRTP profile")
    }

    /// Format as the SDP `a=hpke:` attribute value (`enc <kem> <base64-enc> <suite>`).
    pub fn to_attribute_value(&self) -> String {
        format!(
            "enc {} {} {}",
            self.kem.as_str(),
            self.enc_base64(),
            self.suite_name()
        )
    }

    /// Parse from an SDP `a=hpke:` attribute value (`enc <kem> <base64-enc> <suite>`).
    pub fn from_attribute_value(value: &str) -> Result<Self, String> {
        let mut parts = value.split(' ');
        if parts.next() != Some("enc") {
            return Err("expected `enc` prefix in a=hpke answer".into());
        }
        let kem_str = parts.next().ok_or("missing KEM in a=hpke:enc")?;
        let kem = HpkeKem::from_name(kem_str)
            .ok_or_else(|| format!("unsupported HPKE KEM: {kem_str}"))?;
        let enc_b64 = parts.next().ok_or("missing encapsulation in a=hpke:enc")?;
        let enc = b64_decode(enc_b64).ok_or("invalid base64 encapsulation in a=hpke:enc")?;
        if enc.len() != kem.enc_len() {
            return Err(format!(
                "invalid {kem} encapsulation length: expected {}, got {}",
                kem.enc_len(),
                enc.len()
            ));
        }
        let suite_str = parts.next().ok_or("missing SRTP suite in a=hpke:enc")?;
        if parts.next().is_some() {
            return Err("unexpected trailing tokens in a=hpke:enc".into());
        }
        let suite = srtp_profile_from_crypto_name(suite_str)
            .ok_or_else(|| format!("unsupported SRTP suite in a=hpke:enc: {suite_str}"))?;

        Ok(HpkeAnswer { kem, enc, suite })
    }
}

/// Metrics recorded when an early DTLS `ClientHello` arrived before the HPKE answer
/// (and thus before the PSK was available) and had to be held until the answer arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EarlyClientHelloHold {
    /// `true` if the held packet arrived embedded in a STUN message (SPED);
    /// `false` if it arrived as a plain UDP DTLS datagram.
    pub via_sped: bool,
    /// Duration the `ClientHello` was held waiting for the answer.
    pub wait_duration: Duration,
}

/// Secrets exported from an HPKE exchange.
pub(crate) struct HpkeExportedSecrets {
    /// Directional SRTP keying material formatted for `Session::set_keying_material`
    /// (`[offerer_key, answerer_key, offerer_salt, answerer_salt]`).
    pub srtp_keying_material: KeyingMaterial,
    /// 32-byte DTLS 1.3 external PSK.
    pub dtls_psk: [u8; DTLS_PSK_LEN],
}

/// Prepared HPKE establishment ready to commit atomically once DTLS PSK upgrade succeeds.
pub(crate) struct PreparedHpkeEstablishment {
    pub next_state: HpkeState,
    pub secrets: HpkeExportedSecrets,
    pub profile: SrtpProfile,
    pub is_offerer: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HpkeRole {
    Offerer,
    Answerer,
}

/// Per-session sticky HPKE state machine.
pub(crate) enum HpkeState {
    Idle,
    PendingOffer {
        dk: Box<dyn HpkeDecapsulationKey>,
        offer: HpkeOffer,
        pk_b64: String,
        offered_suite_names: Vec<String>,
    },
    Established {
        role: HpkeRole,
        kem: HpkeKem,
        pk_b64: Option<String>,
        enc_b64: String,
        offered_suite_names: Vec<String>,
        chosen_profile: SrtpProfile,
    },
    /// Peer declined HPKE (plain DTLS-SRTP fallback). Cannot transition to HPKE later.
    FallbackDisabled,
}

impl UnwindSafe for HpkeState {}
impl RefUnwindSafe for HpkeState {}

impl fmt::Debug for HpkeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HpkeState::Idle => write!(f, "HpkeState::Idle"),
            HpkeState::PendingOffer { offer, .. } => f
                .debug_struct("HpkeState::PendingOffer")
                .field("kem", &offer.kem)
                .field("suites", &offer.suites)
                .finish(),
            HpkeState::Established {
                role,
                kem,
                chosen_profile,
                ..
            } => f
                .debug_struct("HpkeState::Established")
                .field("role", role)
                .field("kem", kem)
                .field("chosen_profile", chosen_profile)
                .finish(),
            HpkeState::FallbackDisabled => write!(f, "HpkeState::FallbackDisabled"),
        }
    }
}

impl HpkeState {
    pub(crate) fn is_idle(&self) -> bool {
        matches!(self, HpkeState::Idle)
    }

    pub(crate) fn is_pending_offer(&self) -> bool {
        matches!(self, HpkeState::PendingOffer { .. })
    }

    pub(crate) fn is_established(&self) -> bool {
        matches!(self, HpkeState::Established { .. })
    }

    pub(crate) fn chosen_profile(&self) -> Option<SrtpProfile> {
        match self {
            HpkeState::Established { chosen_profile, .. } => Some(*chosen_profile),
            _ => None,
        }
    }

    /// Whether outgoing SDP should omit `a=fingerprint`.
    ///
    /// Per WARP + HPKE:
    /// - Initial offer (`PendingOffer`) KEEPS `a=fingerprint` for fallback to non-HPKE peers.
    /// - Answer with `a=hpke:enc` AND all later offers/answers once HPKE is established
    ///   omit `a=fingerprint`.
    pub(crate) fn should_omit_fingerprint(&self) -> bool {
        matches!(self, HpkeState::Established { .. })
    }

    /// Generate (or reuse pending) offer keypair.
    pub(crate) fn ensure_offer(
        &mut self,
        provider: &dyn HpkeProvider,
        profiles: &[SrtpProfile],
    ) -> Result<HpkeOffer, CryptoError> {
        match self {
            HpkeState::PendingOffer { offer, .. } => return Ok(offer.clone()),
            HpkeState::Established { .. } => {
                return Err(CryptoError::Other(
                    "HPKE is already established; rekeying is not permitted".into(),
                ));
            }
            HpkeState::FallbackDisabled => {
                return Err(CryptoError::Other(
                    "HPKE was already declined for this session".into(),
                ));
            }
            HpkeState::Idle => {}
        }

        let kem = *provider
            .supported_kems()
            .first()
            .ok_or_else(|| CryptoError::Other("HPKE provider has no supported KEMs".into()))?;
        let suites: Vec<SrtpProfile> = profiles
            .iter()
            .copied()
            .filter(|p| srtp_profile_to_crypto_name(*p).is_some())
            .collect();
        if suites.is_empty() {
            return Err(CryptoError::Other(
                "no valid SRTP suites configured for HPKE".into(),
            ));
        }

        let dk = provider.generate_keypair(kem)?;
        let pk = dk.public_key().to_vec();
        let pk_b64 = b64_encode(&pk);
        let offered_suite_names: Vec<String> = suites
            .iter()
            .map(|p| srtp_profile_to_crypto_name(*p).unwrap().to_string())
            .collect();
        let offer = HpkeOffer { kem, pk, suites };

        *self = HpkeState::PendingOffer {
            dk,
            offer: offer.clone(),
            pk_b64,
            offered_suite_names,
        };
        Ok(offer)
    }

    /// Roll back an uncompleted local HPKE offer (e.g. on SDP offer glare).
    pub(crate) fn reset_pending_offer(&mut self) {
        if self.is_pending_offer() {
            *self = HpkeState::Idle;
        }
    }

    /// Answerer path: encapsulate to remote offer (`kem`, `pk`, raw offered suite names)
    /// and prepare the state transition + exported secrets without committing yet.
    pub(crate) fn prepare_accept_offer(
        &self,
        provider: &dyn HpkeProvider,
        local_profiles: &[SrtpProfile],
        kem: HpkeKem,
        peer_pk: &[u8],
        offered_suite_names: &[String],
    ) -> Result<(HpkeAnswer, PreparedHpkeEstablishment), String> {
        if !matches!(self, HpkeState::Idle) {
            return Err("HPKE state already initialized; rekeying is not permitted".into());
        }

        if !provider.supported_kems().contains(&kem) {
            return Err(format!("unsupported HPKE KEM: {kem}"));
        }

        if peer_pk.len() != kem.pk_len() {
            return Err(format!(
                "invalid {kem} public key length: expected {}, got {}",
                kem.pk_len(),
                peer_pk.len()
            ));
        }

        // Select the first offered suite that is also permitted locally (preserving offerer preference).
        let chosen_profile = offered_suite_names
            .iter()
            .filter_map(|s| srtp_profile_from_crypto_name(s))
            .find(|p| local_profiles.contains(p))
            .ok_or_else(|| "no mutually supported SRTP suite in HPKE offer".to_string())?;

        let (enc, shared_secret) = provider
            .encapsulate(kem, peer_pk)
            .map_err(|e| format!("HPKE encapsulation failed: {e}"))?;

        let secrets = derive_hpke_secrets(
            provider,
            kem,
            &shared_secret,
            offered_suite_names,
            chosen_profile,
        )
        .map_err(|e| format!("HPKE secret export failed: {e}"))?;

        let enc_b64 = b64_encode(&enc);
        let answer = HpkeAnswer {
            kem,
            enc,
            suite: chosen_profile,
        };

        let next_state = HpkeState::Established {
            role: HpkeRole::Answerer,
            kem,
            pk_b64: Some(b64_encode(peer_pk)),
            enc_b64,
            offered_suite_names: offered_suite_names.to_vec(),
            chosen_profile,
        };

        Ok((
            answer,
            PreparedHpkeEstablishment {
                next_state,
                secrets,
                profile: chosen_profile,
                is_offerer: false,
            },
        ))
    }

    /// Offerer path: decapsulate peer's `HpkeAnswer` and prepare the state transition +
    /// exported secrets without marking `Established` until DTLS PSK upgrade succeeds.
    pub(crate) fn prepare_accept_answer(
        &mut self,
        provider: &dyn HpkeProvider,
        kem: HpkeKem,
        enc: &[u8],
        chosen_profile: SrtpProfile,
    ) -> Result<PreparedHpkeEstablishment, String> {
        let (offer_kem, offered_suites, offered_suite_names, pk_b64) = match self {
            HpkeState::PendingOffer {
                offer,
                pk_b64,
                offered_suite_names,
                ..
            } => (
                offer.kem,
                offer.suites.clone(),
                offered_suite_names.clone(),
                pk_b64.clone(),
            ),
            HpkeState::Established { .. } => {
                return Err("HPKE is already established; rekeying is not permitted".into());
            }
            _ => {
                return Err("received a=hpke:enc without a pending HPKE offer".into());
            }
        };

        if kem != offer_kem {
            return Err(format!(
                "HPKE KEM mismatch in answer: expected {offer_kem}, got {kem}"
            ));
        }

        if !offered_suites.contains(&chosen_profile) {
            return Err(format!(
                "HPKE answer selected unoffered SRTP suite: {chosen_profile}"
            ));
        }

        if enc.len() != kem.enc_len() {
            return Err(format!(
                "invalid {kem} encapsulation length: expected {}, got {}",
                kem.enc_len(),
                enc.len()
            ));
        }

        // Take ownership of the PendingOffer to drop the decapsulation key after decapsulation.
        let prev = std::mem::replace(self, HpkeState::FallbackDisabled);
        let HpkeState::PendingOffer { dk, .. } = prev else {
            unreachable!("checked PendingOffer above");
        };

        let shared_secret = dk
            .decapsulate(enc)
            .map_err(|e| format!("HPKE decapsulation failed: {e}"))?;
        drop(dk);

        let secrets = derive_hpke_secrets(
            provider,
            kem,
            &shared_secret,
            &offered_suite_names,
            chosen_profile,
        )
        .map_err(|e| format!("HPKE secret export failed: {e}"))?;

        let enc_b64 = b64_encode(enc);
        let next_state = HpkeState::Established {
            role: HpkeRole::Offerer,
            kem,
            pk_b64: Some(pk_b64),
            enc_b64,
            offered_suite_names,
            chosen_profile,
        };

        Ok(PreparedHpkeEstablishment {
            next_state,
            secrets,
            profile: chosen_profile,
            is_offerer: true,
        })
    }

    /// Mark fallback to plain DTLS-SRTP (drops any pending decapsulation key).
    pub(crate) fn disable_fallback(&mut self) {
        if !self.is_established() {
            *self = HpkeState::FallbackDisabled;
        }
    }

    /// Build the session-level `HpkeAttribute` for outgoing SDP (offer or answer).
    pub(crate) fn sdp_attribute(&self) -> Option<crate::sdp::HpkeAttribute> {
        use crate::sdp::HpkeAttribute;
        match self {
            HpkeState::PendingOffer {
                offer,
                pk_b64,
                offered_suite_names,
                ..
            } => Some(HpkeAttribute::Pk {
                kem: offer.kem.as_str().to_string(),
                pk: pk_b64.clone(),
                suites: offered_suite_names.clone(),
            }),
            HpkeState::Established {
                role,
                kem,
                pk_b64,
                enc_b64,
                offered_suite_names,
                chosen_profile,
            } => match role {
                HpkeRole::Answerer => Some(HpkeAttribute::Enc {
                    kem: kem.as_str().to_string(),
                    enc: enc_b64.clone(),
                    suite: srtp_profile_to_crypto_name(*chosen_profile)
                        .expect("valid profile")
                        .to_string(),
                }),
                HpkeRole::Offerer => pk_b64.as_ref().map(|pk| HpkeAttribute::Pk {
                    kem: kem.as_str().to_string(),
                    pk: pk.clone(),
                    suites: offered_suite_names.clone(),
                }),
            },
            HpkeState::Idle | HpkeState::FallbackDisabled => None,
        }
    }

    /// Validate a remote `a=hpke:` attribute on a re-offer / re-answer after HPKE is established.
    ///
    /// Enforces sticky roles: no rekeying and no SRTP suite change.
    pub(crate) fn validate_established_remote(
        &self,
        attr: Option<&crate::sdp::HpkeAttribute>,
    ) -> Result<(), String> {
        let HpkeState::Established {
            role,
            kem,
            pk_b64,
            enc_b64,
            offered_suite_names,
            chosen_profile,
        } = self
        else {
            return Ok(());
        };

        let Some(attr) = attr else {
            // Peer omitted a=hpke on a later re-offer/re-answer; keep sticky state.
            return Ok(());
        };

        let expected_suite = srtp_profile_to_crypto_name(*chosen_profile).expect("valid profile");

        match (role, attr) {
            (
                HpkeRole::Offerer,
                crate::sdp::HpkeAttribute::Enc {
                    kem: r_kem,
                    enc: r_enc,
                    suite: r_suite,
                },
            ) => {
                if r_kem != kem.as_str() {
                    return Err("HPKE KEM changed on established session".into());
                }
                if r_enc != enc_b64 {
                    return Err("HPKE encapsulation changed (rekeying not allowed)".into());
                }
                if r_suite != expected_suite {
                    return Err("HPKE SRTP suite changed on established session".into());
                }
                Ok(())
            }
            (
                HpkeRole::Answerer,
                crate::sdp::HpkeAttribute::Pk {
                    kem: r_kem,
                    pk: r_pk,
                    suites: r_suites,
                },
            ) => {
                if r_kem != kem.as_str() {
                    return Err("HPKE KEM changed on established session".into());
                }
                if pk_b64.as_deref() != Some(r_pk.as_str()) {
                    return Err("HPKE public key changed (rekeying not allowed)".into());
                }
                if r_suites != offered_suite_names {
                    return Err("HPKE offered SRTP suites changed on established session".into());
                }
                Ok(())
            }
            _ => Err("HPKE role flipped on established session (roles stick)".into()),
        }
    }
}

// ============================================================================
// SRTP Suite Registry Mapping (`a=crypto` names, RFC 4568 & RFC 7714)
// ============================================================================

/// Convert a str0m [`SrtpProfile`] to its IANA `a=crypto` SRTP crypto-suite name.
pub fn srtp_profile_to_crypto_name(profile: SrtpProfile) -> Option<&'static str> {
    match profile {
        SrtpProfile::AEAD_AES_256_GCM => Some("AEAD_AES_256_GCM"),
        SrtpProfile::AEAD_AES_128_GCM => Some("AEAD_AES_128_GCM"),
        SrtpProfile::AES128_CM_SHA1_80 => Some("AES_CM_128_HMAC_SHA1_80"),
        _ => None,
    }
}

/// Parse an IANA `a=crypto` SRTP crypto-suite name into a str0m [`SrtpProfile`].
pub fn srtp_profile_from_crypto_name(name: &str) -> Option<SrtpProfile> {
    match name {
        "AEAD_AES_256_GCM" => Some(SrtpProfile::AEAD_AES_256_GCM),
        "AEAD_AES_128_GCM" => Some(SrtpProfile::AEAD_AES_128_GCM),
        "AES_CM_128_HMAC_SHA1_80" => Some(SrtpProfile::AES128_CM_SHA1_80),
        _ => None,
    }
}

fn srtp_key_salt_lens(profile: SrtpProfile) -> Result<(usize, usize), CryptoError> {
    match profile {
        SrtpProfile::AEAD_AES_256_GCM => Ok((32, 12)),
        SrtpProfile::AEAD_AES_128_GCM => Ok((16, 12)),
        SrtpProfile::AES128_CM_SHA1_80 => Ok((16, 14)),
        _ => Err(CryptoError::Other(format!(
            "unsupported SRTP profile for HPKE: {profile:?}"
        ))),
    }
}

// ============================================================================
// RFC 9180 HPKE Base Export-Only Key Schedule (HKDF-SHA256 + Export-Only AEAD)
// ============================================================================

/// Build canonical downgrade-protected HPKE `info` binding KEM, offered suite list, and chosen suite.
fn build_hpke_info(
    kem: HpkeKem,
    offered_suite_names: &[String],
    chosen_suite_name: &str,
) -> Vec<u8> {
    let kem_bytes = kem.as_str().as_bytes();
    let offered_joined = offered_suite_names.join(" ");
    let offered_bytes = offered_joined.as_bytes();
    let chosen_bytes = chosen_suite_name.as_bytes();

    let mut info = Vec::with_capacity(
        HPKE_INFO_PREFIX.len() + 6 + kem_bytes.len() + offered_bytes.len() + chosen_bytes.len(),
    );
    info.extend_from_slice(HPKE_INFO_PREFIX);
    info.extend_from_slice(&(kem_bytes.len() as u16).to_be_bytes());
    info.extend_from_slice(kem_bytes);
    info.extend_from_slice(&(offered_bytes.len() as u16).to_be_bytes());
    info.extend_from_slice(offered_bytes);
    info.extend_from_slice(&(chosen_bytes.len() as u16).to_be_bytes());
    info.extend_from_slice(chosen_bytes);
    info
}

pub(crate) fn derive_hpke_secrets(
    provider: &dyn HpkeProvider,
    kem: HpkeKem,
    shared_secret: &[u8; 32],
    offered_suite_names: &[String],
    chosen_profile: SrtpProfile,
) -> Result<HpkeExportedSecrets, CryptoError> {
    let chosen_name = srtp_profile_to_crypto_name(chosen_profile).ok_or_else(|| {
        CryptoError::Other(format!(
            "unsupported SRTP profile for HPKE: {chosen_profile:?}"
        ))
    })?;
    let info = build_hpke_info(kem, offered_suite_names, chosen_name);
    let suite_id = hpke_suite_id(kem);
    let exporter_secret = hpke_key_schedule_exporter(provider, &suite_id, shared_secret, &info)?;

    let (key_len, salt_len) = srtp_key_salt_lens(chosen_profile)?;
    let dir_len = key_len + salt_len;
    let offerer_mat = hpke_export(
        provider,
        &suite_id,
        &exporter_secret,
        EXPORT_LABEL_SRTP_OFFERER,
        dir_len,
    )?;
    let answerer_mat = hpke_export(
        provider,
        &suite_id,
        &exporter_secret,
        EXPORT_LABEL_SRTP_ANSWERER,
        dir_len,
    )?;

    // Pack into RFC 5764 layout expected by `SrtpKey::new`:
    // [offerer_key, answerer_key, offerer_salt, answerer_salt].
    let mut km = Vec::with_capacity(dir_len * 2);
    km.extend_from_slice(&offerer_mat[..key_len]);
    km.extend_from_slice(&answerer_mat[..key_len]);
    km.extend_from_slice(&offerer_mat[key_len..dir_len]);
    km.extend_from_slice(&answerer_mat[key_len..dir_len]);

    let psk_vec = hpke_export(
        provider,
        &suite_id,
        &exporter_secret,
        EXPORT_LABEL_DTLS_PSK,
        DTLS_PSK_LEN,
    )?;
    let mut dtls_psk = [0u8; DTLS_PSK_LEN];
    dtls_psk.copy_from_slice(&psk_vec);

    Ok(HpkeExportedSecrets {
        srtp_keying_material: KeyingMaterial::new(&km),
        dtls_psk,
    })
}

fn hpke_suite_id(kem: HpkeKem) -> [u8; 10] {
    let mut id = [0u8; 10];
    id[0..4].copy_from_slice(b"HPKE");
    id[4..6].copy_from_slice(&kem.kem_id().to_be_bytes());
    id[6..8].copy_from_slice(&HPKE_KDF_HKDF_SHA256.to_be_bytes());
    id[8..10].copy_from_slice(&HPKE_AEAD_EXPORT_ONLY.to_be_bytes());
    id
}

/// RFC 9180 §5.1 `KeySchedule` (Base mode, returning `exporter_secret`).
fn hpke_key_schedule_exporter(
    provider: &dyn HpkeProvider,
    suite_id: &[u8; 10],
    shared_secret: &[u8; 32],
    info: &[u8],
) -> Result<[u8; HPKE_NH], CryptoError> {
    let psk_id_hash = labeled_extract(provider, suite_id, &[], b"psk_id_hash", &[])?;
    let info_hash = labeled_extract(provider, suite_id, &[], b"info_hash", info)?;

    let mut ks_context = [0u8; 1 + HPKE_NH * 2];
    ks_context[0] = HPKE_MODE_BASE;
    ks_context[1..1 + HPKE_NH].copy_from_slice(&psk_id_hash);
    ks_context[1 + HPKE_NH..].copy_from_slice(&info_hash);

    let secret = labeled_extract(provider, suite_id, shared_secret, b"secret", &[])?;
    let exp_vec = labeled_expand(provider, suite_id, &secret, b"exp", &ks_context, HPKE_NH)?;
    let mut exporter_secret = [0u8; HPKE_NH];
    exporter_secret.copy_from_slice(&exp_vec);
    Ok(exporter_secret)
}

/// RFC 9180 §5.3 `Context.Export(exporter_context, L)`.
fn hpke_export(
    provider: &dyn HpkeProvider,
    suite_id: &[u8; 10],
    exporter_secret: &[u8; HPKE_NH],
    exporter_context: &[u8],
    len: usize,
) -> Result<Vec<u8>, CryptoError> {
    labeled_expand(
        provider,
        suite_id,
        exporter_secret,
        b"sec",
        exporter_context,
        len,
    )
}

fn labeled_extract(
    provider: &dyn HpkeProvider,
    suite_id: &[u8; 10],
    salt: &[u8],
    label: &[u8],
    ikm: &[u8],
) -> Result<[u8; HPKE_NH], CryptoError> {
    let mut labeled_ikm = Vec::with_capacity(7 + suite_id.len() + label.len() + ikm.len());
    labeled_ikm.extend_from_slice(b"HPKE-v1");
    labeled_ikm.extend_from_slice(suite_id);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);

    let actual_salt = if salt.is_empty() {
        &[0u8; HPKE_NH][..]
    } else {
        salt
    };
    provider.hmac_sha256(actual_salt, &labeled_ikm)
}

fn labeled_expand(
    provider: &dyn HpkeProvider,
    suite_id: &[u8; 10],
    prk: &[u8; HPKE_NH],
    label: &[u8],
    info: &[u8],
    len: usize,
) -> Result<Vec<u8>, CryptoError> {
    let mut labeled_info = Vec::with_capacity(2 + 7 + suite_id.len() + label.len() + info.len());
    labeled_info.extend_from_slice(&(len as u16).to_be_bytes());
    labeled_info.extend_from_slice(b"HPKE-v1");
    labeled_info.extend_from_slice(suite_id);
    labeled_info.extend_from_slice(label);
    labeled_info.extend_from_slice(info);

    hkdf_expand_sha256(provider, prk, &labeled_info, len)
}

fn hkdf_expand_sha256(
    provider: &dyn HpkeProvider,
    prk: &[u8; HPKE_NH],
    info: &[u8],
    len: usize,
) -> Result<Vec<u8>, CryptoError> {
    let n = len.div_ceil(HPKE_NH);
    if n > 255 {
        return Err(CryptoError::Other(
            "HPKE HKDF-Expand output too long".into(),
        ));
    }

    let mut out = Vec::with_capacity(len);
    let mut prev: Option<[u8; HPKE_NH]> = None;

    for i in 1..=n {
        let mut block_in = Vec::with_capacity(HPKE_NH + info.len() + 1);
        if let Some(p) = &prev {
            block_in.extend_from_slice(p);
        }
        block_in.extend_from_slice(info);
        block_in.push(i as u8);

        let t = provider.hmac_sha256(prk, &block_in)?;
        let take = (len - out.len()).min(HPKE_NH);
        out.extend_from_slice(&t[..take]);
        prev = Some(t);
    }

    Ok(out)
}

pub(crate) fn b64_encode(data: &[u8]) -> String {
    let mut buf = vec![0u8; Base64::encoded_len(data)];
    let encoded = Base64::encode(data, &mut buf).expect("base64 buffer sized correctly");
    encoded.to_string()
}

pub(crate) fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; s.len()];
    let len = Base64::decode(s, &mut buf).ok()?.len();
    buf.truncate(len);
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hpke_offer_and_answer_roundtrip_and_downgrade_binding() {
        let crypto = crate::crypto::test_default_provider();
        let Some(provider) = crypto.hpke_provider else {
            return;
        };

        let mut offerer = HpkeState::Idle;
        let offer = offerer
            .ensure_offer(provider, DEFAULT_HPKE_SRTP_PROFILES)
            .unwrap();
        assert_eq!(offer.kem, HpkeKem::XWing);
        assert_eq!(offer.pk.len(), 1216);

        let attr_str = offer.to_attribute_value();
        let parsed_offer = HpkeOffer::from_attribute_value(&attr_str).unwrap();
        assert_eq!(parsed_offer, offer);

        let offered_names: Vec<String> = offer
            .suite_names()
            .into_iter()
            .map(str::to_string)
            .collect();

        let answerer = HpkeState::Idle;
        let (answer, ans_prep) = answerer
            .prepare_accept_offer(
                provider,
                DEFAULT_HPKE_SRTP_PROFILES,
                offer.kem,
                &offer.pk,
                &offered_names,
            )
            .unwrap();
        let ans_secrets = ans_prep.secrets;
        assert_eq!(answer.enc.len(), 1120);
        assert_eq!(answer.suite, SrtpProfile::AEAD_AES_256_GCM);

        let ans_attr = answer.to_attribute_value();
        let parsed_ans = HpkeAnswer::from_attribute_value(&ans_attr).unwrap();
        assert_eq!(parsed_ans, answer);

        let off_secrets = offerer
            .prepare_accept_answer(provider, answer.kem, &answer.enc, answer.suite)
            .unwrap()
            .secrets;

        assert_eq!(off_secrets.dtls_psk, ans_secrets.dtls_psk);
        assert_eq!(
            off_secrets.srtp_keying_material.as_ref(),
            ans_secrets.srtp_keying_material.as_ref()
        );
        assert_eq!(off_secrets.srtp_keying_material.len(), 88);

        // Unknown suite names in a=hpke:pk attribute values must be rejected, not silently dropped.
        let unknown_attr = format!(
            "pk X-Wing {} UNKNOWN_SUITE AEAD_AES_256_GCM",
            offer.pk_base64()
        );
        assert!(HpkeOffer::from_attribute_value(&unknown_attr).is_err());

        // Downgrade test: if answerer saw a tampered offered suite list, secrets MUST differ.
        let mut offerer2 = HpkeState::Idle;
        let offer2 = offerer2
            .ensure_offer(provider, DEFAULT_HPKE_SRTP_PROFILES)
            .unwrap();
        let tampered_list = vec!["AEAD_AES_128_GCM".to_string()];
        let answerer2 = HpkeState::Idle;
        let (ans2, ans2_prep) = answerer2
            .prepare_accept_offer(
                provider,
                DEFAULT_HPKE_SRTP_PROFILES,
                offer2.kem,
                &offer2.pk,
                &tampered_list,
            )
            .unwrap();
        let ans2_secrets = ans2_prep.secrets;
        let off2_secrets = offerer2
            .prepare_accept_answer(provider, ans2.kem, &ans2.enc, ans2.suite)
            .unwrap()
            .secrets;
        assert_ne!(off2_secrets.dtls_psk, ans2_secrets.dtls_psk);
        assert_ne!(
            off2_secrets.srtp_keying_material.as_ref(),
            ans2_secrets.srtp_keying_material.as_ref()
        );
    }
}
