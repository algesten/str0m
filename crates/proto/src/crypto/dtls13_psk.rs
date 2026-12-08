//! Strict DTLS 1.3 external-PSK (`psk_dhe_ke` + X25519) implementation for WARP + HPKE.
//!
//! Implements RFC 9147 (DTLS 1.3) and RFC 8446 §4.2.11 (`pre_shared_key`,
//! `psk_key_exchange_modes`) with `TLS_AES_128_GCM_SHA256` and `X25519`,
//! without certificates. Uses any [`dimpl::crypto::CryptoProvider`] so it runs
//! across all dimpl-backed str0m crypto providers.

use std::collections::VecDeque;
use std::fmt;
use std::time::{Duration, Instant};

use arrayvec::ArrayVec;
use dimpl::crypto::SupportedKxGroup;
use dimpl::crypto::prf_hkdf::{hkdf_expand_label_dtls13, hkdf_extract};
use dimpl::crypto::{Aad, ActiveKeyExchange, Buf, Cipher, CryptoProvider, Nonce, TmpBuf};
use dimpl::crypto::{Dtls13CipherSuite, HashAlgorithm, NamedGroup, SupportedDtls13CipherSuite};
use dimpl::{CryptoError as DtlsCryptoError, CryptoOperation, PskError, SecurityError};
use subtle::ConstantTimeEq;

use super::dtls::{DtlsImplError, DtlsInstance, DtlsOutput, ProtocolVersion};
use super::error::CryptoError;

const PSK_LEN: usize = 32;
const PSK_IDENTITY: &[u8] = b"warp-hpke";
const HASH_LEN: usize = 32;
const KEY_LEN: usize = 16;
const IV_LEN: usize = 12;
const TAG_LEN: usize = 16;

const LEGACY_DTLS12_VERSION: u16 = 0xFEFD;
const DTLS13_VERSION: u16 = 0xFEFC;
const CIPHER_SUITE_AES_128_GCM_SHA256: u16 = 0x1301;

const CONTENT_TYPE_ALERT: u8 = 21;
const CONTENT_TYPE_HANDSHAKE: u8 = 22;
const CONTENT_TYPE_APPLICATION_DATA: u8 = 23;
const CONTENT_TYPE_ACK: u8 = 26;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_FINISHED: u8 = 20;

const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_PRE_SHARED_KEY: u16 = 0x0029;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
const EXT_KEY_SHARE: u16 = 0x0033;

const PSK_DHE_KE: u8 = 1;

const ALERT_LEVEL_WARNING: u8 = 1;
const ALERT_LEVEL_FATAL: u8 = 2;
const ALERT_CLOSE_NOTIFY: u8 = 0;

const INITIAL_RETRANSMIT_TIMEOUT: Duration = Duration::from_millis(400);
const MAX_RETRANSMIT_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_RETRANSMITS: u8 = 10;

/// Create a new strict DTLS 1.3 PSK-only instance backed by a dimpl [`CryptoProvider`].
///
/// The instance requires the 32-byte external PSK and performs `psk_dhe_ke` with X25519
/// and `TLS_AES_128_GCM_SHA256`. Certificate-based handshakes are unconditionally rejected.
pub fn new_dtls13_psk(
    crypto: CryptoProvider,
    psk: &[u8],
    now: Instant,
    mtu: Option<usize>,
) -> Result<Box<dyn DtlsInstance>, CryptoError> {
    if psk.len() != PSK_LEN {
        return Err(CryptoError::Other(format!(
            "DTLS 1.3 PSK must be {PSK_LEN} bytes, got {}",
            psk.len()
        )));
    }

    let suite = crypto
        .dtls13_cipher_suites
        .iter()
        .copied()
        .find(|s| s.suite() == Dtls13CipherSuite::AES_128_GCM_SHA256)
        .ok_or_else(|| {
            CryptoError::Other(
                "CryptoProvider lacks TLS_AES_128_GCM_SHA256 for DTLS 1.3 PSK".into(),
            )
        })?;

    let kx_group = crypto
        .kx_groups
        .iter()
        .copied()
        .find(|g| g.name() == NamedGroup::X25519)
        .ok_or_else(|| CryptoError::Other("CryptoProvider lacks X25519 for DTLS 1.3 PSK".into()))?;

    let mut psk_arr = [0u8; PSK_LEN];
    psk_arr.copy_from_slice(psk);

    Ok(Box::new(Dtls13Psk {
        crypto,
        suite,
        kx_group,
        psk: psk_arr,
        active: false,
        role_set: false,
        state: HandshakeState::Init,
        last_now: now,
        _mtu: mtu.unwrap_or(1150),
        transcript: Vec::new(),
        active_kx: None,
        early_secret: [0u8; HASH_LEN],
        handshake_secret: [0u8; HASH_LEN],
        client_hs_secret: [0u8; HASH_LEN],
        server_hs_secret: [0u8; HASH_LEN],
        hs_send: None,
        hs_recv: None,
        app_send: None,
        app_recv: None,
        epoch0_send_seq: 0,
        hs_send_seq: 0,
        app_send_seq: 0,
        hs_replay: ReplayWindow::default(),
        app_replay: ReplayWindow::default(),
        tx_queue: VecDeque::new(),
        rx_app_queue: VecDeque::new(),
        events: VecDeque::new(),
        saved_flight: None,
        retransmit_at: None,
        retransmit_rto: INITIAL_RETRANSMIT_TIMEOUT,
        retransmit_count: 0,
        client_finished_acked: false,
        closing: false,
        closed: false,
        peer_closed: false,
    }))
}

struct Dtls13Psk {
    crypto: CryptoProvider,
    suite: &'static dyn SupportedDtls13CipherSuite,
    kx_group: &'static dyn SupportedKxGroup,
    psk: [u8; PSK_LEN],
    active: bool,
    role_set: bool,
    state: HandshakeState,
    last_now: Instant,
    _mtu: usize,
    transcript: Vec<u8>,
    active_kx: Option<Box<dyn ActiveKeyExchange>>,
    early_secret: [u8; HASH_LEN],
    handshake_secret: [u8; HASH_LEN],
    client_hs_secret: [u8; HASH_LEN],
    server_hs_secret: [u8; HASH_LEN],
    hs_send: Option<EpochKeys>,
    hs_recv: Option<EpochKeys>,
    app_send: Option<EpochKeys>,
    app_recv: Option<EpochKeys>,
    epoch0_send_seq: u64,
    hs_send_seq: u64,
    app_send_seq: u64,
    hs_replay: ReplayWindow,
    app_replay: ReplayWindow,
    tx_queue: VecDeque<Vec<u8>>,
    rx_app_queue: VecDeque<Vec<u8>>,
    events: VecDeque<PskEvent>,
    saved_flight: Option<Vec<u8>>,
    retransmit_at: Option<Instant>,
    retransmit_rto: Duration,
    retransmit_count: u8,
    client_finished_acked: bool,
    closing: bool,
    closed: bool,
    peer_closed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandshakeState {
    Init,
    ClientWaitServerFlight,
    ServerWaitClientHello,
    ServerWaitClientFinished,
    Connected,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PskEvent {
    Connected,
    CloseNotify,
}

struct EpochKeys {
    cipher: Box<dyn Cipher>,
    iv: [u8; IV_LEN],
    sn_key: [u8; KEY_LEN],
}

#[derive(Default)]
struct ReplayWindow {
    highest: u64,
    bitmap: u64,
    initialized: bool,
}

impl ReplayWindow {
    /// Reconstruct full 48-bit sequence number from 8- or 16-bit wire value (RFC 9147 §4.2.2).
    fn reconstruct(&self, partial: u64, bits: u32) -> u64 {
        let mask = (1u64 << bits) - 1;
        let expected = if self.initialized {
            self.highest.saturating_add(1)
        } else {
            0
        };
        let window = 1u64 << bits;
        let half = window >> 1;
        let candidate = (expected & !mask) | (partial & mask);
        if candidate + half < expected {
            candidate.saturating_add(window)
        } else if candidate > expected + half && candidate >= window {
            candidate - window
        } else {
            candidate
        }
    }

    fn is_replay(&self, seq: u64) -> bool {
        if !self.initialized {
            return false;
        }
        if seq > self.highest {
            return false;
        }
        let diff = self.highest - seq;
        if diff >= 64 {
            return true;
        }
        (self.bitmap & (1u64 << diff)) != 0
    }

    fn record(&mut self, seq: u64) {
        if !self.initialized {
            self.initialized = true;
            self.highest = seq;
            self.bitmap = 1;
            return;
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest = seq;
        } else {
            let diff = self.highest - seq;
            if diff < 64 {
                self.bitmap |= 1u64 << diff;
            }
        }
    }
}

impl fmt::Debug for Dtls13Psk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dtls13Psk")
            .field("active", &self.active)
            .field("state", &self.state)
            .finish()
    }
}

impl DtlsInstance for Dtls13Psk {
    fn set_active(&mut self, active: bool) {
        self.active = active;
        self.role_set = true;
    }

    fn handle_packet(&mut self, packet: &[u8]) -> Result<(), DtlsImplError> {
        if self.state == HandshakeState::Failed {
            return Err(DtlsImplError::ConnectionClosed);
        }

        // Empty packet is used by `Dtls::start` to kick off ClientHello.
        if packet.is_empty() {
            if self.active && self.state == HandshakeState::Init {
                self.client_send_hello()?;
            } else if !self.active && self.state == HandshakeState::Init {
                self.state = HandshakeState::ServerWaitClientHello;
            }
            return Ok(());
        }

        if !self.active && self.state == HandshakeState::Init {
            self.state = HandshakeState::ServerWaitClientHello;
        }

        let res = self.process_datagram(packet);
        if res.is_err() {
            self.state = HandshakeState::Failed;
            self.retransmit_at = None;
            self.saved_flight = None;
        }
        res
    }

    fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> DtlsOutput<'a> {
        if let Some(data) = self.rx_app_queue.front() {
            if data.len() > buf.len() {
                return DtlsOutput::BufferTooSmall { needed: data.len() };
            }
            let data = self.rx_app_queue.pop_front().unwrap();
            buf[..data.len()].copy_from_slice(&data);
            return DtlsOutput::ApplicationData(&buf[..data.len()]);
        }

        if let Some(pkt) = self.tx_queue.front() {
            if pkt.len() > buf.len() {
                return DtlsOutput::BufferTooSmall { needed: pkt.len() };
            }
            let pkt = self.tx_queue.pop_front().unwrap();
            buf[..pkt.len()].copy_from_slice(&pkt);
            if self.closing && self.tx_queue.is_empty() {
                self.closed = true;
            }
            return DtlsOutput::Packet(&buf[..pkt.len()]);
        }

        if self.closing && self.tx_queue.is_empty() {
            self.closed = true;
        }

        if let Some(ev) = self.events.pop_front() {
            return match ev {
                PskEvent::Connected => DtlsOutput::Connected,
                PskEvent::CloseNotify => DtlsOutput::CloseNotify,
            };
        }

        let timeout = self
            .retransmit_at
            .unwrap_or_else(|| self.last_now + Duration::from_secs(3600));
        DtlsOutput::Timeout(timeout)
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsImplError> {
        self.last_now = now;

        if self.state == HandshakeState::Failed || self.closed {
            return Ok(());
        }

        if self.active && self.state == HandshakeState::Init {
            self.client_send_hello()?;
            return Ok(());
        }

        let Some(deadline) = self.retransmit_at else {
            return Ok(());
        };
        if now < deadline {
            return Ok(());
        }

        if self.retransmit_count >= MAX_RETRANSMITS {
            self.retransmit_at = None;
            self.saved_flight = None;
            return Ok(());
        }

        if let Some(flight) = &self.saved_flight {
            self.tx_queue.push_back(flight.clone());
            self.retransmit_count += 1;
            self.retransmit_rto = (self.retransmit_rto * 2).min(MAX_RETRANSMIT_TIMEOUT);
            self.retransmit_at = Some(now + self.retransmit_rto);
        } else {
            self.retransmit_at = None;
        }

        Ok(())
    }

    fn send_application_data(&mut self, data: &[u8]) -> Result<usize, DtlsImplError> {
        if self.closing || self.closed || self.peer_closed || self.state == HandshakeState::Failed {
            return Err(DtlsImplError::ConnectionClosed);
        }
        if self.state != HandshakeState::Connected {
            return Ok(0);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let rec = self.encrypt_app_record(CONTENT_TYPE_APPLICATION_DATA, data)?;
        self.tx_queue.push_back(rec);
        Ok(data.len())
    }

    fn is_active(&self) -> bool {
        self.active
    }

    fn protocol_version(&self) -> Option<ProtocolVersion> {
        (self.state == HandshakeState::Connected).then_some(ProtocolVersion::DTLS1_3)
    }

    fn is_closing(&self) -> bool {
        self.closing && !self.closed
    }

    fn is_closed(&self) -> bool {
        self.closed
    }

    fn close(&mut self) -> Result<(), DtlsImplError> {
        if self.closing || self.closed {
            return Ok(());
        }
        self.closing = true;
        self.retransmit_at = None;
        self.saved_flight = None;

        if self.app_send.is_some() {
            let alert = [ALERT_LEVEL_WARNING, ALERT_CLOSE_NOTIFY];
            if let Ok(rec) = self.encrypt_app_record(CONTENT_TYPE_ALERT, &alert) {
                self.tx_queue.push_back(rec);
            }
        }
        if self.tx_queue.is_empty() {
            self.closed = true;
        }
        Ok(())
    }
}

// ============================================================================
// Handshake State Machine
// ============================================================================

impl Dtls13Psk {
    fn client_send_hello(&mut self) -> Result<(), DtlsImplError> {
        let kx = self
            .kx_group
            .start_exchange(Buf::new())
            .map_err(DtlsImplError::CryptoError)?;
        let pub_key = kx.pub_key().to_vec();
        self.active_kx = Some(kx);

        let mut random = [0u8; 32];
        self.crypto
            .secure_random
            .fill(&mut random)
            .map_err(DtlsImplError::CryptoError)?;

        // Derive early secret and external PSK binder key.
        self.early_secret = self.hkdf_extract(&[0u8; HASH_LEN], &self.psk)?;
        let binder_key = self.derive_secret(&self.early_secret, b"ext binder", &[])?;
        let binder_finished_key = self.expand_label(&binder_key, b"finished", &[], HASH_LEN)?;

        // Build ClientHello TLS body with placeholder 32-byte binder.
        let ch_body = build_client_hello_body(&random, &pub_key, &[0u8; HASH_LEN]);

        // TLS handshake message for transcript: msg_type(1) || len(3) || body
        let mut ch_tls = Vec::with_capacity(4 + ch_body.len());
        ch_tls.push(HS_CLIENT_HELLO);
        push_u24(&mut ch_tls, ch_body.len());
        ch_tls.extend_from_slice(&ch_body);

        // RFC 8446 §4.2.11.2: truncated ClientHello excludes the binders list
        // (2-byte binders_len + 1-byte binder_len + 32-byte binder = 35 bytes).
        let binders_tail_len = 2 + 1 + HASH_LEN;
        let truncated_hash = self.sha256(&ch_tls[..ch_tls.len() - binders_tail_len]);
        let binder = self.hmac_sha256(&binder_finished_key, &truncated_hash)?;

        // Patch real binder into last 32 bytes.
        let start = ch_tls.len() - HASH_LEN;
        ch_tls[start..].copy_from_slice(&binder);

        self.transcript.clear();
        self.transcript.extend_from_slice(&ch_tls);

        let hs_msg = wrap_dtls_handshake(HS_CLIENT_HELLO, 0, &ch_tls[4..]);
        let record = self.build_plaintext_record(CONTENT_TYPE_HANDSHAKE, &hs_msg);

        self.arm_flight(record);
        self.state = HandshakeState::ClientWaitServerFlight;
        Ok(())
    }

    fn process_datagram(&mut self, mut input: &[u8]) -> Result<(), DtlsImplError> {
        while !input.is_empty() {
            let first = input[0];
            if is_ciphertext_header(first) {
                let (record_len, parsed) = parse_ciphertext_record(input)?;
                input = &input[record_len..];
                self.handle_ciphertext_record(parsed)?;
            } else {
                let (record_len, ct, epoch, fragment) = parse_plaintext_record(input)?;
                input = &input[record_len..];
                self.handle_plaintext_record(ct, epoch, fragment)?;
            }
        }
        Ok(())
    }

    fn handle_plaintext_record(
        &mut self,
        content_type: u8,
        epoch: u16,
        fragment: &[u8],
    ) -> Result<(), DtlsImplError> {
        if epoch != 0 {
            return Err(DtlsImplError::SecurityError(
                SecurityError::UnsupportedClientVersion(ProtocolVersion::from_u16(epoch)),
            ));
        }

        match content_type {
            CONTENT_TYPE_HANDSHAKE => self.handle_plaintext_handshake(fragment),
            CONTENT_TYPE_ALERT => self.handle_alert(fragment),
            CONTENT_TYPE_ACK => Ok(()),
            _ => Err(DtlsImplError::SecurityError(
                SecurityError::UnsupportedClientVersion(ProtocolVersion::from_u16(
                    content_type as u16,
                )),
            )),
        }
    }

    fn handle_plaintext_handshake(&mut self, fragment: &[u8]) -> Result<(), DtlsImplError> {
        let ParsedHandshake {
            msg_type,
            body,
            rest,
        } = parse_dtls_handshake(fragment)?;
        if !rest.is_empty() {
            return Err(DtlsImplError::IncompleteServerHello);
        }

        match (self.active, self.state, msg_type) {
            (false, HandshakeState::ServerWaitClientHello, HS_CLIENT_HELLO) => {
                self.server_handle_client_hello(body)
            }
            (false, HandshakeState::ServerWaitClientFinished, HS_CLIENT_HELLO) => {
                // Retransmitted ClientHello: re-send Flight 2.
                if let Some(flight) = &self.saved_flight {
                    self.tx_queue.push_back(flight.clone());
                }
                Ok(())
            }
            (false, HandshakeState::Connected, HS_CLIENT_HELLO) => {
                // Late duplicate ClientHello after handshake completed.
                Ok(())
            }
            (true, HandshakeState::ClientWaitServerFlight, HS_SERVER_HELLO) => {
                self.client_handle_server_hello(body)
            }
            (true, HandshakeState::Connected, HS_SERVER_HELLO) => {
                // Duplicate ServerHello: if Flight 3 wasn't ACKed yet, re-send it.
                if !self.client_finished_acked {
                    if let Some(flight) = &self.saved_flight {
                        self.tx_queue.push_back(flight.clone());
                    }
                }
                Ok(())
            }
            _ => Err(DtlsImplError::SecurityError(
                SecurityError::ServerDidNotNegotiateDtls13,
            )),
        }
    }

    fn server_handle_client_hello(&mut self, body: &[u8]) -> Result<(), DtlsImplError> {
        let parsed = parse_client_hello(body)?;

        // Reconstruct TLS ClientHello for binder & transcript verification.
        let mut ch_tls = Vec::with_capacity(4 + body.len());
        ch_tls.push(HS_CLIENT_HELLO);
        push_u24(&mut ch_tls, body.len());
        ch_tls.extend_from_slice(body);

        // Strict PSK-only verification (no certificate fallback!).
        self.early_secret = self.hkdf_extract(&[0u8; HASH_LEN], &self.psk)?;
        let binder_key = self.derive_secret(&self.early_secret, b"ext binder", &[])?;
        let binder_finished_key = self.expand_label(&binder_key, b"finished", &[], HASH_LEN)?;

        let truncated_end = 4 + parsed.binders_offset;
        let truncated_hash = self.sha256(&ch_tls[..truncated_end]);
        let expected_binder = self.hmac_sha256(&binder_finished_key, &truncated_hash)?;

        let binder_ok: bool = expected_binder.ct_eq(parsed.binder).into();
        if !binder_ok {
            return Err(DtlsImplError::PskError(PskError::ResolverReturnedNoKey));
        }

        // Complete X25519 key exchange.
        let kx = self
            .kx_group
            .start_exchange(Buf::new())
            .map_err(DtlsImplError::CryptoError)?;
        let server_pub = kx.pub_key().to_vec();
        let mut shared_secret = Buf::new();
        kx.complete(parsed.x25519_key_share, &mut shared_secret)
            .map_err(DtlsImplError::CryptoError)?;

        let mut server_random = [0u8; 32];
        self.crypto
            .secure_random
            .fill(&mut server_random)
            .map_err(DtlsImplError::CryptoError)?;

        // Build ServerHello with selected_identity = 0 and X25519 key_share.
        let sh_body = build_server_hello_body(&server_random, &server_pub);
        let mut sh_tls = Vec::with_capacity(4 + sh_body.len());
        sh_tls.push(HS_SERVER_HELLO);
        push_u24(&mut sh_tls, sh_body.len());
        sh_tls.extend_from_slice(&sh_body);

        self.transcript.clear();
        self.transcript.extend_from_slice(&ch_tls);
        self.transcript.extend_from_slice(&sh_tls);

        // Derive handshake secret & traffic keys (epoch 2).
        let derived_early = self.derive_secret(&self.early_secret, b"derived", &[])?;
        self.handshake_secret = self.hkdf_extract(&derived_early, shared_secret.as_ref())?;
        let ch_sh_hash = self.sha256(&self.transcript);
        self.client_hs_secret =
            self.expand_label_32(&self.handshake_secret, b"c hs traffic", &ch_sh_hash)?;
        self.server_hs_secret =
            self.expand_label_32(&self.handshake_secret, b"s hs traffic", &ch_sh_hash)?;

        self.hs_send = Some(self.derive_epoch_keys(&self.server_hs_secret)?);
        self.hs_recv = Some(self.derive_epoch_keys(&self.client_hs_secret)?);

        // EncryptedExtensions (empty extensions list: 0x00, 0x00)
        let ee_body = [0u8, 0u8];
        let mut ee_tls = Vec::with_capacity(4 + ee_body.len());
        ee_tls.push(HS_ENCRYPTED_EXTENSIONS);
        push_u24(&mut ee_tls, ee_body.len());
        ee_tls.extend_from_slice(&ee_body);
        self.transcript.extend_from_slice(&ee_tls);

        // Server Finished (no Certificate / CertificateVerify in PSK-only mode!)
        let sf_verify_data = self.compute_finished(&self.server_hs_secret)?;
        let mut sf_tls = Vec::with_capacity(4 + HASH_LEN);
        sf_tls.push(HS_FINISHED);
        push_u24(&mut sf_tls, HASH_LEN);
        sf_tls.extend_from_slice(&sf_verify_data);
        self.transcript.extend_from_slice(&sf_tls);

        // Derive application traffic secrets & keys (epoch 3) from CH..SF.
        self.derive_application_keys()?;

        // Coalesce Flight 2 into ONE datagram:
        // Record 1: DTLSPlaintext(epoch 0) ServerHello
        // Record 2: DTLSCiphertext(epoch 2) EncryptedExtensions || Finished
        let sh_hs = wrap_dtls_handshake(HS_SERVER_HELLO, 0, &sh_body);
        let mut flight2 = self.build_plaintext_record(CONTENT_TYPE_HANDSHAKE, &sh_hs);

        let mut enc_hs_payload = wrap_dtls_handshake(HS_ENCRYPTED_EXTENSIONS, 1, &ee_body);
        enc_hs_payload.extend_from_slice(&wrap_dtls_handshake(HS_FINISHED, 2, &sf_verify_data));
        let hs_rec = self.encrypt_hs_record(CONTENT_TYPE_HANDSHAKE, &enc_hs_payload)?;
        flight2.extend_from_slice(&hs_rec);

        self.arm_flight(flight2);
        self.state = HandshakeState::ServerWaitClientFinished;
        Ok(())
    }

    fn client_handle_server_hello(&mut self, body: &[u8]) -> Result<(), DtlsImplError> {
        let parsed = parse_server_hello(body)?;

        let Some(kx) = self.active_kx.take() else {
            return Err(DtlsImplError::SecurityError(
                SecurityError::ServerMissingKeyShare,
            ));
        };
        let mut shared_secret = Buf::new();
        kx.complete(parsed.x25519_key_share, &mut shared_secret)
            .map_err(DtlsImplError::CryptoError)?;

        let mut sh_tls = Vec::with_capacity(4 + body.len());
        sh_tls.push(HS_SERVER_HELLO);
        push_u24(&mut sh_tls, body.len());
        sh_tls.extend_from_slice(body);
        self.transcript.extend_from_slice(&sh_tls);

        // Derive handshake secrets & keys (epoch 2).
        let derived_early = self.derive_secret(&self.early_secret, b"derived", &[])?;
        self.handshake_secret = self.hkdf_extract(&derived_early, shared_secret.as_ref())?;
        let ch_sh_hash = self.sha256(&self.transcript);
        self.client_hs_secret =
            self.expand_label_32(&self.handshake_secret, b"c hs traffic", &ch_sh_hash)?;
        self.server_hs_secret =
            self.expand_label_32(&self.handshake_secret, b"s hs traffic", &ch_sh_hash)?;

        self.hs_send = Some(self.derive_epoch_keys(&self.client_hs_secret)?);
        self.hs_recv = Some(self.derive_epoch_keys(&self.server_hs_secret)?);
        Ok(())
    }

    fn handle_ciphertext_record(&mut self, rec: ParsedCiphertext<'_>) -> Result<(), DtlsImplError> {
        match rec.epoch_bits {
            2 => self.handle_hs_ciphertext(rec),
            3 => self.handle_app_ciphertext(rec),
            _ => Ok(()),
        }
    }

    fn handle_hs_ciphertext(&mut self, rec: ParsedCiphertext<'_>) -> Result<(), DtlsImplError> {
        let Some(keys) = self.hs_recv.as_mut() else {
            // Encrypted handshake record arrived before ServerHello; ignore.
            return Ok(());
        };

        let Some((seq, inner_ct, plaintext)) =
            decrypt_record(self.suite, keys, &mut self.hs_replay, &rec)?
        else {
            // Duplicate / replayed epoch 2 record: handle idempotently.
            if !self.active && self.state == HandshakeState::Connected {
                // Re-send DTLS ACK in case our previous ACK was lost.
                let ack_rec = self.build_hs_ack_record(2, 0)?;
                self.tx_queue.push_back(ack_rec);
            }
            return Ok(());
        };

        match inner_ct {
            CONTENT_TYPE_HANDSHAKE => {
                if self.active {
                    self.client_handle_server_encrypted_flight(&plaintext)
                } else {
                    self.server_handle_client_finished(&plaintext, seq)
                }
            }
            CONTENT_TYPE_ACK => {
                if self.active && self.state == HandshakeState::Connected {
                    self.client_finished_acked = true;
                    self.clear_flight();
                }
                Ok(())
            }
            CONTENT_TYPE_ALERT => self.handle_alert(&plaintext),
            _ => Err(DtlsImplError::SecurityError(
                SecurityError::ServerDidNotNegotiateDtls13,
            )),
        }
    }

    fn client_handle_server_encrypted_flight(
        &mut self,
        mut data: &[u8],
    ) -> Result<(), DtlsImplError> {
        if self.state != HandshakeState::ClientWaitServerFlight {
            return Ok(());
        }

        // Expect EncryptedExtensions followed by Finished — reject Certificate/CertificateVerify!
        let ParsedHandshake {
            msg_type,
            body: ee_body,
            rest,
        } = parse_dtls_handshake(data)?;
        if msg_type != HS_ENCRYPTED_EXTENSIONS {
            return Err(DtlsImplError::SecurityError(
                SecurityError::ServerDidNotNegotiateDtls13,
            ));
        }
        let mut ee_tls = Vec::with_capacity(4 + ee_body.len());
        ee_tls.push(HS_ENCRYPTED_EXTENSIONS);
        push_u24(&mut ee_tls, ee_body.len());
        ee_tls.extend_from_slice(ee_body);
        self.transcript.extend_from_slice(&ee_tls);

        data = rest;
        let ParsedHandshake {
            msg_type,
            body: sf_body,
            rest,
        } = parse_dtls_handshake(data)?;
        if msg_type != HS_FINISHED || !rest.is_empty() || sf_body.len() != HASH_LEN {
            return Err(DtlsImplError::SecurityError(
                SecurityError::ServerFinishedVerificationFailed,
            ));
        }

        let expected_sf = self.compute_finished(&self.server_hs_secret)?;
        let sf_ok: bool = expected_sf.ct_eq(sf_body).into();
        if !sf_ok {
            return Err(DtlsImplError::SecurityError(
                SecurityError::ServerFinishedVerificationFailed,
            ));
        }

        let mut sf_tls = Vec::with_capacity(4 + HASH_LEN);
        sf_tls.push(HS_FINISHED);
        push_u24(&mut sf_tls, HASH_LEN);
        sf_tls.extend_from_slice(sf_body);
        self.transcript.extend_from_slice(&sf_tls);

        // Derive application traffic secrets & keys (epoch 3) from CH..SF.
        self.derive_application_keys()?;

        // Compute & send Client Finished (epoch 2, hs seq 1).
        let cf_verify_data = self.compute_finished(&self.client_hs_secret)?;
        let cf_hs = wrap_dtls_handshake(HS_FINISHED, 1, &cf_verify_data);
        let flight3 = self.encrypt_hs_record(CONTENT_TYPE_HANDSHAKE, &cf_hs)?;

        self.arm_flight(flight3);
        self.state = HandshakeState::Connected;
        self.events.push_back(PskEvent::Connected);
        Ok(())
    }

    fn server_handle_client_finished(
        &mut self,
        data: &[u8],
        record_seq: u64,
    ) -> Result<(), DtlsImplError> {
        if self.state == HandshakeState::Connected {
            let ack = self.build_hs_ack_record(2, record_seq)?;
            self.tx_queue.push_back(ack);
            return Ok(());
        }
        if self.state != HandshakeState::ServerWaitClientFinished {
            return Err(DtlsImplError::SecurityError(
                SecurityError::ClientFinishedVerificationFailed,
            ));
        }

        let ParsedHandshake {
            msg_type,
            body: cf_body,
            rest,
        } = parse_dtls_handshake(data)?;
        if msg_type != HS_FINISHED || !rest.is_empty() || cf_body.len() != HASH_LEN {
            return Err(DtlsImplError::SecurityError(
                SecurityError::ClientFinishedVerificationFailed,
            ));
        }

        let expected_cf = self.compute_finished(&self.client_hs_secret)?;
        let cf_ok: bool = expected_cf.ct_eq(cf_body).into();
        if !cf_ok {
            return Err(DtlsImplError::SecurityError(
                SecurityError::ClientFinishedVerificationFailed,
            ));
        }

        self.clear_flight();
        let ack = self.build_hs_ack_record(2, record_seq)?;
        self.tx_queue.push_back(ack);
        self.state = HandshakeState::Connected;
        self.events.push_back(PskEvent::Connected);
        Ok(())
    }

    fn handle_app_ciphertext(&mut self, rec: ParsedCiphertext<'_>) -> Result<(), DtlsImplError> {
        let Some(keys) = self.app_recv.as_mut() else {
            // App data before app keys exist (e.g. reordered before Finished): ignore.
            return Ok(());
        };

        let Some((_seq, inner_ct, plaintext)) =
            decrypt_record(self.suite, keys, &mut self.app_replay, &rec)?
        else {
            return Ok(());
        };

        if self.active && self.state == HandshakeState::Connected && !self.client_finished_acked {
            // Receiving server epoch-3 app data also confirms server processed Client Finished.
            self.client_finished_acked = true;
            self.clear_flight();
        }

        match inner_ct {
            CONTENT_TYPE_APPLICATION_DATA => {
                self.rx_app_queue.push_back(plaintext);
                Ok(())
            }
            CONTENT_TYPE_ALERT => self.handle_alert(&plaintext),
            _ => Ok(()),
        }
    }

    fn handle_alert(&mut self, data: &[u8]) -> Result<(), DtlsImplError> {
        if data.len() < 2 {
            return Ok(());
        }
        let (level, desc) = (data[0], data[1]);
        if desc == ALERT_CLOSE_NOTIFY {
            if !self.peer_closed {
                self.peer_closed = true;
                self.events.push_back(PskEvent::CloseNotify);
            }
            return Ok(());
        }
        if level == ALERT_LEVEL_FATAL {
            return Err(DtlsImplError::SecurityError(SecurityError::FatalAlert {
                description: desc,
            }));
        }
        Ok(())
    }

    fn derive_application_keys(&mut self) -> Result<(), DtlsImplError> {
        let derived_hs = self.derive_secret(&self.handshake_secret, b"derived", &[])?;
        let master_secret = self.hkdf_extract(&derived_hs, &[0u8; HASH_LEN])?;
        let transcript_hash = self.sha256(&self.transcript);
        let client_app =
            self.expand_label(&master_secret, b"c ap traffic", &transcript_hash, HASH_LEN)?;
        let server_app =
            self.expand_label(&master_secret, b"s ap traffic", &transcript_hash, HASH_LEN)?;

        if self.active {
            self.app_send = Some(self.derive_epoch_keys(&client_app)?);
            self.app_recv = Some(self.derive_epoch_keys(&server_app)?);
        } else {
            self.app_send = Some(self.derive_epoch_keys(&server_app)?);
            self.app_recv = Some(self.derive_epoch_keys(&client_app)?);
        }
        Ok(())
    }

    fn derive_epoch_keys(&self, secret: &[u8]) -> Result<EpochKeys, DtlsImplError> {
        let key = self.expand_label(secret, b"key", &[], KEY_LEN)?;
        let iv_vec = self.expand_label(secret, b"iv", &[], IV_LEN)?;
        let sn_vec = self.expand_label(secret, b"sn", &[], KEY_LEN)?;

        let cipher = self
            .suite
            .create_cipher(&key)
            .map_err(DtlsImplError::CryptoError)?;
        let mut iv = [0u8; IV_LEN];
        iv.copy_from_slice(&iv_vec);
        let mut sn_key = [0u8; KEY_LEN];
        sn_key.copy_from_slice(&sn_vec);
        Ok(EpochKeys { cipher, iv, sn_key })
    }

    fn compute_finished(&self, base_secret: &[u8]) -> Result<[u8; HASH_LEN], DtlsImplError> {
        let finished_key = self.expand_label(base_secret, b"finished", &[], HASH_LEN)?;
        let transcript_hash = self.sha256(&self.transcript);
        self.hmac_sha256(&finished_key, &transcript_hash)
    }

    fn build_plaintext_record(&mut self, content_type: u8, payload: &[u8]) -> Vec<u8> {
        let seq = self.epoch0_send_seq;
        self.epoch0_send_seq += 1;
        let seq_be = seq.to_be_bytes();

        let mut out = Vec::with_capacity(13 + payload.len());
        out.push(content_type);
        out.extend_from_slice(&LEGACY_DTLS12_VERSION.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&seq_be[2..8]);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn build_hs_ack_record(&mut self, epoch: u64, seq: u64) -> Result<Vec<u8>, DtlsImplError> {
        // RFC 9147 §7: ACK message = uint16 length(16) + RecordNumber(uint64 epoch, uint64 seq).
        let mut ack_body = Vec::with_capacity(18);
        ack_body.extend_from_slice(&16u16.to_be_bytes());
        ack_body.extend_from_slice(&epoch.to_be_bytes());
        ack_body.extend_from_slice(&seq.to_be_bytes());
        self.encrypt_hs_record(CONTENT_TYPE_ACK, &ack_body)
    }

    fn encrypt_hs_record(
        &mut self,
        inner_ct: u8,
        payload: &[u8],
    ) -> Result<Vec<u8>, DtlsImplError> {
        let seq = self.hs_send_seq;
        self.hs_send_seq += 1;
        let keys = self.hs_send.as_mut().ok_or(DtlsImplError::CryptoError(
            DtlsCryptoError::SendKeysNotAvailable { epoch: 2 },
        ))?;
        encrypt_record(self.suite, keys, 2, seq, inner_ct, payload)
    }

    fn encrypt_app_record(
        &mut self,
        inner_ct: u8,
        payload: &[u8],
    ) -> Result<Vec<u8>, DtlsImplError> {
        let seq = self.app_send_seq;
        self.app_send_seq += 1;
        let keys = self.app_send.as_mut().ok_or(DtlsImplError::CryptoError(
            DtlsCryptoError::SendKeysNotAvailable { epoch: 3 },
        ))?;
        encrypt_record(self.suite, keys, 3, seq, inner_ct, payload)
    }

    fn arm_flight(&mut self, datagram: Vec<u8>) {
        self.tx_queue.push_back(datagram.clone());
        self.saved_flight = Some(datagram);
        self.retransmit_rto = INITIAL_RETRANSMIT_TIMEOUT;
        self.retransmit_count = 0;
        self.retransmit_at = Some(self.last_now + self.retransmit_rto);
    }

    fn clear_flight(&mut self) {
        self.saved_flight = None;
        self.retransmit_at = None;
    }

    fn sha256(&self, data: &[u8]) -> [u8; HASH_LEN] {
        let mut h = self.crypto.hash_provider.create_hash(HashAlgorithm::SHA256);
        h.update(data);
        let mut out = Buf::new();
        h.clone_and_finalize(&mut out);
        let mut arr = [0u8; HASH_LEN];
        arr.copy_from_slice(&out[..HASH_LEN]);
        arr
    }

    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> Result<[u8; HASH_LEN], DtlsImplError> {
        self.crypto
            .hmac_provider
            .hmac_sha256(key, data)
            .map_err(DtlsImplError::CryptoError)
    }

    fn hkdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Result<[u8; HASH_LEN], DtlsImplError> {
        let mut out = Buf::new();
        hkdf_extract(
            self.crypto.hmac_provider,
            HashAlgorithm::SHA256,
            salt,
            ikm,
            &mut out,
        )
        .map_err(DtlsImplError::CryptoError)?;
        let mut arr = [0u8; HASH_LEN];
        arr.copy_from_slice(&out[..HASH_LEN]);
        Ok(arr)
    }

    fn expand_label(
        &self,
        secret: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Vec<u8>, DtlsImplError> {
        let mut out = Buf::new();
        hkdf_expand_label_dtls13(
            self.crypto.hmac_provider,
            HashAlgorithm::SHA256,
            secret,
            label,
            context,
            &mut out,
            len,
        )
        .map_err(DtlsImplError::CryptoError)?;
        Ok(out.into_vec())
    }

    fn expand_label_32(
        &self,
        secret: &[u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<[u8; HASH_LEN], DtlsImplError> {
        let vec = self.expand_label(secret, label, context, HASH_LEN)?;
        let mut arr = [0u8; HASH_LEN];
        arr.copy_from_slice(&vec);
        Ok(arr)
    }

    fn derive_secret(
        &self,
        secret: &[u8],
        label: &[u8],
        messages: &[u8],
    ) -> Result<[u8; HASH_LEN], DtlsImplError> {
        let hash = self.sha256(messages);
        self.expand_label_32(secret, label, &hash)
    }
}

// ============================================================================
// Record Layer Helpers (RFC 9147 §4)
// ============================================================================

fn is_ciphertext_header(byte: u8) -> bool {
    (byte & 0b1110_0000) == 0b0010_0000
}

fn encrypt_record(
    suite: &dyn SupportedDtls13CipherSuite,
    keys: &mut EpochKeys,
    epoch: u16,
    seq: u64,
    inner_ct: u8,
    payload: &[u8],
) -> Result<Vec<u8>, DtlsImplError> {
    let mut ct_buf = Buf::new();
    ct_buf.extend_from_slice(payload);
    ct_buf.push(inner_ct);

    let ciphertext_len = ct_buf.len() + TAG_LEN;
    let flags = 0b0010_1100 | ((epoch & 0b11) as u8);
    let seq16 = (seq as u16).to_be_bytes();
    let len16 = (ciphertext_len as u16).to_be_bytes();
    let plain_header = [flags, seq16[0], seq16[1], len16[0], len16[1]];

    let mut aad_vec = ArrayVec::<u8, 13>::new();
    aad_vec.try_extend_from_slice(&plain_header).unwrap();

    let nonce = xor_nonce(&keys.iv, seq);
    keys.cipher
        .encrypt(&mut ct_buf, Aad(aad_vec), Nonce(nonce))
        .map_err(DtlsImplError::CryptoError)?;

    let sample: [u8; 16] = ct_buf[..16].try_into().unwrap();
    let mask = suite.encrypt_sn(&keys.sn_key, &sample);

    let mut out = Vec::with_capacity(5 + ct_buf.len());
    out.push(flags);
    out.push(seq16[0] ^ mask[0]);
    out.push(seq16[1] ^ mask[1]);
    out.extend_from_slice(&len16);
    out.extend_from_slice(&ct_buf);
    Ok(out)
}

struct ParsedCiphertext<'a> {
    flags: u8,
    epoch_bits: u16,
    seq_len: usize,
    encrypted_seq: [u8; 2],
    has_len: bool,
    ciphertext: &'a [u8],
}

fn parse_ciphertext_record(input: &[u8]) -> Result<(usize, ParsedCiphertext<'_>), DtlsImplError> {
    let flags = input[0];
    let has_cid = (flags & 0b0001_0000) != 0;
    if has_cid {
        return Err(DtlsImplError::SecurityError(
            SecurityError::ServerDidNotNegotiateDtls13,
        ));
    }

    let seq_len = if (flags & 0b0000_1000) != 0 { 2 } else { 1 };
    let has_len = (flags & 0b0000_0100) != 0;
    let epoch_bits = (flags & 0b0000_0011) as u16;

    let hdr_len = 1 + seq_len + if has_len { 2 } else { 0 };
    if input.len() < hdr_len + TAG_LEN {
        return Err(DtlsImplError::CryptoError(
            DtlsCryptoError::CiphertextTooShort {
                minimum: TAG_LEN as u8,
                actual: input.len().saturating_sub(hdr_len).min(255) as u8,
            },
        ));
    }

    let mut encrypted_seq = [0u8; 2];
    encrypted_seq[..seq_len].copy_from_slice(&input[1..1 + seq_len]);

    let ct_len = if has_len {
        u16::from_be_bytes([input[1 + seq_len], input[2 + seq_len]]) as usize
    } else {
        input.len() - hdr_len
    };
    if ct_len < TAG_LEN || input.len() < hdr_len + ct_len {
        return Err(DtlsImplError::CryptoError(
            DtlsCryptoError::CiphertextTooShort {
                minimum: TAG_LEN as u8,
                actual: ct_len.min(255) as u8,
            },
        ));
    }

    let ciphertext = &input[hdr_len..hdr_len + ct_len];
    Ok((
        hdr_len + ct_len,
        ParsedCiphertext {
            flags,
            epoch_bits,
            seq_len,
            encrypted_seq,
            has_len,
            ciphertext,
        },
    ))
}

fn decrypt_record(
    suite: &dyn SupportedDtls13CipherSuite,
    keys: &mut EpochKeys,
    replay: &mut ReplayWindow,
    rec: &ParsedCiphertext<'_>,
) -> Result<Option<(u64, u8, Vec<u8>)>, DtlsImplError> {
    let sample: [u8; 16] = rec.ciphertext[..16].try_into().unwrap();
    let mask = suite.encrypt_sn(&keys.sn_key, &sample);

    let mut plain_seq = rec.encrypted_seq;
    for i in 0..rec.seq_len {
        plain_seq[i] ^= mask[i];
    }

    let (partial_seq, bits) = if rec.seq_len == 2 {
        (u16::from_be_bytes(plain_seq) as u64, 16)
    } else {
        (plain_seq[0] as u64, 8)
    };
    let full_seq = replay.reconstruct(partial_seq, bits);
    if replay.is_replay(full_seq) {
        return Ok(None);
    }

    let mut aad_vec = ArrayVec::<u8, 13>::new();
    aad_vec.push(rec.flags);
    aad_vec
        .try_extend_from_slice(&plain_seq[..rec.seq_len])
        .unwrap();
    if rec.has_len {
        aad_vec
            .try_extend_from_slice(&(rec.ciphertext.len() as u16).to_be_bytes())
            .unwrap();
    }

    let nonce = xor_nonce(&keys.iv, full_seq);
    let mut buf = rec.ciphertext.to_vec();
    let mut tmp = TmpBuf::new(&mut buf);
    keys.cipher
        .decrypt(&mut tmp, Aad(aad_vec), Nonce(nonce))
        .map_err(|_| {
            DtlsImplError::CryptoError(DtlsCryptoError::OperationFailed(CryptoOperation::Decrypt))
        })?;
    let pt_len = tmp.len();
    buf.truncate(pt_len);

    // Strip trailing zero padding and extract DTLSInnerPlaintext.type (RFC 8446 §5.4).
    while buf.last() == Some(&0) {
        buf.pop();
    }
    let Some(inner_ct) = buf.pop() else {
        return Err(DtlsImplError::CryptoError(
            DtlsCryptoError::OperationFailed(CryptoOperation::Decrypt),
        ));
    };

    replay.record(full_seq);
    Ok(Some((full_seq, inner_ct, buf)))
}

fn xor_nonce(iv: &[u8; IV_LEN], seq: u64) -> [u8; IV_LEN] {
    let mut nonce = *iv;
    let seq_be = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_be[i];
    }
    nonce
}

fn parse_plaintext_record(input: &[u8]) -> Result<(usize, u8, u16, &[u8]), DtlsImplError> {
    if input.len() < 13 {
        return Err(DtlsImplError::IncompleteServerHello);
    }
    let ct = input[0];
    let epoch = u16::from_be_bytes([input[3], input[4]]);
    let len = u16::from_be_bytes([input[11], input[12]]) as usize;
    if input.len() < 13 + len {
        return Err(DtlsImplError::IncompleteServerHello);
    }
    Ok((13 + len, ct, epoch, &input[13..13 + len]))
}

// ============================================================================
// Handshake Wire Encoding / Parsing
// ============================================================================

fn wrap_dtls_handshake(msg_type: u8, msg_seq: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + body.len());
    out.push(msg_type);
    push_u24(&mut out, body.len());
    out.extend_from_slice(&msg_seq.to_be_bytes());
    push_u24(&mut out, 0);
    push_u24(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

struct ParsedHandshake<'a> {
    msg_type: u8,
    body: &'a [u8],
    rest: &'a [u8],
}

fn parse_dtls_handshake(input: &[u8]) -> Result<ParsedHandshake<'_>, DtlsImplError> {
    if input.len() < 12 {
        return Err(DtlsImplError::IncompleteServerHello);
    }
    let msg_type = input[0];
    let len = read_u24(&input[1..4]);
    let _msg_seq = u16::from_be_bytes([input[4], input[5]]);
    let frag_off = read_u24(&input[6..9]);
    let frag_len = read_u24(&input[9..12]);
    if frag_off != 0 || frag_len != len || input.len() < 12 + len {
        return Err(DtlsImplError::IncompleteServerHello);
    }
    Ok(ParsedHandshake {
        msg_type,
        body: &input[12..12 + len],
        rest: &input[12 + len..],
    })
}

fn build_client_hello_body(
    random: &[u8; 32],
    x25519_pub: &[u8],
    binder: &[u8; HASH_LEN],
) -> Vec<u8> {
    let mut exts = Vec::new();

    // 1. supported_versions: [DTLS 1.3]
    push_ext(&mut exts, EXT_SUPPORTED_VERSIONS, &[2, 0xFE, 0xFC]);

    // 2. supported_groups: [X25519]
    let x25519_be = NamedGroup::X25519.as_u16().to_be_bytes();
    push_ext(
        &mut exts,
        EXT_SUPPORTED_GROUPS,
        &[0, 2, x25519_be[0], x25519_be[1]],
    );

    // 3. key_share: [(X25519, pub_key)]
    let mut ks = Vec::with_capacity(6 + x25519_pub.len());
    let entry_len = 4 + x25519_pub.len();
    ks.extend_from_slice(&(entry_len as u16).to_be_bytes());
    ks.extend_from_slice(&x25519_be);
    ks.extend_from_slice(&(x25519_pub.len() as u16).to_be_bytes());
    ks.extend_from_slice(x25519_pub);
    push_ext(&mut exts, EXT_KEY_SHARE, &ks);

    // 4. psk_key_exchange_modes: [psk_dhe_ke]
    push_ext(&mut exts, EXT_PSK_KEY_EXCHANGE_MODES, &[1, PSK_DHE_KE]);

    // 5. pre_shared_key (MUST be last per RFC 8446 §4.2.11!)
    let mut psk_ext = Vec::new();
    let ident_entry_len = 2 + PSK_IDENTITY.len() + 4;
    psk_ext.extend_from_slice(&(ident_entry_len as u16).to_be_bytes());
    psk_ext.extend_from_slice(&(PSK_IDENTITY.len() as u16).to_be_bytes());
    psk_ext.extend_from_slice(PSK_IDENTITY);
    psk_ext.extend_from_slice(&0u32.to_be_bytes()); // obfuscated_ticket_age = 0 (external PSK)
    let binders_len = 1 + HASH_LEN;
    psk_ext.extend_from_slice(&(binders_len as u16).to_be_bytes());
    psk_ext.push(HASH_LEN as u8);
    psk_ext.extend_from_slice(binder);
    push_ext(&mut exts, EXT_PRE_SHARED_KEY, &psk_ext);

    let mut body = Vec::with_capacity(64 + exts.len());
    body.extend_from_slice(&LEGACY_DTLS12_VERSION.to_be_bytes());
    body.extend_from_slice(random);
    body.push(0); // legacy_session_id len = 0
    body.push(0); // legacy_cookie len = 0
    body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len = 2
    body.extend_from_slice(&CIPHER_SUITE_AES_128_GCM_SHA256.to_be_bytes());
    body.push(1); // legacy_compression_methods len = 1
    body.push(0); // null compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    body
}

struct ParsedClientHello<'a> {
    x25519_key_share: &'a [u8],
    binder: &'a [u8],
    binders_offset: usize,
}

fn parse_client_hello(body: &[u8]) -> Result<ParsedClientHello<'_>, DtlsImplError> {
    let mut p = 0usize;
    if body.len() < 34 {
        return Err(DtlsImplError::SecurityError(
            SecurityError::ClientHelloLegacyVersionNotDtls12,
        ));
    }
    let legacy_ver = u16::from_be_bytes([body[p], body[p + 1]]);
    if legacy_ver != LEGACY_DTLS12_VERSION {
        return Err(DtlsImplError::SecurityError(
            SecurityError::ClientHelloLegacyVersionNotDtls12,
        ));
    }
    p += 2 + 32; // version + random

    // legacy_session_id
    let sid_len = *body.get(p).ok_or(DtlsImplError::IncompleteServerHello)? as usize;
    p += 1 + sid_len;
    // legacy_cookie (DTLS)
    let cookie_len = *body.get(p).ok_or(DtlsImplError::IncompleteServerHello)? as usize;
    p += 1 + cookie_len;
    if p + 2 > body.len() {
        return Err(DtlsImplError::IncompleteServerHello);
    }

    // cipher_suites: require TLS_AES_128_GCM_SHA256
    let cs_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2;
    if !cs_len.is_multiple_of(2) || p + cs_len > body.len() {
        return Err(DtlsImplError::IncompleteServerHello);
    }
    let has_suite = body[p..p + cs_len]
        .as_chunks::<2>()
        .0
        .iter()
        .any(|c| u16::from_be_bytes(*c) == CIPHER_SUITE_AES_128_GCM_SHA256);
    if !has_suite {
        return Err(DtlsImplError::SecurityError(
            SecurityError::NoCommonCipherSuite,
        ));
    }
    p += cs_len;

    // compression methods
    let comp_len = *body.get(p).ok_or(DtlsImplError::IncompleteServerHello)? as usize;
    p += 1;
    if p + comp_len + 2 > body.len() || !body[p..p + comp_len].contains(&0) {
        return Err(DtlsImplError::SecurityError(
            SecurityError::ClientHelloMustOfferNullCompression,
        ));
    }
    p += comp_len;

    // extensions
    let exts_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2;
    if p + exts_len != body.len() {
        return Err(DtlsImplError::IncompleteServerHello);
    }

    let mut has_dtls13 = false;
    let mut has_psk_dhe_ke = false;
    let mut x25519_key_share = None;
    let mut psk_parsed = None;

    while p < body.len() {
        if p + 4 > body.len() {
            return Err(DtlsImplError::IncompleteServerHello);
        }
        let ext_type = u16::from_be_bytes([body[p], body[p + 1]]);
        let ext_len = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
        p += 4;
        if p + ext_len > body.len() {
            return Err(DtlsImplError::IncompleteServerHello);
        }
        let ext_start = p;
        let ext_data = &body[p..p + ext_len];
        p += ext_len;

        match ext_type {
            EXT_SUPPORTED_VERSIONS => {
                if ext_data.is_empty() || ext_data[0] as usize + 1 != ext_data.len() {
                    return Err(DtlsImplError::SecurityError(
                        SecurityError::ClientHelloMissingDtls13SupportedVersions,
                    ));
                }
                has_dtls13 = ext_data[1..]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .any(|v| u16::from_be_bytes(*v) == DTLS13_VERSION);
            }
            EXT_KEY_SHARE => {
                x25519_key_share = parse_client_key_share_x25519(ext_data);
            }
            EXT_PSK_KEY_EXCHANGE_MODES => {
                if !ext_data.is_empty() && ext_data[0] as usize + 1 == ext_data.len() {
                    has_psk_dhe_ke = ext_data[1..].contains(&PSK_DHE_KE);
                }
            }
            EXT_PRE_SHARED_KEY => {
                // RFC 8446 §4.2.11: pre_shared_key MUST be the last extension!
                if p != body.len() {
                    return Err(DtlsImplError::PskError(PskError::NoPskIdentityConfigured));
                }
                psk_parsed = parse_client_psk_extension(ext_data, ext_start)?;
            }
            _ => {}
        }
    }

    if !has_dtls13 {
        return Err(DtlsImplError::SecurityError(
            SecurityError::ClientHelloMissingDtls13SupportedVersions,
        ));
    }
    if !has_psk_dhe_ke {
        return Err(DtlsImplError::PskError(PskError::NoPskIdentityConfigured));
    }
    let Some(x25519_key_share) = x25519_key_share else {
        return Err(DtlsImplError::SecurityError(
            SecurityError::NoCommonKeyExchangeGroup,
        ));
    };
    let Some((binder, binders_offset)) = psk_parsed else {
        return Err(DtlsImplError::PskError(PskError::NoPskIdentityConfigured));
    };

    Ok(ParsedClientHello {
        x25519_key_share,
        binder,
        binders_offset,
    })
}

fn parse_client_key_share_x25519(ext_data: &[u8]) -> Option<&[u8]> {
    if ext_data.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
    if 2 + list_len != ext_data.len() {
        return None;
    }
    let mut pos = 2;
    while pos + 4 <= ext_data.len() {
        let group = u16::from_be_bytes([ext_data[pos], ext_data[pos + 1]]);
        let klen = u16::from_be_bytes([ext_data[pos + 2], ext_data[pos + 3]]) as usize;
        pos += 4;
        if pos + klen > ext_data.len() {
            return None;
        }
        if group == NamedGroup::X25519.as_u16() && klen == 32 {
            return Some(&ext_data[pos..pos + klen]);
        }
        pos += klen;
    }
    None
}

fn parse_client_psk_extension(
    ext_data: &[u8],
    ext_start: usize,
) -> Result<Option<(&[u8], usize)>, DtlsImplError> {
    if ext_data.len() < 2 {
        return Ok(None);
    }
    let idents_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
    let binders_rel = 2 + idents_len;
    if binders_rel + 2 > ext_data.len() {
        return Ok(None);
    }

    // Parse identities: expect index 0 to match PSK_IDENTITY.
    let mut pos = 2;
    if pos + 2 > binders_rel {
        return Ok(None);
    }
    let id_len = u16::from_be_bytes([ext_data[pos], ext_data[pos + 1]]) as usize;
    pos += 2;
    if pos + id_len + 4 > binders_rel {
        return Ok(None);
    }
    let ident = &ext_data[pos..pos + id_len];
    if ident != PSK_IDENTITY {
        return Err(DtlsImplError::PskError(PskError::ResolverReturnedNoKey));
    }

    // Parse binders: expect index 0 to be a 32-byte SHA-256 binder.
    let binders_len =
        u16::from_be_bytes([ext_data[binders_rel], ext_data[binders_rel + 1]]) as usize;
    if binders_rel + 2 + binders_len != ext_data.len() || binders_len < 1 + HASH_LEN {
        return Ok(None);
    }
    let b0_len = ext_data[binders_rel + 2] as usize;
    if b0_len != HASH_LEN || binders_rel + 3 + b0_len > ext_data.len() {
        return Ok(None);
    }
    let binder = &ext_data[binders_rel + 3..binders_rel + 3 + HASH_LEN];
    Ok(Some((binder, ext_start + binders_rel)))
}

fn build_server_hello_body(random: &[u8; 32], x25519_pub: &[u8]) -> Vec<u8> {
    let mut exts = Vec::new();
    push_ext(&mut exts, EXT_SUPPORTED_VERSIONS, &[0xFE, 0xFC]);

    let x25519_be = NamedGroup::X25519.as_u16().to_be_bytes();
    let mut ks = Vec::with_capacity(4 + x25519_pub.len());
    ks.extend_from_slice(&x25519_be);
    ks.extend_from_slice(&(x25519_pub.len() as u16).to_be_bytes());
    ks.extend_from_slice(x25519_pub);
    push_ext(&mut exts, EXT_KEY_SHARE, &ks);

    // pre_shared_key: selected_identity = 0u16
    push_ext(&mut exts, EXT_PRE_SHARED_KEY, &0u16.to_be_bytes());

    let mut body = Vec::with_capacity(44 + exts.len());
    body.extend_from_slice(&LEGACY_DTLS12_VERSION.to_be_bytes());
    body.extend_from_slice(random);
    body.push(0); // legacy_session_id_echo len = 0
    body.extend_from_slice(&CIPHER_SUITE_AES_128_GCM_SHA256.to_be_bytes());
    body.push(0); // legacy_compression_method = 0
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    body
}

struct ParsedServerHello<'a> {
    x25519_key_share: &'a [u8],
}

fn parse_server_hello(body: &[u8]) -> Result<ParsedServerHello<'_>, DtlsImplError> {
    let mut p = 0usize;
    if body.len() < 34 {
        return Err(DtlsImplError::IncompleteServerHello);
    }
    let legacy_ver = u16::from_be_bytes([body[p], body[p + 1]]);
    if legacy_ver != LEGACY_DTLS12_VERSION {
        return Err(DtlsImplError::SecurityError(
            SecurityError::ServerHelloLegacyVersionNotDtls12,
        ));
    }
    p += 2 + 32;

    let sid_len = *body.get(p).ok_or(DtlsImplError::IncompleteServerHello)? as usize;
    p += 1 + sid_len;
    if p + 5 > body.len() {
        return Err(DtlsImplError::IncompleteServerHello);
    }

    let suite = u16::from_be_bytes([body[p], body[p + 1]]);
    if suite != CIPHER_SUITE_AES_128_GCM_SHA256 {
        return Err(DtlsImplError::SecurityError(
            SecurityError::ServerSelectedUnknownCipherSuite,
        ));
    }
    p += 2;

    if body[p] != 0 {
        return Err(DtlsImplError::SecurityError(
            SecurityError::ServerHelloCompressionMustBeNull,
        ));
    }
    p += 1;

    let exts_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2;
    if p + exts_len != body.len() {
        return Err(DtlsImplError::IncompleteServerHello);
    }

    let mut is_dtls13 = false;
    let mut x25519_key_share = None;
    let mut selected_psk_zero = false;

    while p < body.len() {
        if p + 4 > body.len() {
            return Err(DtlsImplError::IncompleteServerHello);
        }
        let ext_type = u16::from_be_bytes([body[p], body[p + 1]]);
        let ext_len = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
        p += 4;
        if p + ext_len > body.len() {
            return Err(DtlsImplError::IncompleteServerHello);
        }
        let ext_data = &body[p..p + ext_len];
        p += ext_len;

        match ext_type {
            EXT_SUPPORTED_VERSIONS => {
                is_dtls13 = ext_data.len() == 2
                    && u16::from_be_bytes([ext_data[0], ext_data[1]]) == DTLS13_VERSION;
            }
            EXT_KEY_SHARE => {
                if ext_data.len() == 36
                    && u16::from_be_bytes([ext_data[0], ext_data[1]]) == NamedGroup::X25519.as_u16()
                    && u16::from_be_bytes([ext_data[2], ext_data[3]]) == 32
                {
                    x25519_key_share = Some(&ext_data[4..36]);
                }
            }
            EXT_PRE_SHARED_KEY => {
                selected_psk_zero =
                    ext_data.len() == 2 && u16::from_be_bytes([ext_data[0], ext_data[1]]) == 0;
            }
            _ => {}
        }
    }

    if !is_dtls13 {
        return Err(DtlsImplError::SecurityError(
            SecurityError::ServerDidNotNegotiateDtls13,
        ));
    }
    if !selected_psk_zero {
        // Strict PSK-only: reject servers that fall back to certificate auth!
        return Err(DtlsImplError::PskError(PskError::NoPskIdentityConfigured));
    }
    let Some(x25519_key_share) = x25519_key_share else {
        return Err(DtlsImplError::SecurityError(
            SecurityError::ServerMissingKeyShare,
        ));
    };

    Ok(ParsedServerHello { x25519_key_share })
}

fn push_ext(out: &mut Vec<u8>, ext_type: u16, data: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn push_u24(out: &mut Vec<u8>, val: usize) {
    let be = (val as u32).to_be_bytes();
    out.extend_from_slice(&be[1..4]);
}

fn read_u24(b: &[u8]) -> usize {
    ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize)
}
