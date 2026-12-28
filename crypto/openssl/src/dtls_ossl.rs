//! DTLS implementation using OpenSSL.

use std::collections::VecDeque;
use std::panic::UnwindSafe;
use std::time::{Duration, Instant};
use std::{io, mem};

use openssl::pkey::PKey;
use openssl::srtp::SrtpProfileId;
use openssl::ssl::{HandshakeError, MidHandshakeSslStream, Ssl};
use openssl::ssl::{SslContext, SslContextBuilder, SslMethod, SslVersion};
use openssl::ssl::{SslOptions, SslStream, SslVerifyMode};
use openssl::x509::X509;

use str0m_proto::DATAGRAM_MTU_TARGET;
use str0m_proto::crypto::dtls::{DtlsCert, DtlsCryptoError, DtlsCryptoOperation};
use str0m_proto::crypto::dtls::{DtlsImplError, DtlsInstance, DtlsOutput, DtlsProvider};
use str0m_proto::crypto::dtls::{KeyingMaterial, ProtocolVersion, SrtpProfile};
use str0m_proto::crypto::{CryptoError, DtlsVersion};

// ============================================================================
// IO Buffer
// ============================================================================

#[derive(Default)]
struct IoBuffer {
    incoming: Vec<u8>,
    outgoing: VecDeque<Vec<u8>>,
}

/// Max incoming bytes that can be held while waiting for OpenSSL to read them.
const MAX_INCOMING_BUFFERED: usize = 30_000;

impl IoBuffer {
    /// Queues a datagram for OpenSSL to read.
    ///
    /// Returns `false` and drops the datagram when it does not fit.
    fn set_incoming(&mut self, buf: &[u8]) -> bool {
        if self.incoming.len() + buf.len() > MAX_INCOMING_BUFFERED {
            return false;
        }

        self.incoming.extend_from_slice(buf);

        true
    }

    fn pop_outgoing(&mut self) -> Option<Vec<u8>> {
        self.outgoing.pop_front()
    }
}

impl io::Read for IoBuffer {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.incoming.len();

        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "WouldBlock"));
        }

        let max = buf.len().min(n);

        buf[..max].copy_from_slice(&self.incoming[..max]);

        if max == self.incoming.len() {
            self.incoming.clear();
        } else {
            self.incoming.drain(..max);
        }

        Ok(max)
    }
}

impl io::Write for IoBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let dsend = buf.to_vec();
        self.outgoing.push_back(dsend);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// ============================================================================
// TLS Stream
// ============================================================================

const DTLS_KEY_LABEL: &str = "EXTRACTOR-dtls_srtp";

fn dtls_crypto_error(operation: DtlsCryptoOperation) -> DtlsImplError {
    DtlsImplError::CryptoError(DtlsCryptoError::OperationFailed(operation))
}

struct TlsStream<S> {
    active: Option<bool>,
    state: State<S>,
    keying_mat: Option<(KeyingMaterial, SrtpProfile, Vec<u8>)>,
    exported: bool,
}

enum State<S> {
    Init(Ssl, S),
    Handshaking(MidHandshakeSslStream<S>),
    Established(SslStream<S>),
    /// The handshake failed fatally. OpenSSL consumed the stream and nothing can
    /// revive the session, so this state is terminal.
    Failed,
}

impl<S> UnwindSafe for State<S> {}

impl<S> TlsStream<S>
where
    S: io::Read + io::Write + UnwindSafe,
{
    fn new(ssl: Ssl, stream: S) -> Self {
        TlsStream {
            active: None,
            state: State::Init(ssl, stream),
            keying_mat: None,
            exported: false,
        }
    }

    fn is_active(&self) -> Option<bool> {
        self.active
    }

    fn set_active(&mut self, active: bool) {
        assert!(
            self.active.is_none(),
            "set_active should be called exactly once"
        );
        self.active = Some(active);
    }

    fn complete_handshake_until_block(&mut self) -> Result<bool, io::Error> {
        match self.handshaken() {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn is_handshaking(&self) -> bool {
        matches!(self.state, State::Init(_, _) | State::Handshaking(_))
    }

    fn is_connected(&self) -> bool {
        matches!(self.state, State::Established(_))
    }

    fn is_failed(&self) -> bool {
        matches!(self.state, State::Failed)
    }

    fn handshaken(&mut self) -> Result<&mut SslStream<S>, io::Error> {
        let active = self.is_active().expect("set_active must be called");
        let v = self.state.handshaken(active)?;

        if !self.exported {
            let keying_mat = export_srtp_keying_material(v)?;
            self.exported = true;
            self.keying_mat = Some(keying_mat);
        }

        Ok(v)
    }

    fn take_srtp_keying_material(&mut self) -> Option<(KeyingMaterial, SrtpProfile, Vec<u8>)> {
        self.keying_mat.take()
    }

    /// The stream under OpenSSL, or `None` once a failed handshake has dropped it.
    fn inner_mut(&mut self) -> Option<&mut S> {
        match &mut self.state {
            State::Init(_, s) => Some(s),
            State::Handshaking(v) => Some(v.get_mut()),
            State::Established(v) => Some(v.get_mut()),
            State::Failed => None,
        }
    }
}

impl<S> State<S>
where
    S: io::Read + io::Write + UnwindSafe,
{
    fn handshaken(&mut self, active: bool) -> Result<&mut SslStream<S>, io::Error> {
        if let State::Established(v) = self {
            return Ok(v);
        }

        // OpenSSL takes the stream by value to drive the handshake. `Failed` stands in
        // for it, so the state is only live again if OpenSSL hands a stream back below.
        let taken = mem::replace(self, State::Failed);

        let result = match taken {
            State::Failed => return Err(handshake_failed()),
            // Returned above. Handing the stream on keeps this match total.
            State::Established(stream) => Ok(stream),
            State::Init(ssl, stream) => {
                if active {
                    debug!("Connect");
                    ssl.connect(stream)
                } else {
                    debug!("Accept");
                    ssl.accept(stream)
                }
            }
            State::Handshaking(mid) => mid.handshake(),
        };

        match result {
            Ok(v) => {
                debug!("Established version: {:}", v.ssl().version_str());
                let _ = mem::replace(self, State::Established(v));
                self.handshaken(active)
            }
            Err(e) => Err(match e {
                HandshakeError::WouldBlock(e) => {
                    let _ = mem::replace(self, State::Handshaking(e));
                    io::Error::new(io::ErrorKind::WouldBlock, "WouldBlock")
                }
                HandshakeError::SetupFailure(e) => {
                    debug!("DTLS setup failed: {:?}", e);
                    io::Error::new(io::ErrorKind::InvalidInput, e)
                }
                HandshakeError::Failure(e) => {
                    let e = e.into_error();
                    debug!("DTLS failure: {:?}", e);
                    io::Error::new(io::ErrorKind::InvalidData, e)
                }
            }),
        }
    }
}

fn handshake_failed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "DTLS handshake failed")
}

fn export_srtp_keying_material<S>(
    stream: &SslStream<S>,
) -> Result<(KeyingMaterial, SrtpProfile, Vec<u8>), io::Error> {
    let ssl = stream.ssl();

    let x509 = ssl
        .peer_certificate()
        .ok_or_else(|| io::Error::other("No remote X509 cert"))?;

    // Get the certificate DER for PeerCert output
    let peer_cert_der = x509.to_der()?;

    let srtp_profile_id = ssl
        .selected_srtp_profile()
        .map(|s| s.id())
        .ok_or_else(|| io::Error::other("Failed to negotiate SRTP profile"))?;
    let srtp_profile = srtp_profile_from_id(srtp_profile_id)?;

    let mut buf = vec![0_u8; srtp_profile.keying_material_len()];
    ssl.export_keying_material(&mut buf, DTLS_KEY_LABEL, None)?;

    let mat = KeyingMaterial::new(&buf);

    Ok((mat, srtp_profile, peer_cert_der))
}

impl<S> io::Read for TlsStream<S>
where
    S: io::Read + io::Write + UnwindSafe,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.handshaken()?.read(buf)
    }
}

impl<S> io::Write for TlsStream<S>
where
    S: io::Read + io::Write + UnwindSafe,
{
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.handshaken()?.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.handshaken()?.flush()
    }
}

/// Convert OpenSSL SrtpProfileId to dimpl's SrtpProfile.
fn srtp_profile_from_id(value: SrtpProfileId) -> Result<SrtpProfile, io::Error> {
    match value {
        SrtpProfileId::SRTP_AES128_CM_SHA1_80 => Ok(SrtpProfile::AES128_CM_SHA1_80),
        SrtpProfileId::SRTP_AEAD_AES_128_GCM => Ok(SrtpProfile::AEAD_AES_128_GCM),
        SrtpProfileId::SRTP_AEAD_AES_256_GCM => Ok(SrtpProfile::AEAD_AES_256_GCM),
        x => Err(io::Error::other(format!(
            "Unsupported SRTP profile {:x}",
            x.as_raw()
        ))),
    }
}

// ============================================================================
// DTLS Implementation
// ============================================================================

/// The DTLS 1.2 cipher suites on offer, all of them AEAD.
///
/// `AES256` also matches the CBC suites, which the exclusions take out by their HMAC.
/// With encrypt-then-MAC, which OpenSSL negotiates by default, a CBC session fails on a
/// record whose MAC does not verify, so one forged datagram would end it. With an AEAD
/// suite OpenSSL discards such a record.
const DTLS_CIPHERS: &str = "ECDHE+AESGCM:DHE+AESGCM:ECDHE+AES256:DHE+AES256:!SHA1:!SHA256:!SHA384";

struct OsslDtlsImpl {
    tls: TlsStream<IoBuffer>,
}

impl OsslDtlsImpl {
    fn new(cert: &DtlsCert, mtu: usize) -> Result<Self, CryptoError> {
        let context = dtls_create_ctx(cert)?;
        let ssl = dtls_ssl_create(&context, mtu)?;
        Ok(OsslDtlsImpl {
            tls: TlsStream::new(ssl, IoBuffer::default()),
        })
    }

    fn set_active(&mut self, active: bool) {
        self.tls.set_active(active);
    }

    fn is_active(&self) -> Option<bool> {
        self.tls.is_active()
    }

    fn is_connected(&self) -> bool {
        self.tls.is_connected()
    }

    fn is_failed(&self) -> bool {
        self.tls.is_failed()
    }

    fn handle_receive(&mut self, m: &[u8]) -> Result<Option<Vec<u8>>, CryptoError> {
        // After a failed handshake there is no stream to buffer into: drop the datagram.
        let Some(stream) = self.tls.inner_mut() else {
            return Err(handshake_failed().into());
        };
        if !stream.set_incoming(m) {
            debug!("Incoming DTLS buffer full, dropping {} bytes", m.len());
        }

        // Try to complete handshake
        if self.tls.is_handshaking() {
            match self.tls.complete_handshake_until_block() {
                Ok(true) => {
                    // Handshake just completed. Application data can follow the
                    // final flight in the same datagram, so go on to read it.
                }
                Ok(false) => {
                    // Still handshaking
                    return Ok(None);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return Ok(None);
                }
                Err(e) => return Err(e.into()),
            }
        }

        self.read_application_data()
    }

    /// Read one record of application data. `Ok(None)` means OpenSSL has consumed
    /// all the input it was given.
    fn read_application_data(&mut self) -> Result<Option<Vec<u8>>, CryptoError> {
        use io::Read;
        let mut buf = vec![0; 2000];
        match self.tls.read(&mut buf) {
            Ok(n) => {
                buf.truncate(n);
                Ok(Some(buf))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn poll_datagram(&mut self) -> Option<Vec<u8>> {
        let x = self.tls.inner_mut()?.pop_outgoing();
        if let Some(x) = &x {
            trace!("Poll datagram: {}", x.len());
        }
        x
    }

    fn poll_timeout(&self, now: Instant) -> Option<Instant> {
        self.tls
            .is_handshaking()
            .then(|| now + Duration::from_millis(500))
    }

    fn handle_input(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        use io::Write;
        Ok(self.tls.write_all(data)?)
    }

    fn take_keying_material(&mut self) -> Option<(KeyingMaterial, SrtpProfile, Vec<u8>)> {
        self.tls.take_srtp_keying_material()
    }
}

fn dtls_create_ctx(cert: &DtlsCert) -> Result<SslContext, CryptoError> {
    let mut ctx = SslContextBuilder::new(SslMethod::dtls())?;

    ctx.set_min_proto_version(Some(SslVersion::DTLS1_2))?;
    ctx.set_max_proto_version(Some(SslVersion::DTLS1_2))?;
    ctx.set_cipher_list(DTLS_CIPHERS)?;

    let srtp_profiles = {
        let all: Vec<_> = SrtpProfile::ALL
            .iter()
            .map(|&p| srtp_profile_openssl_name(p))
            .collect();
        all.join(":")
    };
    ctx.set_tlsext_use_srtp(&srtp_profiles)?;

    let mut mode = SslVerifyMode::empty();
    mode.insert(SslVerifyMode::PEER);
    mode.insert(SslVerifyMode::FAIL_IF_NO_PEER_CERT);
    ctx.set_verify_callback(mode, |_ok, _ctx| true);

    // Load certificate and private key from DER
    let x509 = X509::from_der(&cert.certificate)?;
    let pkey = PKey::private_key_from_der(&cert.private_key)?;

    ctx.set_private_key(&pkey)?;
    ctx.set_certificate(&x509)?;

    let mut options = SslOptions::empty();
    options.insert(SslOptions::SINGLE_ECDH_USE);
    options.insert(SslOptions::NO_DTLSV1);
    // Use the MTU we set via set_mtu() instead of querying
    options.insert(SslOptions::NO_QUERY_MTU);
    ctx.set_options(options);

    Ok(ctx.build())
}

fn dtls_ssl_create(ctx: &SslContext, mtu: usize) -> Result<Ssl, CryptoError> {
    let mut ssl = Ssl::new(ctx)?;
    ssl.set_mtu(mtu as u32)?;
    Ok(ssl)
}

/// Get the OpenSSL name for an SRTP profile.
fn srtp_profile_openssl_name(profile: SrtpProfile) -> &'static str {
    match profile {
        SrtpProfile::AES128_CM_SHA1_80 => "SRTP_AES128_CM_SHA1_80",
        SrtpProfile::AEAD_AES_128_GCM => "SRTP_AEAD_AES_128_GCM",
        SrtpProfile::AEAD_AES_256_GCM => "SRTP_AEAD_AES_256_GCM",
        _ => panic!("Unexpected SRTP profile: {profile:?}"),
    }
}

// ============================================================================
// DTLS Instance Implementation
// ============================================================================

pub(super) struct OsslDtlsInstance {
    inner: OsslDtlsImpl,
    pending_packets: VecDeque<Vec<u8>>,
    pending_keying_material: Option<(Vec<u8>, SrtpProfile)>,
    pending_peer_cert: Option<Vec<u8>>,
    pending_application_data: VecDeque<Vec<u8>>,
    /// Application data queued before handshake completes
    queued_app_data: VecDeque<Vec<u8>>,
    next_timeout: Option<Instant>,
    connected_emitted: bool,
    /// Close handling
    close_notify_received: bool,
    close_notify_emitted: bool,
    close_notify_sent: bool,
}

impl std::fmt::Debug for OsslDtlsInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsslDtlsInstance").finish()
    }
}

impl OsslDtlsInstance {
    pub(super) fn new(cert: &DtlsCert, mtu: usize) -> Result<Self, CryptoError> {
        let inner = OsslDtlsImpl::new(cert, mtu)?;
        Ok(Self {
            inner,
            pending_packets: VecDeque::new(),
            pending_keying_material: None,
            pending_peer_cert: None,
            pending_application_data: VecDeque::new(),
            queued_app_data: VecDeque::new(),
            next_timeout: None,
            connected_emitted: false,
            close_notify_received: false,
            close_notify_emitted: false,
            close_notify_sent: false,
        })
    }

    fn collect_output(&mut self) {
        // Collect outgoing packets
        while let Some(packet) = self.inner.poll_datagram() {
            self.pending_packets.push_back(packet);
        }

        // Check for keying material
        if self.pending_keying_material.is_none() {
            if let Some((km, profile, peer_cert_der)) = self.inner.take_keying_material() {
                self.pending_keying_material = Some((km.as_ref().to_vec(), profile));
                self.pending_peer_cert = Some(peer_cert_der);
            }
        }

        // Update timeout
        if let Some(timeout) = self.inner.poll_timeout(Instant::now()) {
            self.next_timeout = Some(timeout);
        }
    }

    /// Flush any application data that was queued before the handshake completed.
    fn flush_queued_app_data(&mut self) -> Result<(), DtlsImplError> {
        while let Some(queued) = self.queued_app_data.pop_front() {
            if self.inner.handle_input(&queued).is_err() {
                self.queued_app_data.push_front(queued);
                return Err(dtls_crypto_error(DtlsCryptoOperation::Encrypt));
            }
            self.collect_output();
        }
        Ok(())
    }
}

impl DtlsInstance for OsslDtlsInstance {
    fn set_active(&mut self, active: bool) {
        self.inner.set_active(active);
    }

    fn handle_packet(&mut self, packet: &[u8]) -> Result<(), DtlsImplError> {
        // The peer has closed the session: there is nothing more to read.
        if self.close_notify_received {
            return Ok(());
        }

        // OpenSSL returns one record per read, and a datagram can carry several.
        // Read until OpenSSL has no more input, so that nothing is left behind.
        let mut read = self.inner.handle_receive(packet);
        loop {
            match read {
                Ok(Some(data)) if data.is_empty() => {
                    // Zero-length read — confirm it's a close_notify via SSL_get_shutdown
                    let is_shutdown =
                        if let State::Established(ref mut stream) = self.inner.tls.state {
                            stream
                                .get_shutdown()
                                .contains(openssl::ssl::ShutdownState::RECEIVED)
                        } else {
                            false
                        };
                    if is_shutdown {
                        self.close_notify_received = true;
                        // Send reciprocal close_notify per RFC 5246 §7.2.1,
                        // but only if we haven't already sent one ourselves.
                        if !self.close_notify_sent {
                            if let State::Established(ref mut stream) = self.inner.tls.state {
                                let _ = stream.shutdown();
                            }
                            self.close_notify_sent = true;
                        }
                    }
                    // Every read after this one is zero-length too.
                    break;
                }
                Ok(Some(data)) => self.pending_application_data.push_back(data),
                Ok(None) => break,
                // Ignore WouldBlock errors
                Err(CryptoError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => return Err(dtls_crypto_error(DtlsCryptoOperation::Decrypt)),
            }
            read = self.inner.read_application_data();
        }

        self.collect_output();

        // The peer can close in the final handshake flight, before queued writes
        // ever become eligible for transmission.
        if self.close_notify_received {
            self.queued_app_data.clear();
            return Ok(());
        }

        // If we just became connected, flush any queued application data
        if self.inner.is_connected() {
            self.flush_queued_app_data()?;
        }

        Ok(())
    }

    fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> DtlsOutput<'a> {
        // Return pending packets first. One larger than the buffer never fits:
        // drop it rather than let it block the queue.
        while let Some(packet) = self.pending_packets.pop_front() {
            if packet.len() <= buf.len() {
                buf[..packet.len()].copy_from_slice(&packet);
                return DtlsOutput::Packet(&buf[..packet.len()]);
            }
            debug!("Dropping oversized DTLS packet: {}", packet.len());
        }

        // Return timeout
        if let Some(timeout) = self.next_timeout.take() {
            return DtlsOutput::Timeout(timeout);
        }

        // Return connected event
        if self.inner.is_connected() && !self.connected_emitted {
            self.connected_emitted = true;
            return DtlsOutput::Connected;
        }

        // Return peer certificate DER
        if let Some(cert_der) = self.pending_peer_cert.take() {
            if cert_der.len() <= buf.len() {
                buf[..cert_der.len()].copy_from_slice(&cert_der);
                return DtlsOutput::PeerCert(&buf[..cert_der.len()]);
            } else {
                self.pending_peer_cert = Some(cert_der);
            }
        }

        // Return keying material
        if let Some((km_bytes, profile)) = self.pending_keying_material.take() {
            if km_bytes.len() <= buf.len() {
                buf[..km_bytes.len()].copy_from_slice(&km_bytes);
                let km = KeyingMaterial::new(&buf[..km_bytes.len()]);
                return DtlsOutput::KeyingMaterial(km, profile);
            } else {
                self.pending_keying_material = Some((km_bytes, profile));
            }
        }

        // Return application data
        if let Some(data) = self.pending_application_data.pop_front() {
            if data.len() <= buf.len() {
                buf[..data.len()].copy_from_slice(&data);
                return DtlsOutput::ApplicationData(&buf[..data.len()]);
            } else {
                self.pending_application_data.push_front(data);
            }
        }

        // Return close_notify event (after packets so reciprocal alert goes out first,
        // and after application data, all of which was read before the alert)
        if self.close_notify_received && !self.close_notify_emitted {
            self.close_notify_emitted = true;
            return DtlsOutput::CloseNotify;
        }

        // No output - return far future timeout
        DtlsOutput::Timeout(Instant::now() + Duration::from_secs(3600))
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsImplError> {
        // Start the client handshake on the first clock update.
        if self.is_active() && matches!(self.inner.tls.state, State::Init(..)) {
            self.handle_packet(&[])?;
        }
        if let Some(timeout) = self.inner.poll_timeout(now) {
            self.next_timeout = Some(timeout);
        }
        Ok(())
    }

    fn send_application_data(&mut self, data: &[u8]) -> Result<usize, DtlsImplError> {
        // A failed handshake never completes, so queued data could never be sent.
        if self.inner.is_failed() {
            return Err(dtls_crypto_error(DtlsCryptoOperation::Encrypt));
        }

        // If handshake not complete, queue for later
        if !self.inner.is_connected() {
            self.queued_app_data.push_back(data.to_vec());
            return Ok(data.len());
        }

        // Flush any queued data first
        self.flush_queued_app_data()?;

        // Now send current data
        if self.inner.handle_input(data).is_err() {
            return Err(dtls_crypto_error(DtlsCryptoOperation::Encrypt));
        }

        self.collect_output();
        Ok(data.len())
    }

    fn is_active(&self) -> bool {
        self.inner.is_active().unwrap_or(false)
    }

    fn protocol_version(&self) -> Option<ProtocolVersion> {
        Some(ProtocolVersion::DTLS1_2)
    }

    fn is_closing(&self) -> bool {
        self.close_notify_sent || self.close_notify_received
    }

    fn is_closed(&self) -> bool {
        self.close_notify_sent && self.pending_packets.is_empty()
    }

    fn close(&mut self) -> Result<(), DtlsImplError> {
        if let State::Established(ref mut stream) = self.inner.tls.state {
            let _ = stream.shutdown();
            self.collect_output();
        }
        self.close_notify_sent = true;
        Ok(())
    }
}

// ============================================================================
// DTLS Provider Implementation
// ============================================================================

pub(super) struct OsslDtlsProvider;

impl std::fmt::Debug for OsslDtlsProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsslDtlsProvider").finish()
    }
}

impl DtlsProvider for OsslDtlsProvider {
    fn generate_certificate(&self) -> Option<DtlsCert> {
        crate::cert::generate_certificate_impl().ok()
    }

    fn new_dtls(
        &self,
        cert: &DtlsCert,
        _now: Instant,
        dtls_version: DtlsVersion,
        mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        let mtu = mtu.unwrap_or(DATAGRAM_MTU_TARGET);
        match dtls_version {
            DtlsVersion::Dtls12 => Ok(Box::new(OsslDtlsInstance::new(cert, mtu)?)),
            _ => Err(CryptoError::Other(
                "OpenSSL DTLS provider only supports DTLS 1.2 without dimpl. \
                 Enable the openssl-dimpl feature for DTLS 1.3/Auto."
                    .to_string(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivers_data_bundled_before_close_notify() {
        let (mut client, mut server) = connected_pair();

        client.send_application_data(b"first").unwrap();
        client.send_application_data(b"second").unwrap();
        client.close().unwrap();
        let (records, _) = drain_output(&mut client);
        assert_eq!(records.len(), 3);

        server.handle_packet(&records.concat()).unwrap();

        let (reciprocal, events) = drain_output(&mut server);
        let expected = [
            Event::Data(b"first".to_vec()),
            Event::Data(b"second".to_vec()),
            Event::CloseNotify,
        ];
        assert_eq!(events, expected);
        assert_eq!(reciprocal.len(), 1, "close_notify is answered once");
        assert!(server.is_closing());
    }

    fn connected_pair() -> (OsslDtlsInstance, OsslDtlsInstance) {
        let mut client = new_instance(true);
        let mut server = new_instance(false);
        client.handle_timeout(Instant::now()).unwrap();

        for _ in 0..HANDSHAKE_ROUNDS {
            for packet in drain_output(&mut client).0 {
                server.handle_packet(&packet).unwrap();
            }
            for packet in drain_output(&mut server).0 {
                client.handle_packet(&packet).unwrap();
            }
            if client.inner.is_connected() && server.inner.is_connected() {
                // Discard the events of the last handshake step.
                drain_output(&mut client);
                drain_output(&mut server);
                return (client, server);
            }
        }

        panic!("DTLS handshake did not complete");
    }

    fn new_instance(active: bool) -> OsslDtlsInstance {
        let cert = crate::cert::generate_certificate_impl().unwrap();
        let mut instance = OsslDtlsInstance::new(&cert, DATAGRAM_MTU_TARGET).unwrap();
        instance.set_active(active);
        instance
    }

    const HANDSHAKE_ROUNDS: usize = 20;

    /// Poll until idle, returning the packets to send and the events for the application.
    fn drain_output(dtls: &mut OsslDtlsInstance) -> (Vec<Vec<u8>>, Vec<Event>) {
        let mut buf = [0; 2048];
        let mut packets = Vec::new();
        let mut events = Vec::new();

        loop {
            let handshake_timeout_pending = dtls.next_timeout.is_some();
            match dtls.poll_output(&mut buf) {
                DtlsOutput::Packet(packet) => packets.push(packet.to_vec()),
                DtlsOutput::Connected => events.push(Event::Connected),
                DtlsOutput::ApplicationData(data) => events.push(Event::Data(data.to_vec())),
                DtlsOutput::CloseNotify => events.push(Event::CloseNotify),
                DtlsOutput::Timeout(_) if !handshake_timeout_pending => break,
                _ => {}
            }
        }

        (packets, events)
    }

    #[derive(Debug, PartialEq)]
    enum Event {
        Connected,
        Data(Vec<u8>),
        CloseNotify,
    }

    /// Once the peer has closed, OpenSSL answers every read with zero bytes. A
    /// datagram that arrives late must not keep the read loop going.
    #[test]
    fn stops_reading_after_close_notify() {
        let (mut client, mut server) = connected_pair();

        client.send_application_data(b"late").unwrap();
        client.close().unwrap();
        let (records, _) = drain_output(&mut client);
        let [late, close_notify] = &records[..] else {
            panic!("expected two records, got {}", records.len());
        };

        server.handle_packet(close_notify).unwrap();
        assert_eq!(drain_output(&mut server).1, [Event::CloseNotify]);

        // The result is not the point here: the call has to return.
        let _ = server.handle_packet(late);
        assert_eq!(drain_output(&mut server).1, []);
    }

    /// The passive side is connected as soon as it has sent its last flight, so its
    /// first application data can share a datagram with that flight.
    #[test]
    fn delivers_data_bundled_with_final_handshake_flight() {
        check_final_handshake_flight(false);
    }

    fn check_final_handshake_flight(close: bool) {
        let mut client = new_instance(true);
        let mut server = new_instance(false);
        client.handle_packet(&[]).unwrap();

        let mut final_flight = Vec::new();
        for _ in 0..HANDSHAKE_ROUNDS {
            for packet in drain_output(&mut client).0 {
                server.handle_packet(&packet).unwrap();
            }
            let (packets, _) = drain_output(&mut server);
            if server.inner.is_connected() {
                final_flight = packets;
                break;
            }
            for packet in packets {
                client.handle_packet(&packet).unwrap();
            }
        }
        assert!(server.inner.is_connected());
        assert!(!client.inner.is_connected());

        server.send_application_data(b"early").unwrap();
        if close {
            client.send_application_data(b"queued").unwrap();
            server.close().unwrap();
        }
        let (early, _) = drain_output(&mut server);
        let datagram = [final_flight.concat(), early.concat()].concat();

        client.handle_packet(&datagram).unwrap();

        let (_, events) = drain_output(&mut client);
        let mut expected = vec![Event::Connected, Event::Data(b"early".to_vec())];
        if close {
            expected.push(Event::CloseNotify);
        }
        assert_eq!(events, expected);
    }

    #[test]
    fn final_flight_with_close_does_not_flush_queued_writes_after_shutdown() {
        check_final_handshake_flight(true);
    }

    #[test]
    fn oversized_packet_does_not_block_output() {
        let cert = crate::cert::generate_certificate_impl().unwrap();
        let mut dtls = OsslDtlsInstance::new(&cert, DATAGRAM_MTU_TARGET).unwrap();
        dtls.pending_packets.push_back(vec![0; 2001]);
        dtls.pending_packets.push_back(vec![0; 100]);

        let mut buf = [0; 2000];
        let output = dtls.poll_output(&mut buf);

        assert!(matches!(output, DtlsOutput::Packet(p) if p.len() == 100));
    }

    #[test]
    fn refuses_client_that_offers_only_cbc_suites() {
        let mut client = client_offering("ECDHE+AES256:DHE+AES256:!AESGCM:!AESCCM");

        assert!(server_refuses(&mut client));
        assert!(!client.inner.is_connected());
    }

    /// An active instance that offers `ciphers` in place of [`DTLS_CIPHERS`].
    fn client_offering(ciphers: &str) -> OsslDtlsInstance {
        let mut instance = new_instance(true);
        let State::Init(ssl, _) = &mut instance.inner.tls.state else {
            panic!("a new instance has not started its handshake");
        };
        ssl.set_cipher_list(ciphers).unwrap();
        instance
    }

    /// Run the handshake against a passive instance, returning whether it refused.
    fn server_refuses(client: &mut OsslDtlsInstance) -> bool {
        let mut server = new_instance(false);
        let mut refused = false;
        client.handle_packet(&[]).unwrap();

        for _ in 0..HANDSHAKE_ROUNDS {
            for packet in drain_output(client).0 {
                refused |= server.handle_packet(&packet).is_err();
            }
            for packet in drain_output(&mut server).0 {
                // The alert that reports the refusal is an error to the client.
                let _ = client.handle_packet(&packet);
            }
        }

        assert_eq!(refused, !server.inner.is_connected());
        refused
    }

    /// The exclusions that remove the CBC suites leave the AEAD ones in place.
    #[test]
    fn accepts_client_that_offers_only_ccm_suites() {
        let mut client = client_offering("ECDHE+AESCCM");

        assert!(!server_refuses(&mut client));
        assert!(client.inner.is_connected());
    }
}
