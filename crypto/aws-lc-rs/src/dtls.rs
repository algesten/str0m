//! DTLS implementation using dimpl with AWS-LC-RS backend.

use std::sync::Arc;
use std::time::Instant;

use str0m_proto::crypto::CryptoError;
use str0m_proto::crypto::DtlsVersion;
use str0m_proto::crypto::dtls::ProtocolVersion;
use str0m_proto::crypto::dtls::{DtlsCert, DtlsImplError, DtlsInstance, DtlsOutput, DtlsProvider};

// ============================================================================
// DTLS Provider Implementation
// ============================================================================

#[derive(Debug)]
pub(super) struct AwsLcRsDtlsProvider;

impl DtlsProvider for AwsLcRsDtlsProvider {
    fn generate_certificate(&self) -> Option<DtlsCert> {
        // Use dimpl's rcgen-based certificate generation (with aws-lc-rs backend)
        dimpl::certificate::generate_self_signed_certificate()
            .ok()
            .map(|cert| DtlsCert {
                certificate: cert.certificate,
                private_key: cert.private_key,
            })
    }

    fn new_dtls(
        &self,
        cert: &DtlsCert,
        now: Instant,
        dtls_version: DtlsVersion,
        mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        let dimpl_cert = dimpl::DtlsCertificate {
            certificate: cert.certificate.clone(),
            private_key: cert.private_key.clone(),
        };

        // Create a default dimpl Config with AWS-LC-RS crypto provider
        // ICE verifies return routability before DTLS, making server cookies redundant.
        let mut builder = dimpl::Config::builder().use_server_cookie(false);
        if let Some(mtu) = mtu {
            builder = builder.mtu(mtu);
        }
        if self.is_test() {
            // We need the DTLS impl to be deterministic for the BWE tests.
            builder = builder.dangerously_set_rng_seed(42);
        }

        let config = builder
            .build()
            .map_err(|e| CryptoError::Other(format!("dimpl config creation failed: {}", e)))?;

        let config = Arc::new(config);
        let dtls = match dtls_version {
            DtlsVersion::Dtls12 => dimpl::Dtls::new_12(config, dimpl_cert, now),
            DtlsVersion::Dtls13 => dimpl::Dtls::new_13(config, dimpl_cert, now),
            DtlsVersion::Auto => dimpl::Dtls::new_auto(config, dimpl_cert, now),
            _ => {
                return Err(CryptoError::Other(format!(
                    "Unsupported DTLS version: {dtls_version}"
                )));
            }
        };

        Ok(Box::new(AwsLcRsDtlsInstance { dtls }))
    }

    fn new_dtls_psk(
        &self,
        psk: &[u8],
        now: Instant,
        mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        str0m_proto::crypto::dtls::new_dtls13_psk(
            dimpl::crypto::aws_lc_rs::default_provider(),
            psk,
            now,
            mtu,
        )
    }
}

// ============================================================================
// DTLS Instance Wrapper
// ============================================================================

struct AwsLcRsDtlsInstance {
    dtls: dimpl::Dtls,
}

impl std::fmt::Debug for AwsLcRsDtlsInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsLcRsDtlsInstance").finish()
    }
}

impl DtlsInstance for AwsLcRsDtlsInstance {
    fn set_active(&mut self, active: bool) {
        self.dtls.set_active(active);
    }

    fn handle_packet(&mut self, packet: &[u8]) -> Result<(), DtlsImplError> {
        self.dtls.handle_packet(packet)
    }

    fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> DtlsOutput<'a> {
        self.dtls.poll_output(buf)
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsImplError> {
        self.dtls.handle_timeout(now)
    }

    fn send_application_data(&mut self, data: &[u8]) -> Result<usize, DtlsImplError> {
        self.dtls.send_application_data(data)
    }

    fn is_active(&self) -> bool {
        self.dtls.is_active()
    }

    fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.dtls.protocol_version()
    }

    fn is_closing(&self) -> bool {
        self.dtls.is_closing()
    }

    fn is_closed(&self) -> bool {
        self.dtls.is_closed()
    }

    fn close(&mut self) -> Result<(), DtlsImplError> {
        self.dtls.close()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn drain_packets(
        inst: &mut dyn DtlsInstance,
        packets: &mut Vec<Vec<u8>>,
        app_data: &mut Vec<Vec<u8>>,
        connected: &mut bool,
        closed: &mut bool,
    ) {
        let mut buf = [0u8; 2048];
        loop {
            match inst.poll_output(&mut buf) {
                DtlsOutput::Packet(p) => packets.push(p.to_vec()),
                DtlsOutput::ApplicationData(d) => app_data.push(d.to_vec()),
                DtlsOutput::Connected => *connected = true,
                DtlsOutput::CloseNotify => *closed = true,
                DtlsOutput::Timeout(_) => break,
                other => panic!("unexpected DTLS PSK output: {other:?}"),
            }
        }
    }

    #[test]
    fn dtls13_psk_handshake_app_data_and_close() {
        let now = Instant::now();
        let psk = [0x42u8; 32];
        let provider = AwsLcRsDtlsProvider;
        let mut client = provider.new_dtls_psk(&psk, now, Some(1150)).unwrap();
        let mut server = provider.new_dtls_psk(&psk, now, Some(1150)).unwrap();
        client.set_active(true);
        server.set_active(false);

        client.handle_timeout(now).unwrap();
        server.handle_timeout(now).unwrap();

        let (mut c_conn, mut s_conn) = (false, false);
        let (mut c_closed, mut s_closed) = (false, false);
        let (mut c_rx, mut s_rx) = (Vec::new(), Vec::new());
        let mut total_handshake_bytes = 0usize;

        for _ in 0..8 {
            let mut to_server = Vec::new();
            drain_packets(
                &mut *client,
                &mut to_server,
                &mut c_rx,
                &mut c_conn,
                &mut c_closed,
            );
            for pkt in to_server {
                total_handshake_bytes += pkt.len();
                server.handle_packet(&pkt).unwrap();
            }

            let mut to_client = Vec::new();
            drain_packets(
                &mut *server,
                &mut to_client,
                &mut s_rx,
                &mut s_conn,
                &mut s_closed,
            );
            for pkt in to_client {
                total_handshake_bytes += pkt.len();
                client.handle_packet(&pkt).unwrap();
            }

            if c_conn && s_conn {
                break;
            }
        }

        // Drain final server DTLS ACK to client.
        let mut final_ack = Vec::new();
        drain_packets(
            &mut *server,
            &mut final_ack,
            &mut s_rx,
            &mut s_conn,
            &mut s_closed,
        );
        for pkt in final_ack {
            total_handshake_bytes += pkt.len();
            client.handle_packet(&pkt).unwrap();
        }

        assert!(c_conn && s_conn);
        assert_eq!(client.protocol_version(), Some(ProtocolVersion::DTLS1_3));
        assert_eq!(server.protocol_version(), Some(ProtocolVersion::DTLS1_3));
        // Compact PSK-only flights (no certificates): well under 700 bytes total!
        assert!(
            total_handshake_bytes < 700,
            "expected compact PSK handshake (<700B), got {total_handshake_bytes}B"
        );

        // Bidirectional application data.
        assert_eq!(client.send_application_data(b"hello server").unwrap(), 12);
        assert_eq!(server.send_application_data(b"hello client").unwrap(), 12);

        let mut c2s = Vec::new();
        let mut s2c = Vec::new();
        drain_packets(
            &mut *client,
            &mut c2s,
            &mut c_rx,
            &mut c_conn,
            &mut c_closed,
        );
        drain_packets(
            &mut *server,
            &mut s2c,
            &mut s_rx,
            &mut s_conn,
            &mut s_closed,
        );
        for pkt in &c2s {
            server.handle_packet(pkt).unwrap();
        }
        // Duplicate delivery is safely ignored by replay window.
        for pkt in &c2s {
            server.handle_packet(pkt).unwrap();
        }
        for pkt in &s2c {
            client.handle_packet(pkt).unwrap();
        }
        drain_packets(
            &mut *client,
            &mut Vec::new(),
            &mut c_rx,
            &mut c_conn,
            &mut c_closed,
        );
        drain_packets(
            &mut *server,
            &mut Vec::new(),
            &mut s_rx,
            &mut s_conn,
            &mut s_closed,
        );

        assert_eq!(s_rx, vec![b"hello server".to_vec()]);
        assert_eq!(c_rx, vec![b"hello client".to_vec()]);

        // Graceful close_notify.
        client.close().unwrap();
        let mut close_pkts = Vec::new();
        drain_packets(
            &mut *client,
            &mut close_pkts,
            &mut c_rx,
            &mut c_conn,
            &mut c_closed,
        );
        assert!(client.is_closed());
        for pkt in close_pkts {
            server.handle_packet(&pkt).unwrap();
        }
        drain_packets(
            &mut *server,
            &mut Vec::new(),
            &mut s_rx,
            &mut s_conn,
            &mut s_closed,
        );
        assert!(s_closed);
    }

    #[test]
    fn dtls13_psk_rejects_mismatched_psk_and_cert_client() {
        let now = Instant::now();
        let provider = AwsLcRsDtlsProvider;

        // 1. Mismatched PSK must fail binder check on server.
        let mut client = provider.new_dtls_psk(&[0x11u8; 32], now, None).unwrap();
        let mut server = provider.new_dtls_psk(&[0x22u8; 32], now, None).unwrap();
        client.set_active(true);
        server.set_active(false);
        client.handle_timeout(now).unwrap();
        server.handle_timeout(now).unwrap();

        let mut ch_pkts = Vec::new();
        let (mut conn, mut closed) = (false, false);
        drain_packets(
            &mut *client,
            &mut ch_pkts,
            &mut Vec::new(),
            &mut conn,
            &mut closed,
        );
        assert_eq!(ch_pkts.len(), 1);
        assert!(server.handle_packet(&ch_pkts[0]).is_err());

        // 2. Certificate-based DTLS 1.3 ClientHello must fail against PSK-only server.
        let cert = provider.generate_certificate().unwrap();
        let mut cert_client = provider
            .new_dtls(&cert, now, DtlsVersion::Dtls13, None)
            .unwrap();
        let mut psk_server = provider.new_dtls_psk(&[0x33u8; 32], now, None).unwrap();
        cert_client.set_active(true);
        psk_server.set_active(false);
        cert_client.handle_timeout(now).unwrap();
        let _ = cert_client.handle_packet(&[]);
        psk_server.handle_timeout(now).unwrap();

        let mut cert_ch = Vec::new();
        drain_packets(
            &mut *cert_client,
            &mut cert_ch,
            &mut Vec::new(),
            &mut conn,
            &mut closed,
        );
        assert!(!cert_ch.is_empty());
        assert!(psk_server.handle_packet(&cert_ch[0]).is_err());

        // 3. Flight 1 loss recovers via retransmission timeout with fresh record seq,
        //    and exhausting retries before Connected returns a terminal timeout error.
        let mut c2 = provider.new_dtls_psk(&[0x55u8; 32], now, None).unwrap();
        c2.set_active(true);
        c2.handle_timeout(now).unwrap();
        let mut lost = Vec::new();
        drain_packets(&mut *c2, &mut lost, &mut Vec::new(), &mut conn, &mut closed);
        assert_eq!(lost.len(), 1);
        let mut t = now + Duration::from_millis(500);
        c2.handle_timeout(t).unwrap();
        let mut retrans = Vec::new();
        drain_packets(
            &mut *c2,
            &mut retrans,
            &mut Vec::new(),
            &mut conn,
            &mut closed,
        );
        assert_eq!(retrans.len(), 1);
        assert_ne!(&lost[0][5..11], &retrans[0][5..11]);

        let mut timed_out = false;
        for _ in 0..15 {
            t += Duration::from_secs(5);
            if c2.handle_timeout(t).is_err() {
                timed_out = true;
                break;
            }
            drain_packets(
                &mut *c2,
                &mut Vec::new(),
                &mut Vec::new(),
                &mut conn,
                &mut closed,
            );
        }
        assert!(timed_out, "exhausting retries before Connected must fail");
    }

    #[test]
    fn dtls13_psk_hardening_spoofed_records_alerts_early_app_and_fragments() {
        let now = Instant::now();
        let psk = [0x77u8; 32];
        let provider = AwsLcRsDtlsProvider;

        let mut client = provider.new_dtls_psk(&psk, now, Some(1150)).unwrap();
        let mut server = provider.new_dtls_psk(&psk, now, Some(1150)).unwrap();
        client.set_active(true);
        server.set_active(false);
        client.handle_timeout(now).unwrap();
        server.handle_timeout(now).unwrap();

        let (mut c_conn, mut s_conn) = (false, false);
        let (mut c_closed, mut s_closed) = (false, false);
        let (mut c_rx, mut s_rx) = (Vec::new(), Vec::new());

        // Split ClientHello into 2 out-of-order DTLS handshake fragments.
        let mut f1 = Vec::new();
        drain_packets(&mut *client, &mut f1, &mut c_rx, &mut c_conn, &mut c_closed);
        assert_eq!(f1.len(), 1);
        let ch_hs = &f1[0][13..];
        let ch_type = ch_hs[0];
        let ch_body = &ch_hs[12..];
        let mid = ch_body.len() / 2;
        let mk_frag = |off: usize, slice: &[u8], seq: u8| -> Vec<u8> {
            let mut hs = Vec::new();
            hs.push(ch_type);
            let tlen = (ch_body.len() as u32).to_be_bytes();
            hs.extend_from_slice(&tlen[1..4]);
            hs.extend_from_slice(&0u16.to_be_bytes());
            let foff = (off as u32).to_be_bytes();
            hs.extend_from_slice(&foff[1..4]);
            let flen = (slice.len() as u32).to_be_bytes();
            hs.extend_from_slice(&flen[1..4]);
            hs.extend_from_slice(slice);
            let mut rec = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, seq];
            rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
            rec.extend_from_slice(&hs);
            rec
        };
        server
            .handle_packet(&mk_frag(mid, &ch_body[mid..], 1))
            .unwrap();
        server
            .handle_packet(&mk_frag(0, &ch_body[..mid], 0))
            .unwrap();

        // Deliver Flight 2 split into separate datagrams (SH then EE+SF).
        let mut f2 = Vec::new();
        drain_packets(&mut *server, &mut f2, &mut s_rx, &mut s_conn, &mut s_closed);
        assert_eq!(f2.len(), 1);
        let sh_len = 13 + u16::from_be_bytes([f2[0][11], f2[0][12]]) as usize;
        client.handle_packet(&f2[0][..sh_len]).unwrap();
        client.handle_packet(&f2[0][sh_len..]).unwrap();

        let mut f3 = Vec::new();
        drain_packets(&mut *client, &mut f3, &mut c_rx, &mut c_conn, &mut c_closed);
        assert!(c_conn);
        assert_eq!(f3.len(), 1);

        // Client sends epoch-3 app data BEFORE Server receives Client Finished.
        assert_eq!(client.send_application_data(b"early-app").unwrap(), 9);
        let mut early_app = Vec::new();
        drain_packets(
            &mut *client,
            &mut early_app,
            &mut c_rx,
            &mut c_conn,
            &mut c_closed,
        );
        assert_eq!(early_app.len(), 1);

        // Server must NOT deliver epoch-3 app data before Client Finished verifies.
        server.handle_packet(&early_app[0]).unwrap();
        drain_packets(
            &mut *server,
            &mut Vec::new(),
            &mut s_rx,
            &mut s_conn,
            &mut s_closed,
        );
        assert!(!s_conn);
        assert!(s_rx.is_empty());

        // Delivering Client Finished connects server and replays buffered early app data.
        server.handle_packet(&f3[0]).unwrap();
        let mut f4 = Vec::new();
        drain_packets(&mut *server, &mut f4, &mut s_rx, &mut s_conn, &mut s_closed);
        assert!(s_conn);
        assert_eq!(s_rx, vec![b"early-app".to_vec()]);

        // Corrupted/spoofed ciphertext and malformed records must be silently discarded.
        let mut corrupt = early_app[0].clone();
        *corrupt.last_mut().unwrap() ^= 0xFF;
        server.handle_packet(&corrupt).unwrap();
        server.handle_packet(&[0x2f, 0x00, 0x01]).unwrap();
        client.handle_packet(&corrupt).unwrap();

        // Unprotected epoch-0 close_notify alert must be ignored once keys exist.
        let forged_alert = [21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9, 0, 2, 1, 0];
        server.handle_packet(&forged_alert).unwrap();
        client.handle_packet(&forged_alert).unwrap();
        drain_packets(
            &mut *server,
            &mut Vec::new(),
            &mut s_rx,
            &mut s_conn,
            &mut s_closed,
        );
        drain_packets(
            &mut *client,
            &mut Vec::new(),
            &mut c_rx,
            &mut c_conn,
            &mut c_closed,
        );
        assert!(!s_closed && !c_closed);

        // Connection stays healthy after spoofed packets and forged epoch-0 alerts.
        assert_eq!(client.send_application_data(b"still-alive").unwrap(), 11);
        let mut live = Vec::new();
        drain_packets(
            &mut *client,
            &mut live,
            &mut c_rx,
            &mut c_conn,
            &mut c_closed,
        );
        for pkt in live {
            server.handle_packet(&pkt).unwrap();
        }
        drain_packets(
            &mut *server,
            &mut Vec::new(),
            &mut s_rx,
            &mut s_conn,
            &mut s_closed,
        );
        assert_eq!(s_rx, vec![b"early-app".to_vec(), b"still-alive".to_vec()]);

        // Retransmitted Client Finished uses fresh sequence number / ciphertext.
        let mut f3_retrans = Vec::new();
        client
            .handle_timeout(now + Duration::from_millis(500))
            .unwrap();
        drain_packets(
            &mut *client,
            &mut f3_retrans,
            &mut c_rx,
            &mut c_conn,
            &mut c_closed,
        );
        assert_eq!(f3_retrans.len(), 1);
        assert_ne!(f3[0], f3_retrans[0]);

        // Server ACK clears client's Finished retransmission timer.
        for pkt in f4 {
            client.handle_packet(&pkt).unwrap();
        }
        client.handle_timeout(now + Duration::from_secs(2)).unwrap();
        let mut after_ack = Vec::new();
        drain_packets(
            &mut *client,
            &mut after_ack,
            &mut c_rx,
            &mut c_conn,
            &mut c_closed,
        );
        assert!(after_ack.is_empty());
    }
}
