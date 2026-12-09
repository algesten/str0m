//! Integration tests for WARP + HPKE (SDP API and Direct API).
#![cfg(feature = "aws-lc-rs")]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use netem::NetemConfig;
use str0m::change::{HpkeAnswer, HpkeOffer, SdpAnswer, SdpOffer};
use str0m::channel::{ChannelConfig, SctpInitData};
use str0m::config::{CryptoProvider, DtlsCert, DtlsVersion, EarlyClientHelloHold, SrtpProfile};
use str0m::crypto::CryptoError;
use str0m::crypto::dtls::{DtlsInstance, DtlsProvider, ProtocolVersion};
use str0m::ice::{IceCreds, StunMessage, TransId};
use str0m::media::{Direction, Frequency, MediaKind, MediaTime};
use str0m::net::{Protocol, Receive, Transmit};
use str0m::{Candidate, Event, Input, Output, Rtc, RtcConfig, RtcError};

mod common;
use common::{Peer, TestRtc, init_crypto_default, init_log, progress};

const L_ADDR: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 1000);
const R_ADDR: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)), 2000);

fn drain_to_timeout(
    rtc: &mut Rtc,
    tx_out: &mut Vec<Transmit>,
    events_out: &mut Vec<Event>,
) -> Result<Instant, RtcError> {
    loop {
        match rtc.poll_output()? {
            Output::Timeout(t) => return Ok(t),
            Output::Transmit(t) => tx_out.push(t),
            Output::Event(e) => events_out.push(e),
        }
    }
}

fn deliver_packet(dst: &mut Rtc, now: Instant, pkt: &Transmit) -> Result<(), RtcError> {
    let input = Input::Receive(
        now,
        Receive {
            proto: pkt.proto,
            source: pkt.source,
            destination: pkt.destination,
            contents: pkt.contents.as_ref().try_into()?,
        },
    );
    dst.handle_input(input)
}

fn is_stun(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes[0] < 4
}

fn is_dtls(bytes: &[u8]) -> bool {
    !bytes.is_empty() && (20..=63).contains(&bytes[0])
}

fn try_send_dc(rtc: &mut TestRtc, cid: str0m::channel::ChannelId, sent: &mut bool, payload: &[u8]) {
    if *sent {
        return;
    }
    if let Some(mut ch) = rtc.channel(cid)
        && ch.write(false, payload).unwrap_or(false)
    {
        *sent = true;
    }
}

fn aws_lc_provider() -> Arc<CryptoProvider> {
    Arc::new(str0m_aws_lc_rs::default_provider())
}

fn hpke_builder() -> RtcConfig {
    Rtc::builder().set_crypto_provider(aws_lc_provider())
}

fn new_hpke_test_rtc(peer: Peer, f: impl FnOnce(RtcConfig) -> RtcConfig) -> TestRtc {
    let now = Instant::now();
    let rtc = f(hpke_builder()).build(now);
    TestRtc::new_with_rtc(peer.span(), rtc)
}

/// Custom DtlsProvider that refuses certificate generation (certless server, Slide 7).
#[derive(Debug)]
struct CertlessDtlsProvider;

impl DtlsProvider for CertlessDtlsProvider {
    fn generate_certificate(&self) -> Option<DtlsCert> {
        None
    }

    fn new_dtls(
        &self,
        _cert: &DtlsCert,
        _now: Instant,
        _dtls_version: DtlsVersion,
        _mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        Err(CryptoError::Other(
            "certless provider does not support cert DTLS".into(),
        ))
    }

    fn new_dtls_psk(
        &self,
        psk: &[u8],
        now: Instant,
        mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        str0m_aws_lc_rs::default_provider()
            .dtls_provider
            .new_dtls_psk(psk, now, mtu)
    }
}

fn certless_crypto_provider() -> Arc<CryptoProvider> {
    static DTLS: CertlessDtlsProvider = CertlessDtlsProvider;
    Arc::new(CryptoProvider {
        dtls_provider: &DTLS,
        ..str0m_aws_lc_rs::default_provider()
    })
}

/// Custom DtlsProvider whose `new_dtls_psk` always fails (for testing fail-closed upgrade).
#[derive(Debug)]
struct FailingPskDtlsProvider;

impl DtlsProvider for FailingPskDtlsProvider {
    fn generate_certificate(&self) -> Option<DtlsCert> {
        str0m_aws_lc_rs::default_provider()
            .dtls_provider
            .generate_certificate()
    }

    fn new_dtls(
        &self,
        cert: &DtlsCert,
        now: Instant,
        dtls_version: DtlsVersion,
        mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        str0m_aws_lc_rs::default_provider()
            .dtls_provider
            .new_dtls(cert, now, dtls_version, mtu)
    }
}

fn failing_psk_crypto_provider() -> Arc<CryptoProvider> {
    static DTLS: FailingPskDtlsProvider = FailingPskDtlsProvider;
    Arc::new(CryptoProvider {
        dtls_provider: &DTLS,
        ..str0m_aws_lc_rs::default_provider()
    })
}

/// Full WARP + HPKE over SDP API across all 4 topologies from Slides 5 & 6:
/// - peer (full ICE) + answerer passive (offerer client)
/// - peer (full ICE) + answerer active (answerer client)
/// - server (ICE-lite) + answerer passive
/// - server (ICE-lite) + answerer active
#[test]
fn sdp_warp_hpke_media_and_datachannel_all_topologies() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    for (ice_lite_answerer, answerer_active) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        let mut l = new_hpke_test_rtc(Peer::Left, |cfg| {
            cfg.set_hpke_enabled(true).set_snap_enabled(true)
        });
        let mut r = new_hpke_test_rtc(Peer::Right, |cfg| {
            cfg.set_hpke_enabled(true)
                .set_snap_enabled(true)
                .set_ice_lite(ice_lite_answerer)
        });

        // 50ms one-way delay (100ms RTT), matching Slides 5 & 6.
        let netem_cfg = NetemConfig::new().latency(Duration::from_millis(50));
        l.set_netem(netem_cfg);
        r.set_netem(netem_cfg);

        l.add_host_candidate(L_ADDR);
        r.add_host_candidate(R_ADDR);

        let mut change = l.sdp_api();
        let mid_audio = change.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None);
        let cid_l = change.add_channel("warp-hpke".into());
        let (mut offer, pending) = change.apply().unwrap();

        let offer_str = offer.to_sdp_string();
        assert!(
            offer_str.contains("a=hpke:pk X-Wing "),
            "offer must contain a=hpke:pk"
        );
        assert!(
            offer_str.contains("a=fingerprint:"),
            "initial offer must keep a=fingerprint for fallback"
        );

        if answerer_active {
            // Make offer passive so answerer takes active role (DTLS client).
            let passive_offer = offer_str.replace("a=setup:actpass", "a=setup:passive");
            offer = SdpOffer::from_sdp_string(&passive_offer).unwrap();
        }

        let answer = r.rtc.sdp_api().accept_offer(offer)?;
        let answer_str = answer.to_sdp_string();
        assert!(
            answer_str.contains("a=hpke:enc X-Wing "),
            "answer must contain a=hpke:enc"
        );
        assert!(
            !answer_str.contains("a=fingerprint:"),
            "answer with a=hpke:enc must omit a=fingerprint"
        );
        assert!(
            !answer_str.contains("ice-options:sped"),
            "HPKE answer must not need a=ice-options:sped"
        );
        if answerer_active {
            assert!(answer_str.contains("a=setup:active"));
        } else {
            assert!(answer_str.contains("a=setup:passive"));
        }

        l.rtc.sdp_api().accept_answer(pending, answer)?;

        assert!(l.rtc.direct_api().is_hpke_established());
        assert!(r.rtc.direct_api().is_hpke_established());
        assert_eq!(
            l.rtc.direct_api().hpke_srtp_profile(),
            Some(SrtpProfile::AEAD_AES_256_GCM)
        );
        assert_eq!(
            r.rtc.direct_api().hpke_srtp_profile(),
            Some(SrtpProfile::AEAD_AES_256_GCM)
        );

        let pt_l = l.params_opus().pt();
        let pt_r = r.params_opus().pt();

        let mut audio_ts = 0u64;
        let mut first_media_l = None;
        let mut first_media_r = None;
        let mut first_dc_open_r = None;
        let mut l_sent_dc = false;
        let mut r_got_dc = false;
        let mut r_sent_dc = false;
        let mut l_got_dc = false;
        let mut r_cid = None;

        for _ in 0..400 {
            // Write audio frames continuously from both sides right from t=0.
            let now_l = l.last;
            if let Some(writer) = l.writer(mid_audio) {
                let _ = writer.write(
                    pt_l,
                    now_l,
                    MediaTime::new(audio_ts, Frequency::FORTY_EIGHT_KHZ),
                    vec![0xAA; 20],
                );
            }
            let now_r = r.last;
            if let Some(writer) = r.writer(mid_audio) {
                let _ = writer.write(
                    pt_r,
                    now_r,
                    MediaTime::new(audio_ts, Frequency::FORTY_EIGHT_KHZ),
                    vec![0xBB; 20],
                );
            }
            audio_ts += 960;

            try_send_dc(&mut l, cid_l, &mut l_sent_dc, b"ping-hpke");
            if let Some(cid) = r_cid {
                try_send_dc(&mut r, cid, &mut r_sent_dc, b"pong-hpke");
            }

            progress(&mut l, &mut r)?;

            for (t, ev) in &l.events {
                match ev {
                    Event::MediaData(d) if *d.data == [0xBB; 20] => {
                        first_media_l.get_or_insert(t.saturating_duration_since(l.start));
                    }
                    Event::ChannelData(d) if d.data == b"pong-hpke" => l_got_dc = true,
                    _ => {}
                }
            }
            for (t, ev) in &r.events {
                match ev {
                    Event::MediaData(d) if *d.data == [0xAA; 20] => {
                        first_media_r.get_or_insert(t.saturating_duration_since(r.start));
                    }
                    Event::ChannelOpen(id, label) if label == "warp-hpke" => {
                        r_cid = Some(*id);
                        first_dc_open_r.get_or_insert(t.saturating_duration_since(r.start));
                    }
                    Event::ChannelData(d) if d.data == b"ping-hpke" => r_got_dc = true,
                    _ => {}
                }
            }

            if first_media_l.is_some()
                && first_media_r.is_some()
                && l_got_dc
                && r_got_dc
                && l.is_connected()
                && r.is_connected()
            {
                break;
            }
        }

        let first_media_l = first_media_l.unwrap_or_else(|| {
            panic!(
                "offerer media failed for ice_lite={ice_lite_answerer}, active={answerer_active}"
            )
        });
        let first_media_r = first_media_r.unwrap_or_else(|| {
            panic!(
                "answerer media failed for ice_lite={ice_lite_answerer}, active={answerer_active}"
            )
        });
        let first_dc_open_r = first_dc_open_r.unwrap_or_else(|| {
            panic!(
                "answerer dc open failed for ice_lite={ice_lite_answerer}, active={answerer_active}"
            )
        });
        // Under 50ms one-way delay (100ms RTT), WARP + HPKE achieves abridged setup latency
        // (well below standard DTLS 1.2's ~400ms).
        assert!(
            first_media_l <= Duration::from_millis(300)
                && first_media_r <= Duration::from_millis(300),
            "expected first-media <=300ms (ice_lite={ice_lite_answerer}, \
             active={answerer_active}): l={first_media_l:?}, r={first_media_r:?}"
        );
        assert!(
            first_dc_open_r <= Duration::from_millis(300),
            "expected dc-open <=300ms (ice_lite={ice_lite_answerer}, \
             active={answerer_active}): {first_dc_open_r:?}"
        );
        assert!(
            l_got_dc && r_got_dc,
            "datachannel failed for ice_lite={ice_lite_answerer}, active={answerer_active}"
        );
        assert_eq!(
            l.rtc.direct_api().dtls_protocol_version(),
            Some(ProtocolVersion::DTLS1_3)
        );
        assert_eq!(
            r.rtc.direct_api().dtls_protocol_version(),
            Some(ProtocolVersion::DTLS1_3)
        );
    }

    Ok(())
}

/// Verify SPED wire behavior: DTLS flights ride inside STUN Binding Request/Response
/// (`DTLS-IN-STUN-DATA` 0xC060) and finish with the empty closing handshake.
#[test]
fn sdp_warp_hpke_sped_wire_embedding_and_closing_handshake() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    let start = Instant::now();
    let mut l = hpke_builder()
        .set_hpke_enabled(true)
        .set_snap_enabled(true)
        .build(start);
    let mut r = hpke_builder()
        .set_hpke_enabled(true)
        .set_snap_enabled(true)
        .build(start);

    l.add_local_candidate(Candidate::host(L_ADDR, "udp").unwrap());
    r.add_local_candidate(Candidate::host(R_ADDR, "udp").unwrap());

    let mut change = l.sdp_api();
    let _cid = change.add_channel("sped-check".into());
    let (offer, pending) = change.apply().unwrap();
    let answer = r.sdp_api().accept_offer(offer)?;
    l.sdp_api().accept_answer(pending, answer)?;

    let mut saw_sped_in_req = false;
    let mut saw_sped_in_resp = false;
    let mut saw_empty_closing = false;

    for step in 0..40 {
        let now = start + Duration::from_millis(step * 60);
        l.handle_input(Input::Timeout(now))?;
        r.handle_input(Input::Timeout(now))?;

        let (mut l_tx, mut r_tx) = (Vec::new(), Vec::new());
        let (mut l_ev, mut r_ev) = (Vec::new(), Vec::new());
        drain_to_timeout(&mut l, &mut l_tx, &mut l_ev)?;
        drain_to_timeout(&mut r, &mut r_tx, &mut r_ev)?;

        for pkt in &l_tx {
            if is_stun(&pkt.contents)
                && let Ok(msg) = StunMessage::parse(&pkt.contents)
                && let Some(d) = msg.dtls_in_stun_data()
            {
                if d.is_empty() {
                    saw_empty_closing = true;
                } else if msg.is_binding_request() {
                    saw_sped_in_req = true;
                }
            }
            deliver_packet(&mut r, now, pkt)?;
        }
        for pkt in &r_tx {
            if is_stun(&pkt.contents)
                && let Ok(msg) = StunMessage::parse(&pkt.contents)
                && let Some(d) = msg.dtls_in_stun_data()
            {
                if d.is_empty() {
                    saw_empty_closing = true;
                } else if msg.is_successful_binding_response() {
                    saw_sped_in_resp = true;
                }
            }
            deliver_packet(&mut l, now, pkt)?;
        }

        if l.is_connected() && r.is_connected() && saw_empty_closing {
            break;
        }
    }

    assert!(l.is_connected() && r.is_connected());
    assert!(
        saw_sped_in_req,
        "expected ClientHello embedded in STUN Binding Request"
    );
    assert!(
        saw_sped_in_resp,
        "expected ServerHello flight embedded in STUN Binding Response"
    );
    assert!(
        saw_empty_closing,
        "expected empty DTLS-IN-STUN-DATA closing handshake"
    );
    Ok(())
}

/// Slide 3 & 6: SRTP is keyed from HPKE so media flows bidirectionally WITHOUT any DTLS handshake.
#[test]
fn sdp_hpke_media_flows_without_dtls_handshake() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    let start = Instant::now();
    let mut l = hpke_builder().set_hpke_enabled(true).build(start);
    let mut r = hpke_builder().set_hpke_enabled(true).build(start);

    l.add_local_candidate(Candidate::host(L_ADDR, "udp").unwrap());
    r.add_local_candidate(Candidate::host(R_ADDR, "udp").unwrap());

    let mut change = l.sdp_api();
    let mid = change.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None);
    let (offer, pending) = change.apply().unwrap();
    let answer = r.sdp_api().accept_offer(offer)?;
    l.sdp_api().accept_answer(pending, answer)?;

    // Disable SPED and drop all direct DTLS packets so DTLS NEVER completes!
    l.direct_api().set_sped_enabled(false);
    r.direct_api().set_sped_enabled(false);

    let pt_l = l
        .codec_config()
        .find(|p| p.spec().codec == str0m::format::Codec::Opus)
        .unwrap()
        .pt();
    let pt_r = r
        .codec_config()
        .find(|p| p.spec().codec == str0m::format::Codec::Opus)
        .unwrap()
        .pt();

    let mut l_got_media = false;
    let mut r_got_media = false;

    for step in 0..30 {
        let now = start + Duration::from_millis(step * 50);
        l.handle_input(Input::Timeout(now))?;
        r.handle_input(Input::Timeout(now))?;

        if let Some(writer) = l.writer(mid) {
            let _ = writer.write(
                pt_l,
                now,
                MediaTime::new(step * 960, Frequency::FORTY_EIGHT_KHZ),
                vec![0x12; 16],
            );
        }
        if let Some(writer) = r.writer(mid) {
            let _ = writer.write(
                pt_r,
                now,
                MediaTime::new(step * 960, Frequency::FORTY_EIGHT_KHZ),
                vec![0x34; 16],
            );
        }

        let (mut l_tx, mut r_tx) = (Vec::new(), Vec::new());
        let (mut l_ev, mut r_ev) = (Vec::new(), Vec::new());
        drain_to_timeout(&mut l, &mut l_tx, &mut l_ev)?;
        drain_to_timeout(&mut r, &mut r_tx, &mut r_ev)?;

        for ev in &l_ev {
            if let Event::MediaData(d) = ev
                && *d.data == [0x34; 16]
            {
                l_got_media = true;
            }
        }
        for ev in &r_ev {
            if let Event::MediaData(d) = ev
                && *d.data == [0x12; 16]
            {
                r_got_media = true;
            }
        }

        // Deliver ONLY non-DTLS packets (STUN + SRTP/SRTCP); drop every DTLS packet!
        for pkt in &l_tx {
            if !is_dtls(&pkt.contents) {
                deliver_packet(&mut r, now, pkt)?;
            }
        }
        for pkt in &r_tx {
            if !is_dtls(&pkt.contents) {
                deliver_packet(&mut l, now, pkt)?;
            }
        }

        if l_got_media && r_got_media {
            break;
        }
    }

    assert!(
        l_got_media && r_got_media,
        "SRTP must flow bidirectionally without DTLS"
    );
    assert!(
        !l.is_connected() && !r.is_connected(),
        "DTLS was blocked so DTLS must not be connected"
    );
    Ok(())
}

/// Slide 7: An answer without `a=hpke:enc` falls back cleanly to plain DTLS-SRTP.
#[test]
fn sdp_hpke_fallback_to_plain_dtls_srtp() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    for (l_hpke, r_hpke) in [(true, false), (false, true)] {
        let mut l = new_hpke_test_rtc(Peer::Left, |cfg| cfg.set_hpke_enabled(l_hpke));
        let mut r = new_hpke_test_rtc(Peer::Right, |cfg| cfg.set_hpke_enabled(r_hpke));
        l.add_host_candidate(L_ADDR);
        r.add_host_candidate(R_ADDR);

        let mut change = l.sdp_api();
        let mid = change.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None);
        let cid = change.add_channel("fallback".into());
        let (offer, pending) = change.apply().unwrap();

        let answer = r.rtc.sdp_api().accept_offer(offer)?;
        let answer_str = answer.to_sdp_string();
        assert!(!answer_str.contains("a=hpke:"));
        assert!(answer_str.contains("a=fingerprint:"));
        l.rtc.sdp_api().accept_answer(pending, answer)?;

        assert!(!l.rtc.direct_api().is_hpke_established());
        assert!(!r.rtc.direct_api().is_hpke_established());

        let pt_l = l.params_opus().pt();
        let mut got_media = false;
        let mut got_dc = false;
        let mut sent_dc = false;
        for step in 0..300u64 {
            let now_l = l.last;
            if let Some(writer) = l.writer(mid) {
                let _ = writer.write(
                    pt_l,
                    now_l,
                    MediaTime::new(step * 960, Frequency::FORTY_EIGHT_KHZ),
                    vec![0x55; 16],
                );
            }
            try_send_dc(&mut l, cid, &mut sent_dc, b"fallback-ok");
            progress(&mut l, &mut r)?;
            for (_, ev) in &r.events {
                match ev {
                    Event::MediaData(d) if *d.data == [0x55; 16] => got_media = true,
                    Event::ChannelData(d) if d.data == b"fallback-ok" => got_dc = true,
                    _ => {}
                }
            }
            if got_media && got_dc {
                break;
            }
        }
        assert!(
            got_media && got_dc,
            "fallback failed for l={l_hpke}, r={r_hpke}"
        );
    }
    Ok(())
}

/// Slide 3 & 7: Sticky roles across re-offers; omit fingerprint on later offers; reject rekey/suite change.
#[test]
fn sdp_hpke_sticky_roles_and_reject_rekey_or_suite_change() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    let now = Instant::now();
    let mut offerer = hpke_builder().set_hpke_enabled(true).build(now);
    let mut answerer = hpke_builder().set_hpke_enabled(true).build(now);
    offerer.add_local_candidate(Candidate::host(L_ADDR, "udp").unwrap());
    answerer.add_local_candidate(Candidate::host(R_ADDR, "udp").unwrap());

    // Initial offer/answer establishes HPKE.
    let mut c = offerer.sdp_api();
    c.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None);
    let (offer, pending) = c.apply().unwrap();
    let answer = answerer.sdp_api().accept_offer(offer)?;
    offerer.sdp_api().accept_answer(pending, answer)?;

    // Later offer from original answerer omits a=fingerprint and repeats a=hpke:enc.
    let mut c2 = answerer.sdp_api();
    c2.add_media(MediaKind::Video, Direction::SendRecv, None, None, None);
    let (reoffer_from_ans, pending_ans) = c2.apply().unwrap();
    let reoffer_ans_str = reoffer_from_ans.to_sdp_string();
    assert!(reoffer_ans_str.contains("a=hpke:enc X-Wing "));
    assert!(
        !reoffer_ans_str.contains("a=fingerprint:"),
        "later offer from answerer must omit a=fingerprint"
    );

    // Tampering with suite on established session must fail.
    let bad_suite = reoffer_ans_str.replace("AEAD_AES_256_GCM", "AEAD_AES_128_GCM");
    let bad_reoffer = SdpOffer::from_sdp_string(&bad_suite).unwrap();
    assert!(offerer.sdp_api().accept_offer(bad_reoffer).is_err());

    // Valid re-offer from answerer succeeds; answer from offerer also omits a=fingerprint.
    let reanswer = offerer.sdp_api().accept_offer(reoffer_from_ans)?;
    let reanswer_str = reanswer.to_sdp_string();
    assert!(!reanswer_str.contains("a=fingerprint:"));
    answerer.sdp_api().accept_answer(pending_ans, reanswer)?;

    // Later offer from original offerer omits a=fingerprint and repeats a=hpke:pk.
    let mut c3 = offerer.sdp_api();
    c3.add_channel("renegotiated".into());
    let (reoffer_from_off, pending_off) = c3.apply().unwrap();
    let reoffer_off_str = reoffer_from_off.to_sdp_string();
    assert!(reoffer_off_str.contains("a=hpke:pk X-Wing "));
    assert!(!reoffer_off_str.contains("a=fingerprint:"));

    // Tampering with pk (rekeying attempt) must fail.
    let mut lines: Vec<String> = reoffer_off_str.lines().map(str::to_string).collect();
    for line in &mut lines {
        if line.starts_with("a=hpke:pk ") {
            let parts: Vec<&str> = line.split(' ').collect();
            let mut pk_mut = parts[2].to_string();
            let repl = if pk_mut.starts_with('A') { 'B' } else { 'A' };
            pk_mut.replace_range(0..1, &repl.to_string());
            *line = format!("a=hpke:pk {} {} {}", parts[1], pk_mut, parts[3..].join(" "));
        }
    }
    let bad_pk_reoffer = SdpOffer::from_sdp_string(&(lines.join("\r\n") + "\r\n")).unwrap();
    assert!(answerer.sdp_api().accept_offer(bad_pk_reoffer).is_err());

    // Valid re-offer succeeds.
    let reanswer2 = answerer.sdp_api().accept_offer(reoffer_from_off)?;
    assert!(!reanswer2.to_sdp_string().contains("a=fingerprint:"));
    offerer.sdp_api().accept_answer(pending_off, reanswer2)?;
    Ok(())
}

/// Slide 3 & 7: Strict PSK-only enforcement — modified `enc`, suite downgrade, and cert handshake all fail.
#[test]
fn sdp_hpke_strict_tampered_enc_downgrade_and_cert_rejection() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    // 1. Modified `enc` in answer -> different shared secret -> PSK binder fails connection.
    {
        let mut l = new_hpke_test_rtc(Peer::Left, |cfg| cfg.set_hpke_enabled(true));
        let mut r = new_hpke_test_rtc(Peer::Right, |cfg| cfg.set_hpke_enabled(true));
        l.add_host_candidate(L_ADDR);
        r.add_host_candidate(R_ADDR);

        let mut c = l.sdp_api();
        c.add_channel("ch".into());
        let (offer, pending) = c.apply().unwrap();
        let answer = r.rtc.sdp_api().accept_offer(offer)?;

        // Flip a bit in base64-encoded `enc` (keeping valid base64 and 1120-byte length).
        let ans_str = answer.to_sdp_string();
        let tampered_str = ans_str
            .lines()
            .map(|line| {
                if let Some(rest) = line.strip_prefix("a=hpke:enc ") {
                    let mut parsed =
                        HpkeAnswer::from_attribute_value(&format!("enc {rest}")).unwrap();
                    parsed.enc[0] ^= 0xFF;
                    format!("a=hpke:{}", parsed.to_attribute_value())
                } else {
                    line.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\r\n")
            + "\r\n";
        let tampered_answer = SdpAnswer::from_sdp_string(&tampered_str).unwrap();
        l.rtc.sdp_api().accept_answer(pending, tampered_answer)?;

        let mut failed = false;
        for _ in 0..80 {
            if progress(&mut l, &mut r).is_err() || !l.is_alive() || !r.is_alive() {
                failed = true;
                break;
            }
        }
        assert!(failed, "tampered enc must fail DTLS PSK handshake");
        assert!(!l.is_connected() && !r.is_connected());
    }

    // 2. Downgrade attack: strip AEAD_AES_256_GCM from offer in transit -> HPKE `info` mismatch -> fails!
    {
        let mut l = new_hpke_test_rtc(Peer::Left, |cfg| cfg.set_hpke_enabled(true));
        let mut r = new_hpke_test_rtc(Peer::Right, |cfg| cfg.set_hpke_enabled(true));
        l.add_host_candidate(L_ADDR);
        r.add_host_candidate(R_ADDR);

        let mut c = l.sdp_api();
        c.add_channel("ch".into());
        let (offer, pending) = c.apply().unwrap();
        let downgraded_offer_str = offer
            .to_sdp_string()
            .replace(" AEAD_AES_256_GCM AEAD_AES_128_GCM", " AEAD_AES_128_GCM");
        let downgraded_offer = SdpOffer::from_sdp_string(&downgraded_offer_str).unwrap();

        let answer = r.rtc.sdp_api().accept_offer(downgraded_offer)?;
        assert!(answer.to_sdp_string().contains("AEAD_AES_128_GCM"));
        l.rtc.sdp_api().accept_answer(pending, answer)?;

        let mut failed = false;
        for _ in 0..80 {
            if progress(&mut l, &mut r).is_err() || !l.is_alive() || !r.is_alive() {
                failed = true;
                break;
            }
        }
        assert!(
            failed,
            "downgrading offered SRTP suites in transit must fail handshake"
        );
    }

    // 3. Certificate DTLS 1.3 peer attempting handshake against HPKE PSK-only peer fails.
    {
        let start = Instant::now();
        let mut offerer = hpke_builder().set_hpke_enabled(true).build(start);
        let mut answerer = hpke_builder().set_hpke_enabled(true).build(start);
        offerer.add_local_candidate(Candidate::host(L_ADDR, "udp").unwrap());
        answerer.add_local_candidate(Candidate::host(R_ADDR, "udp").unwrap());
        let mut c = offerer.sdp_api();
        c.add_channel("ch".into());
        let (offer, _pending) = c.apply().unwrap();
        let _answer = answerer.sdp_api().accept_offer(offer)?; // answerer is passive PSK-only server

        // Create an unrelated cert-based DTLS 1.3 client and send its ClientHello to answerer.
        let mut rogue = hpke_builder()
            .set_dtls_version(DtlsVersion::Dtls13)
            .build(start);
        rogue.add_local_candidate(Candidate::host(L_ADDR, "udp").unwrap());
        rogue.add_remote_candidate(Candidate::host(R_ADDR, "udp").unwrap());
        rogue.direct_api().start_dtls(true)?;
        // Drive rogue to get its ClientHello packet.
        let (mut rogue_tx, mut rogue_ev) = (Vec::new(), Vec::new());
        // Establish ICE isn't needed if we inject ClientHello directly from DTLS provider:
        let provider = str0m_aws_lc_rs::default_provider();
        let cert = provider.dtls_provider.generate_certificate().unwrap();
        let mut cert_client = provider
            .dtls_provider
            .new_dtls(&cert, start, DtlsVersion::Dtls13, Some(1150))
            .unwrap();
        cert_client.set_active(true);
        cert_client.handle_timeout(start).unwrap();
        let _ = cert_client.handle_packet(&[]);
        let mut buf = [0u8; 2048];
        let cert_ch = match cert_client.poll_output(&mut buf) {
            str0m::crypto::dtls::DtlsOutput::Packet(p) => p.to_vec(),
            other => panic!("expected cert ClientHello, got {other:?}"),
        };
        let _ = drain_to_timeout(&mut rogue, &mut rogue_tx, &mut rogue_ev);

        let err = answerer
            .handle_input(Input::Receive(
                start,
                Receive {
                    proto: Protocol::Udp,
                    source: L_ADDR,
                    destination: R_ADDR,
                    contents: cert_ch.as_slice().try_into()?,
                },
            ))
            .unwrap_err();
        assert!(matches!(err, RtcError::Dtls(_)));
        assert!(
            !answerer.is_alive(),
            "cert handshake against PSK-only server must disconnect"
        );
    }

    Ok(())
}

/// Slide 7: A server using HPKE needs NO certificate at all.
#[test]
fn sdp_hpke_certless_server_works_without_certificate() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    let mut client = new_hpke_test_rtc(Peer::Left, |cfg| {
        cfg.set_hpke_enabled(true).set_snap_enabled(true)
    });
    let mut server = new_hpke_test_rtc(Peer::Right, |cfg| {
        cfg.set_crypto_provider(certless_crypto_provider())
            .set_hpke_enabled(true)
            .set_snap_enabled(true)
            .set_ice_lite(true)
    });

    client.add_host_candidate(L_ADDR);
    server.add_host_candidate(R_ADDR);

    let mut c = client.sdp_api();
    let mid = c.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None);
    let cid = c.add_channel("certless".into());
    let (offer, pending) = c.apply().unwrap();

    let answer = server.rtc.sdp_api().accept_offer(offer)?;
    assert!(!answer.to_sdp_string().contains("a=fingerprint:"));
    assert!(answer.to_sdp_string().contains("a=hpke:enc X-Wing "));
    client.rtc.sdp_api().accept_answer(pending, answer)?;

    let pt = client.params_opus().pt();
    let mut got_media = false;
    let mut got_dc = false;
    let mut sent_dc = false;
    for step in 0..300u64 {
        let now_c = client.last;
        if let Some(writer) = client.writer(mid) {
            let _ = writer.write(
                pt,
                now_c,
                MediaTime::new(step * 960, Frequency::FORTY_EIGHT_KHZ),
                vec![0x77; 16],
            );
        }
        try_send_dc(&mut client, cid, &mut sent_dc, b"no-cert-needed");
        progress(&mut client, &mut server)?;
        for (_, ev) in &server.events {
            match ev {
                Event::MediaData(d) if *d.data == [0x77; 16] => got_media = true,
                Event::ChannelData(d) if d.data == b"no-cert-needed" => got_dc = true,
                _ => {}
            }
        }
        if got_media && got_dc {
            break;
        }
    }
    assert!(
        got_media && got_dc,
        "certless HPKE server must pass media and data channel"
    );

    // Non-HPKE offer to a certless server must return an error cleanly (never panic).
    let now = Instant::now();
    let mut plain_client = hpke_builder().build(now);
    plain_client.add_local_candidate(Candidate::host(L_ADDR, "udp").unwrap());
    let mut pc = plain_client.sdp_api();
    pc.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None);
    let (plain_offer, _) = pc.apply().unwrap();

    let mut certless_only = Rtc::builder()
        .set_crypto_provider(certless_crypto_provider())
        .set_hpke_enabled(true)
        .build(now);
    assert!(
        certless_only
            .direct_api()
            .try_local_dtls_fingerprint()
            .is_none()
    );
    assert!(
        plain_client
            .direct_api()
            .try_local_dtls_fingerprint()
            .is_some()
    );
    assert!(certless_only.sdp_api().accept_offer(plain_offer).is_err());
    Ok(())
}

/// Slide 8: Early ClientHello (both SPED and plain UDP) arriving before SDP answer is held and replayed.
#[test]
fn sdp_hpke_early_client_hello_race_sped_and_plain() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    // 1. SPED early ClientHello race (embedded in STUN Binding Request).
    {
        let start = Instant::now();
        let mut offerer = hpke_builder()
            .set_hpke_enabled(true)
            .set_snap_enabled(true)
            .build(start);
        let mut answerer = hpke_builder()
            .set_hpke_enabled(true)
            .set_snap_enabled(true)
            .build(start);

        offerer.add_local_candidate(Candidate::host(L_ADDR, "udp").unwrap());
        answerer.add_local_candidate(Candidate::host(R_ADDR, "udp").unwrap());

        let mut c = offerer.sdp_api();
        let cid = c.add_channel("early-race".into());
        let (offer, pending) = c.apply().unwrap();

        // Offerer is passive so answerer acts as DTLS client and sends ClientHello first!
        let passive_offer = SdpOffer::from_sdp_string(
            &offer
                .to_sdp_string()
                .replace("a=setup:actpass", "a=setup:passive"),
        )
        .unwrap();
        let answer = answerer.sdp_api().accept_offer(passive_offer)?;
        assert!(answer.to_sdp_string().contains("a=setup:active"));

        let t_early = start + Duration::from_millis(10);
        answerer.handle_input(Input::Timeout(t_early))?;
        let (mut early_tx, mut ans_ev) = (Vec::new(), Vec::new());
        drain_to_timeout(&mut answerer, &mut early_tx, &mut ans_ev)?;

        assert!(
            early_tx.iter().any(|p| {
                is_stun(&p.contents)
                    && StunMessage::parse(&p.contents)
                        .ok()
                        .and_then(|m| m.dtls_in_stun_data())
                        .is_some_and(|d| !d.is_empty())
            }),
            "expected SPED ClientHello in early STUN check"
        );
        for pkt in &early_tx {
            deliver_packet(&mut offerer, t_early, pkt)?;
        }

        // Advance clock by 75ms to simulate S - D signaling delay before answer arrives.
        let t_answer = t_early + Duration::from_millis(75);
        offerer.handle_input(Input::Timeout(t_answer))?;
        offerer.sdp_api().accept_answer(pending, answer)?;

        let hold = offerer
            .direct_api()
            .early_client_hello_hold()
            .expect("offerer must record held early SPED ClientHello");
        assert_eq!(
            hold,
            EarlyClientHelloHold {
                via_sped: true,
                wait_duration: Duration::from_millis(75),
            }
        );

        let mut l = TestRtc::new_with_rtc(Peer::Left.span(), offerer);
        let mut r = TestRtc::new_with_rtc(Peer::Right.span(), answerer);
        l.last = t_answer;
        r.last = t_answer;

        let mut sent = false;
        let mut received = false;
        for _ in 0..200 {
            try_send_dc(&mut l, cid, &mut sent, b"after-hold");
            progress(&mut l, &mut r)?;
            for (_, ev) in &r.events {
                if let Event::ChannelData(d) = ev
                    && d.data == b"after-hold"
                {
                    received = true;
                }
            }
            if received {
                break;
            }
        }
        assert!(
            received,
            "data channel must succeed after replaying early SPED ClientHello"
        );
    }

    // 2. Plain UDP early ClientHello race test (Slide 8: "plain or in SPED").
    {
        let start = Instant::now();
        let mut offerer = hpke_builder()
            .set_hpke_enabled(true)
            .set_snap_enabled(true)
            .build(start);
        let mut answerer = hpke_builder()
            .set_hpke_enabled(true)
            .set_snap_enabled(true)
            .build(start);

        offerer.add_local_candidate(Candidate::host(L_ADDR, "udp").unwrap());
        answerer.add_local_candidate(Candidate::host(R_ADDR, "udp").unwrap());

        let mut c = offerer.sdp_api();
        let cid = c.add_channel("early-plain".into());
        let (offer, pending) = c.apply().unwrap();

        let passive_offer = SdpOffer::from_sdp_string(
            &offer
                .to_sdp_string()
                .replace("a=setup:actpass", "a=setup:passive"),
        )
        .unwrap();
        let answer = answerer.sdp_api().accept_offer(passive_offer)?;

        let t_early = start + Duration::from_millis(10);
        answerer.handle_input(Input::Timeout(t_early))?;
        let (mut early_tx, mut ans_ev) = (Vec::new(), Vec::new());
        drain_to_timeout(&mut answerer, &mut early_tx, &mut ans_ev)?;

        // Extract the ClientHello bytes from answerer and deliver as a PLAIN UDP DTLS packet!
        let ch_bytes = early_tx
            .iter()
            .filter(|p| is_stun(&p.contents))
            .find_map(|p| {
                StunMessage::parse(&p.contents)
                    .ok()
                    .and_then(|m| m.dtls_in_stun_data().map(|d| d.to_vec()))
            })
            .expect("ClientHello bytes");
        assert!(is_dtls(&ch_bytes));

        let plain_ch = Transmit {
            proto: Protocol::Udp,
            source: R_ADDR,
            destination: L_ADDR,
            contents: ch_bytes.into(),
        };
        deliver_packet(&mut offerer, t_early, &plain_ch)?;

        // Now deliver the answer 60ms later.
        let t_answer = t_early + Duration::from_millis(60);
        offerer.handle_input(Input::Timeout(t_answer))?;
        offerer.sdp_api().accept_answer(pending, answer)?;

        let hold = offerer
            .direct_api()
            .early_client_hello_hold()
            .expect("offerer must record held early plain UDP ClientHello");
        assert_eq!(
            hold,
            EarlyClientHelloHold {
                via_sped: false,
                wait_duration: Duration::from_millis(60),
            }
        );

        let mut l = TestRtc::new_with_rtc(Peer::Left.span(), offerer);
        let mut r = TestRtc::new_with_rtc(Peer::Right.span(), answerer);
        l.last = t_answer;
        r.last = t_answer;

        let mut sent = false;
        let mut received = false;
        for _ in 0..200 {
            try_send_dc(&mut l, cid, &mut sent, b"after-plain-hold");
            progress(&mut l, &mut r)?;
            for (_, ev) in &r.events {
                if let Event::ChannelData(d) = ev
                    && d.data == b"after-plain-hold"
                {
                    received = true;
                }
            }
            if received {
                break;
            }
        }
        assert!(
            received,
            "data channel must succeed after replaying plain UDP early ClientHello"
        );
    }

    Ok(())
}

/// Full WARP + HPKE via Direct API: media (SRTP) + data channel (DTLS 1.3 PSK + SPED + SNAP)
/// + custom SRTP suite negotiation + certless server + readiness check.
#[test]
fn direct_api_warp_hpke_full_media_and_datachannel() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    let mut l = new_hpke_test_rtc(Peer::Left, |cfg| cfg.set_hpke_enabled(true));
    // Answerer only permits AEAD_AES_128_GCM and runs certless!
    let mut r = new_hpke_test_rtc(Peer::Right, |cfg| {
        cfg.set_crypto_provider(certless_crypto_provider())
            .set_hpke_enabled(true)
            .set_hpke_srtp_profiles(vec![SrtpProfile::AEAD_AES_128_GCM])
    });

    // ICE setup via Direct API.
    l.add_host_candidate(L_ADDR);
    r.add_host_candidate(R_ADDR);
    l.rtc
        .add_remote_candidate(Candidate::host(R_ADDR, "udp").unwrap());
    r.rtc
        .add_remote_candidate(Candidate::host(L_ADDR, "udp").unwrap());
    let creds_l = l.rtc.direct_api().local_ice_credentials();
    let creds_r = r.rtc.direct_api().local_ice_credentials();
    l.rtc.direct_api().set_remote_ice_credentials(creds_r);
    r.rtc.direct_api().set_remote_ice_credentials(creds_l);
    l.rtc.direct_api().set_ice_controlling(true);
    r.rtc.direct_api().set_ice_controlling(false);

    // HPKE key exchange via Direct API (offer -> answer -> accept).
    let hpke_offer = l.rtc.direct_api().create_hpke_offer()?;
    assert_eq!(hpke_offer.pk.len(), 1216);
    let hpke_answer = r.rtc.direct_api().accept_hpke_offer(&hpke_offer)?;
    assert_eq!(hpke_answer.enc.len(), 1120);
    assert_eq!(hpke_answer.suite, SrtpProfile::AEAD_AES_128_GCM);
    l.rtc.direct_api().accept_hpke_answer(&hpke_answer)?;

    // Sticky roles: rekeying attempts via Direct API must fail.
    assert!(l.rtc.direct_api().create_hpke_offer().is_err());
    assert!(l.rtc.direct_api().accept_hpke_answer(&hpke_answer).is_err());
    assert!(r.rtc.direct_api().accept_hpke_offer(&hpke_offer).is_err());

    assert!(l.rtc.direct_api().is_hpke_established());
    assert!(r.rtc.direct_api().is_hpke_established());
    assert_eq!(
        l.rtc.direct_api().hpke_srtp_profile(),
        Some(SrtpProfile::AEAD_AES_128_GCM)
    );
    assert_eq!(
        r.rtc.direct_api().hpke_srtp_profile(),
        Some(SrtpProfile::AEAD_AES_128_GCM)
    );

    // Declare audio media on both sides via Direct API.
    let mid = "aud".into();
    let pt = l.params_opus().pt();
    l.rtc.direct_api().declare_media(mid, MediaKind::Audio);
    r.rtc.direct_api().declare_media(mid, MediaKind::Audio);
    l.rtc
        .direct_api()
        .declare_stream_tx(100.into(), None, mid, None);
    r.rtc
        .direct_api()
        .expect_stream_rx(100.into(), None, mid, None);
    r.rtc
        .direct_api()
        .declare_stream_tx(200.into(), None, mid, None);
    l.rtc
        .direct_api()
        .expect_stream_rx(200.into(), None, mid, None);

    // Start DTLS 1.3 PSK (+ SPED) and SNAP SCTP via Direct API.
    l.rtc.direct_api().start_dtls(true)?;
    r.rtc.direct_api().start_dtls(false)?;

    let mut snap_l = SctpInitData::new();
    let mut snap_r = SctpInitData::new();
    let init_l = snap_l.local_init_chunk().unwrap();
    let init_r = snap_r.local_init_chunk().unwrap();
    snap_l.set_remote_init_chunk(init_r);
    snap_r.set_remote_init_chunk(init_l);

    l.rtc.direct_api().start_sctp_with_snap(true, snap_l)?;
    r.rtc.direct_api().start_sctp_with_snap(false, snap_r)?;

    let dc_cfg = ChannelConfig {
        label: "direct-warp".into(),
        negotiated: Some(0),
        ..Default::default()
    };
    let cid_l = l.rtc.direct_api().create_data_channel(dc_cfg.clone());
    let cid_r = r.rtc.direct_api().create_data_channel(dc_cfg);

    let mut l_got_media = false;
    let mut r_got_media = false;
    let mut l_got_dc = false;
    let mut r_got_dc = false;
    let mut l_sent_dc = false;
    let mut r_sent_dc = false;

    for step in 0..300u64 {
        let now_l = l.last;
        if let Some(writer) = l.writer(mid) {
            let _ = writer.write(
                pt,
                now_l,
                MediaTime::new(step * 960, Frequency::FORTY_EIGHT_KHZ),
                vec![0xC1; 16],
            );
        }
        let now_r = r.last;
        if let Some(writer) = r.writer(mid) {
            let _ = writer.write(
                pt,
                now_r,
                MediaTime::new(step * 960, Frequency::FORTY_EIGHT_KHZ),
                vec![0xC2; 16],
            );
        }
        try_send_dc(&mut l, cid_l, &mut l_sent_dc, b"direct-hello");
        try_send_dc(&mut r, cid_r, &mut r_sent_dc, b"direct-world");

        progress(&mut l, &mut r)?;

        for (_, ev) in &l.events {
            match ev {
                Event::MediaData(d) if *d.data == [0xC2; 16] => l_got_media = true,
                Event::ChannelData(d) if d.data == b"direct-world" => l_got_dc = true,
                _ => {}
            }
        }
        for (_, ev) in &r.events {
            match ev {
                Event::MediaData(d) if *d.data == [0xC1; 16] => r_got_media = true,
                Event::ChannelData(d) if d.data == b"direct-hello" => r_got_dc = true,
                _ => {}
            }
        }
        if l_got_media
            && r_got_media
            && l_got_dc
            && r_got_dc
            && l.is_connected()
            && r.is_connected()
        {
            break;
        }
    }

    assert!(l_got_media && r_got_media, "Direct API HPKE media failed");
    assert!(l_got_dc && r_got_dc, "Direct API HPKE data channel failed");
    assert_eq!(
        l.rtc.direct_api().dtls_protocol_version(),
        Some(ProtocolVersion::DTLS1_3)
    );
    assert_eq!(
        r.rtc.direct_api().dtls_protocol_version(),
        Some(ProtocolVersion::DTLS1_3)
    );
    Ok(())
}

/// Direct API: media without DTLS, early ClientHello hold, tampered enc, downgrade protection.
#[test]
fn direct_api_hpke_media_only_early_race_and_security() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    // 1. Direct API media-only without ever starting DTLS.
    {
        let mut l = new_hpke_test_rtc(Peer::Left, |cfg| cfg);
        let mut r = new_hpke_test_rtc(Peer::Right, |cfg| cfg);
        l.add_host_candidate(L_ADDR);
        r.add_host_candidate(R_ADDR);
        l.rtc
            .add_remote_candidate(Candidate::host(R_ADDR, "udp").unwrap());
        r.rtc
            .add_remote_candidate(Candidate::host(L_ADDR, "udp").unwrap());
        let cl = l.rtc.direct_api().local_ice_credentials();
        let cr = r.rtc.direct_api().local_ice_credentials();
        l.rtc.direct_api().set_remote_ice_credentials(cr);
        r.rtc.direct_api().set_remote_ice_credentials(cl);
        l.rtc.direct_api().set_ice_controlling(true);
        r.rtc.direct_api().set_ice_controlling(false);

        let offer = l.rtc.direct_api().create_hpke_offer()?;
        let answer = r.rtc.direct_api().accept_hpke_offer(&offer)?;
        l.rtc.direct_api().accept_hpke_answer(&answer)?;
        // Intentionally NEVER call start_dtls!

        let mid = "m0".into();
        let pt = l.params_opus().pt();
        l.rtc.direct_api().declare_media(mid, MediaKind::Audio);
        r.rtc.direct_api().declare_media(mid, MediaKind::Audio);
        l.rtc
            .direct_api()
            .declare_stream_tx(11.into(), None, mid, None);
        r.rtc
            .direct_api()
            .expect_stream_rx(11.into(), None, mid, None);

        let mut got = false;
        for step in 0..100u64 {
            let now = l.last;
            if let Some(writer) = l.writer(mid) {
                let _ = writer.write(
                    pt,
                    now,
                    MediaTime::new(step * 960, Frequency::FORTY_EIGHT_KHZ),
                    vec![0x99; 16],
                );
            }
            progress(&mut l, &mut r)?;
            if r.events
                .iter()
                .any(|(_, e)| matches!(e, Event::MediaData(d) if *d.data == [0x99; 16]))
            {
                got = true;
                break;
            }
        }
        assert!(got, "Direct API HPKE SRTP must flow without starting DTLS");
    }

    // 2. Direct API tampered enc fails DTLS PSK handshake.
    {
        let mut l = new_hpke_test_rtc(Peer::Left, |cfg| cfg);
        let mut r = new_hpke_test_rtc(Peer::Right, |cfg| cfg);
        l.add_host_candidate(L_ADDR);
        r.add_host_candidate(R_ADDR);
        l.rtc
            .add_remote_candidate(Candidate::host(R_ADDR, "udp").unwrap());
        r.rtc
            .add_remote_candidate(Candidate::host(L_ADDR, "udp").unwrap());
        let cl = l.rtc.direct_api().local_ice_credentials();
        let cr = r.rtc.direct_api().local_ice_credentials();
        l.rtc.direct_api().set_remote_ice_credentials(cr);
        r.rtc.direct_api().set_remote_ice_credentials(cl);
        l.rtc.direct_api().set_ice_controlling(true);

        let offer = l.rtc.direct_api().create_hpke_offer()?;
        let mut answer = r.rtc.direct_api().accept_hpke_offer(&offer)?;
        answer.enc[10] ^= 0x01;
        l.rtc.direct_api().accept_hpke_answer(&answer)?;
        l.rtc.direct_api().start_dtls(true)?;
        r.rtc.direct_api().start_dtls(false)?;

        let mut failed = false;
        for _ in 0..80 {
            if progress(&mut l, &mut r).is_err() || !l.is_alive() || !r.is_alive() {
                failed = true;
                break;
            }
        }
        assert!(failed, "Direct API tampered enc must fail DTLS PSK");
    }

    // 3. Direct API downgrade protection (offer.suites modified in transit).
    {
        let mut l = new_hpke_test_rtc(Peer::Left, |cfg| cfg);
        let mut r = new_hpke_test_rtc(Peer::Right, |cfg| cfg);
        l.add_host_candidate(L_ADDR);
        r.add_host_candidate(R_ADDR);
        l.rtc
            .add_remote_candidate(Candidate::host(R_ADDR, "udp").unwrap());
        r.rtc
            .add_remote_candidate(Candidate::host(L_ADDR, "udp").unwrap());
        let cl = l.rtc.direct_api().local_ice_credentials();
        let cr = r.rtc.direct_api().local_ice_credentials();
        l.rtc.direct_api().set_remote_ice_credentials(cr);
        r.rtc.direct_api().set_remote_ice_credentials(cl);
        l.rtc.direct_api().set_ice_controlling(true);

        let offer = l.rtc.direct_api().create_hpke_offer()?;
        let downgraded = HpkeOffer {
            kem: offer.kem,
            pk: offer.pk.clone(),
            suites: vec![SrtpProfile::AEAD_AES_128_GCM],
        };
        let answer = r.rtc.direct_api().accept_hpke_offer(&downgraded)?;
        l.rtc.direct_api().accept_hpke_answer(&answer)?;
        l.rtc.direct_api().start_dtls(true)?;
        r.rtc.direct_api().start_dtls(false)?;

        let mut failed = false;
        for _ in 0..80 {
            if progress(&mut l, &mut r).is_err() || !l.is_alive() || !r.is_alive() {
                failed = true;
                break;
            }
        }
        assert!(failed, "Direct API suite downgrade must fail DTLS PSK");
    }

    // 4. Direct API early ClientHello race (SPED) before accept_hpke_answer + start_dtls(false).
    {
        let start = Instant::now();
        let mut offerer = hpke_builder().build(start);
        let mut answerer = hpke_builder().build(start);
        offerer.add_local_candidate(Candidate::host(L_ADDR, "udp").unwrap());
        answerer.add_local_candidate(Candidate::host(R_ADDR, "udp").unwrap());
        offerer.add_remote_candidate(Candidate::host(R_ADDR, "udp").unwrap());
        answerer.add_remote_candidate(Candidate::host(L_ADDR, "udp").unwrap());
        let cl = offerer.direct_api().local_ice_credentials();
        let cr = answerer.direct_api().local_ice_credentials();
        answerer.direct_api().set_remote_ice_credentials(cl);
        offerer.direct_api().set_ice_controlling(true);
        answerer.direct_api().set_ice_controlling(false);

        let offer = offerer.direct_api().create_hpke_offer()?;
        let answer = answerer.direct_api().accept_hpke_offer(&offer)?;
        answerer.direct_api().start_dtls(true)?; // Answerer is DTLS client

        let t_early = start + Duration::from_millis(10);
        answerer.handle_input(Input::Timeout(t_early))?;
        let (mut early_tx, mut ev) = (Vec::new(), Vec::new());
        drain_to_timeout(&mut answerer, &mut early_tx, &mut ev)?;
        for pkt in &early_tx {
            deliver_packet(&mut offerer, t_early, pkt)?;
        }

        let t_ans = t_early + Duration::from_millis(50);
        offerer.handle_input(Input::Timeout(t_ans))?;
        offerer.direct_api().set_remote_ice_credentials(cr);
        offerer.direct_api().accept_hpke_answer(&answer)?;
        offerer.direct_api().start_dtls(false)?;

        assert_eq!(
            offerer.direct_api().early_client_hello_hold(),
            Some(EarlyClientHelloHold {
                via_sped: true,
                wait_duration: Duration::from_millis(50),
            })
        );

        let mut l = TestRtc::new_with_rtc(Peer::Left.span(), offerer);
        let mut r = TestRtc::new_with_rtc(Peer::Right.span(), answerer);
        l.last = t_ans;
        r.last = t_ans;
        for _ in 0..100 {
            progress(&mut l, &mut r)?;
            if l.is_connected() && r.is_connected() {
                break;
            }
        }
        assert!(l.is_connected() && r.is_connected());
    }

    Ok(())
}

/// Regression tests for PR #1224 review findings:
/// - Certless offerer rejecting non-HPKE fallback answer (#12)
/// - Glare rollback between two pending HPKE offerers (#13)
/// - Fail-closed PSK upgrade when `new_dtls_psk` fails (#15)
/// - Ignoring `DTLS-IN-STUN-DATA` when HPKE is disabled / fell back (#16)
/// - Malformed `a=hpke:enc` in answer with fingerprint fails strictly (#18)
/// - Corrupted DTLS record / forged epoch-0 alert does not kill established HPKE RTC (#1, #2)
#[test]
fn warp_hpke_review_edge_cases() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();
    let now = Instant::now();

    // 1. Certless offerer receiving non-HPKE answer must reject and disconnect (#12).
    {
        let mut offerer = Rtc::builder()
            .set_crypto_provider(certless_crypto_provider())
            .set_hpke_enabled(true)
            .build(now);
        let mut plain_answerer = hpke_builder().set_hpke_enabled(false).build(now);
        offerer.add_local_candidate(Candidate::host(L_ADDR, "udp").unwrap());
        plain_answerer.add_local_candidate(Candidate::host(R_ADDR, "udp").unwrap());

        let mut c = offerer.sdp_api();
        c.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None);
        let (offer, pending) = c.apply().unwrap();
        // Plain answerer needs a fingerprint in the offer; simulate a remote plain answer.
        let mut cert_peer = hpke_builder().set_hpke_enabled(false).build(now);
        cert_peer.add_local_candidate(Candidate::host(L_ADDR, "udp").unwrap());
        let mut cp = cert_peer.sdp_api();
        cp.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None);
        let (plain_offer, _) = cp.apply().unwrap();
        let plain_answer = plain_answerer.sdp_api().accept_offer(plain_offer)?;
        assert!(!plain_answer.to_sdp_string().contains("a=hpke:"));
        // Align answer mid to match certless offerer's mid.
        let off_mid = offer
            .to_sdp_string()
            .lines()
            .find_map(|l| l.strip_prefix("a=mid:"))
            .unwrap()
            .to_string();
        let ans_mid = plain_answer
            .to_sdp_string()
            .lines()
            .find_map(|l| l.strip_prefix("a=mid:"))
            .unwrap()
            .to_string();
        let aligned = plain_answer
            .to_sdp_string()
            .replace(
                &format!("a=group:BUNDLE {ans_mid}"),
                &format!("a=group:BUNDLE {off_mid}"),
            )
            .replace(&format!("a=mid:{ans_mid}"), &format!("a=mid:{off_mid}"));
        let aligned_answer = SdpAnswer::from_sdp_string(&aligned).unwrap();
        assert!(
            offerer
                .sdp_api()
                .accept_answer(pending, aligned_answer)
                .is_err()
        );
        assert!(!offerer.is_alive());
    }

    // 2. Glare: pending local HPKE offer rolls back when accepting a remote HPKE offer (#13).
    {
        let mut peer_a = hpke_builder().set_hpke_enabled(true).build(now);
        let mut peer_b = hpke_builder().set_hpke_enabled(true).build(now);
        peer_a.add_local_candidate(Candidate::host(L_ADDR, "udp").unwrap());
        peer_b.add_local_candidate(Candidate::host(R_ADDR, "udp").unwrap());

        let mut ca = peer_a.sdp_api();
        ca.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None);
        let (_offer_a, _pending_a) = ca.apply().unwrap();

        let mut cb = peer_b.sdp_api();
        cb.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None);
        let (offer_b, pending_b) = cb.apply().unwrap();

        // peer_a accepts peer_b's offer despite having a pending local HPKE offer.
        let answer_a = peer_a.sdp_api().accept_offer(offer_b)?;
        assert!(answer_a.to_sdp_string().contains("a=hpke:enc X-Wing "));
        assert!(!answer_a.to_sdp_string().contains("a=fingerprint:"));
        peer_b.sdp_api().accept_answer(pending_b, answer_a)?;
        assert!(peer_a.direct_api().is_hpke_established());
        assert!(peer_b.direct_api().is_hpke_established());
    }

    // 3. Failing `new_dtls_psk` must fail closed without marking HPKE established (#15).
    {
        let mut offerer = hpke_builder().set_hpke_enabled(true).build(now);
        let mut bad_answerer = Rtc::builder()
            .set_crypto_provider(failing_psk_crypto_provider())
            .set_hpke_enabled(true)
            .build(now);
        let hpke_offer = offerer.direct_api().create_hpke_offer()?;
        assert!(
            bad_answerer
                .direct_api()
                .accept_hpke_offer(&hpke_offer)
                .is_err()
        );
        assert!(!bad_answerer.is_alive());
        assert!(!bad_answerer.direct_api().is_hpke_established());
    }

    // 4. Malformed `a=hpke:enc` (extra trailing token + valid fingerprint) fails strictly (#18).
    {
        let mut offerer = hpke_builder().set_hpke_enabled(true).build(now);
        let mut answerer = hpke_builder().set_hpke_enabled(true).build(now);
        offerer.add_local_candidate(Candidate::host(L_ADDR, "udp").unwrap());
        answerer.add_local_candidate(Candidate::host(R_ADDR, "udp").unwrap());

        let mut c = offerer.sdp_api();
        c.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None);
        let (offer, pending) = c.apply().unwrap();
        let answer = answerer.sdp_api().accept_offer(offer)?;

        let fp = answerer.direct_api().local_dtls_fingerprint().to_string();
        let mutated = answer
            .to_sdp_string()
            .lines()
            .map(|l| {
                if l.starts_with("a=hpke:enc ") {
                    format!("{l} EXTRA_TOKEN")
                } else if l.starts_with("a=setup:") {
                    format!("a=fingerprint:{fp}\r\n{l}")
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\r\n")
            + "\r\n";
        let malformed = SdpAnswer::from_sdp_string(&mutated).unwrap();
        assert!(offerer.sdp_api().accept_answer(pending, malformed).is_err());
        assert!(!offerer.is_alive());
    }

    // 5. Non-HPKE session ignores `DTLS-IN-STUN-DATA` even when STUN is authenticated (#16).
    {
        let mut plain = hpke_builder().set_hpke_enabled(false).build(now);
        plain.add_local_candidate(Candidate::host(R_ADDR, "udp").unwrap());
        let local_creds = plain.direct_api().local_ice_credentials();
        let remote_creds = IceCreds::new();
        plain
            .direct_api()
            .set_remote_ice_credentials(remote_creds.clone());
        let fp = plain.direct_api().local_dtls_fingerprint().clone();
        plain.direct_api().set_remote_fingerprint(fp);
        // Passive DTLS role set without starting DTLS yet; SPED must NOT start/feed DTLS!
        let provider = str0m_aws_lc_rs::default_provider();
        let sha1 = |k: &[u8], d: &[&[u8]]| provider.sha1_hmac_provider.sha1_hmac(k, d);
        let uname = format!("{}:{}", local_creds.ufrag, remote_creds.ufrag);
        let bogus_dtls = [22u8, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4];
        let stun = StunMessage::binding_request(&uname, TransId::new(), true, 1, 1000, false)
            .with_dtls_in_stun_data(&bogus_dtls);
        let mut buf = vec![0u8; stun.serialized_len(true)];
        let n = stun
            .to_bytes(Some(local_creds.pass.as_bytes()), &mut buf, sha1)
            .unwrap();
        plain.handle_input(Input::Receive(
            now,
            Receive {
                proto: Protocol::Udp,
                source: L_ADDR,
                destination: R_ADDR,
                contents: buf[..n].try_into()?,
            },
        ))?;
        assert!(plain.is_alive());
    }

    // 6. Corrupted DTLS record + forged epoch-0 close_notify on established HPKE RTC (#1, #2).
    {
        let mut l = new_hpke_test_rtc(Peer::Left, |cfg| {
            cfg.set_hpke_enabled(true).set_snap_enabled(true)
        });
        let mut r = new_hpke_test_rtc(Peer::Right, |cfg| {
            cfg.set_hpke_enabled(true).set_snap_enabled(true)
        });
        l.add_host_candidate(L_ADDR);
        r.add_host_candidate(R_ADDR);
        let mut c = l.sdp_api();
        let cid = c.add_channel("survive".into());
        let (offer, pending) = c.apply().unwrap();
        let answer = r.rtc.sdp_api().accept_offer(offer)?;
        l.rtc.sdp_api().accept_answer(pending, answer)?;

        for _ in 0..100 {
            progress(&mut l, &mut r)?;
            if l.is_connected() && r.is_connected() {
                break;
            }
        }
        assert!(l.is_connected() && r.is_connected());

        // Inject spoofed/corrupt DTLS ciphertext + forged epoch-0 close_notify alert.
        let corrupt_dtls = [
            0x2fu8, 0x00, 0x01, 0x00, 0x10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
        ];
        let forged_alert = [21u8, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9, 0, 2, 1, 0];
        for bad in [&corrupt_dtls[..], &forged_alert[..]] {
            r.rtc.handle_input(Input::Receive(
                r.last,
                Receive {
                    proto: Protocol::Udp,
                    source: L_ADDR,
                    destination: R_ADDR,
                    contents: bad.try_into()?,
                },
            ))?;
        }
        assert!(r.is_alive() && r.is_connected());

        // Channel still delivers messages after spoofed traffic.
        let mut sent = false;
        let mut received = false;
        for _ in 0..100 {
            try_send_dc(&mut l, cid, &mut sent, b"still-working");
            progress(&mut l, &mut r)?;
            if r.events
                .iter()
                .any(|(_, e)| matches!(e, Event::ChannelData(d) if d.data == b"still-working"))
            {
                received = true;
                break;
            }
        }
        assert!(
            received,
            "established HPKE call must survive spoofed DTLS records"
        );
    }

    Ok(())
}
