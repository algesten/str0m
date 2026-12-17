//! TWCC feedback must name a media SSRC the remote sends on.
//!
//! libwebrtc keeps transport feedback only when its media SSRC is one of the sender's own, and
//! silently drops it otherwise. A declared receive stream that never sends must not be named.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use str0m::_internal_test_exports::TestSrtp;
use str0m::change::SdpOffer;
use str0m::crypto::dtls::{KeyingMaterial, SrtpProfile};
use str0m::media::{Direction, MediaKind, Mid, Simulcast, SimulcastLayer};
use str0m::net::{Protocol, Receive};
use str0m::rtp::rtcp::Rtcp;
use str0m::rtp::{ExtensionValues, RawPacket, RtpHeader, Ssrc};
use str0m::{Input, Output};

mod common;
use common::{Peer, TestRtc, init_crypto_default, init_log, progress};

const SILENT_SSRC: u32 = 1111111111;
const RTX_SSRC: u32 = 426592647;
const MAIN_SSRC: u32 = 2869047233;
const L_ADDR: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 1000);
const R_ADDR: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)), 2000);
const FEEDBACK_WAIT: Duration = Duration::from_millis(50);
const STATS_INTERVAL: Duration = Duration::from_millis(200);

#[test]
fn feedback_names_an_ssrc_that_delivered_packets() {
    for rtp_mode in [false, true] {
        let (mut receiver, mut srtp, mid) = receiver(rtp_mode, SrtpProfile::AEAD_AES_128_GCM);
        // A stream the remote declared but never sends on, like an unused simulcast layer.
        let mut direct = receiver.direct_api();
        direct.expect_stream_rx(SILENT_SSRC.into(), None, mid, Some("l".into()));

        let padding = header(mid, true, 100, 40);
        let packet = protect(&receiver, &mut srtp, padding, 100, &[0, 0, 0, 4]);
        inject(&mut receiver, &packet);
        advance(&mut receiver, FEEDBACK_WAIT);
        assert_eq!(feedback_ssrcs(&receiver), [RTX_SSRC.into()]);

        // Feedback follows the stream that delivers packets now.
        receiver.events.clear();
        let main = header(mid, false, 200, 41);
        let packet = protect(&receiver, &mut srtp, main, 200, &[0x10, 1, 2, 3]);
        inject(&mut receiver, &packet);
        advance(&mut receiver, FEEDBACK_WAIT);
        assert_eq!(feedback_ssrcs(&receiver), [MAIN_SSRC.into()]);
    }
}

fn feedback_ssrcs(receiver: &TestRtc) -> Vec<Ssrc> {
    let mut ssrcs: Vec<Ssrc> = receiver
        .events
        .iter()
        .filter_map(|(_, event)| match event.as_raw_packet() {
            Some(RawPacket::RtcpTx(Rtcp::Twcc(twcc))) => Some(twcc.ssrc),
            _ => None,
        })
        .collect();
    assert!(!ssrcs.is_empty(), "no TWCC feedback sent");
    ssrcs.dedup();
    ssrcs
}

fn receiver(rtp_mode: bool, profile: SrtpProfile) -> (TestRtc, TestSrtp, Mid) {
    init_log();
    init_crypto_default();
    let configure = |config: str0m::RtcConfig| {
        config
            .clear_codecs()
            .enable_vp8(true)
            .set_rtp_mode(rtp_mode)
            .set_reordering_size_video(0)
            .set_stats_interval(Some(STATS_INTERVAL))
            .enable_raw_packets(true)
    };
    let mut sender = TestRtc::new_with_config(Peer::Left, configure);
    let mut receiver = TestRtc::new_with_config(Peer::Right, configure);
    sender.add_host_candidate(L_ADDR);
    receiver.add_host_candidate(R_ADDR);
    let mut simulcast = Simulcast::new();
    for rid in ["l", "m", "h"] {
        simulcast.add_send_layer(SimulcastLayer::new(rid));
    }
    let mut change = sender.sdp_api();
    let kind = MediaKind::Video;
    let direction = Direction::SendOnly;
    let mid = change.add_media(kind, direction, None, None, Some(simulcast));
    let (offer, pending) = change.apply().unwrap();
    // Browsers can leave SSRC discovery entirely to MID/RID header extensions.
    let sdp = offer
        .to_sdp_string()
        .lines()
        .filter(|l| !l.starts_with("a=ssrc"))
        .collect::<Vec<_>>()
        .join("\r\n");
    let offer = SdpOffer::from_sdp_string(&(sdp + "\r\n")).unwrap();
    let answer = receiver.sdp_api().accept_offer(offer).unwrap();
    sender.sdp_api().accept_answer(pending, answer).unwrap();
    while !sender.is_connected() || !receiver.is_connected() {
        let timed_out = sender.duration() >= Duration::from_secs(10);
        assert!(!timed_out, "failed to connect");
        progress(&mut sender, &mut receiver).unwrap();
    }

    // ICE and DTLS establish a real transport. Replace only the SRTP keys so the packet
    // fixture can exercise every supported profile without depending on DTLS preference order.
    let len = match profile {
        SrtpProfile::AES128_CM_SHA1_80 => 60,
        SrtpProfile::AEAD_AES_128_GCM => 56,
        SrtpProfile::AEAD_AES_256_GCM => 88,
        _ => unreachable!(),
    };
    let crypto = str0m::crypto::from_feature_flags();
    let material = KeyingMaterial::new(&vec![42; len]);
    let srtp = TestSrtp::new(&crypto, profile, &material);
    receiver._set_srtp_keys(material, profile, false);
    drain(&mut receiver);
    receiver.events.clear();
    (receiver, srtp, mid)
}

fn header(mid: Mid, repair: bool, seq: u16, twcc: u16) -> RtpHeader {
    let ssrc = if repair { RTX_SSRC } else { MAIN_SSRC };
    RtpHeader {
        has_extension: true,
        has_padding: repair,
        marker: true,
        ssrc: ssrc.into(),
        payload_type: if repair { 97.into() } else { 96.into() },
        sequence_number: seq,
        timestamp: 3000,
        ext_vals: ExtensionValues {
            mid: Some(mid),
            rid: (!repair).then(|| "h".into()),
            rid_repair: repair.then(|| "h".into()),
            transport_cc: Some(twcc),
            ..Default::default()
        },
        ..Default::default()
    }
}

fn protect(
    receiver: &TestRtc,
    srtp: &mut TestSrtp,
    header: RtpHeader,
    seq: u64,
    payload: &[u8],
) -> Vec<u8> {
    srtp.protect(header, seq, payload, receiver._exts())
}

fn inject(receiver: &mut TestRtc, packet: &[u8]) {
    let receive = Receive {
        proto: Protocol::Udp,
        source: L_ADDR,
        destination: R_ADDR,
        contents: packet.try_into().unwrap(),
    };
    let input = Input::Receive(receiver.last, receive);
    receiver.handle_input(input).unwrap();
}

fn advance(receiver: &mut TestRtc, duration: Duration) {
    let end = receiver.last + duration;
    loop {
        let next = drain(receiver);
        if next > end {
            break;
        }
        receiver.last = next.max(receiver.last);
        let input = Input::Timeout(receiver.last);
        receiver.handle_input(input).unwrap();
    }
}

fn drain(receiver: &mut TestRtc) -> Instant {
    loop {
        match receiver.poll_output().unwrap() {
            Output::Event(event) => receiver.events.push((receiver.last, event)),
            Output::Transmit(_) => {}
            Output::Timeout(next) => return next,
        }
    }
}
