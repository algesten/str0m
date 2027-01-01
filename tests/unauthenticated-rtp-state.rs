//! Unauthenticated RTP datagrams must not mutate receive-stream or session state.
//!
//! Any packet that fails SRTP authentication (or arrives before SRTP keys exist) must be
//! dropped before dynamic SSRC/RTX mapping, stream creation, or ROC-reset consumption.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use str0m::media::{MediaKind, Mid};
use str0m::net::{Protocol, Receive};
use str0m::rtp::{RtpWrite, SeqNo, Ssrc};
use str0m::{Event, Input, Output, RtcError};

mod common;
use common::{TestRtc, connect_l_r, init_crypto_default, init_log, progress};

const L_ADDR: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 1000);
const R_ADDR: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)), 2000);

#[test]
fn unauthenticated_ssrc_bitflip_does_not_hijack_live_stream() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    let (mut l, mut r) = connect_l_r();
    let mid = "aud".into();
    let ssrc_tx: Ssrc = 42.into();

    l.direct_api().declare_media(mid, MediaKind::Audio);
    l.direct_api().declare_stream_tx(ssrc_tx, None, mid, None);
    r.direct_api().declare_media(mid, MediaKind::Audio);

    let max = l.last.max(r.last);
    l.last = max;
    r.last = max;

    let pt = l.params_opus().pt();

    // Deliver the first authentic packet so `r` maps `mid` to SSRC 42, and let RTCP
    // settle so `l` stops sending the `mid` header extension (normal steady state).
    write_and_deliver_rtp(&mut l, &mut r, ssrc_tx, pt, 1, 960, &[1, 2, 3, 4])?;
    assert_eq!(
        r.direct_api().stream_rx_by_mid(mid, None).map(|s| s.ssrc()),
        Some(ssrc_tx),
    );

    // Inject a single unauthenticated RTP packet carrying `mid` with 1 bit flipped in SSRC
    // (42 -> 43) and an invalid SRTP tag.
    let poisoned = forge_rtp_with_mid(mid, *pt, Ssrc::from(*ssrc_tx ^ 1), 2);
    inject_raw(&mut r, &poisoned)?;
    drain(&mut r)?;

    assert_eq!(
        r.direct_api().stream_rx_by_mid(mid, None).map(|s| s.ssrc()),
        Some(ssrc_tx),
        "unauthenticated SSRC bitflip hijacked the live stream's SSRC",
    );

    // Subsequent authentic packets from `l` on SSRC 42 must continue arriving.
    write_and_deliver_rtp(&mut l, &mut r, ssrc_tx, pt, 2, 1920, &[5, 6, 7, 8])?;
    write_and_deliver_rtp(&mut l, &mut r, ssrc_tx, pt, 3, 2880, &[9, 10, 11, 12])?;

    let received_seqs: Vec<u64> = r
        .events
        .iter()
        .filter_map(|(_, e)| match e {
            Event::RtpPacket(p) => Some(*p.seq_no),
            _ => None,
        })
        .collect();
    assert_eq!(
        received_seqs,
        vec![1, 2, 3],
        "subsequent authentic packets were lost after unauthenticated SSRC bitflip",
    );

    Ok(())
}

#[test]
fn unauthenticated_rtx_ssrc_does_not_hijack_stream_rtx() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    let (mut l, mut r) = connect_l_r();
    let mid = "vid".into();
    let ssrc_main: Ssrc = 100.into();
    let ssrc_rtx: Ssrc = 101.into();
    let spoofed_rtx: Ssrc = 999.into();

    l.direct_api().declare_media(mid, MediaKind::Video);
    l.direct_api()
        .declare_stream_tx(ssrc_main, Some(ssrc_rtx), mid, None);
    r.direct_api().declare_media(mid, MediaKind::Video);
    r.direct_api()
        .expect_stream_rx(ssrc_main, Some(ssrc_rtx), mid, None);

    let max = l.last.max(r.last);
    l.last = max;
    r.last = max;

    let vp8 = l.params_vp8();
    let rtx_pt = vp8.resend().expect("VP8 has an RTX payload type");

    let forged_rtx = forge_rtp_with_mid(mid, *rtx_pt, spoofed_rtx, 1);
    inject_raw(&mut r, &forged_rtx)?;
    drain(&mut r)?;

    assert_eq!(
        r.direct_api()
            .stream_rx_by_mid(mid, None)
            .and_then(|s| s.rtx()),
        Some(ssrc_rtx),
        "unauthenticated RTX packet overwrote the stream's RTX SSRC",
    );

    Ok(())
}

#[test]
fn unauthenticated_rtp_does_not_create_dynamic_or_probe_stream() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    let (_l, mut r) = connect_l_r();
    let mid = "aud".into();
    r.direct_api().declare_media(mid, MediaKind::Audio);

    let pt = *r.params_opus().pt();

    // Forged packet with valid `mid` extension must not create a dynamic StreamRx.
    let forged_media = forge_rtp_with_mid(mid, pt, 777.into(), 1);
    inject_raw(&mut r, &forged_media)?;
    drain(&mut r)?;

    assert!(
        r.direct_api().stream_rx_by_mid(mid, None).is_none(),
        "unauthenticated RTP created a dynamic receive stream",
    );

    // Forged SSRC 0 probe packet must not create the probe StreamRx.
    let forged_probe = forge_rtp_with_mid(mid, pt, 0.into(), 1);
    inject_raw(&mut r, &forged_probe)?;
    drain(&mut r)?;

    assert!(
        r.direct_api().stream_rx(&0.into()).is_none(),
        "unauthenticated SSRC 0 packet created a probe receive stream",
    );

    Ok(())
}

#[test]
fn unauthenticated_rtp_does_not_consume_reset_roc() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    let (mut l, mut r) = connect_l_r();
    let mid = "aud".into();
    let ssrc_tx: Ssrc = 42.into();
    let roc: u64 = 5;

    l.direct_api().declare_media(mid, MediaKind::Audio);
    l.direct_api().declare_stream_tx(ssrc_tx, None, mid, None);
    r.direct_api().declare_media(mid, MediaKind::Audio);
    r.direct_api()
        .expect_stream_rx(ssrc_tx, None, mid, None)
        .reset_roc(roc);

    let max = l.last.max(r.last);
    l.last = max;
    r.last = max;

    let pt = l.params_opus().pt();

    // Inject an unauthenticated RTP packet matching the expected SSRC before the first real packet.
    let forged = forge_rtp_with_mid(mid, *pt, ssrc_tx, 1);
    inject_raw(&mut r, &forged)?;
    drain(&mut r)?;

    // Now send authentic packets encrypted with the signaled ROC=5.
    let first_seq = (roc << 16) + 10;
    write_and_deliver_rtp(&mut l, &mut r, ssrc_tx, pt, first_seq, 960, &[1, 2, 3, 4])?;
    write_and_deliver_rtp(
        &mut l,
        &mut r,
        ssrc_tx,
        pt,
        first_seq + 1,
        1920,
        &[5, 6, 7, 8],
    )?;

    let received_seqs: Vec<u64> = r
        .events
        .iter()
        .filter_map(|(_, e)| match e {
            Event::RtpPacket(p) => Some(*p.seq_no),
            _ => None,
        })
        .collect();
    assert_eq!(
        received_seqs,
        vec![first_seq, first_seq + 1],
        "unauthenticated RTP consumed reset_roc before the first authentic packet",
    );

    Ok(())
}

#[test]
fn unauthenticated_simulcast_rid_does_not_hijack_main_or_rtx_ssrc() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    let (mut l, mut r) = connect_l_r();
    let mid = "vid".into();
    let rid = "h".into();
    let ssrc_main: Ssrc = 200.into();
    let ssrc_rtx: Ssrc = 201.into();

    l.direct_api().declare_media(mid, MediaKind::Video);
    l.direct_api()
        .declare_stream_tx(ssrc_main, Some(ssrc_rtx), mid, Some(rid));
    r.direct_api()
        .declare_media(mid, MediaKind::Video)
        .expect_rid_rx(rid);
    r.direct_api()
        .expect_stream_rx(ssrc_main, Some(ssrc_rtx), mid, Some(rid));

    let max = l.last.max(r.last);
    l.last = max;
    r.last = max;

    let vp8 = l.params_vp8();
    let main_pt = *vp8.pt();
    let rtx_pt = *vp8.resend().expect("VP8 has an RTX payload type");

    // Extension IDs in ExtensionMap::standard(): 4 = RtpMid, 10 = RtpStreamId, 11 = RepairedRtpStreamId.
    let forged_main = forge_rtp_with_exts(main_pt, 888.into(), 1, &[(4, b"vid"), (10, b"h")]);
    inject_raw(&mut r, &forged_main)?;
    drain(&mut r)?;

    let forged_rtx = forge_rtp_with_exts(rtx_pt, 999.into(), 2, &[(4, b"vid"), (11, b"h")]);
    inject_raw(&mut r, &forged_rtx)?;
    drain(&mut r)?;

    let mut direct = r.direct_api();
    let stream = direct
        .stream_rx_by_mid(mid, Some(rid))
        .expect("simulcast receive stream still exists");
    assert_eq!(stream.ssrc(), ssrc_main);
    assert_eq!(stream.rtx(), Some(ssrc_rtx));

    Ok(())
}

/// Build an unauthenticated RTP datagram carrying the standard RFC 5285 `mid` extension
/// (ID 4 in `ExtensionMap::standard()`) and a dummy payload + invalid SRTP tag.
fn forge_rtp_with_mid(mid: Mid, pt: u8, ssrc: Ssrc, seq: u16) -> Vec<u8> {
    forge_rtp_with_exts(pt, ssrc, seq, &[(4, mid.as_bytes())])
}

fn forge_rtp_with_exts(pt: u8, ssrc: Ssrc, seq: u16, exts: &[(u8, &[u8])]) -> Vec<u8> {
    let ext_body_len: usize = exts.iter().map(|(_, v)| 1 + v.len()).sum();
    let ext_words = ext_body_len.div_ceil(4);

    let mut buf = Vec::with_capacity(12 + 4 + ext_words * 4 + 24);
    buf.push(0x90); // V=2, P=0, X=1, CC=0
    buf.push(pt & 0x7F);
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(&960u32.to_be_bytes());
    buf.extend_from_slice(&(*ssrc).to_be_bytes());

    // RFC 5285 one-byte header extension: profile 0xBEDE, length in 32-bit words.
    buf.extend_from_slice(&[0xBE, 0xDE]);
    buf.extend_from_slice(&(ext_words as u16).to_be_bytes());
    for &(id, value) in exts {
        assert!((1..=14).contains(&id));
        assert!(!value.is_empty() && value.len() <= 16);
        buf.push((id << 4) | ((value.len() as u8) - 1));
        buf.extend_from_slice(value);
    }
    buf.resize(12 + 4 + ext_words * 4, 0);

    // Append fake ciphertext + invalid SRTP auth tag.
    buf.resize(buf.len() + 24, 0xAA);
    buf
}

fn write_and_deliver_rtp(
    l: &mut TestRtc,
    r: &mut TestRtc,
    ssrc: Ssrc,
    pt: str0m::media::Pt,
    seq: u64,
    time: u32,
    payload: &[u8],
) -> Result<(), RtcError> {
    let wallclock = l.last.max(r.last) + Duration::from_millis(20);
    l.last = wallclock;
    r.last = wallclock;
    l.direct_api()
        .stream_tx(&ssrc)
        .unwrap()
        .write_rtp(RtpWrite::new(
            pt,
            SeqNo::from(seq),
            time,
            wallclock,
            payload.to_vec(),
        ));

    for _ in 0..20 {
        progress(l, r)?;
    }
    Ok(())
}

fn inject_raw(rtc: &mut TestRtc, bytes: &[u8]) -> Result<(), RtcError> {
    let now = rtc.last;
    let contents = bytes.try_into().expect("valid RTP datagram");
    rtc.handle_input(Input::Receive(
        now,
        Receive {
            proto: Protocol::Udp,
            source: L_ADDR,
            destination: R_ADDR,
            contents,
        },
    ))
}

fn drain(rtc: &mut TestRtc) -> Result<(), RtcError> {
    loop {
        match rtc.poll_output()? {
            Output::Event(e) => rtc.events.push((rtc.last, e)),
            Output::Transmit(_) => {}
            Output::Timeout(_) => return Ok(()),
        }
    }
}
