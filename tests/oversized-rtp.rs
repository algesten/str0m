use std::time::Duration;

use str0m::media::MediaKind;
use str0m::rtp::{ExtensionValues, RtpWrite, Ssrc};
use str0m::{Event, RtcError};

mod common;
use common::{TestRtc, connect_l_r, init_crypto_default, init_log, progress};

/// Writes `payloads` (seq_no 1, 2, ...) in RTP mode, one per 50ms, runs the connection for a
/// while and returns the sizes of the payloads that made it to the receiver.
fn send_and_collect(payloads: &[(usize, Option<i8>)]) -> Result<Vec<usize>, RtcError> {
    init_log();
    init_crypto_default();

    let (mut l, mut r) = connect_l_r();
    let mid = "aud".into();
    let ssrc: Ssrc = 42.into();
    l.direct_api().declare_media(mid, MediaKind::Audio);
    l.direct_api().declare_stream_tx(ssrc, None, mid, None);
    r.direct_api().declare_media(mid, MediaKind::Audio);
    let max = l.last.max(r.last);
    l.last = max;
    r.last = max;

    let pt = l.params_opus().pt();
    let mut next = 0;
    let mut write_at = l.last;

    let end = l.duration() + Duration::from_secs(3);
    while l.duration() < end {
        if next < payloads.len() && l.last >= write_at {
            write_at = l.last + Duration::from_millis(50);
            write(&mut l, ssrc, pt, next, payloads[next]);
            next += 1;
        }
        progress(&mut l, &mut r)?;
    }
    assert_eq!(next, payloads.len(), "all packets written");

    Ok(r.events
        .iter()
        .filter_map(|(_, e)| match e {
            Event::RtpPacket(p) => Some(p.payload.len()),
            _ => None,
        })
        .collect())
}

fn write(l: &mut TestRtc, ssrc: Ssrc, pt: str0m::media::Pt, n: usize, p: (usize, Option<i8>)) {
    let (len, audio_level) = p;
    let wallclock = l.start + l.duration();
    let exts = ExtensionValues {
        audio_level,
        voice_activity: audio_level.map(|_| false),
        ..Default::default()
    };
    let seq_no = (1 + n as u64).into();
    let time = 960 * (n as u32 + 1);
    l.direct_api()
        .stream_tx(&ssrc)
        .unwrap()
        .write_rtp(RtpWrite::new(pt, seq_no, time, wallclock, vec![0; len]).ext_vals(exts));
}

/// A payload that does not fit the egress buffer together with the RTP header must not panic
/// `poll_output()` (#1260).
#[test]
fn oversized_payload_does_not_panic() -> Result<(), RtcError> {
    let got = send_and_collect(&[(1980, None)])?;
    assert!(got.is_empty(), "oversized packet must be dropped: {got:?}");
    Ok(())
}

/// Same, where the payload alone fits and only the header extensions push it over.
#[test]
fn oversized_by_header_extensions_does_not_panic() -> Result<(), RtcError> {
    let got = send_and_collect(&[(1972, Some(-30))])?;
    assert!(got.is_empty(), "oversized packet must be dropped: {got:?}");
    Ok(())
}

/// Dropping an oversized packet must not stall or corrupt the packets around it.
#[test]
fn oversized_payload_does_not_block_following_packets() -> Result<(), RtcError> {
    let got = send_and_collect(&[
        (100, None),
        (1980, None),
        (200, Some(-30)),
        (5000, Some(-30)),
        (300, None),
    ])?;
    assert_eq!(got, vec![100, 200, 300]);
    Ok(())
}

/// A large packet that does fit is still sent.
#[test]
fn large_payload_that_fits_is_sent() -> Result<(), RtcError> {
    let got = send_and_collect(&[(1900, None)])?;
    assert_eq!(got, vec![1900]);
    Ok(())
}
