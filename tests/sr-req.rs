use std::time::Duration;

use str0m::media::MediaKind;
use str0m::rtp::rtcp::Rtcp;
use str0m::rtp::{RawPacket, Ssrc};
use str0m::{Event, Rtc, RtcError};

mod common;
use common::{TestRtc, connect_l_r_with_rtc, init_crypto_default, init_log, progress};

/// An RTCP-SR-REQ sent from one peer via [`DirectApi::send_sr_req`] makes the other peer
/// send a Sender Report ahead of its regular schedule.
#[test]
pub fn sr_req_direct_api() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    // A long report interval makes any Sender Report beyond the first one stand out.
    let interval = Duration::from_secs(60);
    let now = std::time::Instant::now();
    let rtc = || {
        Rtc::builder()
            .set_rtp_mode(true)
            .enable_raw_packets(true)
            .set_rtcp_report_interval_video(interval)
            .build(now)
    };
    let (mut l, mut r) = connect_l_r_with_rtc(rtc(), rtc());

    // R sources a video stream (ssrc_r) that L receives; L will request a Sender Report for it.
    let mid = "vid".into();
    let ssrc_l: Ssrc = 100.into();
    let ssrc_r: Ssrc = 200.into();

    l.direct_api().declare_media(mid, MediaKind::Video);
    l.direct_api().declare_stream_tx(ssrc_l, None, mid, None);
    l.direct_api().expect_stream_rx(ssrc_r, None, mid, None);

    r.direct_api().declare_media(mid, MediaKind::Video);
    r.direct_api().declare_stream_tx(ssrc_r, None, mid, None);
    r.direct_api().expect_stream_rx(ssrc_l, None, mid, None);

    // Sync clocks
    let max = l.last.max(r.last);
    l.last = max;
    r.last = max;

    // R sends its first Sender Report right away.
    let deadline = l.last + Duration::from_secs(5);
    while count_sr(&mut l, ssrc_r) == 0 {
        assert!(l.last < deadline, "L should get the first SR from R");
        progress(&mut l, &mut r)?;
    }

    // Without a request, the next Sender Report is a minute away.
    let quiet_until = l.last + Duration::from_secs(10);
    while l.last < quiet_until {
        progress(&mut l, &mut r)?;
        assert_eq!(count_sr(&mut l, ssrc_r), 0, "No SR without a request");
    }

    // L requests a Sender Report for R's stream, choosing L's SSRC as the feedback sender.
    l.direct_api().send_sr_req(ssrc_l, ssrc_r);

    let deadline = l.last + Duration::from_secs(5);
    let mut req_received = false;
    let mut sr_received = false;

    while !sr_received {
        assert!(l.last < deadline, "L should get an SR from R on request");
        progress(&mut l, &mut r)?;

        req_received |= count_sr_req(&mut r, ssrc_r) > 0;
        sr_received = count_sr(&mut l, ssrc_r) > 0;
    }

    assert!(req_received, "R should have received the SR request");

    Ok(())
}

/// Drains raw packet events and counts received Sender Reports for `ssrc`.
fn count_sr(rtc: &mut TestRtc, ssrc: Ssrc) -> usize {
    drain_rtcp_rx(rtc)
        .filter(|rtcp| matches!(rtcp, Rtcp::SenderReport(sr) if sr.sender_info.ssrc == ssrc))
        .count()
}

fn drain_rtcp_rx(rtc: &mut TestRtc) -> impl Iterator<Item = Rtcp> {
    let events: Vec<_> = rtc.events.drain(..).collect();
    events.into_iter().filter_map(|(_, event)| {
        let Event::RawPacket(raw) = event else {
            return None;
        };
        let RawPacket::RtcpRx(rtcp) = *raw else {
            return None;
        };
        Some(rtcp)
    })
}

/// Drains raw packet events and counts received SR requests for `ssrc`.
fn count_sr_req(rtc: &mut TestRtc, ssrc: Ssrc) -> usize {
    drain_rtcp_rx(rtc)
        .filter(|rtcp| matches!(rtcp, Rtcp::SrReq(req) if req.ssrc == ssrc))
        .count()
}
