use std::net::Ipv4Addr;

use str0m::RtcError;
use str0m::change::SdpOffer;
use str0m::media::{Direction, MediaKind};

mod common;
use common::{Peer, TestRtc, init_crypto_default, init_log};

fn mid_for_section(sdp: &str, section: &str) -> String {
    let mut after = false;
    for line in sdp.lines() {
        if line.starts_with(section) {
            after = true;
            continue;
        }
        if after {
            if let Some(mid) = line.strip_prefix("a=mid:") {
                return mid.to_string();
            }
            if line.starts_with('m') {
                break;
            }
        }
    }
    panic!("no mid after {section} in:\n{sdp}");
}

/// An offer with a rejected `m=application` (port 0, mid out of BUNDLE)
/// must be answered the same way and must not start SCTP.
#[test]
fn rejected_application_in_offer_stays_rejected() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    let mut l = TestRtc::new_with_config(Peer::Left, |c| c.set_snap_enabled(true));
    let mut r = TestRtc::new(Peer::Right);

    l.add_host_candidate((Ipv4Addr::new(1, 1, 1, 1), 1000).into());
    r.add_host_candidate((Ipv4Addr::new(2, 2, 2, 2), 2000).into());

    let mut change = l.sdp_api();
    change.add_media(MediaKind::Video, Direction::SendRecv, None, None, None);
    change.add_channel("dc".into());
    let (offer, _pending) = change.apply().unwrap();

    let enabled_offer = offer.to_sdp_string();
    let mut offer_sdp = enabled_offer.clone();
    assert!(offer_sdp.contains("a=sctp-init:"));
    let video_mid = mid_for_section(&offer_sdp, "m=video");
    let app_mid = mid_for_section(&offer_sdp, "m=application");

    offer_sdp = offer_sdp.replace(
        &format!("a=group:BUNDLE {video_mid} {app_mid}"),
        &format!("a=group:BUNDLE {video_mid}"),
    );
    offer_sdp = offer_sdp.replace("m=application 9 ", "m=application 0 ");

    for offer_sdp in [&offer_sdp, &offer_sdp, &enabled_offer] {
        let offer = SdpOffer::from_sdp_string(offer_sdp).unwrap();
        let answer = r.rtc.sdp_api().accept_offer(offer)?;
        let answer_sdp = answer.to_sdp_string();
        let sections: Vec<_> = answer_sdp
            .lines()
            .filter(|line| line.starts_with("m="))
            .collect();

        assert_eq!(sections.len(), 2);
        assert!(sections[0].starts_with("m=video "));
        assert!(sections[1].starts_with("m=application 0 "));
        assert_eq!(mid_for_section(&answer_sdp, "m=application"), app_mid);
        assert!(
            answer_sdp
                .lines()
                .any(|line| line == format!("a=group:BUNDLE {video_mid}"))
        );
        assert!(!answer_sdp.contains("a=sctp-init:"));
        assert!(r.rtc.media(app_mid.as_str().into()).is_none());
    }

    let new_app = enabled_offer.replace(&app_mid, "other_app");
    let offer = SdpOffer::from_sdp_string(&new_app).unwrap();
    let result = r.rtc.sdp_api().accept_offer(offer);
    assert!(matches!(result, Err(RtcError::RemoteSdp(_))));

    let mut change = r.rtc.sdp_api();
    change.add_channel("still disabled".into());
    assert!(change.apply().is_none());

    Ok(())
}
