use std::time::Instant;

use str0m::Rtc;
use str0m::change::SdpOffer;
use str0m::media::Mid;

mod common;
use common::init_crypto_default;

const OPUS: (u8, &str) = (111, "opus/48000/2");
const PCMU: (u8, &str) = (0, "PCMU/8000");
const PCMA: (u8, &str) = (8, "PCMA/8000");

/// An offer from a remote peer with one audio m-line per entry, offering the given codecs.
fn offer(sections: &[&[(u8, &str)]]) -> SdpOffer {
    let mids: Vec<String> = (0..sections.len()).map(|i| i.to_string()).collect();
    let mut sdp = format!(
        "v=0\r\n\
         o=- 1 0 IN IP4 0.0.0.0\r\n\
         s=-\r\n\
         t=0 0\r\n\
         a=fingerprint:sha-256 AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:\
         AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA\r\n\
         a=group:BUNDLE {}\r\n",
        mids.join(" ")
    );

    for (i, codecs) in sections.iter().enumerate() {
        let pts: Vec<String> = codecs.iter().map(|(pt, _)| pt.to_string()).collect();
        sdp.push_str(&format!(
            "m=audio 9 UDP/TLS/RTP/SAVPF {}\r\n\
             c=IN IP4 0.0.0.0\r\n\
             a=sendrecv\r\n\
             a=mid:{i}\r\n\
             a=ice-ufrag:00000000\r\n\
             a=ice-pwd:00000000000000000000000000000000\r\n\
             a=setup:actpass\r\n\
             a=rtcp-mux\r\n",
            pts.join(" ")
        ));
        for (pt, map) in *codecs {
            sdp.push_str(&format!("a=rtpmap:{pt} {map}\r\n"));
        }
    }

    SdpOffer::from_sdp_string(&sdp).unwrap()
}

fn rtc() -> Rtc {
    init_crypto_default();
    Rtc::builder()
        .clear_codecs()
        .enable_opus(true, false)
        .enable_pcmu(true, false)
        .enable_pcma(true, false)
        .build(Instant::now())
}

/// Accept the offer and return the PTs of the answer m-line for each mid, in order.
fn answer_pts(rtc: &mut Rtc, offer: SdpOffer) -> Vec<Vec<u8>> {
    let answer = rtc.sdp_api().accept_offer(offer).unwrap();
    let sdp = answer.to_sdp_string();

    sdp.lines()
        .filter_map(|l| l.strip_prefix("m=audio "))
        .map(|l| {
            let pts = l.split(' ').skip(2);
            pts.map(|p| p.parse().unwrap()).collect()
        })
        .collect()
}

fn remote_pts(rtc: &Rtc, mid: usize) -> Vec<u8> {
    let mid: Mid = mid.to_string().as_str().into();
    let media = rtc.media(mid).unwrap();
    media.remote_pts().iter().map(|p| **p).collect()
}

#[test]
fn reoffer_removing_a_codec_is_not_answered_with_it() {
    let mut rtc = rtc();

    let first = answer_pts(&mut rtc, offer(&[&[OPUS, PCMU, PCMA]]));
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].len(), 3);

    let second = answer_pts(&mut rtc, offer(&[&[OPUS, PCMU]]));
    assert_eq!(second, vec![vec![111, 0]]);
    assert_eq!(remote_pts(&rtc, 0), vec![111, 0]);
}

#[test]
fn reoffer_adding_a_codec_back_is_answered_with_it() {
    let mut rtc = rtc();

    answer_pts(&mut rtc, offer(&[&[OPUS]]));
    assert_eq!(remote_pts(&rtc, 0), vec![111]);

    let second = answer_pts(&mut rtc, offer(&[&[OPUS, PCMA]]));
    assert_eq!(second, vec![vec![111, 8]]);
    assert_eq!(remote_pts(&rtc, 0), vec![111, 8]);
}

#[test]
fn reoffer_applies_to_the_media_it_describes() {
    let mut rtc = rtc();

    answer_pts(&mut rtc, offer(&[&[OPUS, PCMU], &[PCMA, OPUS]]));
    assert_eq!(remote_pts(&rtc, 0), vec![111, 0]);
    assert_eq!(remote_pts(&rtc, 1), vec![8, 111]);

    // Only the second m-line changes.
    answer_pts(&mut rtc, offer(&[&[OPUS, PCMU], &[PCMA]]));
    assert_eq!(remote_pts(&rtc, 0), vec![111, 0]);
    assert_eq!(remote_pts(&rtc, 1), vec![8]);
}

#[test]
fn reoffer_is_idempotent() {
    let mut rtc = rtc();

    let first = answer_pts(&mut rtc, offer(&[&[PCMU, OPUS]]));
    let again = answer_pts(&mut rtc, offer(&[&[PCMU, OPUS]]));
    assert_eq!(first, again);
    assert_eq!(remote_pts(&rtc, 0), vec![0, 111]);
}

#[test]
fn reoffer_remapping_a_locked_pt_is_ignored() {
    let mut rtc = rtc();

    answer_pts(&mut rtc, offer(&[&[OPUS, PCMU]]));

    // Opus moves to PT 100 and is no longer the locked PT 111. PCMU is unchanged.
    let moved = answer_pts(&mut rtc, offer(&[&[(100, OPUS.1), PCMU]]));
    assert_eq!(moved, vec![vec![0]]);
    assert_eq!(remote_pts(&rtc, 0), vec![0]);

    // Nothing usable left: the previous PTs stay in place.
    let only_moved = answer_pts(&mut rtc, offer(&[&[(100, OPUS.1)]]));
    assert_eq!(only_moved, vec![vec![0]]);
    assert_eq!(remote_pts(&rtc, 0), vec![0]);
}

#[test]
fn reoffer_result_does_not_depend_on_earlier_offers() {
    let all: &[(u8, &str)] = &[OPUS, PCMU, PCMA];
    let variants: [&[(u8, &str)]; 4] = [all, &[PCMA, OPUS], &[OPUS], &[PCMU, PCMA]];

    for target in variants {
        let fresh = answer_pts(&mut rtc(), offer(&[target]));

        for earlier in variants {
            let mut rtc = rtc();
            answer_pts(&mut rtc, offer(&[earlier]));
            let reoffered = answer_pts(&mut rtc, offer(&[target]));
            assert_eq!(reoffered, fresh, "{earlier:?} then {target:?}");
        }
    }
}
