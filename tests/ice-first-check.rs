//! A full ICE agent must start its checks on its own, even when nothing else
//! ever wakes the `Rtc` (an ICE-lite peer never sends checks of its own).

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use str0m::media::{Direction, MediaKind};
use str0m::{Candidate, Input, Output, Rtc, RtcConfig};

mod common;
use common::init_crypto_default;

fn host(a: [u8; 4], port: u16) -> Candidate {
    Candidate::host((Ipv4Addr::from(a), port).into(), "udp").unwrap()
}

/// Drain output until the next timeout. Returns (transmits, timeout).
fn drain(rtc: &mut Rtc) -> (usize, Instant) {
    let mut sent = 0;
    loop {
        match rtc.poll_output().unwrap() {
            Output::Timeout(t) => return (sent, t),
            Output::Transmit(_) => sent += 1,
            Output::Event(_) => {}
        }
    }
}

fn ice_lite_offer(now: Instant, media: bool) -> str0m::change::SdpOffer {
    let mut l = RtcConfig::new().set_ice_lite(true).build(now);
    l.add_local_candidate(host([1, 1, 1, 1], 1000));
    let mut ch = l.sdp_api();
    if media {
        ch.add_media(MediaKind::Video, Direction::RecvOnly, None, None, None);
    } else {
        ch.add_channel("ch".into());
    }
    ch.apply().unwrap().0
}

/// Run the documented loop for the answerer: drain, feed the timeout back.
fn assert_first_check_is_sent(media: bool) {
    init_crypto_default();
    let now = Instant::now();
    let offer = ice_lite_offer(now, media);

    let mut r = Rtc::new(now);
    r.add_local_candidate(host([2, 2, 2, 2], 2000));
    r.sdp_api().accept_offer(offer).unwrap();

    let (mut sent, mut timeout) = drain(&mut r);
    assert!(
        sent > 0 || timeout < now + Duration::from_secs(1),
        "no check sent and next timeout is {:?} away",
        timeout - now
    );

    // Follow the run loop: the returned timeout is fed straight back.
    if sent == 0 {
        r.handle_input(Input::Timeout(timeout)).unwrap();
        (sent, timeout) = drain(&mut r);
    }
    assert!(sent > 0, "the first binding request was never sent");

    // After the first tick the regular ICE scheduler takes over: the run loop
    // settles on a finite, ICE-paced retry instead of spinning at one instant.
    for _ in 0..3 {
        if timeout > now {
            break;
        }
        r.handle_input(Input::Timeout(timeout)).unwrap();
        (_, timeout) = drain(&mut r);
    }
    assert!(timeout > now, "must not spin at the same instant");
    assert!(timeout < now + Duration::from_secs(10));
}

#[test]
fn full_ice_answerer_sends_first_check_to_ice_lite_media_offer() {
    assert_first_check_is_sent(true);
}

#[test]
fn full_ice_answerer_sends_first_check_to_ice_lite_channel_offer() {
    assert_first_check_is_sent(false);
}

#[test]
fn ice_lite_never_asks_for_an_immediate_timeout() {
    init_crypto_default();
    let now = Instant::now();

    // Offerer is full ICE, answerer is ICE-lite and must stay quiet.
    let mut l = Rtc::new(now);
    l.add_local_candidate(host([1, 1, 1, 1], 1000));
    let mut ch = l.sdp_api();
    ch.add_channel("ch".into());
    let (offer, _pending) = ch.apply().unwrap();

    let mut r = RtcConfig::new().set_ice_lite(true).build(now);
    r.add_local_candidate(host([2, 2, 2, 2], 2000));
    r.sdp_api().accept_offer(offer).unwrap();

    let (sent, timeout) = drain(&mut r);
    assert_eq!(sent, 0, "ICE-lite does not send checks");
    assert!(timeout >= now + Duration::from_secs(1));
}

#[test]
fn no_immediate_timeout_without_remote_candidates() {
    init_crypto_default();
    let now = Instant::now();
    let mut r = Rtc::new(now);
    r.add_local_candidate(host([2, 2, 2, 2], 2000));
    let (sent, timeout) = drain(&mut r);
    assert_eq!(sent, 0);
    assert!(timeout >= now + Duration::from_secs(1));
}
