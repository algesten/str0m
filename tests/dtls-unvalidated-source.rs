//! Until the DTLS handshake completes, DTLS is only read from a source address that
//! ICE has validated.
#![cfg(any(
    feature = "aws-lc-rs",
    feature = "rust-crypto",
    feature = "openssl-dimpl",
    feature = "wincrypto",
    feature = "apple-crypto",
))]

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use netem::NetemConfig;
use str0m::channel::ChannelId;
use str0m::config::DtlsVersion;
use str0m::net::{Protocol, Receive};
use str0m::{Event, Input, Output, Reason, Rtc, RtcError};

mod common;
use common::{Peer, TestRtc, init_crypto_default, init_log, progress};

const VERSIONS: [DtlsVersion; 3] = [DtlsVersion::Dtls12, DtlsVersion::Dtls13, DtlsVersion::Auto];

const L_ADDR: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 1000);
const R_ADDR: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)), 2000);

/// An address no ICE agent in these tests has heard of.
const OUTSIDER: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 4444);

/// dimpl resends an unanswered flight after 1 s, give or take 25%. A handshake that
/// completes sooner than this did not wait for a resend.
const BEFORE_ANY_RETRANSMIT: Duration = Duration::from_millis(500);

/// A DTLS datagram from an address ICE knows nothing about does not reach DTLS. The
/// instance is left with the next timeout, and the reason for it, of one that received
/// nothing.
#[test]
fn dtls_from_unvalidated_source_does_not_reach_dtls() {
    init_log();
    init_crypto_default();

    for version in VERSIONS {
        for datagram in outsider_datagrams(version) {
            let now = Instant::now();
            let mut quiet = passive(version, now);
            let mut hit = passive(version, now);

            quiet.handle_input(Input::Timeout(now)).unwrap();
            inject(&mut hit, now, &datagram).unwrap();

            let expected = next_timeout(&mut quiet);
            assert_eq!(next_timeout(&mut hit), expected, "{version:?}");
            assert!(hit.is_alive(), "{version:?}");
        }
    }
}

/// The real handshake completes while an outsider sends DTLS to both peers at every
/// step of it, until each has connected.
#[test]
fn handshake_completes_despite_dtls_from_outsider() {
    init_log();
    init_crypto_default();

    for version in VERSIONS {
        let datagrams = outsider_datagrams(version);
        let (mut l, mut r, _) = negotiated_pair(version);

        // Latency spreads the handshake over many rounds of the loop below.
        let latency = NetemConfig::new().latency(Duration::from_millis(20));
        l.set_netem(latency);
        r.set_netem(latency);

        while !(l.is_connected() && r.is_connected()) {
            assert!(l.duration() < Duration::from_secs(10), "{version:?}");

            attack(&mut l, &datagrams);
            attack(&mut r, &datagrams);
            progress(&mut l, &mut r).unwrap();
        }
    }
}

/// With no latency between the peers, the client's first flight arrives before the
/// server's own check on the client's address is answered. It is replayed once that
/// check validates the address, so the handshake does not wait for the client to
/// retransmit.
#[test]
fn early_client_hello_is_replayed_once_ice_validates_its_source() {
    init_log();
    init_crypto_default();

    for version in VERSIONS {
        let (mut l, mut r, _) = negotiated_pair(version);

        while !(l.is_connected() && r.is_connected()) {
            progress(&mut l, &mut r).unwrap();
            assert!(l.duration() < BEFORE_ANY_RETRANSMIT, "{version:?}");
        }
    }
}

/// Once connected, DTLS authenticates its own input and is read from any source, as
/// before. Data channel data from a peer whose address changed still arrives.
#[test]
fn connected_dtls_is_read_from_any_source() {
    init_log();
    init_crypto_default();

    for version in VERSIONS {
        let (mut l, mut r, cid) = negotiated_pair(version);
        while l.channel(cid).is_none() || r.channel(cid).is_none() {
            progress(&mut l, &mut r).unwrap();
        }

        l.channel(cid).unwrap().write(true, b"moved").unwrap();
        let now = r.last;
        for datagram in dtls_transmits(&mut l) {
            inject(&mut r, now, &datagram).unwrap();
        }

        let received = events(&mut r)
            .iter()
            .any(|e| matches!(e, Event::ChannelData(d) if d.data == b"moved"));
        assert!(received, "{version:?}");
    }
}

/// What an outsider can send to end a session before it connects: a ClientHello,
/// a plaintext fatal alert (handshake_failure) and a plaintext close_notify.
fn outsider_datagrams(version: DtlsVersion) -> [Vec<u8>; 3] {
    [
        foreign_client_hello(version),
        plaintext_alert(2, 40),
        plaintext_alert(1, 0),
    ]
}

/// The ClientHello of a client that is not the peer under test.
fn foreign_client_hello(version: DtlsVersion) -> Vec<u8> {
    let (mut client, mut server, _) = negotiated_pair(version);
    let mut now = client.last;

    for _ in 0..100 {
        now += Duration::from_millis(10);
        // Only the client speaks DTLS before it has heard from the server.
        if let Some(client_hello) = relay(&mut client, &mut server, now) {
            return client_hello;
        }
        relay(&mut server, &mut client, now);
    }

    panic!("the client sent no ClientHello");
}

/// Offerer (DTLS client) and answerer (DTLS server) with one data channel, negotiated
/// but not yet connected.
fn negotiated_pair(version: DtlsVersion) -> (TestRtc, TestRtc, ChannelId) {
    let mut l = TestRtc::new_with_config(Peer::Left, |c| c.set_dtls_version(version));
    let mut r = TestRtc::new_with_config(Peer::Right, |c| c.set_dtls_version(version));

    l.add_host_candidate(L_ADDR);
    r.add_host_candidate(R_ADDR);

    let mut change = l.sdp_api();
    let cid = change.add_channel("ch".into());
    let (offer, pending) = change.apply().unwrap();
    let answer = r.sdp_api().accept_offer(offer).unwrap();
    l.sdp_api().accept_answer(pending, answer).unwrap();

    (l, r, cid)
}

/// Delivers what `from` has to send to `to`, up to its first DTLS datagram, which is
/// returned instead.
fn relay(from: &mut Rtc, to: &mut Rtc, now: Instant) -> Option<Vec<u8>> {
    from.handle_input(Input::Timeout(now)).unwrap();

    loop {
        let transmit = match from.poll_output().unwrap() {
            Output::Timeout(_) => return None,
            Output::Event(_) => continue,
            Output::Transmit(transmit) => transmit,
        };
        if is_dtls(&transmit.contents) {
            return Some(transmit.contents.to_vec());
        }
        let receive = (&transmit).try_into().unwrap();
        to.handle_input(Input::Receive(now, receive)).unwrap();
    }
}

fn is_dtls(datagram: &[u8]) -> bool {
    (20..64).contains(&datagram[0])
}

/// A plaintext (epoch 0) alert record.
fn plaintext_alert(level: u8, description: u8) -> Vec<u8> {
    let mut record = vec![21, 0xfe, 0xfd, 0, 0]; // alert, DTLS 1.2, epoch 0
    record.extend_from_slice(&[0, 0, 0, 0, 0, 1]); // record sequence
    record.extend_from_slice(&[0, 2, level, description]);
    record
}

/// A DTLS server that is started and has no ICE state at all.
fn passive(version: DtlsVersion, now: Instant) -> Rtc {
    let mut rtc = Rtc::builder().set_dtls_version(version).build(now);
    rtc.direct_api().start_dtls(false).unwrap();
    rtc
}

/// Hands `rtc` a datagram that claims to come from [`OUTSIDER`]. The destination is
/// not read for DTLS.
fn inject(rtc: &mut Rtc, now: Instant, datagram: &[u8]) -> Result<(), RtcError> {
    let receive = Receive {
        proto: Protocol::Udp,
        source: OUTSIDER,
        destination: R_ADDR,
        contents: datagram.try_into().unwrap(),
    };
    rtc.handle_input(Input::Receive(now, receive))
}

fn next_timeout(rtc: &mut Rtc) -> (Instant, Reason) {
    loop {
        if let Output::Timeout(at) = rtc.poll_output().unwrap() {
            return (at, rtc.last_timeout_reason());
        }
    }
}

/// Sends the outsider's datagrams to `rtc` for as long as it has not connected.
fn attack(rtc: &mut TestRtc, datagrams: &[Vec<u8>]) {
    if rtc.is_connected() {
        return;
    }
    let now = rtc.last;
    for datagram in datagrams {
        inject(rtc, now, datagram).unwrap();
    }
}

/// The DTLS datagrams `rtc` has ready to send.
fn dtls_transmits(rtc: &mut Rtc) -> Vec<Vec<u8>> {
    let mut datagrams = Vec::new();
    loop {
        match rtc.poll_output().unwrap() {
            Output::Timeout(_) => return datagrams,
            Output::Transmit(t) if is_dtls(&t.contents) => datagrams.push(t.contents.to_vec()),
            _ => {}
        }
    }
}

/// The events `rtc` has ready.
fn events(rtc: &mut Rtc) -> Vec<Event> {
    let mut events = Vec::new();
    loop {
        match rtc.poll_output().unwrap() {
            Output::Timeout(_) => return events,
            Output::Event(event) => events.push(event),
            Output::Transmit(_) => {}
        }
    }
}
