//! Asking `Rtc::accepts()` before `Rtc::handle_input()` keeps data from an unknown address
//! away from the `Rtc`.
//!
//! Needs a DTLS that resends its first flight. The bundled OpenSSL DTLS does not.
#![cfg(any(
    feature = "aws-lc-rs",
    feature = "rust-crypto",
    feature = "openssl-dimpl",
    feature = "wincrypto",
    feature = "apple-crypto",
))]

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use str0m::net::{Protocol, Receive, Transmit};
use str0m::{Candidate, Input, Output, Rtc};

mod common;
use common::{init_crypto_default, init_log};

/// A peer's first DTLS datagram is not accepted before ICE has verified its address. A caller
/// that drops it connects after the resend. A caller that keeps it connects sooner.
#[test]
fn peers_connect_when_caller_asks_accepts_first() {
    init_log();
    init_crypto_default();

    let dropped = connect(Rejected::Drop);
    let kept = connect(Rejected::Keep);

    assert!(kept < dropped, "kept: {kept:?}, dropped: {dropped:?}");
}

/// Time until both peers have connected. An outsider's DTLS is never accepted on the way.
fn connect(rejected: Rejected) -> Duration {
    let start = Instant::now();
    let (mut l, mut r) = negotiated_pair(start, rejected);
    let mut now = start;
    let mut dtls_arrived = false;

    while !(l.rtc.is_connected() && r.rtc.is_connected()) {
        now += Duration::from_millis(5);
        assert!(now - start < Duration::from_secs(10), "{rejected:?}");

        l.handle(Input::Timeout(now), &mut r.inbox);
        r.handle(Input::Timeout(now), &mut l.inbox);
        while !(l.inbox.is_empty() && r.inbox.is_empty()) {
            l.receive(now, &mut r.inbox);
            lose_early_check_answers(&mut r.inbox, &mut dtls_arrived);
            r.receive(now, &mut l.inbox);
        }

        assert!(!l.rtc.accepts(&outsider_dtls(now, L_ADDR)), "{rejected:?}");
        assert!(!r.rtc.accepts(&outsider_dtls(now, R_ADDR)), "{rejected:?}");
    }

    // The early DTLS datagram case did occur.
    assert!(r.not_accepted > 0, "{rejected:?}");

    now - start
}

/// What the caller does with a datagram that `accepts()` rejects.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Rejected {
    Drop,
    Keep,
}

/// Offerer and answerer with one data channel, negotiated but not yet connected.
fn negotiated_pair(now: Instant, rejected: Rejected) -> (Side, Side) {
    let mut l = Rtc::new(now);
    let mut r = Rtc::new(now);

    l.add_local_candidate(Candidate::host(L_ADDR, "udp").unwrap());
    r.add_local_candidate(Candidate::host(R_ADDR, "udp").unwrap());

    let mut change = l.sdp_api();
    change.add_channel("ch".into());
    let (offer, pending) = change.apply().unwrap();
    let answer = r.sdp_api().accept_offer(offer).unwrap();
    l.sdp_api().accept_answer(pending, answer).unwrap();

    (Side::new(l, rejected), Side::new(r, rejected))
}

/// One `Rtc` and the caller's side of its socket.
struct Side {
    rtc: Rtc,
    rejected: Rejected,
    /// Datagrams on their way to `rtc`.
    inbox: VecDeque<Transmit>,
    /// The latest datagram `rtc` did not accept, under `Rejected::Keep`.
    kept: Option<Transmit>,
    /// Datagrams from the peer that `rtc` did not accept.
    not_accepted: usize,
}

impl Side {
    fn new(rtc: Rtc, rejected: Rejected) -> Self {
        Side {
            rtc,
            rejected,
            inbox: VecDeque::new(),
            kept: None,
            not_accepted: 0,
        }
    }

    /// Feeds `input` to `rtc` and queues what it sends on `out`.
    fn handle(&mut self, input: Input, out: &mut VecDeque<Transmit>) {
        self.rtc.handle_input(input).unwrap();

        loop {
            match self.rtc.poll_output().unwrap() {
                Output::Timeout(_) => return,
                Output::Transmit(transmit) => out.push_back(transmit),
                Output::Event(_) => {}
            }
        }
    }

    /// Offers each datagram in the inbox to `rtc`.
    fn receive(&mut self, now: Instant, out: &mut VecDeque<Transmit>) {
        while let Some(datagram) = self.inbox.pop_front() {
            if !self.offer(now, datagram, out) {
                continue;
            }

            // The accepted datagram may have verified the kept one's address.
            if let Some(kept) = self.kept.take() {
                self.offer(now, kept, out);
            }
        }
    }

    /// Feeds `datagram` to `rtc` if it accepts it. Returns whether it did.
    fn offer(&mut self, now: Instant, datagram: Transmit, out: &mut VecDeque<Transmit>) -> bool {
        let input = Input::Receive(now, (&datagram).try_into().unwrap());

        if !self.rtc.accepts(&input) {
            self.not_accepted += 1;
            if self.rejected == Rejected::Keep {
                self.kept = Some(datagram);
            }
            return false;
        }

        self.handle(input, out);
        true
    }
}

const L_ADDR: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 1000);
const R_ADDR: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)), 2000);

/// Drops STUN responses from `inbox` until the first DTLS datagram arrives there, so that
/// ICE cannot verify the peer's address before DTLS does.
fn lose_early_check_answers(inbox: &mut VecDeque<Transmit>, dtls_arrived: &mut bool) {
    inbox.retain(|datagram| {
        *dtls_arrived |= is_dtls(datagram);
        *dtls_arrived || !is_stun_response(datagram)
    });
}

fn is_dtls(datagram: &Transmit) -> bool {
    (20..64).contains(&datagram.contents[0])
}

fn is_stun_response(datagram: &Transmit) -> bool {
    datagram.contents[..2] == [1, 1]
}

/// A DTLS datagram for `destination` from an address ICE has not heard of.
fn outsider_dtls(now: Instant, destination: SocketAddr) -> Input<'static> {
    let receive = Receive {
        proto: Protocol::Udp,
        source: OUTSIDER,
        destination,
        contents: OUTSIDER_DTLS.try_into().unwrap(),
    };
    Input::Receive(now, receive)
}

const OUTSIDER: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 4444);

/// A plaintext DTLS alert, fatal handshake_failure.
const OUTSIDER_DTLS: &[u8] = &[21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 2, 40];
