//! Sans-IO network emulator inspired by Linux netem.
//!
//! This crate provides a network emulator that can simulate:
//! - Latency and jitter
//! - Packet loss (random or bursty via Gilbert-Elliot model)
//! - Packet duplication
//! - Packet reordering
//! - Rate limiting
//!
//! # Sans-IO Pattern
//!
//! This implementation follows the Sans-IO pattern: packets go in with timestamps,
//! and decisions come out (drop, delay, duplicate). The caller handles actual I/O
//! and timing.
//!
//! # Example
//!
//! ```
//! use std::time::{Duration, Instant};
//! use str0m_netem::{Netem, NetemConfig, Input, Output, LossModel, RandomLoss, Probability};
//!
//! let config = NetemConfig::new()
//!     .latency(Duration::from_millis(50))
//!     .jitter(Duration::from_millis(10))
//!     .loss(RandomLoss::new(Probability::new(0.01)))
//!     .seed(42);
//!
//! let mut netem: Netem<Vec<u8>> = Netem::new(config);
//!
//! // Send a packet
//! let now = Instant::now();
//! netem.handle_input(Input::Packet(now, vec![1, 2, 3]));
//!
//! // Poll for output
//! while let Some(output) = netem.poll_output() {
//!     match output {
//!         Output::Timeout(when) => {
//!             // Wait until `when` and call handle_input with Input::Timeout
//!         }
//!         Output::Packet(data) => {
//!             // Send the packet
//!         }
//!     }
//! }
//! ```

// Avoid rewriting existing code: nested conditions are often more readable than long if-chains.
#![allow(clippy::collapsible_if)]

mod config;
mod loss;

pub use config::{Bitrate, DataSize, GilbertElliot, Link};
pub use config::{LossModel, NetemConfig, Probability, RandomLoss};

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use fastrand::Rng;

use loss::LossState;

/// Sans-IO network emulator.
pub struct Netem<T> {
    config: NetemConfig,
    rng: Rng,
    loss_state: LossState,

    /// Packets in delivery order: first those that the link has started to transmit, then those
    /// that wait for it.
    queue: VecDeque<QueuedPacket<T>>,

    /// Last delay value for correlation.
    last_delay: Duration,

    /// When the link finishes the last packet it started to transmit (for rate limiting).
    link_free_at: Option<Instant>,

    /// Counter for reordering (every N packets, one gets reordered).
    reorder_counter: u32,

    /// Current time from the last input.
    current_time: Option<Instant>,

    /// Whether we've already returned a timeout for the next packet.
    timeout_pending: bool,

    /// Whether there is a previous packet to reorder before.
    can_reorder: bool,
}

impl<T: Clone + WithLen> Netem<T> {
    /// Create a new network emulator with the given configuration.
    pub fn new(config: NetemConfig) -> Self {
        let rng = Rng::with_seed(config.seed);

        let loss_state = LossState::new(&config.loss);

        Self {
            config,
            rng,
            loss_state,
            queue: VecDeque::new(),
            last_delay: Duration::ZERO,
            link_free_at: None,
            reorder_counter: 0,
            current_time: None,
            timeout_pending: false,
            can_reorder: false,
        }
    }

    /// Handle an input event.
    pub fn handle_input(&mut self, input: Input<T>) {
        match input {
            Input::Timeout(now) => {
                self.progress_time(now);
                self.timeout_pending = false;
            }
            Input::Packet(now, data) => {
                self.progress_time(now);
                self.process_packet(now, data);
            }
        }
    }

    fn progress_time(&mut self, now: Instant) {
        if let Some(last_time) = self.current_time {
            if now < last_time {
                // Time does not go backwards.
                return;
            }
        }
        self.current_time = Some(now);
        self.start_transmissions();
    }

    /// Lets the link transmit every packet whose turn has come.
    fn start_transmissions(&mut self) {
        let Some(now) = self.current_time else {
            return;
        };
        let started = self.queue.partition_point(|p| p.send_at.is_some());
        for packet in self.queue.iter_mut().skip(started) {
            let start_at = packet.start_at(self.link_free_at);
            if start_at > now {
                return;
            }
            packet.send_at = Some(start_at + packet.latency);

            // A reordered packet shares the slot of the packet it overtook
            if let (Some(link), false) = (self.config.link, packet.reordered) {
                let tx_time = DataSize::from(packet.data.len()) / link.rate;
                self.link_free_at = Some(start_at + tx_time);
            }
        }
    }

    /// Poll for the next output event.
    ///
    /// Returns `None` when there are no more events to process.
    pub fn poll_output(&mut self) -> Option<Output<T>> {
        let now = self.current_time?;

        // Check if the next packet is ready to send
        if let Some(send_at) = self.next_send_at() {
            if send_at <= now {
                return self.queue.pop_front().map(|p| Output::Packet(p.data));
            }

            // Need to wait for the packet
            if !self.timeout_pending {
                self.timeout_pending = true;
                return Some(Output::Timeout(send_at));
            }
        }

        None
    }

    /// Returns when the next packet will be ready, if any.
    ///
    /// This can be used to decide which of multiple Netem instances
    /// should be polled next.
    pub fn poll_timeout(&self) -> Instant {
        self.next_send_at().unwrap_or_else(not_happening)
    }

    fn next_send_at(&self) -> Option<Instant> {
        let packet = self.queue.front()?;
        let expected = packet.start_at(self.link_free_at) + packet.latency;
        Some(packet.send_at.unwrap_or(expected))
    }

    /// Process an incoming packet.
    fn process_packet(&mut self, now: Instant, data: T) {
        // Check for packet loss
        if self
            .loss_state
            .should_lose(&self.config.loss, &mut self.rng)
        {
            return; // Packet dropped
        }

        // Check for duplication (process original first, then maybe duplicate)
        let should_duplicate = self.rng.f32() < self.config.duplicate.0;

        // Process the original packet
        self.enqueue_packet(now, data.clone());

        // Duplicate if needed
        if should_duplicate {
            self.enqueue_packet(now, data);
        }
    }

    /// Calculate delay and enqueue a packet.
    fn enqueue_packet(&mut self, now: Instant, data: T) {
        // Calculate delay with jitter
        let delay = self.calculate_delay();

        // Handle buffer overflow (tail drop)
        if let Some(link) = self.config.link {
            if self.waiting_bytes(now) + data.len() > link.buffer.as_bytes_usize() {
                return;
            }
        }

        let packet = QueuedPacket {
            // Jitter delays the packet before the link, latency after it
            link_ready_at: now + delay - self.config.latency,
            latency: self.config.latency,
            send_at: None,
            reordered: false,
            data,
        };

        // Determine if this packet should be reordered
        let should_reorder = if let Some(gap) = self.config.reorder_gap {
            self.reorder_counter += 1;
            if self.reorder_counter >= gap {
                self.reorder_counter = 0;
                // Can only reorder if we have a previous packet to reorder before
                self.can_reorder
            } else {
                false
            }
        } else {
            false
        };

        if should_reorder {
            self.enqueue_before_last(now, packet);
        } else {
            self.queue.push_back(packet);
            self.can_reorder = true;
        }
        self.start_transmissions();

        // Reset timeout pending since queue changed
        self.timeout_pending = false;
    }

    /// Bytes in the link buffer: packets that have reached the link and wait for it. Packets in
    /// propagation have left the buffer.
    fn waiting_bytes(&self, now: Instant) -> usize {
        self.queue
            .iter()
            .rev()
            .take_while(|p| p.send_at.is_none())
            .filter(|p| p.link_ready_at <= now)
            .map(|p| p.data.len())
            .sum()
    }

    /// Queues a packet to be sent at the same time as the last one, but ahead of it.
    fn enqueue_before_last(&mut self, now: Instant, packet: QueuedPacket<T>) {
        let Some(last) = self.queue.back() else {
            // The packet to overtake is already sent, so this one follows at once
            let send_at = Some(now);
            self.queue.push_back(QueuedPacket { send_at, ..packet });
            return;
        };
        let packet = QueuedPacket {
            link_ready_at: last.link_ready_at,
            latency: last.latency,
            send_at: last.send_at,
            reordered: true,
            data: packet.data,
        };
        self.queue.insert(self.queue.len() - 1, packet);
    }

    /// Calculate delay with jitter and correlation.
    fn calculate_delay(&mut self) -> Duration {
        let base = self.config.latency;
        let jitter = self.config.jitter;

        if jitter.is_zero() {
            return base;
        }

        // Generate correlated jitter
        let rho = self.config.delay_correlation.0;
        let jitter_nanos = jitter.as_nanos() as f32;

        // Random value in [-1, 1]
        let fresh_random = self.rng.f32() * 2.0 - 1.0;
        let last_normalized = if self.last_delay >= base {
            (self.last_delay - base).as_nanos() as f32 / jitter_nanos
        } else {
            -((base - self.last_delay).as_nanos() as f32 / jitter_nanos)
        };

        let jitter_factor = if rho == 0.0 {
            fresh_random
        } else {
            fresh_random * (1.0 - rho) + last_normalized.clamp(-1.0, 1.0) * rho
        };

        let jitter_nanos = (jitter_factor * jitter_nanos) as i64;
        let delay = if jitter_nanos >= 0 {
            base + Duration::from_nanos(jitter_nanos as u64)
        } else {
            base.saturating_sub(Duration::from_nanos((-jitter_nanos) as u64))
        };

        self.last_delay = delay;
        delay
    }

    /// Returns the number of packets currently queued.
    pub fn queue_len(&self) -> usize {
        self.queue.len()
    }

    /// Returns true if the queue is empty.
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Update the configuration without dropping queued packets.
    ///
    /// A new link rate applies from the time of the last input, also to packets that wait for the
    /// link. Pass [`Input::Timeout`] first if time has passed since, and poll again afterwards,
    /// since delivery times may have changed. Packets keep the latency and jitter they were
    /// queued with.
    ///
    /// Restarts the random sequence from [`NetemConfig::seed`] and resets loss state and
    /// correlation tracking. When a trace is replayed as a series of configurations, use a
    /// different seed for each, or every step drops packets in the same pattern.
    pub fn set_config(&mut self, config: NetemConfig) {
        self.change_link_rate(config.link.map(|link| link.rate));
        self.rng = Rng::with_seed(config.seed);
        self.loss_state = LossState::new(&config.loss);
        self.last_delay = Duration::ZERO;
        self.can_reorder = false;
        // Don't reset: reorder_counter, current_time
        // These affect packets already queued
        self.config = config;
        self.start_transmissions();
        self.timeout_pending = false;
    }

    /// Transmits the rest of the packet that is on the link at the new rate.
    fn change_link_rate(&mut self, new_rate: Option<Bitrate>) {
        let (Some(now), Some(old), Some(free_at)) =
            (self.current_time, self.config.link, self.link_free_at)
        else {
            return;
        };
        if free_at <= now || new_rate == Some(old.rate) {
            return;
        }
        // Without a link, or with a rate of zero, there is no rate limit.
        let factor = match new_rate {
            Some(rate) if !rate.is_zero() => old.rate.as_f64() / rate.as_f64(),
            _ => 0.0,
        };
        self.link_free_at = Some(now + (free_at - now).mul_f64(factor));
    }
}

/// Trait for getting the length of packet data (used for rate limiting).
pub trait WithLen {
    fn len(&self) -> usize;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<T: AsRef<[u8]>> WithLen for T {
    fn len(&self) -> usize {
        self.as_ref().len()
    }
}

/// Input events to the network emulator.
#[derive(Debug)]
pub enum Input<T> {
    /// A timeout has occurred at the given instant.
    Timeout(Instant),

    /// A packet arrived at the given instant with the given data.
    Packet(Instant, T),
}

/// Output events from the network emulator.
#[derive(Debug)]
pub enum Output<T> {
    /// Request a timeout at the given instant.
    Timeout(Instant),

    /// A packet is ready to be sent.
    Packet(T),
}

/// A queued packet waiting to be sent.
#[derive(Debug)]
struct QueuedPacket<T> {
    /// When the packet reaches the link.
    link_ready_at: Instant,

    /// Propagation delay after the link.
    latency: Duration,

    /// When this packet should be sent. Unknown until the link starts to transmit it, since the
    /// link rate may change before.
    send_at: Option<Instant>,

    /// Whether this packet overtook the one after it.
    reordered: bool,

    /// The packet data.
    data: T,
}

impl<T> QueuedPacket<T> {
    /// When a link that is busy until `link_free_at` starts to transmit this packet.
    fn start_at(&self, link_free_at: Option<Instant>) -> Instant {
        link_free_at.map_or(self.link_ready_at, |at| at.max(self.link_ready_at))
    }
}

fn not_happening() -> Instant {
    Instant::now() + Duration::from_secs(3600 * 24 * 365 * 10)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn instant() -> Instant {
        Instant::now()
    }

    #[test]
    fn test_passthrough() {
        let config = NetemConfig::default();
        let mut netem: Netem<Vec<u8>> = Netem::new(config);

        let now = instant();
        netem.handle_input(Input::Packet(now, vec![1, 2, 3]));

        let output = netem.poll_output();
        assert!(matches!(output, Some(Output::Packet(data)) if data == vec![1, 2, 3]));
        assert!(netem.poll_output().is_none());
    }

    #[test]
    fn test_latency() {
        let config = NetemConfig::new()
            .latency(Duration::from_millis(100))
            .seed(42);
        let mut netem: Netem<Vec<u8>> = Netem::new(config);

        let now = instant();
        netem.handle_input(Input::Packet(now, vec![1, 2, 3]));

        // Should get a timeout, not the packet
        let output = netem.poll_output();
        assert!(matches!(output, Some(Output::Timeout(t)) if t > now));

        // After the timeout, packet should be ready
        let later = now + Duration::from_millis(100);
        netem.handle_input(Input::Timeout(later));

        let output = netem.poll_output();
        assert!(matches!(output, Some(Output::Packet(data)) if data == vec![1, 2, 3]));
    }

    #[test]
    fn test_total_loss() {
        let config = NetemConfig::new()
            .loss(RandomLoss::new(Probability::ONE))
            .seed(42);
        let mut netem: Netem<Vec<u8>> = Netem::new(config);

        let now = instant();
        netem.handle_input(Input::Packet(now, vec![1, 2, 3]));

        assert!(netem.poll_output().is_none());
        assert!(netem.is_empty());
    }

    #[test]
    fn test_duplication() {
        let config = NetemConfig::new().duplicate(Probability::ONE).seed(42);
        let mut netem: Netem<Vec<u8>> = Netem::new(config);

        let now = instant();
        netem.handle_input(Input::Packet(now, vec![1, 2, 3]));

        // Should get two packets
        assert!(matches!(netem.poll_output(), Some(Output::Packet(_))));
        assert!(matches!(netem.poll_output(), Some(Output::Packet(_))));
        assert!(netem.poll_output().is_none());
    }

    #[test]
    fn test_rate_limiting() {
        // 8 kbps = 1000 bytes/sec, large buffer to avoid drops
        let config = NetemConfig::new()
            .link(Bitrate::kbps(8), DataSize::kbytes(10))
            .seed(42);
        let mut netem: Netem<Vec<u8>> = Netem::new(config);

        let now = instant();

        // Send 100 bytes
        netem.handle_input(Input::Packet(now, vec![0; 100]));

        // First packet should be immediate
        let output = netem.poll_output();
        assert!(matches!(output, Some(Output::Packet(_))));

        // Send another 100 bytes immediately after
        netem.handle_input(Input::Packet(now, vec![0; 100]));

        // Second packet should require a timeout (rate limited)
        let output = netem.poll_output();
        match output {
            Some(Output::Timeout(t)) => {
                // Should be delayed by ~100ms (100 bytes at 1000 bytes/sec)
                let delay = t - now;
                assert!(delay >= Duration::from_millis(90));
                assert!(delay <= Duration::from_millis(110));
            }
            _ => panic!("Expected timeout, got {:?}", output),
        }
    }

    #[test]
    fn test_reordering() {
        let config = NetemConfig::new()
            .latency(Duration::from_millis(100))
            .reorder_gap(3) // Every 3rd packet is reordered
            .seed(42);
        let mut netem: Netem<Vec<u8>> = Netem::new(config);

        let now = instant();

        // Send 3 packets
        netem.handle_input(Input::Packet(now, vec![1]));
        netem.handle_input(Input::Packet(now, vec![2]));
        netem.handle_input(Input::Packet(now, vec![3])); // This one should be reordered before packet 2

        // All packets are delayed by latency, so we get a timeout first
        let output = netem.poll_output();
        assert!(
            matches!(output, Some(Output::Timeout(t)) if t == now + Duration::from_millis(100))
        );

        // After the timeout, packets should be ready in reordered sequence: 1, 3, 2
        let later = now + Duration::from_millis(100);
        netem.handle_input(Input::Timeout(later));

        // Packet 1 comes first (lowest index)
        let output = netem.poll_output();
        assert!(matches!(output, Some(Output::Packet(data)) if data == vec![1]));

        // Packet 3 comes second (reordered before packet 2)
        let output = netem.poll_output();
        assert!(matches!(output, Some(Output::Packet(data)) if data == vec![3]));

        // Packet 2 comes last
        let output = netem.poll_output();
        assert!(matches!(output, Some(Output::Packet(data)) if data == vec![2]));
    }

    #[test]
    fn test_reordering_with_rate_limiting() {
        // 8 kbps = 1024 bytes/sec, large buffer to avoid drops
        let config = NetemConfig::new()
            .link(Bitrate::kbps(8), DataSize::kbytes(10))
            .reorder_gap(3) // Every 3rd packet is reordered
            .seed(42);
        let mut netem: Netem<Vec<u8>> = Netem::new(config);

        let now = instant();

        // Send 3 packets of 100 bytes each
        netem.handle_input(Input::Packet(now, vec![0; 100]));
        netem.handle_input(Input::Packet(now, vec![0; 100]));
        netem.handle_input(Input::Packet(now, vec![0; 100])); // Reordered

        // First packet should be immediate (no latency configured)
        let output = netem.poll_output();
        assert!(matches!(output, Some(Output::Packet(_))));

        // Next output should be a timeout (rate limited)
        // The reordered packet (3rd) shares the slot with packet 2
        let output = netem.poll_output();
        match output {
            Some(Output::Timeout(t)) => {
                // Should be delayed by ~100ms (100 bytes at 1000 bytes/sec)
                let delay = t - now;
                assert!(
                    delay >= Duration::from_millis(90),
                    "Reordered packet should respect rate limiting, got delay {:?}",
                    delay
                );
            }
            _ => panic!(
                "Expected timeout for rate-limited reordered packet, got {:?}",
                output
            ),
        }
    }

    #[test]
    fn test_gilbert_elliot_preset() {
        let config = NetemConfig::new()
            .loss(LossModel::GilbertElliot(GilbertElliot::wifi()))
            .seed(42);
        let mut netem: Netem<Vec<u8>> = Netem::new(config);

        let now = instant();
        let mut received = 0;
        let total = 1000;

        for i in 0..total {
            netem.handle_input(Input::Packet(now, vec![i as u8]));
            while let Some(output) = netem.poll_output() {
                if matches!(output, Output::Packet(_)) {
                    received += 1;
                }
            }
        }

        // WiFi preset should have ~1% loss, so ~990 received
        let loss_ratio = 1.0 - (received as f32 / total as f32);
        assert!(
            (0.005..=0.05).contains(&loss_ratio),
            "Loss ratio: {}",
            loss_ratio
        );
    }

    #[test]
    fn test_buffer_overflow_drops_packets() {
        // 80 kbps = 10KB/sec, tiny 100 byte buffer
        // This means only ~1 packet of 100 bytes can be queued
        let config = NetemConfig::new()
            .link(Bitrate::kbps(80), DataSize::bytes(100))
            .seed(42);
        let mut netem: Netem<Vec<u8>> = Netem::new(config);

        let now = instant();

        // Send 5 packets of 100 bytes each at once
        // Only the first should be accepted, rest should be dropped due to buffer overflow
        for i in 0..5 {
            netem.handle_input(Input::Packet(now, vec![i; 100]));
        }

        // Count how many packets we actually receive
        let mut received = 0;
        while let Some(output) = netem.poll_output() {
            match output {
                Output::Packet(_) => received += 1,
                Output::Timeout(t) => {
                    // Advance time to release next packet
                    netem.handle_input(Input::Timeout(t));
                }
            }
        }

        // With a 100 byte buffer and 100 byte packets, only 1-2 should fit
        assert!(
            received < 5,
            "Expected buffer overflow to drop packets, but received all {received}"
        );
        assert!(
            received >= 1,
            "Expected at least one packet to be delivered, got {received}"
        );
    }

    #[test]
    fn test_congestion_causes_delay_then_loss() {
        // 80 kbps = 10KB/sec, 500 byte buffer (~50ms worth at this rate)
        // This allows ~5 packets of 100 bytes each to be queued
        let config = NetemConfig::new()
            .link(Bitrate::kbps(80), DataSize::bytes(500))
            .seed(42);
        let mut netem: Netem<Vec<u8>> = Netem::new(config);

        let now = instant();

        // Send many packets to cause congestion and buffer overflow
        // 20 packets * 100 bytes = 2000 bytes, but buffer is only 500 bytes
        for i in 0..20 {
            netem.handle_input(Input::Packet(now, vec![i; 100]));
        }

        // First packet should be immediate (no queue yet)
        let first = netem.poll_output();
        assert!(matches!(first, Some(Output::Packet(_))));

        // Next should be a timeout (queued due to rate limiting)
        let second = netem.poll_output();
        match second {
            Some(Output::Timeout(t)) => {
                // Delay should be positive (congestion causing queue buildup)
                assert!(t > now, "Expected queuing delay");
            }
            _ => panic!("Expected timeout due to rate limiting"),
        }

        // Advance time to release all remaining packets
        // Send a dummy packet at a far future time to advance current_time
        let far_future = now + Duration::from_secs(10);
        netem.handle_input(Input::Packet(far_future, vec![]));

        // Count total packets received (including the first one we already got)
        let mut received = 1;
        while let Some(output) = netem.poll_output() {
            if matches!(output, Output::Packet(_)) {
                received += 1;
            }
        }

        // Should have lost some packets due to buffer overflow
        // With 500 byte buffer and 100 byte packets:
        // - First packet sent immediately (no queue)
        // - 5 more packets can be buffered (500 bytes)
        // - Remaining 14 packets should be dropped
        // Expected: ~6 packets total (plus the dummy 0-byte packet)
        assert!(
            received < 20,
            "Expected buffer overflow to cause loss, but received all {received}"
        );
        assert!(
            received >= 5,
            "Expected some packets to get through, only got {received}"
        );
    }

    /// Sends 1000 byte packets at the given milliseconds and returns when each arrived.
    fn arrivals(netem: &mut Netem<Vec<u8>>, start: Instant, sent_at_ms: &[u64]) -> Vec<Duration> {
        let mut arrivals = Vec::new();
        for ms in sent_at_ms {
            let now = start + Duration::from_millis(*ms);
            arrivals.extend(deliver_until(netem, start, now));
            netem.handle_input(Input::Packet(now, vec![0; 1000]));
        }
        let end = start + Duration::from_secs(60);
        arrivals.extend(deliver_until(netem, start, end));
        arrivals
    }

    /// Delivers every packet due by `end` and returns when each arrived, relative to `start`.
    fn deliver_until(netem: &mut Netem<Vec<u8>>, start: Instant, end: Instant) -> Vec<Duration> {
        let mut arrivals = Vec::new();
        while netem.poll_timeout() <= end {
            let now = netem.poll_timeout();
            netem.handle_input(Input::Timeout(now));
            while let Some(Output::Packet(_)) = netem.poll_output() {
                arrivals.push(now - start);
            }
        }
        netem.handle_input(Input::Timeout(end));
        arrivals
    }

    fn millis(ms: &[u64]) -> Vec<Duration> {
        ms.iter().copied().map(Duration::from_millis).collect()
    }

    #[test]
    fn packets_in_flight_do_not_fill_the_link_buffer() {
        // 1 Mbps over a 2 Mbps link: nothing ever waits, so nothing may be dropped. At any time
        // 38 packets are in flight, more than the 10 that the buffer holds.
        let config = NetemConfig::new()
            .latency(Duration::from_millis(300))
            .link(Bitrate::mbps(2), DataSize::bytes(10_000));
        let mut netem = Netem::new(config);

        let sent_at: Vec<u64> = (0..250).map(|i| i * 8).collect();
        let arrivals = arrivals(&mut netem, instant(), &sent_at);

        assert_eq!(arrivals.len(), 250, "packets were dropped on an idle link");
        let expected: Vec<u64> = sent_at.iter().map(|ms| ms + 300).collect();
        assert_eq!(arrivals, millis(&expected));
    }

    #[test]
    fn a_full_link_buffer_drops_packets_regardless_of_latency() {
        // A burst of 10 packets: one goes onto the link, 3 fit in the buffer, 6 are dropped.
        for latency in [0, 300] {
            let config = NetemConfig::new()
                .latency(Duration::from_millis(latency))
                .link(Bitrate::mbps(1), DataSize::bytes(3000));
            let mut netem = Netem::new(config);

            let arrivals = arrivals(&mut netem, instant(), &[0; 10]);

            assert_eq!(arrivals, millis(&[0, 8, 16, 24].map(|ms| ms + latency)));
        }
    }

    #[test]
    fn a_rate_change_applies_to_waiting_packets() {
        // At 80 kbps a packet takes 100 ms. After 150 ms, the second packet is half way through and
        // the third and fourth wait.
        let buffer = DataSize::bytes(10_000);
        let cases = [
            (Bitrate::kbps(160), [0, 100, 175, 225]),
            (Bitrate::kbps(40), [0, 100, 250, 450]),
            (Bitrate::kbps(80), [0, 100, 200, 300]),
        ];
        for (rate, expected) in cases {
            let start = instant();
            let latency = NetemConfig::new().latency(Duration::from_millis(20));
            let mut netem = Netem::new(latency.link(Bitrate::kbps(80), buffer));
            for _ in 0..4 {
                netem.handle_input(Input::Packet(start, vec![0; 1000]));
            }
            let mut arrivals = deliver_until(&mut netem, start, start + Duration::from_millis(150));

            netem.set_config(latency.link(rate, buffer));
            arrivals.extend(deliver_until(
                &mut netem,
                start,
                start + Duration::from_secs(60),
            ));

            assert_eq!(arrivals, millis(&expected.map(|ms| ms + 20)), "at {rate}");
        }
    }

    #[test]
    fn a_slow_packet_does_not_block_the_link_after_the_rate_recovers() {
        // The packet has sent 1000 of its 8000 bits when the link goes from 10 kbps to 10 Mbps. The
        // other 7000 take 0.7 ms, not 700 ms.
        let start = instant();
        let buffer = DataSize::bytes(10_000);
        let mut netem = Netem::new(NetemConfig::new().link(Bitrate::kbps(10), buffer));
        netem.handle_input(Input::Packet(start, vec![0; 1000]));

        let recovered = start + Duration::from_millis(100);
        let mut arrivals = deliver_until(&mut netem, start, recovered);
        netem.set_config(NetemConfig::new().link(Bitrate::mbps(10), buffer));
        netem.handle_input(Input::Packet(recovered, vec![0; 1000]));
        arrivals.extend(deliver_until(
            &mut netem,
            start,
            start + Duration::from_secs(60),
        ));

        assert_eq!(arrivals, [Duration::ZERO, Duration::from_micros(100_700)]);
    }

    #[test]
    fn removing_the_link_releases_waiting_packets() {
        let start = instant();
        let link = NetemConfig::new().link(Bitrate::kbps(10), DataSize::bytes(10_000));
        let mut netem = Netem::new(link);
        for _ in 0..3 {
            netem.handle_input(Input::Packet(start, vec![0; 1000]));
        }
        let mut arrivals = deliver_until(&mut netem, start, start + Duration::from_millis(100));

        netem.set_config(NetemConfig::new());
        arrivals.extend(deliver_until(
            &mut netem,
            start,
            start + Duration::from_secs(60),
        ));

        assert_eq!(arrivals, millis(&[0, 100, 100]));
    }
}
