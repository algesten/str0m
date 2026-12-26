use std::time::Instant;

use crate::rtp_::{Frequency, MediaTime};

/// Extends the 32-bit RTP timestamps of one SSRC to 64 bits.
#[derive(Debug, Default)]
pub(crate) struct MediaTimeExtender {
    reference: Option<MediaTimeReference>,
}

/// The extended time of the newest observed timestamp, and when it arrived.
#[derive(Debug, Clone, Copy)]
struct MediaTimeReference {
    ticks: i64,
    arrived_at: Instant,
}

impl MediaTimeExtender {
    /// Extend `timestamp` against the newest observed one.
    pub fn extend(&self, now: Instant, timestamp: u32, clock_rate: Frequency) -> MediaTime {
        let ticks = self.extended_ticks(now, timestamp, clock_rate);
        MediaTime::new(ticks as u64, clock_rate)
    }

    fn extended_ticks(&self, now: Instant, timestamp: u32, clock_rate: Frequency) -> i64 {
        let Some(reference) = self.reference else {
            return FIRST_CYCLE_START + timestamp as i64;
        };

        // While nothing arrived, the sender's clock either stopped or kept running.
        let since_arrival = now.saturating_duration_since(reference.arrived_at);
        let elapsed = MediaTime::from(since_arrival).rebase(clock_rate);
        let stopped = reference.ticks;
        let running = stopped.saturating_add(elapsed.numer() as i64);

        let if_stopped = nearest_extended_ticks(stopped, timestamp);
        let if_running = nearest_extended_ticks(running, timestamp);

        let ticks = if if_running.abs_diff(running) < if_stopped.abs_diff(stopped) {
            if_running
        } else {
            if_stopped
        };

        // Repeated steps back can use up the room below the first timestamp.
        if ticks < 0 {
            ticks.rem_euclid(1 << 32)
        } else {
            ticks
        }
    }

    /// Extend later timestamps against `timestamp`, which is from the newest packet.
    pub fn observe(&mut self, now: Instant, timestamp: u32, clock_rate: Frequency) {
        let ticks = self.extended_ticks(now, timestamp, clock_rate);

        // Padding repeats the newest timestamp, which says nothing of the sender's clock.
        if self.reference.is_none_or(|r| ticks != r.ticks) {
            self.reference = Some(MediaTimeReference {
                ticks,
                arrived_at: now,
            });
        }
    }
}

/// Extended time of timestamp zero in the first cycle. The cycle below leaves room for
/// timestamps from before the first observed one.
const FIRST_CYCLE_START: i64 = 1 << 32;

/// The ticks closest to `expected` that have `timestamp` as their lower 32 bits.
fn nearest_extended_ticks(expected: i64, timestamp: u32) -> i64 {
    let step = timestamp.wrapping_sub(expected as u32) as i32;
    expected.saturating_add(step as i64)
}
