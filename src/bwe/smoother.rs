use std::collections::VecDeque;
use std::time::Duration;

use jiff::Timestamp;

use crate::rtp_::Bitrate;
use crate::util::TimestampExt;

/// Time window for averaging estimate changes.
const ESTIMATE_WINDOW: Duration = Duration::from_secs(3);

type TimeBitrate = (Timestamp, Bitrate);

const TOLERANCE: f64 = 0.05;

/// Smooths BWE estimates by averaging over a time window.
pub struct EstimateSmoother {
    estimates: VecDeque<TimeBitrate>,
    maybe_emit: bool,
    emitted: Option<Bitrate>,
}

impl EstimateSmoother {
    pub fn new() -> Self {
        Self {
            estimates: VecDeque::new(),
            maybe_emit: false,
            emitted: None,
        }
    }

    /// Record a new estimate and update the smoothed average.
    pub fn record(&mut self, now: Timestamp, estimate: Bitrate) {
        // Did value change from previous?
        let do_update = self.estimates.back().map(|b| b.1) != Some(estimate);

        if do_update {
            self.maybe_emit = true;
            self.estimates.push_back((now, estimate));
        }

        // Remove entries older than the window.
        while let Some((time, _)) = self.estimates.front() {
            if now.saturating_duration_since(*time) > ESTIMATE_WINDOW {
                // Keep last entry
                if self.estimates.len() == 1 {
                    break;
                }

                self.maybe_emit = true;
                self.estimates.pop_front();
            } else {
                break;
            }
        }
    }

    /// Poll for an estimate to emit. Returns Some only when there's a new value to emit.
    pub fn poll(&mut self, smoothing: bool) -> Option<Bitrate> {
        if !self.maybe_emit {
            return None;
        }

        let &(_, latest) = self.estimates.back()?;

        let rate: Bitrate = if smoothing {
            let total: f64 = self.estimates.iter().map(|b| b.1.as_f64()).sum();
            (total / self.estimates.len() as f64).into()
        } else {
            latest
        };

        // This forces emitting if we have the first ever value, or a last
        // where the rest of the window is gone (estimates stop coming).
        let force = self.estimates.len() == 1 && self.emitted != Some(rate);

        // Emit if we deviate enough from previously emitted.
        let deviate = if let Some(emitted) = self.emitted {
            !in_tolerance(emitted, rate)
        } else {
            true
        };

        self.maybe_emit = false;

        // Are we not to emit?
        if !force && !deviate {
            return None;
        }

        self.emitted = Some(rate);
        Some(rate)
    }
}

fn in_tolerance(b1: Bitrate, b2: Bitrate) -> bool {
    let min = b1 * (1.0 - TOLERANCE);
    let max = b1 * (1.0 + TOLERANCE);
    b2 > min && b2 < max
}

#[cfg(test)]
mod test {
    use super::*;

    const T0: Timestamp = Timestamp::UNIX_EPOCH;

    fn emitted(smoothing: bool, steps: &[(u64, u64)]) -> Vec<Option<Bitrate>> {
        let mut smoother = EstimateSmoother::new();
        let now = T0;
        steps
            .iter()
            .map(|&(ms, kbps)| {
                smoother.record(now + Duration::from_millis(ms), Bitrate::kbps(kbps));
                smoother.poll(smoothing)
            })
            .collect()
    }

    #[test]
    fn smoothing_emits_the_mean_of_the_window() {
        assert_eq!(
            emitted(true, &[(0, 500), (2000, 1700)]),
            [Some(Bitrate::kbps(500)), Some(Bitrate::kbps(1100))]
        );
    }

    #[test]
    fn without_smoothing_emits_a_rise_at_once() {
        assert_eq!(
            emitted(false, &[(0, 500), (2000, 1700)]),
            [Some(Bitrate::kbps(500)), Some(Bitrate::kbps(1700))]
        );
    }

    #[test]
    fn without_smoothing_holds_back_changes_within_tolerance() {
        assert_eq!(
            emitted(false, &[(0, 1000), (100, 1040)]),
            [Some(Bitrate::kbps(1000)), None]
        );
    }

    #[test]
    fn without_smoothing_emits_a_held_back_change_once_it_is_alone_in_the_window() {
        assert_eq!(
            emitted(false, &[(0, 1000), (100, 1040), (3200, 1040)]),
            [Some(Bitrate::kbps(1000)), None, Some(Bitrate::kbps(1040))]
        );
    }
}
