use std::time::{Duration, Instant, SystemTime};

use jiff::Timestamp;

pub(crate) trait TimestampExt {
    /// Like [`std::time::Instant::saturating_duration_since`].
    fn saturating_duration_since(&self, earlier: Timestamp) -> Duration;

    /// Like [`std::time::Instant::checked_duration_since`].
    fn checked_duration_since(&self, earlier: Timestamp) -> Option<Duration>;

    /// Duration since the UNIX epoch, zero for earlier timestamps.
    fn to_unix_duration(&self) -> Duration;

    /// Duration since the NTP epoch (1900-01-01).
    fn to_ntp_duration(&self) -> Duration;

    /// Convert to a SystemTime, clamped to the UNIX epoch.
    fn to_system_time(&self) -> SystemTime;
}

/// The same moment as `Instant` and `Timestamp`, for converting at the boundary to
/// dependencies that work with `Instant`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct InstantEpoch {
    pub instant: Instant,
    timestamp: Timestamp,
}

impl InstantEpoch {
    pub fn new(now: Timestamp) -> Self {
        InstantEpoch {
            instant: Instant::now(),
            timestamp: now,
        }
    }

    pub fn to_instant(self, t: Timestamp) -> Instant {
        let offset = t.duration_since(self.timestamp);
        let abs = offset.unsigned_abs();
        if offset.is_negative() {
            self.instant.checked_sub(abs).unwrap_or(self.instant)
        } else {
            self.instant + abs
        }
    }

    pub fn to_timestamp(self, i: Instant) -> Timestamp {
        if let Some(after) = i.checked_duration_since(self.instant) {
            self.timestamp.checked_add(after).unwrap_or(Timestamp::MAX)
        } else {
            let before = self.instant.duration_since(i);
            self.timestamp.checked_sub(before).unwrap_or(Timestamp::MIN)
        }
    }
}

pub trait SystemTimeExt {
    /// Convert an ntp_64 as seen in SR to a SystemTime.
    fn from_ntp_64(v: u64) -> SystemTime;

    /// Convert a SystemTime to ntp_64.
    fn as_ntp_64(&self) -> u64;
}

// RTP spec "wallclock" uses NTP time, which starts at 1900-01-01.
//
// https://tools.ietf.org/html/rfc868
//
// 365 days * 70 years + 17 leap year days
// (365 * 70 + 17) * 86400 = 2208988800
const SECS_1900: u64 = 2_208_988_800;
const MICROS_1900: u64 = SECS_1900 * 1_000_000;

/// 2^32 as float.
const F32: f64 = 4_294_967_296.0;

impl TimestampExt for Timestamp {
    fn saturating_duration_since(&self, earlier: Timestamp) -> Duration {
        self.checked_duration_since(earlier)
            .unwrap_or(Duration::ZERO)
    }

    fn checked_duration_since(&self, earlier: Timestamp) -> Option<Duration> {
        Duration::try_from(self.duration_since(earlier)).ok()
    }

    fn to_unix_duration(&self) -> Duration {
        self.saturating_duration_since(Timestamp::UNIX_EPOCH)
    }

    fn to_ntp_duration(&self) -> Duration {
        self.to_unix_duration() + Duration::from_micros(MICROS_1900)
    }

    fn to_system_time(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + self.to_unix_duration()
    }
}

impl SystemTimeExt for SystemTime {
    fn from_ntp_64(v: u64) -> SystemTime {
        // https://tools.ietf.org/html/rfc3550#section-4
        // Wallclock time (absolute date and time) is represented using the
        // timestamp format of the Network Time Protocol (NTP), which is in
        // seconds relative to 0h UTC on 1 January 1900 [4]. The full
        // resolution NTP timestamp is a 64-bit unsigned fixed-point number with
        // the integer part in the first 32 bits and the fractional part in the
        // last 32 bits.
        let secs_ntp = (v as f64) / F32;

        // Shift to UNIX EPOCH
        let secs_epoch = secs_ntp - SECS_1900 as f64;

        // Duration not allowed to be negative
        let secs_dur = Duration::try_from_secs_f64(secs_epoch).unwrap_or(Duration::ZERO);

        // Time in SystemTime
        SystemTime::UNIX_EPOCH + secs_dur
    }

    fn as_ntp_64(&self) -> u64 {
        let secs_epoch = if let Ok(value) = self.duration_since(SystemTime::UNIX_EPOCH) {
            value.as_secs_f64() + SECS_1900 as f64
        } else {
            0.0
        };

        (secs_epoch * F32) as u64
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn ntp_64_from_to() {
        let now = SystemTime::now();
        let ntp = now.as_ntp_64();
        let now2 = SystemTime::from_ntp_64(ntp);
        let abs = if now > now2 {
            now.duration_since(now2)
        } else {
            now2.duration_since(now)
        };
        assert!(abs.unwrap() < Duration::from_millis(1));
    }

    #[test]
    fn from_ntp_64_zero() {
        let s = SystemTime::from_ntp_64(0);
        assert_eq!(
            s.duration_since(SystemTime::UNIX_EPOCH).unwrap(),
            Duration::ZERO
        );
    }

    #[test]
    fn from_ntp_64_val1() {
        let s = SystemTime::from_ntp_64((3971792775u64 << 32) | 4184015405u64);
        match s.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(n) => assert_eq!(n.as_micros(), 1762803975974166),
            Err(_) => panic!("Cannot calculate unix epoch"),
        }
    }
}
