//! Annex-B byte stream scanning shared by the H.264, H.265 and H.266 packetizers.

use memchr::memmem::Finder;

#[derive(Debug, Clone)]
pub(super) struct StartCodeFinder(Finder<'static>);

impl Default for StartCodeFinder {
    fn default() -> Self {
        Self(Finder::new(&[0, 0, 1]))
    }
}

impl StartCodeFinder {
    /// Start code location as `(index, length)` where every zero directly before the `01`
    /// belongs to the start code, or `(-1, -1)` when there is none.
    pub(super) fn next_start_code_greedy(&self, data: &[u8], start: usize) -> (isize, isize) {
        let Some(one) = self.find_start_code_one(data, start) else {
            return (-1, -1);
        };
        let zeros = data[start..one]
            .iter()
            .rev()
            .take_while(|&&b| b == 0)
            .count();
        ((one - zeros) as isize, zeros as isize + 1)
    }

    /// Finds the first `00 00 01` at or after `start` and returns the index of its `01` byte.
    fn find_start_code_one(&self, data: &[u8], start: usize) -> Option<usize> {
        let hay = data.get(start..)?;
        let at = self.0.find(hay)?;
        Some(start + at + 2)
    }

    /// Start code location as `(index, length)` with a length of 3 or 4, or `(-1, -1)`.
    pub(super) fn next_start_code_3_or_4(&self, data: &[u8], start: usize) -> (isize, isize) {
        let Some(one) = self.find_start_code_one(data, start) else {
            return (-1, -1);
        };
        let first_zero = one - 2;
        let has_leading_zero = first_zero > start && data[first_zero - 1] == 0;
        if has_leading_zero {
            return (first_zero as isize - 1, 4);
        }
        (first_zero as isize, 3)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn greedy_reference(nalu: &[u8], start: usize) -> (isize, isize) {
        let mut zero_count = 0;
        for (i, &b) in nalu[start..].iter().enumerate() {
            if b == 0 {
                zero_count += 1;
                continue;
            } else if b == 1 && zero_count >= 2 {
                return ((start + i - zero_count) as isize, zero_count as isize + 1);
            }
            zero_count = 0
        }
        (-1, -1)
    }

    fn three_or_four_reference(payload: &[u8], start: usize) -> (isize, isize) {
        let mut i = start;
        while i + 3 <= payload.len() {
            if payload[i] == 0 && payload[i + 1] == 0 {
                if payload[i + 2] == 1 {
                    return (i as isize, 3);
                }
                if i + 4 <= payload.len() && payload[i + 2] == 0 && payload[i + 3] == 1 {
                    return (i as isize, 4);
                }
            }
            i += 1;
        }
        (-1, -1)
    }

    #[test]
    fn matches_byte_wise_scan_on_adversarial_input() {
        let finder = StartCodeFinder::default();
        let mut x = 0x1234_5678_9abc_def1_u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for round in 0..20_000 {
            let len = (next() % 70) as usize;
            let alphabet = [2, 3, 4, 256][round % 4];
            let buf: Vec<u8> = (0..len).map(|_| (next() % alphabet) as u8).collect();
            for start in 0..=len {
                assert_eq!(
                    finder.next_start_code_greedy(&buf, start),
                    greedy_reference(&buf, start),
                    "greedy {buf:?} from {start}"
                );
                assert_eq!(
                    finder.next_start_code_3_or_4(&buf, start),
                    three_or_four_reference(&buf, start),
                    "3-or-4 {buf:?} from {start}"
                );
            }
        }
    }
}
