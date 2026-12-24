use std::fmt;
use std::str::from_utf8;

use crate::NonCryptographicRng;

// deliberate subset of ice-char, etc that are "safe"
const CHARS: &[u8] = b"abcdefghijklmnopqrstuvxyzABCDEFGHIJKLMNOPQRSTUVXYZ0123456789";

pub struct Id<const L: usize>([u8; L]);

impl<const L: usize> Id<L> {
    pub fn random() -> Id<L> {
        // A draw can be expensive, so make one for the whole id. Each character takes 32 bits
        // because fewer would noticeably favor some characters.
        let mut draws = [[0; 4]; L];
        NonCryptographicRng::fill(draws.as_flattened_mut());
        Id(draws.map(|draw| pick_char(u32::from_le_bytes(draw))))
    }

    pub fn into_array(self) -> [u8; L] {
        self.0
    }
}

/// Scales `draw` from the full `u32` range to an index into [`CHARS`].
fn pick_char(draw: u32) -> u8 {
    let index = (u64::from(draw) * CHARS.len() as u64) >> u32::BITS;
    CHARS[index as usize]
}

impl<const L: usize> Default for Id<L> {
    fn default() -> Self {
        Id::random()
    }
}

impl<const L: usize> fmt::Display for Id<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = from_utf8(&self.0).expect("ascii characters");
        write!(f, "{s}")
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn draws_map_evenly_onto_every_char() {
        let step = u32::MAX / CHARS.len() as u32;
        let picked: Vec<u8> = (0..CHARS.len() as u32)
            .map(|index| pick_char(index * step + step / 2))
            .collect();
        assert_eq!(picked, CHARS);
        assert_eq!(pick_char(0), CHARS[0]);
        assert_eq!(pick_char(u32::MAX), CHARS[CHARS.len() - 1]);
    }
}
