/// Byte replacements applied to an RTP payload while it is serialized.
///
/// An application that forwards one payload to many receivers often needs to rewrite a few bytes
/// of the codec's payload descriptor for each of them, such as a picture number. The patch lets
/// all receivers share the payload. It is fixed-size and never changes payload length.
///
/// For VP8, [`Vp8Descriptor::patch`][crate::rtp::Vp8Descriptor::patch] finds the places. For
/// other codecs, the caller locates them and uses [`PayloadPatch::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayloadPatch {
    len: u8,
    offsets: [u8; MAX_PATCH_BYTES],
    bytes: [u8; MAX_PATCH_BYTES],
}

/// Enough for a VP8 payload descriptor: two PictureID bytes, TL0PICIDX and KEYIDX.
const MAX_PATCH_BYTES: usize = 4;

impl PayloadPatch {
    /// Create a patch from `(offset, byte)` pairs for a payload of `payload_len` bytes.
    ///
    /// Returns `None` if there are more than 4 pairs, or if an offset is outside the payload or
    /// above 255. The patch must only be used with payloads of at least `payload_len` bytes.
    pub fn new(payload_len: usize, replacements: &[(usize, u8)]) -> Option<Self> {
        let in_reach = payload_len.min(usize::from(u8::MAX) + 1);
        let all_in_reach = replacements.iter().all(|(offset, _)| *offset < in_reach);
        if replacements.len() > MAX_PATCH_BYTES || !all_in_reach {
            return None;
        }

        let mut patch = Self::empty();
        for (offset, byte) in replacements {
            patch.push(*offset, *byte);
        }

        Some(patch)
    }

    pub(crate) fn empty() -> Self {
        Self {
            len: 0,
            offsets: [0; MAX_PATCH_BYTES],
            bytes: [0; MAX_PATCH_BYTES],
        }
    }

    pub(crate) fn push(&mut self, offset: usize, byte: u8) {
        let index = usize::from(self.len);
        debug_assert!(index < self.offsets.len());
        debug_assert!(offset <= usize::from(u8::MAX));

        self.offsets[index] = offset as u8;
        self.bytes[index] = byte;
        self.len += 1;
    }

    /// Copy `payload` into `dst` while applying the byte replacements.
    ///
    /// # Panics
    ///
    /// Panics if `dst` is not the same length as `payload`.
    pub(crate) fn copy_to(&self, payload: &[u8], dst: &mut [u8]) {
        assert_eq!(payload.len(), dst.len());

        dst.copy_from_slice(payload);

        for i in 0..usize::from(self.len) {
            dst[usize::from(self.offsets[i])] = self.bytes[i];
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn replaces_only_the_given_bytes() {
        let payload: Vec<u8> = (0..=255).collect();
        let patch = PayloadPatch::new(payload.len(), &[(1, 0xaa), (255, 0xbb)]).unwrap();
        let mut dst = vec![0; payload.len()];
        patch.copy_to(&payload, &mut dst);

        let mut expected = payload;
        expected[1] = 0xaa;
        expected[255] = 0xbb;
        assert_eq!(dst, expected);
    }

    #[test]
    fn rejects_replacements_that_do_not_fit() {
        assert!(PayloadPatch::new(3, &[(2, 0)]).is_some());
        assert!(PayloadPatch::new(3, &[(3, 0)]).is_none(), "past the end");
        assert!(PayloadPatch::new(1000, &[(256, 0)]).is_none(), "too far in");
        assert!(PayloadPatch::new(1000, &[(0, 0); 4]).is_some());
        assert!(PayloadPatch::new(1000, &[(0, 0); 5]).is_none(), "too many");
    }
}
