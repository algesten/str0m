use super::{FeedbackMessageType, RtcpHeader, RtcpPacket, TransportType};
use super::{RtcpType, Ssrc};

/// Sender Report request (RTCP-SR-REQ, PT=205 FMT=5).
///
/// Asks the sender of a stream to send a Sender Report as soon as possible.
///
/// Definition: <https://www.rfc-editor.org/rfc/rfc6051#section-3.2>
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrReq {
    /// Sender of this feedback. Mostly irrelevant, but part of RTCP packets.
    pub sender_ssrc: Ssrc,
    /// The SSRC a Sender Report is requested for.
    pub ssrc: Ssrc,
}

impl RtcpPacket for SrReq {
    fn header(&self) -> RtcpHeader {
        RtcpHeader {
            rtcp_type: RtcpType::TransportLayerFeedback,
            feedback_message_type: FeedbackMessageType::TransportFeedback(
                TransportType::SenderReportRequest,
            ),
            words_less_one: (self.length_words() - 1) as u16,
        }
    }

    fn length_words(&self) -> usize {
        // header
        // sender SSRC
        // media SSRC
        3
    }

    fn write_to(&self, buf: &mut [u8]) -> usize {
        self.header().write_to(&mut buf[..4]);
        buf[4..8].copy_from_slice(&self.sender_ssrc.to_be_bytes());
        buf[8..12].copy_from_slice(&self.ssrc.to_be_bytes());
        12
    }
}

impl<'a> TryFrom<&'a [u8]> for SrReq {
    type Error = &'static str;

    fn try_from(buf: &'a [u8]) -> Result<Self, Self::Error> {
        if buf.len() != 8 {
            return Err("SR-REQ body must be 8 bytes");
        }

        let sender_ssrc = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]).into();
        let ssrc = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]).into();

        Ok(SrReq { sender_ssrc, ssrc })
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::rtp_::Rtcp;
    use std::collections::VecDeque;

    #[test]
    fn sr_req_roundtrip() {
        let req = SrReq {
            sender_ssrc: 1.into(),
            ssrc: 2.into(),
        };
        let mut buf = vec![0; 12];
        let n = Rtcp::SrReq(req.clone()).write_to(&mut buf);
        assert_eq!(&buf[..n], &[0x85, 0xcd, 0x00, 0x02, 0, 0, 0, 1, 0, 0, 0, 2]);

        let mut parsed = VecDeque::new();
        Rtcp::read_packet(&buf[..n], &mut parsed);
        assert_eq!(parsed.pop_front(), Some(Rtcp::SrReq(req)));
    }

    #[test]
    fn sr_req_has_no_feedback_control_information() {
        let two_ssrcs_and_one_fci_word = [0; 12];
        assert!(SrReq::try_from(two_ssrcs_and_one_fci_word.as_slice()).is_err());
    }
}
