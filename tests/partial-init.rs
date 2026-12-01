use jiff::Timestamp;

use str0m::{Output, Rtc, RtcError};

const T0: Timestamp = Timestamp::UNIX_EPOCH;

/// Regression test for a panic when SCTP was started and attempted to transmit data before DTLS was started.
#[test]
pub fn sctp_without_dtls() -> Result<(), RtcError> {
    let mut rtc = Rtc::new(T0);

    rtc.direct_api().start_sctp(true).unwrap();
    loop {
        // Internally, SCTP is polled for output and returns a `Transmit`, which is passed to DTLS.
        if matches!(rtc.poll_output()?, Output::Timeout(_)) {
            break;
        }
    }

    Ok(())
}
