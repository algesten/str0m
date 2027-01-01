use str0m::RtcError;
use str0m::media::MediaKind;
use str0m::rtp::Ssrc;

mod common;
use common::{connect_l_r, init_crypto_default, init_log};

#[test]
pub fn reset_stream_tx_is_found_by_new_ssrc() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();
    let (mut l, _r) = connect_l_r();
    let mid = "vid".into();
    let (old, old_rtx): (Ssrc, Ssrc) = (42.into(), 43.into());
    let (new, new_rtx): (Ssrc, Ssrc) = (84.into(), 85.into());

    l.direct_api().declare_media(mid, MediaKind::Video);
    l.direct_api()
        .declare_stream_tx(old, Some(old_rtx), mid, None);
    l.direct_api()
        .reset_stream_tx(mid, None, new, Some(new_rtx))
        .expect("stream to be reset");

    let mut api = l.direct_api();
    assert!(api.stream_tx(&old).is_none());
    assert_eq!(api.stream_tx(&new).map(|s| s.ssrc()), Some(new));
    assert!(api.remove_stream_tx(new));
    Ok(())
}

#[test]
pub fn reset_stream_tx_refuses_ssrc_of_another_stream() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();
    let (mut l, _r) = connect_l_r();
    let mid = "vid".into();
    let other_mid = "aud".into();
    let taken_rtx = Ssrc::from(85);
    let free = Ssrc::from(86);
    let (old, taken): (Ssrc, Ssrc) = (42.into(), 84.into());

    l.direct_api().declare_media(mid, MediaKind::Video);
    l.direct_api().declare_media(other_mid, MediaKind::Audio);
    l.direct_api().declare_stream_tx(old, None, mid, None);
    l.direct_api()
        .declare_stream_tx(taken, Some(taken_rtx), other_mid, None);

    let mut api = l.direct_api();
    for (primary, rtx) in [
        (taken, None),
        (taken_rtx, None),
        (free, Some(taken)),
        (free, Some(taken_rtx)),
        (free, Some(free)),
    ] {
        assert!(api.reset_stream_tx(mid, None, primary, rtx).is_none());
    }
    assert!(api.stream_tx(&free).is_none());
    assert_eq!(api.stream_tx(&taken).unwrap().rtx(), Some(taken_rtx));
    assert_eq!(api.stream_tx(&old).map(|s| s.ssrc()), Some(old));
    assert_eq!(api.stream_tx(&taken).map(|s| s.ssrc()), Some(taken));
    Ok(())
}
