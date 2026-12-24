//! Simple BWE tests under different network conditions (cellular, WiFi).

use std::time::Duration;

use netem::{Bitrate, NetemConfig};
use str0m::RtcError;

use crate::common::{BweTestContext, Step, connect_with_bwe};
use crate::common::{init_crypto_default, init_log};

// Test bitrate layers
pub const LAYER_LOW: Bitrate = Bitrate::kbps(250);
pub const LAYER_MID: Bitrate = Bitrate::kbps(750);
pub const LAYER_TOP: Bitrate = Bitrate::kbps(1_500);

// Standard ramp-up test plan
pub const RAMP_UP_SINGLE: &[Step] = &[
    Step::Conditions {
        description: "Startup conditions",
        config: NetemConfig::new(),
    },
    Step::Media {
        description: "Low layer ramping up to mid",
        desired_bitrate: LAYER_MID,
        media_send_rate: LAYER_LOW,
    },
    Step::Run {
        description: "Wait for mid",
        duration: Duration::from_secs(20),
    },
    Step::Check {
        description: "Check enough for mid",
        at_least: Bitrate::kbps(750),
    },
    Step::Media {
        description: "Mid layer ramping up to top",
        desired_bitrate: LAYER_TOP,
        media_send_rate: LAYER_MID,
    },
    Step::Run {
        description: "Wait for top",
        duration: Duration::from_secs(20),
    },
    Step::Check {
        description: "Check enough for top",
        at_least: Bitrate::kbps(1_500),
    },
    Step::Media {
        description: "Top layer",
        desired_bitrate: LAYER_TOP,
        media_send_rate: LAYER_TOP,
    },
    Step::Run {
        description: "Ensure top stabilizes",
        duration: Duration::from_secs(10),
    },
    Step::Check {
        description: "Top is stable",
        at_least: Bitrate::kbps(1_500),
    },
];
/// Burst loss lands on a different probe or layer step with every seed. One seed passes all three
/// checks about half of the time, whatever the code does, so check medians over several.
#[test]
pub fn bwe_cellular() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    let runs = std::thread::scope(|scope| {
        let seeds: Vec<_> = (1..=9)
            .map(|seed| scope.spawn(move || cellular_ramp_up(seed)))
            .collect();
        seeds
            .into_iter()
            .map(|seed| seed.join().unwrap())
            .collect::<Result<Vec<_>, _>>()
    })?;

    let checks = [
        ("ramp toward mid", Bitrate::kbps(500)),
        ("ramp toward top", Bitrate::kbps(900)),
        ("top while it is sent", LAYER_TOP),
    ];
    for (i, (description, at_least)) in checks.into_iter().enumerate() {
        let mut estimates: Vec<_> = runs.iter().map(|run| run[i]).collect();
        estimates.sort_by(|a, b| a.as_f64().total_cmp(&b.as_f64()));
        let median = estimates[estimates.len() / 2];
        assert!(
            median >= at_least,
            "{description}: {median} of {estimates:?}"
        );
    }

    Ok(())
}

/// The estimates after waiting for mid, after waiting for top, and after sending top.
fn cellular_ramp_up(seed: u64) -> Result<[Bitrate; 3], RtcError> {
    let (mut l, mut r) = connect_with_bwe(LAYER_LOW, LAYER_MID);
    let mut ctx = BweTestContext::new(&mut l, &mut r);
    l.set_netem(NetemConfig::cellular().seed(seed));
    r.set_netem(NetemConfig::cellular().seed(seed));

    let mut estimates = [Bitrate::ZERO; 3];
    let steps = [
        (LAYER_MID, LAYER_LOW, 76),
        (LAYER_TOP, LAYER_MID, 40),
        (LAYER_TOP, LAYER_TOP, 10),
    ];
    for (estimate, (desired, media, seconds)) in estimates.iter_mut().zip(steps) {
        l.bwe().set_bitrate(Bitrate::ZERO, desired);
        ctx.set_media_send_rate(media);
        let last = ctx.run_for_duration(&mut l, &mut r, Duration::from_secs(seconds))?;
        *estimate = last.expect("an estimate");
    }
    Ok(estimates)
}

#[test]
pub fn bwe_wifi_normal() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    // WiFi: 100 Mbps link, 5ms latency, ~1% loss
    let mut plan = RAMP_UP_SINGLE.to_vec();
    plan[0] = Step::Conditions {
        description: "WiFi conditions",
        config: NetemConfig::wifi().seed(42),
    };

    let (mut l, mut r) = connect_with_bwe(LAYER_LOW, LAYER_MID);

    let mut ctx = BweTestContext::new(&mut l, &mut r);

    ctx.run_plan(&mut l, &mut r, RAMP_UP_SINGLE)?;

    Ok(())
}

#[test]
pub fn bwe_wifi_congested() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    // Congested WiFi: 5 Mbps link, 10ms latency, ~10% loss
    let mut plan = RAMP_UP_SINGLE.to_vec();
    plan[0] = Step::Conditions {
        description: "Congested WiFi conditions",
        config: NetemConfig::congested().seed(42),
    };

    let (mut l, mut r) = connect_with_bwe(LAYER_LOW, LAYER_MID);

    let mut ctx = BweTestContext::new(&mut l, &mut r);

    ctx.run_plan(&mut l, &mut r, RAMP_UP_SINGLE)?;

    Ok(())
}
