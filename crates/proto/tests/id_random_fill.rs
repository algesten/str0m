//! The fill is installed once per process, so this test needs its own binary.

use std::sync::atomic::{AtomicUsize, Ordering};

use str0m_proto::Id;

static FILLS: AtomicUsize = AtomicUsize::new(0);

fn counting_fill(buf: &mut [u8]) {
    FILLS.fetch_add(1, Ordering::Relaxed);
    for (value, byte) in (0..).zip(buf) {
        *byte = value;
    }
}

#[test]
fn an_id_takes_one_draw() {
    assert!(str0m_proto::set_fill(counting_fill));

    let id = Id::<30>::random().into_array();

    assert_eq!(FILLS.load(Ordering::Relaxed), 1);
    assert_ne!(id[0], id[29], "each character must use its own random bits");
}
