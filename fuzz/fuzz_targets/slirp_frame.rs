#![no_main]
use libfuzzer_sys::fuzz_target;
use rsb_net::{EgressPolicy, SlirpBridge};

fuzz_target!(|data: &[u8]| {
    let pol = EgressPolicy::default()
        .allow_domain("*.example.com")
        .expect("valid wildcard policy");
    let mut bridge = SlirpBridge::new(pol);
    bridge.ingest_guest_frame(data.to_vec());
    bridge.poll(10);
    while bridge.next_host_frame().is_some() {}
});
