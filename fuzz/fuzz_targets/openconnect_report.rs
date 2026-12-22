//! The line openconnect's script writes to the root backend: it comes from a process running as the user, so any
//! text must be rejected or parsed without panicking, and what's accepted must hold only checked values.
#![no_main]

use archway_vpn::ocscript::{Reason, parse};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let Ok((reason, pushed)) = parse(text, &|_| {}) else {
        return;
    };
    let carries = matches!(reason, Reason::Connect | Reason::Reconnect);
    assert_eq!(pushed.is_some(), carries);
    if let Some(p) = pushed {
        assert!(p.dns.len() <= 3 && p.search.len() <= 6 && p.split.len() <= 256);
    }
});
