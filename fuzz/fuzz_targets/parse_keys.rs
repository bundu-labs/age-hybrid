#![no_main]
use libfuzzer_sys::fuzz_target;

// Parsing untrusted identity and recipient strings must never panic.
fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = s.parse::<age_hybrid::Identity>();
        let _ = s.parse::<age_hybrid::Recipient>();
    }
});
