#![no_main]
use std::io::Read;

use libfuzzer_sys::fuzz_target;

// An arbitrary byte string as an age file must never panic the hybrid-only decrypt.
fuzz_target!(|data: &[u8]| {
    let id = age_hybrid::Identity::from_seed([7; 32]);
    if let Ok(mut r) = age_hybrid::decrypt(data, &id) {
        let mut sink = Vec::new();
        let _ = r.read_to_end(&mut sink);
    }
});
