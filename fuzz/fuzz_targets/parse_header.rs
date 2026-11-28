#![no_main]
use libfuzzer_sys::fuzz_target;

// Parsing an arbitrary byte string as an age header must never panic.
fuzz_target!(|data: &[u8]| {
    let _ = age_hybrid::Decryptor::new(data);
});
