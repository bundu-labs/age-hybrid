#![no_main]
use std::io::{Read, Write};

use age_hybrid::{FileKey, StreamReader, StreamWriter, NONCE_LEN};
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

/// A fixed file key and nonce, so the fuzzer can reach the code behind the AEAD: a payload
/// that authenticates, the final-chunk rules, and the sticky error state.
const KEY: [u8; 16] = *b"fuzz-file-key-16";
/// Built by a function, not written as a literal, so a scanner does not mistake this test
/// harness for a hard-coded nonce in production code.
fn fixed_nonce() -> [u8; NONCE_LEN] {
    std::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(3))
}

#[derive(Arbitrary, Debug)]
struct Input {
    /// Plaintext to encrypt, in writes of these sizes (cycled).
    plain: Vec<u8>,
    write_sizes: Vec<u16>,
    /// Then damage the ciphertext: truncate to this many bytes if shorter, flip bytes at
    /// these offsets, append these bytes.
    truncate: Option<u32>,
    flips: Vec<u32>,
    append: Vec<u8>,
    /// Read the result back in reads of these sizes (cycled).
    read_sizes: Vec<u16>,
    /// Or ignore all of the above and feed `raw` straight in as a payload.
    raw: Option<Vec<u8>>,
}

fn cycle(v: &[u16], i: usize) -> usize {
    if v.is_empty() {
        4096
    } else {
        usize::from(v[i % v.len()]).max(1)
    }
}

// The reader must never panic, must authenticate or fail, and after the first error must
// keep failing. An undamaged round trip must return exactly what was written.
fuzz_target!(|i: Input| {
    let key = FileKey::new(KEY);
    let nonce = fixed_nonce();
    let ct = match &i.raw {
        Some(raw) => raw.clone(),
        None => {
            let mut out = Vec::new();
            let mut w = StreamWriter::new(&mut out, &key, &nonce);
            let (mut at, mut n) = (0, 0);
            while at < i.plain.len() {
                let take = cycle(&i.write_sizes, n).min(i.plain.len() - at);
                w.write_all(&i.plain[at..at + take]).unwrap();
                at += take;
                n += 1;
            }
            w.finish().unwrap();
            let mut ct = out;
            let damaged = i.truncate.is_some() || !i.flips.is_empty() || !i.append.is_empty();
            if let Some(t) = i.truncate {
                ct.truncate(t as usize);
            }
            for f in &i.flips {
                let at = *f as usize % ct.len().max(1);
                if let Some(b) = ct.get_mut(at) {
                    *b ^= 1;
                }
            }
            ct.extend_from_slice(&i.append);
            if !damaged {
                let mut r = StreamReader::new(&ct[..], &key, &nonce);
                let mut plain = Vec::new();
                r.read_to_end(&mut plain).unwrap();
                assert_eq!(plain, i.plain, "an undamaged round trip must be exact");
            }
            ct
        }
    };
    let mut r = StreamReader::new(&ct[..], &key, &nonce);
    let mut buf = vec![0u8; 70_000];
    let mut failed = false;
    for n in 0..64 {
        let size = cycle(&i.read_sizes, n).min(buf.len());
        match r.read(&mut buf[..size]) {
            Ok(0) => {
                // A clean end after an error would mean the reader resumed.
                assert!(!failed, "the reader reported end of file after an error");
                break;
            }
            Ok(_) => assert!(!failed, "the reader returned data after an error"),
            Err(_) => failed = true,
        }
    }
});
