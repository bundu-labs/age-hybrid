#![no_main]
use std::cell::Cell;
use std::io::Read;

use libfuzzer_sys::fuzz_target;

const CAP: usize = 2 << 20;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const HEAD: &[u8] = b"age-encryption.org/v1\n-> X25519 AAAA\n";

/// A valid header start, then `unit` repeated forever, counting bytes taken.
struct Endless<'a> {
    unit: &'a [u8],
    pos: usize,
    taken: &'a Cell<usize>,
}

impl Read for Endless<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // A hard stop, so a parser without a cap ends with an error instead of running forever.
        if buf.is_empty() || self.unit.is_empty() || self.pos >= 4 * CAP {
            return Ok(0);
        }
        // Hand out at most 4 KiB at a time, as a socket might.
        let n = buf.len().min(4096);
        for b in &mut buf[..n] {
            *b = if self.pos < HEAD.len() {
                HEAD[self.pos]
            } else {
                self.unit[(self.pos - HEAD.len()) % self.unit.len()]
            };
            self.pos += 1;
        }
        self.taken.set(self.taken.get() + n);
        Ok(n)
    }
}

// However the input is shaped, the header parser must stop reading near the cap.
// Mode 0 repeats the raw input; mode 1 repeats a full 64-column base64 body line
// built from the input, the shape that never ends a stanza.
fuzz_target!(|data: &[u8]| {
    let Some((mode, rest)) = data.split_first() else {
        return;
    };
    let unit: Vec<u8> = if mode % 2 == 0 {
        rest.to_vec()
    } else {
        let mut line: Vec<u8> = (0..64)
            .map(|i| ALPHABET[usize::from(rest.get(i).copied().unwrap_or(0)) % 64])
            .collect();
        line.push(b'\n');
        line
    };
    let taken = Cell::new(0);
    let r = Endless {
        unit: &unit,
        pos: 0,
        taken: &taken,
    };
    let _ = age_hybrid::Decryptor::new(r);
    // The cap plus one read of slack.
    assert!(taken.get() <= CAP + 4096, "read {}", taken.get());
});
