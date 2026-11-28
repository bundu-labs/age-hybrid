//! The age STREAM payload: 64 KiB ChaCha20-Poly1305 chunks.

use std::io::{self, Read, Write};

use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305,
};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::FileKey;

const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;
/// Length of the payload nonce that follows the header.
pub const NONCE_LEN: usize = 16;

fn payload_cipher(file_key: &FileKey, nonce: &[u8; NONCE_LEN]) -> ChaCha20Poly1305 {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(nonce), file_key.expose())
        .expand(b"payload", &mut key[..])
        .expect("32 bytes is a valid HKDF output length");
    ChaCha20Poly1305::new(&(*key).into())
}

/// The STREAM nonce: 11 bytes of big-endian chunk counter, then 1 byte that is 1 for the
/// final chunk. Built from the counter, so no constant array reaches the cipher.
fn chunk_nonce(counter: u64, last: bool) -> [u8; 12] {
    let v = (u128::from(counter) << 8) | u128::from(last);
    let b = v.to_be_bytes();
    <[u8; 12]>::try_from(&b[4..]).expect("the last 12 of 16 bytes")
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Encrypts to a writer. Call [`StreamWriter::finish`] or the file is truncated.
pub struct StreamWriter<W: Write> {
    inner: W,
    cipher: ChaCha20Poly1305,
    buf: Zeroizing<Vec<u8>>,
    counter: u64,
}

impl<W: Write> StreamWriter<W> {
    /// Encrypts to `inner` with a payload key derived from `file_key` and `nonce`. The nonce
    /// must be 16 fresh random bytes written to the file before the payload, and the file key
    /// must not be reused. [`crate::Encryptor`] does all of this; call this only to build a
    /// custom container.
    pub fn new(inner: W, file_key: &FileKey, nonce: &[u8; NONCE_LEN]) -> Self {
        Self {
            inner,
            cipher: payload_cipher(file_key, nonce),
            buf: Zeroizing::new(Vec::with_capacity(CHUNK + 1)),
            counter: 0,
        }
    }

    /// Seals the buffered bytes as one chunk (the final one if `last`), then clears the buffer.
    fn seal(&mut self, last: bool) -> io::Result<()> {
        let ct = self
            .cipher
            .encrypt(&chunk_nonce(self.counter, last).into(), &self.buf[..])
            .map_err(|_| invalid("encryption failed"))?;
        self.buf.zeroize();
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| invalid("too many chunks"))?;
        self.inner.write_all(&ct)
    }

    /// Writes the final chunk and returns the inner writer.
    pub fn finish(mut self) -> io::Result<W> {
        self.seal(true)?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for StreamWriter<W> {
    fn write(&mut self, mut data: &[u8]) -> io::Result<usize> {
        let total = data.len();
        // Linear in the input: fill the buffer to one chunk and seal it only when more data
        // arrives, so the last chunk can still be flagged final by `finish`. (Appending the
        // whole input and draining a chunk at a time would shift the rest each time.)
        while !data.is_empty() {
            if self.buf.len() == CHUNK {
                self.seal(false)?;
            }
            let n = (CHUNK - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..n]);
            data = &data[n..];
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Decrypts from a reader, verifying each chunk and the final flag.
pub struct StreamReader<R: Read> {
    inner: R,
    cipher: ChaCha20Poly1305,
    counter: u64,
    plain: Zeroizing<Vec<u8>>,
    pos: usize,
    /// One byte read ahead to learn whether the chunk in hand is the last.
    peek: Option<u8>,
    done: bool,
    /// Set by the first error: every later read fails the same way, never resumes.
    failed: bool,
}

impl<R: Read> StreamReader<R> {
    /// Decrypts from `inner`, which must be positioned just after the 16-byte nonce.
    pub fn new(inner: R, file_key: &FileKey, nonce: &[u8; NONCE_LEN]) -> Self {
        Self {
            inner,
            cipher: payload_cipher(file_key, nonce),
            counter: 0,
            plain: Zeroizing::new(Vec::new()),
            pos: 0,
            peek: None,
            done: false,
            failed: false,
        }
    }

    /// Reads up to `buf.len()` bytes, retrying short reads; returns the count.
    fn fill(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut n = 0;
        if let Some(b) = self.peek.take() {
            buf[0] = b;
            n = 1;
        }
        while n < buf.len() {
            match self.inner.read(&mut buf[n..]) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(n)
    }

    fn next_chunk(&mut self) -> io::Result<()> {
        let mut ct = vec![0u8; CHUNK + TAG];
        let n = self.fill(&mut ct)?;
        let last = if n == CHUNK + TAG {
            // A full chunk is final only if nothing follows it.
            let mut one = [0u8; 1];
            if self.fill(&mut one)? == 1 {
                self.peek = Some(one[0]);
                false
            } else {
                true
            }
        } else {
            true
        };
        if n < TAG {
            return Err(invalid("truncated payload"));
        }
        let plain = self
            .cipher
            .decrypt(&chunk_nonce(self.counter, last).into(), &ct[..n])
            .map_err(|_| invalid("payload authentication failed"))?;
        // An empty chunk is only valid as the sole chunk of an empty payload.
        if plain.is_empty() && self.counter > 0 {
            return Err(invalid("empty final chunk"));
        }
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| invalid("too many chunks"))?;
        self.plain = Zeroizing::new(plain);
        self.pos = 0;
        self.done = last;
        Ok(())
    }
}

impl<R: Read> Read for StreamReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.failed {
            return Err(invalid("payload previously failed"));
        }
        while self.pos == self.plain.len() {
            if self.done {
                return Ok(0);
            }
            if let Err(e) = self.next_chunk() {
                self.failed = true;
                return Err(e);
            }
        }
        let n = out.len().min(self.plain.len() - self.pos);
        out[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}
