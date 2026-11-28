//! The age v1 header: parsing, serialisation, and the header MAC.

use std::io::{self, Read};

use base64::{prelude::BASE64_STANDARD_NO_PAD, Engine};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{DecryptError, FileKey};

const VERSION_LINE: &str = "age-encryption.org/v1";
/// Header limits, the same as Go age's, so both sides accept and refuse the same files:
/// the whole header, the stanza count and the arguments of one stanza.
pub(crate) const MAX_HEADER: usize = 2 << 20;
pub(crate) const MAX_STANZAS: usize = 1024;
pub(crate) const MAX_ARGS: usize = 128;
const MAC_LEN: usize = 32;

/// A recipient stanza: a tag, arguments and a body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stanza {
    /// The first stanza argument, which names the recipient type.
    pub tag: String,
    /// The remaining arguments.
    pub args: Vec<String>,
    /// The decoded body.
    pub body: Vec<u8>,
}

pub(crate) struct Header {
    pub(crate) stanzas: Vec<Stanza>,
    /// The bytes the MAC covers: through the `---` mark.
    pub(crate) mac_input: Vec<u8>,
    pub(crate) mac: [u8; MAC_LEN],
}

fn hmac_key(file_key: &FileKey) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, file_key.expose())
        .expand(b"header", &mut key[..])
        .expect("32 bytes is a valid HKDF output length");
    key
}

pub(crate) fn compute_mac(file_key: &FileKey, mac_input: &[u8]) -> [u8; MAC_LEN] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&hmac_key(file_key)[..])
        .expect("HMAC accepts any key length");
    mac.update(mac_input);
    mac.finalize().into_bytes().into()
}

pub(crate) fn verify_mac(header: &Header, file_key: &FileKey) -> Result<(), DecryptError> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&hmac_key(file_key)[..])
        .expect("HMAC accepts any key length");
    mac.update(&header.mac_input);
    mac.verify_slice(&header.mac)
        .map_err(|_| DecryptError::InvalidMac)
}

/// A stanza tag or argument is one or more visible ASCII characters: no space, no control
/// character, nothing that could end the line or start another one.
fn valid_word(w: &str) -> bool {
    !w.is_empty() && w.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Checks a stanza that a recipient returned before it is written into a header.
pub(crate) fn validate_stanza(s: &Stanza) -> bool {
    valid_word(&s.tag) && s.args.len() <= MAX_ARGS && s.args.iter().all(|a| valid_word(a))
}

/// Serialises the header for `stanzas`, including the MAC line. Returns `None` if a stanza is
/// not valid, there are too many, or the header would exceed what a reader accepts.
pub(crate) fn write_header(stanzas: &[Stanza], file_key: &FileKey) -> Option<Vec<u8>> {
    if stanzas.is_empty() || stanzas.len() > MAX_STANZAS || !stanzas.iter().all(validate_stanza) {
        return None;
    }
    let mut out = format!("{VERSION_LINE}\n").into_bytes();
    for s in stanzas {
        out.extend_from_slice(b"-> ");
        out.extend_from_slice(s.tag.as_bytes());
        for a in &s.args {
            out.push(b' ');
            out.extend_from_slice(a.as_bytes());
        }
        out.push(b'\n');
        let body = BASE64_STANDARD_NO_PAD.encode(&s.body);
        let mut rest = body.as_bytes();
        while rest.len() >= 64 {
            out.extend_from_slice(&rest[..64]);
            out.push(b'\n');
            rest = &rest[64..];
        }
        // The final line is shorter than 64 columns and may be empty.
        out.extend_from_slice(rest);
        out.push(b'\n');
        if out.len() > MAX_HEADER {
            return None;
        }
    }
    out.extend_from_slice(b"---");
    let mac = compute_mac(file_key, &out);
    out.push(b' ');
    out.extend_from_slice(BASE64_STANDARD_NO_PAD.encode(mac).as_bytes());
    out.push(b'\n');
    (out.len() <= MAX_HEADER).then_some(out)
}

/// Reads one LF-terminated line without reading past it.
fn read_line<R: Read>(r: &mut R, raw: &mut Vec<u8>) -> Result<Vec<u8>, DecryptError> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match r.read(&mut byte) {
            Ok(0) => return Err(DecryptError::InvalidHeader),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(DecryptError::Io(e)),
        }
        raw.push(byte[0]);
        if raw.len() > MAX_HEADER {
            return Err(DecryptError::InvalidHeader);
        }
        if byte[0] == b'\n' {
            return Ok(line);
        }
        line.push(byte[0]);
    }
}

fn is_base64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/'
}

/// Decodes canonical unpadded base64: no padding, no stray trailing bits.
pub(crate) fn decode_b64(s: &[u8]) -> Option<Vec<u8>> {
    if !s.iter().all(|b| is_base64_char(*b)) {
        return None;
    }
    BASE64_STANDARD_NO_PAD.decode(s).ok()
}

pub(crate) fn read_header<R: Read>(r: &mut R) -> Result<Header, DecryptError> {
    let mut raw = Vec::new();
    let version = read_line(r, &mut raw)?;
    if version != VERSION_LINE.as_bytes() {
        return Err(if version.starts_with(b"age-encryption.org/") {
            DecryptError::UnknownFormat
        } else {
            DecryptError::InvalidHeader
        });
    }

    let mut stanzas = Vec::new();
    loop {
        let start = raw.len();
        let line = read_line(r, &mut raw)?;
        if let Some(rest) = line.strip_prefix(b"-> ") {
            let mut parts = rest.split(|b| *b == b' ');
            let mut words = Vec::new();
            for p in &mut parts {
                // Arguments are one or more visible ASCII characters.
                if p.is_empty() || !p.iter().all(|b| (0x21..=0x7e).contains(b)) {
                    return Err(DecryptError::InvalidHeader);
                }
                words.push(String::from_utf8_lossy(p).into_owned());
            }
            // The tag is the first word; the rest are arguments.
            let tag = words.remove(0);
            if words.len() > MAX_ARGS || stanzas.len() >= MAX_STANZAS {
                return Err(DecryptError::InvalidHeader);
            }

            let mut b64 = Vec::new();
            loop {
                // `raw` carries the running total, so the cap bounds the whole header.
                let body_line = read_line(r, &mut raw)?;
                if body_line.len() > 64 || !body_line.iter().all(|b| is_base64_char(*b)) {
                    return Err(DecryptError::InvalidHeader);
                }
                b64.extend_from_slice(&body_line);
                if body_line.len() < 64 {
                    break;
                }
            }
            let body = decode_b64(&b64).ok_or(DecryptError::InvalidHeader)?;
            stanzas.push(Stanza {
                tag,
                args: words,
                body,
            });
        } else if let Some(rest) = line.strip_prefix(b"--- ") {
            if stanzas.is_empty() || rest.len() != 43 {
                return Err(DecryptError::InvalidHeader);
            }
            let mac = decode_b64(rest).ok_or(DecryptError::InvalidHeader)?;
            let mac: [u8; MAC_LEN] = mac.try_into().map_err(|_| DecryptError::InvalidHeader)?;
            // The MAC covers the header up to and including the `---` mark.
            raw.truncate(start + 3);
            return Ok(Header {
                stanzas,
                mac_input: raw,
                mac,
            });
        } else {
            return Err(DecryptError::InvalidHeader);
        }
    }
}
