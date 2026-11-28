//! The passphrase (scrypt) recipient, for password-protected files such as a
//! backed-up identity.
//!
//! An scrypt stanza must be the only stanza in a header, so this recipient
//! returns a label no other recipient shares, and the identity rejects a header
//! that holds anything else.

use std::collections::BTreeSet;
use std::fmt;

use base64::{prelude::BASE64_STANDARD_NO_PAD, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305,
};
use zeroize::{Zeroize, Zeroizing};

use crate::format::decode_b64;
use crate::{DecryptError, EncryptError, FileKey, Stanza};

const TAG: &str = "scrypt";
const SALT_PREFIX: &[u8] = b"age-encryption.org/v1/scrypt";
/// Work factor (log2 N) used when encrypting: about one second on a current CPU.
pub const DEFAULT_WORK_FACTOR: u8 = 18;
/// The highest work factor an identity accepts by default: about 2^20 scrypt iterations, a few
/// seconds and 1 GiB. Go age's default ceiling is 22; this is lower on purpose, since a file
/// chooses the work it makes the reader do. Raise it with [`Identity::max_work_factor`].
pub const DEFAULT_MAX_WORK_FACTOR: u8 = 20;

fn wrap_key(
    passphrase: &str,
    salt: &[u8; 16],
    log_n: u8,
) -> Result<ChaCha20Poly1305, &'static str> {
    let mut full = Vec::with_capacity(SALT_PREFIX.len() + 16);
    full.extend_from_slice(SALT_PREFIX);
    full.extend_from_slice(salt);
    let params = scrypt::Params::new(log_n, 8, 1).map_err(|_| "bad scrypt parameters")?;
    let mut key = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(passphrase.as_bytes(), &full, &params, &mut key[..])
        .map_err(|_| "scrypt failed")?;
    Ok(ChaCha20Poly1305::new(&(*key).into()))
}

/// A passphrase recipient. The passphrase is zeroized on drop and never printed.
pub struct Recipient {
    passphrase: Zeroizing<String>,
    work_factor: u8,
}

impl Recipient {
    /// A recipient with [`DEFAULT_WORK_FACTOR`].
    pub fn new(passphrase: &str) -> Self {
        Self::with_work_factor(passphrase, DEFAULT_WORK_FACTOR)
    }

    /// A recipient with an explicit work factor (log2 N). Low values are for tests only.
    pub fn with_work_factor(passphrase: &str, work_factor: u8) -> Self {
        Self {
            passphrase: Zeroizing::new(passphrase.to_owned()),
            work_factor,
        }
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("scrypt::Recipient(<redacted>)")
    }
}

impl crate::RecipientTrait for Recipient {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, BTreeSet<String>), EncryptError> {
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt)
            .map_err(|_| EncryptError::Io(std::io::Error::other("no randomness")))?;
        let mut tag = [0u8; 8];
        getrandom::fill(&mut tag)
            .map_err(|_| EncryptError::Io(std::io::Error::other("no randomness")))?;
        let cipher = wrap_key(&self.passphrase, &salt, self.work_factor)
            .map_err(|_| EncryptError::WrapFailed)?;
        let body = cipher
            .encrypt(&Default::default(), &file_key.expose()[..])
            .map_err(|_| EncryptError::WrapFailed)?;
        // A label unique to this recipient, so age's equal-labels rule stops it being mixed.
        let label: String = tag.iter().map(|b| format!("{b:02x}")).collect();
        Ok((
            vec![Stanza {
                tag: TAG.to_owned(),
                args: vec![
                    BASE64_STANDARD_NO_PAD.encode(salt),
                    self.work_factor.to_string(),
                ],
                body,
            }],
            BTreeSet::from([format!("scrypt-{label}")]),
        ))
    }
}

/// A passphrase identity.
pub struct Identity {
    passphrase: Zeroizing<String>,
    max_work_factor: u8,
}

impl Identity {
    /// An identity that accepts work factors up to [`DEFAULT_MAX_WORK_FACTOR`].
    pub fn new(passphrase: &str) -> Self {
        Self {
            passphrase: Zeroizing::new(passphrase.to_owned()),
            max_work_factor: DEFAULT_MAX_WORK_FACTOR,
        }
    }

    /// Changes the highest work factor (log2 N) the identity will compute.
    #[must_use]
    pub fn max_work_factor(mut self, max: u8) -> Self {
        self.max_work_factor = max;
        self
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("scrypt::Identity(<redacted>)")
    }
}

/// The work factor: digits only, no leading zero, fits a `u8`.
fn parse_work_factor(s: &str) -> Option<u8> {
    let first = s.bytes().next()?;
    if !(b'1'..=b'9').contains(&first) || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

impl crate::IdentityTrait for Identity {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        if stanza.tag != TAG {
            return None;
        }
        if stanza.args.len() != 2 || stanza.body.len() != 32 {
            return Some(Err(DecryptError::InvalidHeader));
        }
        let Some(salt) =
            decode_b64(stanza.args[0].as_bytes()).and_then(|v| <[u8; 16]>::try_from(v).ok())
        else {
            return Some(Err(DecryptError::InvalidHeader));
        };
        let Some(log_n) = parse_work_factor(&stanza.args[1]) else {
            return Some(Err(DecryptError::InvalidHeader));
        };
        // A work factor above the limit would let a file choose how long we compute.
        if log_n > self.max_work_factor {
            return Some(Err(DecryptError::InvalidHeader));
        }
        let cipher = match wrap_key(&self.passphrase, &salt, log_n) {
            Ok(c) => c,
            Err(_) => return Some(Err(DecryptError::InvalidHeader)),
        };
        let mut plain = Zeroizing::new(cipher.decrypt(&Default::default(), &stanza.body[..]).ok()?);
        let key = FileKey::from_slice(&plain);
        plain.zeroize();
        Some(key.ok_or(DecryptError::InvalidHeader))
    }

    /// An scrypt stanza must be the only stanza in the header.
    fn unwrap_stanzas(&self, stanzas: &[Stanza]) -> Option<Result<FileKey, DecryptError>> {
        let has_scrypt = stanzas.iter().any(|s| s.tag == TAG);
        if has_scrypt && stanzas.len() != 1 {
            return Some(Err(DecryptError::InvalidHeader));
        }
        stanzas.iter().find_map(|s| self.unwrap_stanza(s))
    }
}
