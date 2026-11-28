//! The classical X25519 recipient, so existing vaults can be read and migrated.
//!
//! New files should use the hybrid [`crate::Recipient`]. This type is not
//! quantum resistant.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use base64::{prelude::BASE64_STANDARD_NO_PAD, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305,
};
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};
use zeroize::{Zeroize, Zeroizing};

use crate::format::decode_b64;
use crate::{encoding, DecryptError, EncryptError, FileKey, Stanza};

const TAG: &str = "X25519";
const INFO: &[u8] = b"age-encryption.org/v1/X25519";
const RECIPIENT_HRP: &str = "age";
const IDENTITY_HRP: &str = "AGE-SECRET-KEY-";

fn wrap_key(shared: &[u8; 32], salt: &[u8]) -> ChaCha20Poly1305 {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), shared)
        .expand(INFO, &mut key[..])
        .expect("32 bytes is a valid HKDF output length");
    ChaCha20Poly1305::new(&(*key).into())
}

/// An X25519 recipient (`age1...`).
#[derive(Clone, PartialEq, Eq)]
pub struct Recipient([u8; 32]);

/// An X25519 identity (`AGE-SECRET-KEY-1...`), zeroized on drop.
pub struct Identity(Zeroizing<[u8; 32]>);

/// The error from parsing a key string. It carries no input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseError;

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid X25519 key")
    }
}

impl std::error::Error for ParseError {}

impl Identity {
    /// Generates an identity from the operating system's random number generator.
    ///
    /// # Panics
    ///
    /// Panics if the operating system cannot provide randomness.
    pub fn generate() -> Self {
        let mut k = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut k[..]).expect("operating system randomness");
        Self(k)
    }

    /// The matching recipient.
    pub fn to_public(&self) -> Recipient {
        Recipient(x25519(*self.0, X25519_BASEPOINT_BYTES))
    }

    /// The Bech32 encoding, wrapped so it is not printed by accident.
    pub fn to_secret_string(&self) -> crate::SecretString {
        crate::SecretString::new(
            encoding::encode_upper(IDENTITY_HRP, &self.0[..]).unwrap_or_default(),
        )
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("x25519::Identity(<redacted>)")
    }
}

impl FromStr for Identity {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        let bytes = Zeroizing::new(encoding::decode(s, IDENTITY_HRP).ok_or(ParseError)?);
        if bytes.len() != 32 {
            return Err(ParseError);
        }
        let mut k = Zeroizing::new(<[u8; 32]>::default());
        k.copy_from_slice(&bytes);
        Ok(Self(k))
    }
}

impl FromStr for Recipient {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        let bytes = encoding::decode(s, RECIPIENT_HRP).ok_or(ParseError)?;
        Ok(Self(bytes.try_into().map_err(|_| ParseError)?))
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match encoding::encode_lower(RECIPIENT_HRP, &self.0) {
            Some(s) => f.write_str(&s),
            None => Err(fmt::Error),
        }
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "x25519::Recipient({self})")
    }
}

impl crate::RecipientTrait for Recipient {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, BTreeSet<String>), EncryptError> {
        let mut eph = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut eph[..])
            .map_err(|_| EncryptError::Io(std::io::Error::other("no randomness")))?;
        let share = x25519(*eph, X25519_BASEPOINT_BYTES);
        let mut shared = x25519(*eph, self.0);
        if shared == [0u8; 32] {
            shared.zeroize();
            return Err(EncryptError::WrapFailed);
        }
        let salt = [share.as_slice(), self.0.as_slice()].concat();
        let cipher = wrap_key(&shared, &salt);
        shared.zeroize();
        let body = cipher
            .encrypt(&Default::default(), &file_key.expose()[..])
            .map_err(|_| EncryptError::WrapFailed)?;
        Ok((
            vec![Stanza {
                tag: TAG.to_owned(),
                args: vec![BASE64_STANDARD_NO_PAD.encode(share)],
                body,
            }],
            BTreeSet::new(),
        ))
    }
}

impl crate::IdentityTrait for Identity {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        if stanza.tag != TAG {
            return None;
        }
        if stanza.args.len() != 1 || stanza.body.len() != 32 {
            return Some(Err(DecryptError::InvalidHeader));
        }
        let Some(share) =
            decode_b64(stanza.args[0].as_bytes()).and_then(|v| <[u8; 32]>::try_from(v).ok())
        else {
            return Some(Err(DecryptError::InvalidHeader));
        };
        let mut shared = x25519(*self.0, share);
        if shared == [0u8; 32] {
            shared.zeroize();
            return Some(Err(DecryptError::InvalidHeader));
        }
        let salt = [share.as_slice(), self.to_public().0.as_slice()].concat();
        let cipher = wrap_key(&shared, &salt);
        shared.zeroize();
        let plain = Zeroizing::new(cipher.decrypt(&Default::default(), &stanza.body[..]).ok()?);
        Some(FileKey::from_slice(&plain).ok_or(DecryptError::InvalidHeader))
    }
}
