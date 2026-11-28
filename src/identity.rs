//! The `AGE-SECRET-KEY-PQ-1...` identity.

use std::fmt;
use std::str::FromStr;

use base64::{prelude::BASE64_STANDARD_NO_PAD, Engine};
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::Kem, single_shot_open, Deserializable, HpkeError,
    OpModeR, Serializable,
};
use zeroize::Zeroizing;

use crate::{
    encoding, kem::AgeXWing, DecryptError, FileKey, Recipient, SecretString, Stanza, BODY_LEN,
    ENC_LEN, HPKE_INFO, SEED_LEN, STANZA_TAG,
};

type PrivateKey = <AgeXWing as Kem>::PrivateKey;
type EncappedKey = <AgeXWing as Kem>::EncappedKey;

const HRP: &str = "AGE-SECRET-KEY-PQ-";

/// A hybrid post-quantum identity (`AGE-SECRET-KEY-PQ-1...`).
///
/// The 32-byte seed is zeroized on drop. There is no `Display`: use
/// [`Identity::to_secret_string`], which returns a [`SecretString`]. `Debug`
/// is redacted. Equality is not provided; compare recipients instead.
pub struct Identity {
    seed: Zeroizing<[u8; SEED_LEN]>,
}

/// The error from parsing an identity string. It carries no input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseIdentityError(&'static str);

impl fmt::Display for ParseIdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ParseIdentityError {}

impl Identity {
    /// Generates a new identity from the operating system's random number generator.
    ///
    /// # Panics
    ///
    /// Panics if the operating system cannot provide randomness.
    pub fn generate() -> Self {
        let (sk, _pk) = AgeXWing::gen_keypair();
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        seed.copy_from_slice(&sk.to_bytes());
        Self { seed }
    }

    /// Builds an identity from a 32-byte seed.
    pub fn from_seed(seed: [u8; SEED_LEN]) -> Self {
        Self {
            seed: Zeroizing::new(seed),
        }
    }

    /// The matching recipient.
    pub fn to_public(&self) -> Recipient {
        Recipient(AgeXWing::sk_to_pk(&self.private_key()))
    }

    /// The Bech32 encoding, upper case, wrapped so it is not printed by accident.
    pub fn to_secret_string(&self) -> SecretString {
        // The encoding of 32 bytes under a valid HRP cannot fail.
        SecretString::new(encoding::encode_upper(HRP, &self.seed[..]).unwrap_or_default())
    }

    fn private_key(&self) -> PrivateKey {
        // A 32-byte slice is always a valid X-Wing private key.
        PrivateKey::from_bytes(&self.seed[..]).expect("32-byte seed")
    }
}

/// Parses the text of an identity file as `age-keygen -pq` writes it: one
/// identity per line, with blank lines and `#` comment lines ignored.
///
/// # Errors
///
/// Fails if any other line is not a hybrid identity, or if the file holds none.
pub fn parse_identity_file(text: &str) -> Result<Vec<Identity>, ParseIdentityError> {
    let ids = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::parse)
        .collect::<Result<Vec<Identity>, _>>()?;
    if ids.is_empty() {
        return Err(ParseIdentityError("no hybrid identity in file"));
    }
    Ok(ids)
}

impl FromStr for Identity {
    type Err = ParseIdentityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = Zeroizing::new(
            encoding::decode(s, HRP).ok_or(ParseIdentityError("invalid hybrid identity"))?,
        );
        if bytes.len() != SEED_LEN {
            return Err(ParseIdentityError("invalid hybrid identity"));
        }
        // Copy straight into the zeroized seed; no second plain array is left behind.
        let mut seed = Zeroizing::new(<[u8; SEED_LEN]>::default());
        seed.copy_from_slice(&bytes);
        Ok(Self { seed })
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identity(<redacted>)")
    }
}

impl crate::IdentityTrait for Identity {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        // Ignore any stanza of another type.
        if stanza.tag != STANZA_TAG {
            return None;
        }
        // Reject, as a header failure, a stanza with a wrong shape, before any decryption.
        if stanza.args.len() != 1 || stanza.body.len() != BODY_LEN {
            return Some(Err(DecryptError::InvalidHeader));
        }
        let Some(enc) = decode_canonical(&stanza.args[0], ENC_LEN) else {
            return Some(Err(DecryptError::InvalidHeader));
        };
        let Ok(enc) = EncappedKey::from_bytes(&enc) else {
            return Some(Err(DecryptError::InvalidHeader));
        };

        match single_shot_open::<ChaCha20Poly1305, HkdfSha256, AgeXWing>(
            &OpModeR::Base,
            &self.private_key(),
            &enc,
            HPKE_INFO,
            &stanza.body,
            &[],
        ) {
            Ok(plain) => {
                let plain = Zeroizing::new(plain);
                Some(FileKey::from_slice(&plain).ok_or(DecryptError::InvalidHeader))
            }
            // The AEAD tag did not verify: this stanza is not for this identity.
            Err(HpkeError::OpenError) => None,
            // Decapsulation failed, for example a low-order X25519 point.
            Err(_) => Some(Err(DecryptError::InvalidHeader)),
        }
    }
}

/// Decodes canonical, unpadded standard base64 of exactly `len` bytes.
fn decode_canonical(arg: &str, len: usize) -> Option<Vec<u8>> {
    let bytes = BASE64_STANDARD_NO_PAD.decode(arg).ok()?;
    (bytes.len() == len).then_some(bytes)
}
