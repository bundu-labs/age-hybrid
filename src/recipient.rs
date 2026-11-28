//! The `age1pq1...` recipient.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use base64::{prelude::BASE64_STANDARD_NO_PAD, Engine};
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, single_shot_seal, Deserializable, OpModeS,
    Serializable,
};

use crate::{
    encoding, kem::AgeXWing, EncryptError, FileKey, Stanza, ENC_LEN, HPKE_INFO, LABEL, STANZA_TAG,
};

type PublicKey = <AgeXWing as hpke::kem::Kem>::PublicKey;

const HRP: &str = "age1pq";

/// A hybrid post-quantum recipient (`age1pq1...`).
///
/// Encryption only. The public key is not secret.
#[derive(Clone, PartialEq, Eq)]
pub struct Recipient(pub(crate) PublicKey);

/// The error from parsing a recipient string. It carries no input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseRecipientError(&'static str);

impl fmt::Display for ParseRecipientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ParseRecipientError {}

impl FromStr for Recipient {
    type Err = ParseRecipientError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes =
            encoding::decode(s, HRP).ok_or(ParseRecipientError("invalid hybrid recipient"))?;
        PublicKey::from_bytes(&bytes)
            .map(Self)
            .map_err(|_| ParseRecipientError("invalid hybrid recipient"))
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match encoding::encode_lower(HRP, &self.0.to_bytes()) {
            Some(s) => f.write_str(&s),
            None => Err(fmt::Error),
        }
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Recipient({self})")
    }
}

impl crate::RecipientTrait for Recipient {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, BTreeSet<String>), EncryptError> {
        let (enc, body) = single_shot_seal::<ChaCha20Poly1305, HkdfSha256, AgeXWing>(
            &OpModeS::Base,
            &self.0,
            HPKE_INFO,
            &file_key.expose()[..],
            &[],
        )
        .map_err(|_| EncryptError::WrapFailed)?;
        let enc = enc.to_bytes();
        debug_assert_eq!(enc.len(), ENC_LEN);

        let stanza = Stanza {
            tag: STANZA_TAG.to_owned(),
            args: vec![BASE64_STANDARD_NO_PAD.encode(enc)],
            body,
        };
        Ok((vec![stanza], BTreeSet::from([LABEL.to_owned()])))
    }
}
