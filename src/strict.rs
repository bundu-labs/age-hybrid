//! Hybrid-only encrypt and decrypt helpers: the downgrade protection.

use std::io::{BufReader, Read};

use crate::{
    DecryptError, Decryptor, EncryptError, Encryptor, FileKey, Identity, Recipient, Stanza,
    StreamReader, STANZA_TAG,
};

/// Stanza tags of the classical recipient types that exist today. A header
/// holding any of these next to a hybrid stanza is a downgrade risk.
const CLASSICAL_TAGS: [&str; 7] = [
    "X25519",
    "scrypt",
    "ssh-ed25519",
    "ssh-rsa",
    "piv-p256",
    "p256tag",
    "mlkem768p256tag",
];

/// Builds an [`Encryptor`] for hybrid recipients only.
///
/// The argument type admits no classical recipient, so a file made through this
/// function cannot also be decryptable by X25519 alone.
///
/// # Errors
///
/// Returns [`EncryptError::MissingRecipients`] if the list is empty.
pub fn encryptor<'a>(
    recipients: impl IntoIterator<Item = &'a Recipient>,
) -> Result<Encryptor, EncryptError> {
    Encryptor::with_recipients(
        recipients
            .into_iter()
            .map(|r| r as &dyn crate::RecipientTrait),
    )
}

/// Decrypts an age file with a hybrid identity, refusing a header that mixes in a *known*
/// classical recipient type.
///
/// It fails with [`DecryptError::InvalidHeader`] if the header holds a hybrid stanza next to a
/// stanza whose tag is one of the classical types this crate knows (`X25519`, `scrypt`,
/// `ssh-ed25519`, `ssh-rsa`, `piv-p256`, `p256tag`, `mlkem768p256tag`), and with
/// [`DecryptError::NoMatchingKeys`] if no stanza opens with this identity. A stanza with a tag
/// this crate does not know (a future recipient type, or the random "grease" stanza Go age may
/// add) is ignored, as the specification requires: this is a deny-list, not an allow-list. To
/// accept only files made for hybrid recipients alone, use [`decrypt_exclusive`].
///
/// # Errors
///
/// See [`DecryptError`].
pub fn decrypt<R: Read>(
    input: R,
    identity: &Identity,
) -> Result<StreamReader<BufReader<R>>, DecryptError> {
    let strict = Strict(identity, false);
    Decryptor::new(input)?.decrypt(std::iter::once(&strict as &dyn crate::IdentityTrait))
}

/// Decrypts an age file only if **every** stanza is a hybrid (`mlkem768x25519`) stanza.
///
/// Use this for files this crate wrote to hybrid recipients (a vault, say): any other stanza,
/// known or not, makes the whole file invalid, so a header can never carry a second way in. It
/// also rejects the grease stanza Go age may add, so do not use it for files from Go age; use
/// [`decrypt`] there.
///
/// # Errors
///
/// [`DecryptError::InvalidHeader`] if any stanza is not hybrid, otherwise see [`decrypt`].
pub fn decrypt_exclusive<R: Read>(
    input: R,
    identity: &Identity,
) -> Result<StreamReader<BufReader<R>>, DecryptError> {
    let strict = Strict(identity, true);
    Decryptor::new(input)?.decrypt(std::iter::once(&strict as &dyn crate::IdentityTrait))
}

/// The bool is `exclusive`: refuse any non-hybrid stanza, not only known classical ones.
struct Strict<'a>(&'a Identity, bool);

impl crate::IdentityTrait for Strict<'_> {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        crate::IdentityTrait::unwrap_stanza(self.0, stanza)
    }

    fn unwrap_stanzas(&self, stanzas: &[Stanza]) -> Option<Result<FileKey, DecryptError>> {
        if self.1 && stanzas.iter().any(|s| s.tag != STANZA_TAG) {
            return Some(Err(DecryptError::InvalidHeader));
        }
        let has_hybrid = stanzas.iter().any(|s| s.tag == STANZA_TAG);
        let has_classical = stanzas
            .iter()
            .any(|s| CLASSICAL_TAGS.contains(&s.tag.as_str()));
        if has_hybrid && has_classical {
            return Some(Err(DecryptError::InvalidHeader));
        }
        stanzas
            .iter()
            .find_map(|s| crate::IdentityTrait::unwrap_stanza(self.0, s))
    }
}
