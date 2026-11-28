//! A minimal age implementation with the hybrid post-quantum recipient.
//!
//! It implements the `mlkem768x25519` recipient type of the
//! [C2SP age specification][spec]: ML-KEM-768 and X25519 combined by X-Wing,
//! used as an HPKE KEM with HKDF-SHA256 and ChaCha20-Poly1305. Files are
//! wire compatible with Go `age` 1.3 and later (`age1pq1...` recipients and
//! `AGE-SECRET-KEY-PQ-1...` identities). The classical X25519 recipient is
//! included so a vault can be read and migrated.
//!
//! This crate contains no primitives. The KEM, the combiner and HPKE come from
//! the [`hpke`] crate, and the symmetric layer from RustCrypto; this crate
//! implements the age file format (header, header MAC, STREAM payload) and the
//! recipient glue, and is tested against the C2SP test vectors and Go `age`.
//! It does not depend on the `age` crate, so none of that crate's transitive
//! dependencies are in the tree. None of the underlying crates have been
//! independently audited; see the README.
//!
//! ```
//! use std::io::{Read, Write};
//! use age_hybrid::Identity;
//!
//! let identity = Identity::generate();
//! let recipient = identity.to_public();
//!
//! let mut file = Vec::new();
//! let mut w = age_hybrid::encryptor([&recipient])?.wrap_output(&mut file)?;
//! w.write_all(b"hello")?;
//! w.finish()?;
//!
//! let mut plain = Vec::new();
//! age_hybrid::decrypt(&file[..], &identity)?.read_to_end(&mut plain)?;
//! assert_eq!(plain, b"hello");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! [spec]: https://c2sp.org/age#the-mlkem768-x25519-ie-x-wing-hybrid-post-quantum-recipient-type

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod encoding;
mod error;
mod format;
mod identity;
mod kem;
mod protocol;
mod recipient;
pub mod scrypt;
mod secret;
mod stream;
mod strict;
pub mod x25519;

pub use error::{DecryptError, EncryptError};
pub use format::Stanza;
pub use identity::{parse_identity_file, Identity, ParseIdentityError};
pub use protocol::{
    Decryptor, Encryptor, FileKey, Identity as IdentityTrait, Recipient as RecipientTrait,
};
pub use recipient::{ParseRecipientError, Recipient};
pub use secret::SecretString;
pub use stream::{StreamReader, StreamWriter, NONCE_LEN};
pub use strict::{decrypt, decrypt_exclusive, encryptor};

/// The stanza tag of the recipient type.
pub const STANZA_TAG: &str = "mlkem768x25519";

/// The label that stops age from mixing this recipient with classical ones.
///
/// age requires every recipient of a file to return the same label set, so an
/// encryptor given this recipient and an X25519 recipient fails with
/// `EncryptError::IncompatibleRecipients`.
pub const LABEL: &str = "postquantum";

/// The HPKE `info` string, per the spec.
pub(crate) const HPKE_INFO: &[u8] = b"age-encryption.org/mlkem768x25519";

/// Length of the encapsulated key, which is the single stanza argument once decoded.
pub(crate) const ENC_LEN: usize = 1120;

/// Length of the stanza body: a 16-byte file key plus the 16-byte AEAD tag.
pub(crate) const BODY_LEN: usize = 32;

/// Length of the identity seed.
pub(crate) const SEED_LEN: usize = 32;
