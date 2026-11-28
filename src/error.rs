//! Error types. Messages are constant strings and never carry key material.

use std::fmt;
use std::io;

/// An error while encrypting.
#[derive(Debug)]
#[non_exhaustive]
pub enum EncryptError {
    /// No recipient was given.
    MissingRecipients,
    /// The recipients cannot be combined in one file (for example a hybrid and
    /// a classical recipient).
    IncompatibleRecipients,
    /// A recipient failed to wrap the file key.
    WrapFailed,
    /// A recipient returned a stanza that cannot be written into a header, or the header
    /// would be too large.
    InvalidStanza,
    /// An I/O error, including a failed random number generator.
    Io(io::Error),
}

impl fmt::Display for EncryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingRecipients => f.write_str("no recipients"),
            Self::IncompatibleRecipients => {
                f.write_str("recipients cannot be combined in one file")
            }
            Self::WrapFailed => f.write_str("a recipient failed to wrap the file key"),
            Self::InvalidStanza => {
                f.write_str("a recipient returned an invalid stanza, or the header is too large")
            }
            Self::Io(e) => write!(f, "i/o error: {e}"),
        }
    }
}

impl std::error::Error for EncryptError {}

impl From<io::Error> for EncryptError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// An error while decrypting.
#[derive(Debug)]
#[non_exhaustive]
pub enum DecryptError {
    /// The header is malformed, or a stanza for a known recipient type is invalid.
    InvalidHeader,
    /// The header is for a format version this crate does not know.
    UnknownFormat,
    /// The header MAC did not verify.
    InvalidMac,
    /// No identity matched any stanza.
    NoMatchingKeys,
    /// An I/O error.
    Io(io::Error),
}

impl fmt::Display for DecryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHeader => f.write_str("invalid header"),
            Self::UnknownFormat => f.write_str("unknown file format version"),
            Self::InvalidMac => f.write_str("header MAC is invalid"),
            Self::NoMatchingKeys => f.write_str("no identity matched"),
            Self::Io(e) => write!(f, "i/o error: {e}"),
        }
    }
}

impl std::error::Error for DecryptError {}

impl From<io::Error> for DecryptError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
