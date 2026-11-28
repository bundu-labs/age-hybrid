//! The recipient and identity traits, the file key, and the encryptor and decryptor.

use std::collections::BTreeSet;
use std::io::{BufReader, Read, Write};

use zeroize::Zeroizing;

use crate::format::{read_header, verify_mac, write_header, Header, Stanza};
use crate::stream::{StreamReader, StreamWriter, NONCE_LEN};
use crate::{DecryptError, EncryptError};

/// Length of an age file key.
pub const FILE_KEY_LEN: usize = 16;

/// A 128-bit file key, zeroized on drop.
pub struct FileKey(Zeroizing<[u8; FILE_KEY_LEN]>);

impl FileKey {
    /// Wraps raw key bytes.
    pub fn new(bytes: [u8; FILE_KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Builds a key from exactly 16 bytes, copying straight into zeroized storage so no second
    /// plain copy is left on the stack. `None` if the slice is not 16 bytes long.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != FILE_KEY_LEN {
            return None;
        }
        let mut key = Zeroizing::new(<[u8; FILE_KEY_LEN]>::default());
        key.copy_from_slice(bytes);
        Some(Self(key))
    }

    /// The key bytes.
    pub fn expose(&self) -> &[u8; FILE_KEY_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for FileKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FileKey(<redacted>)")
    }
}

/// Something a file key can be wrapped to.
pub trait Recipient {
    /// Wraps the file key. Returns the stanzas and a label set: every recipient
    /// of one file must return the same label set, so a recipient type can
    /// refuse to be mixed with others.
    ///
    /// # Errors
    ///
    /// Fails if the key cannot be wrapped.
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, BTreeSet<String>), EncryptError>;
}

/// Something that can unwrap a file key from stanzas.
pub trait Identity {
    /// Tries one stanza. `None` means the stanza is not for this identity (or
    /// did not authenticate); `Some(Err(_))` rejects the whole file.
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>>;

    /// Tries all stanzas of a header. The default tries them in order.
    fn unwrap_stanzas(&self, stanzas: &[Stanza]) -> Option<Result<FileKey, DecryptError>> {
        stanzas.iter().find_map(|s| self.unwrap_stanza(s))
    }
}

/// Encrypts to a set of recipients.
pub struct Encryptor {
    file_key: FileKey,
    /// The serialised header, built and checked in `with_recipients`.
    header: Vec<u8>,
}

impl Encryptor {
    /// Builds an encryptor for one or more recipients.
    ///
    /// # Errors
    ///
    /// [`EncryptError::MissingRecipients`] for an empty list,
    /// [`EncryptError::IncompatibleRecipients`] if the recipients return different label sets,
    /// and [`EncryptError::InvalidStanza`] if a recipient returns a stanza that cannot be
    /// written (a tag or argument that is empty or has a space or control character, more than
    /// 128 arguments, more than 1024 stanzas, or a header over 2 MiB).
    pub fn with_recipients<'a>(
        recipients: impl IntoIterator<Item = &'a dyn Recipient>,
    ) -> Result<Self, EncryptError> {
        let mut key = [0u8; FILE_KEY_LEN];
        getrandom::fill(&mut key)
            .map_err(|_| EncryptError::Io(std::io::Error::other("no randomness")))?;
        let file_key = FileKey::new(key);
        zeroize::Zeroize::zeroize(&mut key);

        let mut stanzas = Vec::new();
        let mut labels: Option<BTreeSet<String>> = None;
        for r in recipients {
            let (mut s, l) = r.wrap_file_key(&file_key)?;
            match &labels {
                Some(first) if *first != l => return Err(EncryptError::IncompatibleRecipients),
                Some(_) => {}
                None => labels = Some(l),
            }
            stanzas.append(&mut s);
        }
        if stanzas.is_empty() {
            return Err(EncryptError::MissingRecipients);
        }
        // Recipients may be third-party: refuse a stanza that is not a valid header line (a
        // tag or argument with a space or newline would corrupt or inject into the header), too
        // many stanzas, or a header larger than any reader (this crate, or Go age) accepts.
        let header = write_header(&stanzas, &file_key).ok_or(EncryptError::InvalidStanza)?;
        Ok(Self { file_key, header })
    }

    /// Writes the header and nonce to `output` and returns the payload writer.
    ///
    /// # Errors
    ///
    /// I/O errors, or a failed random number generator.
    pub fn wrap_output<W: Write>(self, mut output: W) -> std::io::Result<StreamWriter<W>> {
        output.write_all(&self.header)?;
        let mut nonce = <[u8; NONCE_LEN]>::default();
        getrandom::fill(&mut nonce).map_err(|_| std::io::Error::other("no randomness"))?;
        output.write_all(&nonce)?;
        Ok(StreamWriter::new(output, &self.file_key, &nonce))
    }
}

/// Decrypts an age file.
pub struct Decryptor<R: Read> {
    input: BufReader<R>,
    header: Header,
    nonce: [u8; NONCE_LEN],
}

impl<R: Read> Decryptor<R> {
    /// Reads and parses the header and the payload nonce.
    ///
    /// # Errors
    ///
    /// [`DecryptError::InvalidHeader`], [`DecryptError::UnknownFormat`] or I/O errors.
    pub fn new(input: R) -> Result<Self, DecryptError> {
        // Buffered: the header is read byte by byte to stop exactly at its end, and the payload
        // is read through the same buffer afterwards.
        let mut input = BufReader::new(input);
        let header = read_header(&mut input)?;
        // Read into a buffer that starts as the type's default, then is overwritten.
        let mut nonce = <[u8; NONCE_LEN]>::default();
        input.read_exact(&mut nonce).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                // The file ends inside the header: malformed, not an I/O failure.
                DecryptError::InvalidHeader
            } else {
                DecryptError::Io(e)
            }
        })?;
        Ok(Self {
            input,
            header,
            nonce,
        })
    }

    /// Unwraps the file key with the first identity that matches, verifies the
    /// header MAC and returns the payload reader.
    ///
    /// # Errors
    ///
    /// [`DecryptError::NoMatchingKeys`] if no identity matches,
    /// [`DecryptError::InvalidMac`] if the header was altered.
    pub fn decrypt<'a>(
        self,
        identities: impl IntoIterator<Item = &'a dyn Identity>,
    ) -> Result<StreamReader<BufReader<R>>, DecryptError> {
        let file_key = identities
            .into_iter()
            .find_map(|i| i.unwrap_stanzas(&self.header.stanzas))
            .unwrap_or(Err(DecryptError::NoMatchingKeys))?;
        verify_mac(&self.header, &file_key)?;
        Ok(StreamReader::new(self.input, &file_key, &self.nonce))
    }
}
