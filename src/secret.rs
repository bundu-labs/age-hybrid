//! A string that is not printed by `Debug` and is zeroized on drop.

use zeroize::Zeroizing;

/// A secret string, such as an identity encoding.
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub(crate) fn new(s: String) -> Self {
        Self(Zeroizing::new(s))
    }

    /// The secret text. Handle with care.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}
