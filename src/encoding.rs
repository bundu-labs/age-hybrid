//! Bech32 without the 90-character limit, as age uses for these long keys.

use bech32::{primitives::decode::CheckedHrpstring, Hrp};

/// BIP-173 Bech32 without the length restriction. Identical to `bech32::Bech32`
/// otherwise; the longer string only reduces error-detection strength.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Bech32Long {}

impl bech32::Checksum for Bech32Long {
    type MidstateRepr = u32;
    const CODE_LENGTH: usize = usize::MAX;
    const CHECKSUM_LENGTH: usize = bech32::Bech32::CHECKSUM_LENGTH;
    const GENERATOR_SH: [u32; 5] = bech32::Bech32::GENERATOR_SH;
    const TARGET_RESIDUE: u32 = bech32::Bech32::TARGET_RESIDUE;
    type CorrectionField = <bech32::Bech32 as bech32::Checksum>::CorrectionField;
    const ROOT_GENERATOR: Self::CorrectionField =
        <bech32::Bech32 as bech32::Checksum>::ROOT_GENERATOR;
    const ROOT_EXPONENTS: std::ops::RangeInclusive<usize> =
        <bech32::Bech32 as bech32::Checksum>::ROOT_EXPONENTS;
}

/// Encodes in lower case, for recipients.
pub(crate) fn encode_lower(hrp: &str, data: &[u8]) -> Option<String> {
    let hrp = Hrp::parse(hrp).ok()?;
    bech32::encode_lower::<Bech32Long>(hrp, data).ok()
}

/// Encodes in upper case, for identities.
pub(crate) fn encode_upper(hrp: &str, data: &[u8]) -> Option<String> {
    let hrp = Hrp::parse(hrp).ok()?;
    bech32::encode_upper::<Bech32Long>(hrp, data).ok()
}

/// Decodes a Bech32 string whose HRP must equal `expected_hrp` exactly, case included, as Go
/// age does: recipients are lower case and identities upper case, so an upper-case recipient or
/// a lower-case identity is refused. The bech32 crate already rejects mixed-case strings.
pub(crate) fn decode(s: &str, expected_hrp: &str) -> Option<Vec<u8>> {
    let parsed = CheckedHrpstring::new::<Bech32Long>(s).ok()?;
    if parsed.hrp().as_str() != expected_hrp {
        return None;
    }
    Some(parsed.byte_iter().collect())
}
