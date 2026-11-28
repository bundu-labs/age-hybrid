//! The HPKE KEM this crate uses: hpke's X-Wing, with non-contributory rejection.
//!
//! This is not a new KEM. Every operation delegates to the `hpke` crate's
//! `XWing`, except decapsulation, which goes through `x_wing`'s
//! `DecapsulationKeyRejectNonContrib`. That one difference exists because the
//! age test vectors (`hybrid_identity`, `hybrid_low_order`) require a
//! ciphertext whose X25519 part yields the all-zero shared secret to be
//! rejected, and `hpke` 0.15.1's `XWing::decap` accepts it. The X-Wing draft
//! leaves this as a MAY and `x_wing` documents that CFRG will pick one
//! behaviour; Go age rejects, so this crate does too.

use hpke::{
    kem::{Kem, SharedSecret, XWing},
    HpkeError, Serializable,
};
use x_wing::{kem::TryDecapsulate, Ciphertext, DecapsulationKeyRejectNonContrib};
use zeroize::Zeroize;

/// Marker type implementing [`Kem`] by delegation.
pub(crate) enum AgeXWing {}

impl Kem for AgeXWing {
    type PublicKey = <XWing as Kem>::PublicKey;
    type PrivateKey = <XWing as Kem>::PrivateKey;
    type EncappedKey = <XWing as Kem>::EncappedKey;
    type NSecret = <XWing as Kem>::NSecret;
    const KEM_ID: u16 = <XWing as Kem>::KEM_ID;

    fn sk_to_pk(sk: &Self::PrivateKey) -> Self::PublicKey {
        XWing::sk_to_pk(sk)
    }

    fn derive_keypair(ikm: &[u8]) -> (Self::PrivateKey, Self::PublicKey) {
        XWing::derive_keypair(ikm)
    }

    fn decap(
        sk_recip: &Self::PrivateKey,
        pk_sender_id: Option<&Self::PublicKey>,
        encapped_key: &Self::EncappedKey,
    ) -> Result<SharedSecret<Self>, HpkeError> {
        if pk_sender_id.is_some() {
            return Err(HpkeError::DecapError);
        }
        let mut seed: [u8; x_wing::DECAPSULATION_KEY_SIZE] = sk_recip
            .to_bytes()
            .as_slice()
            .try_into()
            .map_err(|_| HpkeError::DecapError)?;
        let dk = DecapsulationKeyRejectNonContrib::from(seed);
        seed.zeroize();
        let ct = Ciphertext::try_from(encapped_key.to_bytes().as_slice())
            .map_err(|_| HpkeError::DecapError)?;
        let ss = dk.try_decapsulate(&ct).map_err(|_| HpkeError::DecapError)?;
        Ok(SharedSecret(ss))
    }

    fn encap_with_rng(
        pk_recip: &Self::PublicKey,
        sender_id_keypair: Option<(&Self::PrivateKey, &Self::PublicKey)>,
        csprng: &mut impl hpke::rand_core::CryptoRng,
    ) -> Result<(SharedSecret<Self>, Self::EncappedKey), HpkeError> {
        if sender_id_keypair.is_some() {
            return Err(HpkeError::EncapError);
        }
        let (ss, enc) = XWing::encap_with_rng(pk_recip, None, csprng)?;
        Ok((SharedSecret(ss.0), enc))
    }
}
