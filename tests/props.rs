use age_hybrid::{FileKey, Identity, IdentityTrait as _, Recipient, RecipientTrait as _, Stanza};
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

    #[test]
    fn wrap_then_unwrap_returns_the_file_key(seed in any::<[u8; 32]>(), key in any::<[u8; 16]>()) {
        let id = Identity::from_seed(seed);
        let fk = FileKey::new(key);
        let (stanzas, labels) = id.to_public().wrap_file_key(&fk).unwrap();
        prop_assert_eq!(stanzas.len(), 1);
        prop_assert!(labels.contains("postquantum"));
        let got = id.unwrap_stanza(&stanzas[0]).unwrap().unwrap();
        prop_assert_eq!(got.expose(), &key);
    }

    #[test]
    fn seed_to_string_to_seed(seed in any::<[u8; 32]>()) {
        let id = Identity::from_seed(seed);
        let back: Identity = id.to_secret_string().expose_secret().parse().unwrap();
        prop_assert_eq!(back.to_public(), id.to_public());
        let r = id.to_public().to_string();
        prop_assert_eq!(r.parse::<Recipient>().unwrap(), id.to_public());
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_strings_never_panic(s in ".{0,400}") {
        let _ = s.parse::<Identity>();
        let _ = s.parse::<Recipient>();
    }

    #[test]
    fn arbitrary_stanzas_never_panic(
        tag in prop_oneof![Just("mlkem768x25519".to_owned()), "[ -~]{0,20}"],
        args in proptest::collection::vec("[ -~]{0,1600}", 0..3),
        body in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let id = Identity::from_seed([9; 32]);
        let _ = id.unwrap_stanza(&Stanza { tag, args, body });
    }
}
