#![no_main]
use age_hybrid::{IdentityTrait as _, Stanza};
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    use_real_tag: bool,
    tag: String,
    args: Vec<String>,
    body: Vec<u8>,
}

// An arbitrary stanza handed to the identity must never panic.
fuzz_target!(|i: Input| {
    let id = age_hybrid::Identity::from_seed([7; 32]);
    let tag = if i.use_real_tag {
        age_hybrid::STANZA_TAG.to_owned()
    } else {
        i.tag
    };
    let _ = id.unwrap_stanza(&Stanza {
        tag,
        args: i.args,
        body: i.body,
    });
});
