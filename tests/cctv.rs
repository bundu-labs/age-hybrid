//! Runs the C2SP CCTV age test vectors that involve a hybrid identity.

use std::fs;
use std::io::Read;
use std::path::Path;

use age_hybrid::DecryptError;
use sha2::{Digest, Sha256};

struct Vector {
    name: String,
    expect: String,
    payload: Option<String>,
    identities: Vec<String>,
    armored: bool,
    passphrases: Vec<String>,
    zlib: bool,
    file: Vec<u8>,
}

fn load(path: &Path) -> Option<Vector> {
    let raw = fs::read(path).ok()?;
    let split = raw.windows(2).position(|w| w == b"\n\n")?;
    let head = std::str::from_utf8(&raw[..split]).ok()?;
    let mut v = Vector {
        name: path.file_name()?.to_string_lossy().into_owned(),
        expect: String::new(),
        payload: None,
        identities: vec![],
        armored: false,
        passphrases: vec![],
        zlib: false,
        file: raw[split + 2..].to_vec(),
    };
    for line in head.lines() {
        let (k, val) = line.split_once(": ")?;
        match k {
            "expect" => v.expect = val.to_owned(),
            "payload" => v.payload = Some(val.to_owned()),
            "identity" => v.identities.push(val.to_owned()),
            "armored" => v.armored = val == "yes",
            "passphrase" => v.passphrases.push(val.to_owned()),
            "compressed" => v.zlib = val == "zlib",
            _ => {}
        }
    }
    Some(v)
}

fn file_bytes(v: &Vector) -> Vec<u8> {
    if v.zlib {
        let mut out = Vec::new();
        flate2::read::ZlibDecoder::new(&v.file[..])
            .read_to_end(&mut out)
            .expect("vector decompresses");
        out
    } else {
        v.file.clone()
    }
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Ok(Vec<u8>),
    Header,
    Mac,
    NoMatch,
    Payload,
}

/// Decrypts with every identity the vector lists, classifying the failure.
#[derive(Clone, Copy, PartialEq)]
enum How {
    /// Every identity the vector lists, through the plain decryptor.
    Plain,
    /// The hybrid identity through `age_hybrid::decrypt` (denies known classical stanzas).
    Strict,
    /// The hybrid identity through `age_hybrid::decrypt_exclusive` (hybrid stanzas only).
    Exclusive,
}

fn run(v: &Vector, how: How) -> Outcome {
    let bytes = file_bytes(v);
    let hybrid: Vec<age_hybrid::Identity> = v
        .identities
        .iter()
        .filter(|s| s.starts_with("AGE-SECRET-KEY-PQ-"))
        .map(|s| s.parse().expect("hybrid identity parses"))
        .collect();
    let x25519: Vec<age_hybrid::x25519::Identity> = v
        .identities
        .iter()
        .filter(|s| s.starts_with("AGE-SECRET-KEY-1"))
        .map(|s| s.parse().expect("x25519 identity parses"))
        .collect();
    let scrypt: Vec<age_hybrid::scrypt::Identity> = v
        .passphrases
        .iter()
        .map(|p| age_hybrid::scrypt::Identity::new(p))
        .collect();

    let stream = if how == How::Strict {
        age_hybrid::decrypt(&bytes[..], hybrid.first().expect("a hybrid identity"))
    } else if how == How::Exclusive {
        age_hybrid::decrypt_exclusive(&bytes[..], hybrid.first().expect("a hybrid identity"))
    } else {
        let ids: Vec<&dyn age_hybrid::IdentityTrait> = x25519
            .iter()
            .map(|i| i as &dyn age_hybrid::IdentityTrait)
            .chain(hybrid.iter().map(|i| i as &dyn age_hybrid::IdentityTrait))
            .chain(scrypt.iter().map(|i| i as &dyn age_hybrid::IdentityTrait))
            .collect();
        age_hybrid::Decryptor::new(&bytes[..]).and_then(|d| d.decrypt(ids))
    };
    match stream {
        Err(DecryptError::InvalidHeader | DecryptError::UnknownFormat) => Outcome::Header,
        Err(DecryptError::InvalidMac) => Outcome::Mac,
        Err(DecryptError::NoMatchingKeys) => Outcome::NoMatch,
        Err(e) => panic!("{}: unexpected {e}", v.name),
        Ok(mut r) => {
            let mut plain = Vec::new();
            match r.read_to_end(&mut plain) {
                Ok(_) => Outcome::Ok(plain),
                Err(_) => Outcome::Payload,
            }
        }
    }
}

/// Vectors this crate can run: an identity it implements, no passphrase, no armor.
fn runnable(v: &Vector) -> bool {
    !v.armored
        && v.identities
            .iter()
            .all(|i| i.starts_with("AGE-SECRET-KEY-PQ-") || i.starts_with("AGE-SECRET-KEY-1"))
        && !(v.identities.is_empty() && v.passphrases.is_empty())
}

fn vectors() -> Vec<Vector> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/testdata/cctv-age");
    let mut out: Vec<Vector> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        // The directory's own README is not a vector; everything else must parse.
        .filter(|p| p.file_name().is_some_and(|n| n != "README.md"))
        .map(|p| load(&p).unwrap_or_else(|| panic!("cannot parse the vector {}", p.display())))
        .filter(runnable)
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn is_hybrid(v: &Vector) -> bool {
    v.identities
        .iter()
        .any(|i| i.starts_with("AGE-SECRET-KEY-PQ-"))
}

#[test]
fn every_runnable_vector_gives_the_expected_result() {
    let vectors = vectors();
    // Exact, so a vector that stops being picked up (a renamed key, a parse change) fails.
    assert_eq!(vectors.len(), RUNNABLE_VECTORS, "runnable vectors");
    let mut hybrid = 0;
    for v in &vectors {
        let got = run(v, How::Plain);
        match v.expect.as_str() {
            "success" => match got {
                Outcome::Ok(plain) => {
                    assert_eq!(Some(hex(&Sha256::digest(&plain))), v.payload, "{}", v.name)
                }
                other => panic!("{}: expected success, got {other:?}", v.name),
            },
            "no match" => assert_eq!(got, Outcome::NoMatch, "{}", v.name),
            "header failure" => assert_eq!(got, Outcome::Header, "{}", v.name),
            "HMAC failure" => assert_eq!(got, Outcome::Mac, "{}", v.name),
            "payload failure" => assert_eq!(got, Outcome::Payload, "{}", v.name),
            other => panic!("{}: unhandled expectation {other}", v.name),
        }
        hybrid += usize::from(is_hybrid(v));
    }
    assert_eq!(hybrid, HYBRID_VECTORS, "hybrid vectors");
    eprintln!("{} vectors passed, {hybrid} of them hybrid", vectors.len());
}

/// The hybrid-only decrypt helper accepts what the vectors say succeeds, except
/// a header that also carries a classical stanza.
#[test]
fn hybrid_only_decrypt_rejects_mixed_headers() {
    for v in vectors().iter().filter(|v| is_hybrid(v)) {
        let strict = run(v, How::Strict);
        if v.name == "hybrid_and_x25519" {
            assert_eq!(strict, Outcome::Header, "mixed header must be rejected");
        } else if v.expect == "success" {
            assert!(matches!(strict, Outcome::Ok(_)), "{}: {strict:?}", v.name);
        } else {
            assert!(!matches!(strict, Outcome::Ok(_)), "{}", v.name);
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The vendored vectors this crate runs (no armor), and how many involve a hybrid identity.
const RUNNABLE_VECTORS: usize = 109;
const HYBRID_VECTORS: usize = 18;

/// `decrypt_exclusive` accepts a hybrid-only header and refuses any other stanza, known or
/// not. The two successful hybrid vectors with an extra stanza (an X25519 one, and "grease")
/// must be refused by it, and accepted by the plain and strict forms.
#[test]
fn exclusive_decrypt_refuses_any_non_hybrid_stanza() {
    let mut refused = 0;
    for v in vectors()
        .iter()
        .filter(|v| is_hybrid(v) && v.expect == "success")
    {
        let exclusive = run(v, How::Exclusive);
        if v.name == "hybrid_and_x25519" || v.name == "hybrid_grease" {
            assert_eq!(exclusive, Outcome::Header, "{}", v.name);
            assert!(matches!(run(v, How::Plain), Outcome::Ok(_)), "{}", v.name);
            refused += 1;
        } else {
            assert!(
                matches!(exclusive, Outcome::Ok(_)),
                "{}: {exclusive:?}",
                v.name
            );
        }
    }
    assert_eq!(refused, 2);
}
