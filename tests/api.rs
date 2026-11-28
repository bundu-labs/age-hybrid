use std::io::{Read, Write};

use age_hybrid::{DecryptError, EncryptError, Identity, Recipient};

fn encrypt(
    recipients: &[&dyn age_hybrid::RecipientTrait],
    msg: &[u8],
) -> Result<Vec<u8>, EncryptError> {
    let enc = age_hybrid::Encryptor::with_recipients(recipients.iter().copied())?;
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out)?;
    w.write_all(msg)?;
    w.finish()?;
    Ok(out)
}

fn spec_example() -> (String, String) {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/testdata/spec-example.txt"
    ))
    .unwrap();
    let mut lines = text.lines();
    (
        lines.next().unwrap().to_owned(),
        lines.next().unwrap().to_owned(),
    )
}

#[test]
fn spec_example_identity_derives_the_spec_recipient() {
    let (id, rec) = spec_example();
    let identity: Identity = id.parse().unwrap();
    assert_eq!(identity.to_public().to_string(), rec);
    assert_eq!(identity.to_secret_string().expose_secret(), &id);
    assert_eq!(rec.parse::<Recipient>().unwrap(), identity.to_public());
}

#[test]
fn encodings_round_trip_and_reject_bad_input() {
    let id = Identity::generate();
    let s = id.to_secret_string();
    assert!(s.expose_secret().starts_with("AGE-SECRET-KEY-PQ-1"));
    let back: Identity = s.expose_secret().parse().unwrap();
    assert_eq!(back.to_public(), id.to_public());
    // The HRP is case-sensitive, as in Go age: identities are upper case, recipients lower
    // case. A lower-case identity is refused, and so is mixed case.
    assert!(s
        .expose_secret()
        .to_lowercase()
        .parse::<Identity>()
        .is_err());
    let mut mixed = s.expose_secret().to_owned();
    // Lower-case one letter of the data part (a digit would not change the case).
    let at = mixed[20..].find(|c: char| c.is_ascii_uppercase()).unwrap() + 20;
    mixed.replace_range(at..=at, &mixed[at..=at].to_lowercase());
    assert!(mixed.parse::<Identity>().is_err());
    // Bad checksum, wrong HRP, truncation, empty, an X25519 identity.
    let mut bad = s.expose_secret().to_owned();
    let last = bad.pop().unwrap();
    bad.push(if last == 'Q' { 'P' } else { 'Q' });
    assert!(bad.parse::<Identity>().is_err());
    assert!(s.expose_secret()[..40].parse::<Identity>().is_err());
    assert!("".parse::<Identity>().is_err());
    assert!(age_hybrid::x25519::Identity::generate()
        .to_secret_string()
        .expose_secret()
        .parse::<Identity>()
        .is_err());

    let r = id.to_public().to_string();
    assert!(r.starts_with("age1pq1"));
    assert_eq!(r.parse::<Recipient>().unwrap(), id.to_public());
    assert!(r.to_uppercase().parse::<Recipient>().is_err());
    assert!(r[..r.len() - 1].parse::<Recipient>().is_err());
    assert!(age_hybrid::x25519::Identity::generate()
        .to_public()
        .to_string()
        .parse::<Recipient>()
        .is_err());
}

#[test]
fn debug_output_never_shows_key_material() {
    let id = Identity::generate();
    let secret = id.to_secret_string();
    let shown = format!("{id:?}");
    assert!(!shown.contains(&secret.expose_secret()[19..40]));
    assert_eq!(shown, "Identity(<redacted>)");
}

#[test]
fn round_trip_with_multiple_recipients() {
    let (a, b) = (Identity::generate(), Identity::generate());
    let (ra, rb) = (a.to_public(), b.to_public());
    let file = age_hybrid::encryptor([&ra, &rb]).unwrap();
    let mut out = Vec::new();
    let mut w = file.wrap_output(&mut out).unwrap();
    w.write_all(b"hello hybrid").unwrap();
    w.finish().unwrap();
    for id in [&a, &b] {
        let mut plain = Vec::new();
        age_hybrid::decrypt(&out[..], id)
            .unwrap()
            .read_to_end(&mut plain)
            .unwrap();
        assert_eq!(plain, b"hello hybrid");
    }
    let stranger = Identity::generate();
    assert!(matches!(
        age_hybrid::decrypt(&out[..], &stranger),
        Err(DecryptError::NoMatchingKeys)
    ));
}

#[test]
fn empty_recipient_list_is_an_error() {
    assert!(matches!(
        age_hybrid::encryptor([]),
        Err(EncryptError::MissingRecipients)
    ));
}

#[test]
fn tampering_is_rejected() {
    let id = Identity::generate();
    let rec = id.to_public();
    let msg = vec![7u8; 100_000];
    let file = encrypt(&[&rec], &msg).unwrap();
    // Flip one bit at a sample of offsets across the header, the nonce and the payload.
    for pos in (0..file.len()).step_by(97) {
        let mut t = file.clone();
        t[pos] ^= 1;
        let ok = age_hybrid::decrypt(&t[..], &id).and_then(|mut r| {
            let mut v = Vec::new();
            r.read_to_end(&mut v)?;
            Ok(v)
        });
        assert!(ok.is_err(), "bit flip at {pos} was accepted");
    }
    // Truncation.
    let t = &file[..file.len() - 1];
    let res = age_hybrid::decrypt(t, &id).and_then(|mut r| {
        let mut v = Vec::new();
        r.read_to_end(&mut v)?;
        Ok(v)
    });
    assert!(res.is_err());
}

#[test]
fn downgrade_hybrid_and_x25519_cannot_be_mixed_on_encrypt() {
    let h = Identity::generate().to_public();
    let x = age_hybrid::x25519::Identity::generate().to_public();
    let err = encrypt(&[&h, &x], b"x").unwrap_err();
    assert!(matches!(err, EncryptError::IncompatibleRecipients), "{err}");
    let err = encrypt(&[&x, &h], b"x").unwrap_err();
    assert!(matches!(err, EncryptError::IncompatibleRecipients), "{err}");
}

#[test]
fn downgrade_x25519_file_is_not_accepted_as_hybrid() {
    let hid = Identity::generate();
    let xid = age_hybrid::x25519::Identity::generate();
    let file = encrypt(&[&xid.to_public()], b"classical").unwrap();
    assert!(matches!(
        age_hybrid::decrypt(&file[..], &hid),
        Err(DecryptError::NoMatchingKeys)
    ));
}

#[test]
fn hybrid_file_is_not_opened_by_an_x25519_identity() {
    let hid = Identity::generate();
    let xid = age_hybrid::x25519::Identity::generate();
    let file = encrypt(&[&hid.to_public()], b"pq").unwrap();
    let dec = age_hybrid::Decryptor::new(&file[..]).unwrap();
    assert!(matches!(
        dec.decrypt(std::iter::once(&xid as &dyn age_hybrid::IdentityTrait)),
        Err(DecryptError::NoMatchingKeys)
    ));
}

#[test]
fn malformed_stanzas_are_errors_not_panics() {
    use age_hybrid::{IdentityTrait as _, Stanza};
    let id = Identity::generate();
    let good_enc = "A".repeat(1494);
    let cases = [
        Stanza {
            tag: "mlkem768x25519".into(),
            args: vec![],
            body: vec![0; 32],
        },
        Stanza {
            tag: "mlkem768x25519".into(),
            args: vec![good_enc.clone(), "x".into()],
            body: vec![0; 32],
        },
        Stanza {
            tag: "mlkem768x25519".into(),
            args: vec![good_enc.clone()],
            body: vec![0; 31],
        },
        Stanza {
            tag: "mlkem768x25519".into(),
            args: vec![good_enc.clone()],
            body: vec![0; 33],
        },
        Stanza {
            tag: "mlkem768x25519".into(),
            args: vec!["AAAA".into()],
            body: vec![0; 32],
        },
        Stanza {
            tag: "mlkem768x25519".into(),
            args: vec!["!!!!".into()],
            body: vec![0; 32],
        },
        Stanza {
            tag: "mlkem768x25519".into(),
            args: vec![String::new()],
            body: vec![0; 32],
        },
    ];
    for s in cases {
        assert!(
            matches!(id.unwrap_stanza(&s), Some(Err(DecryptError::InvalidHeader))),
            "{s:?}"
        );
    }
    // Another tag is ignored, and the tag match is case-sensitive.
    let other = Stanza {
        tag: "X25519".into(),
        args: vec![],
        body: vec![],
    };
    assert!(id.unwrap_stanza(&other).is_none());
    let upper = Stanza {
        tag: "MLKEM768X25519".into(),
        args: vec![],
        body: vec![],
    };
    assert!(id.unwrap_stanza(&upper).is_none());
}

#[test]
fn identity_files_parse_like_age_keygen_writes_them() {
    let id = Identity::generate();
    let text = format!(
        "# created: now\n# public key: {}\n{}\n\n",
        id.to_public(),
        id.to_secret_string().expose_secret()
    );
    let ids = age_hybrid::parse_identity_file(&text).unwrap();
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0].to_public(), id.to_public());
    assert!(age_hybrid::parse_identity_file("# only a comment\n").is_err());
    assert!(age_hybrid::parse_identity_file("AGE-SECRET-KEY-1QQQQQQ\n").is_err());
}

fn roundtrip_len(len: usize) {
    let id = Identity::generate();
    let msg: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    let mut file = Vec::new();
    let mut w = age_hybrid::encryptor([&id.to_public()])
        .unwrap()
        .wrap_output(&mut file)
        .unwrap();
    // Write in awkward pieces to exercise the chunk buffering.
    for piece in msg.chunks(40_000) {
        w.write_all(piece).unwrap();
    }
    w.finish().unwrap();
    let mut plain = Vec::new();
    age_hybrid::decrypt(&file[..], &id)
        .unwrap()
        .read_to_end(&mut plain)
        .unwrap();
    assert_eq!(plain, msg, "length {len}");
}

#[test]
fn payload_sizes_around_the_chunk_boundary_round_trip() {
    for len in [0, 1, 65_535, 65_536, 65_537, 131_072, 131_073, 200_000] {
        roundtrip_len(len);
    }
}

#[test]
fn dropping_or_reordering_chunks_is_rejected() {
    let id = Identity::generate();
    let msg = vec![1u8; 3 * 65_536];
    let mut file = Vec::new();
    let mut w = age_hybrid::encryptor([&id.to_public()])
        .unwrap()
        .wrap_output(&mut file)
        .unwrap();
    w.write_all(&msg).unwrap();
    w.finish().unwrap();
    let read = |f: &[u8]| -> std::io::Result<Vec<u8>> {
        let mut v = Vec::new();
        age_hybrid::decrypt(f, &id)
            .map_err(|e| std::io::Error::other(e.to_string()))?
            .read_to_end(&mut v)?;
        Ok(v)
    };
    assert!(read(&file).is_ok());
    let chunk = 65_536 + 16;
    let payload_start = file.len() - 3 * chunk;
    // Drop the last chunk: the remaining final chunk is not flagged final.
    assert!(read(&file[..payload_start + 2 * chunk]).is_err());
    // Swap the first two chunks.
    let mut swapped = file.clone();
    let (a, b) = swapped[payload_start..payload_start + 2 * chunk].split_at_mut(chunk);
    a.swap_with_slice(b);
    assert!(read(&swapped).is_err());
    // Trailing garbage after the final chunk.
    let mut extra = file.clone();
    extra.push(0);
    assert!(read(&extra).is_err());
}

#[test]
fn x25519_round_trips_and_is_not_mixable_with_hybrid() {
    use age_hybrid::x25519;
    let id = x25519::Identity::generate();
    let rec = id.to_public();
    assert!(rec.to_string().starts_with("age1"));
    assert_eq!(rec.to_string().parse::<x25519::Recipient>().unwrap(), rec);
    let s = id.to_secret_string();
    assert_eq!(
        s.expose_secret()
            .parse::<x25519::Identity>()
            .unwrap()
            .to_public(),
        rec
    );

    let file = encrypt(&[&rec], b"classical").unwrap();
    let mut plain = Vec::new();
    age_hybrid::Decryptor::new(&file[..])
        .unwrap()
        .decrypt([&id as &dyn age_hybrid::IdentityTrait])
        .unwrap()
        .read_to_end(&mut plain)
        .unwrap();
    assert_eq!(plain, b"classical");
}

/// A reader that yields a valid header start followed by endless body lines, and
/// counts what was consumed.
struct Endless<'a> {
    head: &'a [u8],
    line: &'a [u8],
    pos: usize,
    consumed: &'a std::cell::Cell<usize>,
}

impl Read for Endless<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(1);
        // A hard stop, so a parser without a cap ends with an error instead of running forever.
        if n == 0 || self.pos >= 4 * (2 << 20) {
            return Ok(0);
        }
        let b = if self.pos < self.head.len() {
            self.head[self.pos]
        } else {
            self.line[(self.pos - self.head.len()) % self.line.len()]
        };
        self.pos += 1;
        self.consumed.set(self.consumed.get() + 1);
        buf[0] = b;
        Ok(1)
    }
}

#[test]
fn oversized_header_is_rejected_with_bounded_reading() {
    const CAP: usize = 2 << 20;
    // Many full-width body lines, and one enormous line, and many short lines.
    let full = format!("{}\n", "A".repeat(64));
    let huge = "A".repeat(4096);
    let tiny = "A\n".to_owned(); // never reaches the end-of-body rule: 1 char < 64 ends the stanza
    for (line, name) in [
        (full.as_str(), "full lines"),
        (huge.as_str(), "one huge line"),
    ] {
        let consumed = std::cell::Cell::new(0);
        let r = Endless {
            head: b"age-encryption.org/v1\n-> X25519 AAAA\n",
            line: line.as_bytes(),
            pos: 0,
            consumed: &consumed,
        };
        assert!(
            matches!(
                age_hybrid::Decryptor::new(r),
                Err(DecryptError::InvalidHeader)
            ),
            "{name}"
        );
        assert!(
            consumed.get() <= CAP + 64,
            "{name}: read {}",
            consumed.get()
        );
    }
    // Endless stanzas with short bodies are bounded too.
    let consumed = std::cell::Cell::new(0);
    let r = Endless {
        head: b"age-encryption.org/v1\n",
        line: format!("-> X25519 AAAA\n{tiny}").as_bytes().to_vec().leak(),
        pos: 0,
        consumed: &consumed,
    };
    assert!(age_hybrid::Decryptor::new(r).is_err());
    assert!(consumed.get() <= CAP + 64, "read {}", consumed.get());
}

#[test]
fn scrypt_round_trips_and_cannot_be_mixed() {
    use age_hybrid::scrypt;
    let rec = scrypt::Recipient::with_work_factor("correct horse", 10);
    let file = encrypt(&[&rec], b"locked").unwrap();
    let good = scrypt::Identity::new("correct horse");
    let mut plain = Vec::new();
    age_hybrid::Decryptor::new(&file[..])
        .unwrap()
        .decrypt([&good as &dyn age_hybrid::IdentityTrait])
        .unwrap()
        .read_to_end(&mut plain)
        .unwrap();
    assert_eq!(plain, b"locked");

    let bad = scrypt::Identity::new("wrong");
    assert!(matches!(
        age_hybrid::Decryptor::new(&file[..])
            .unwrap()
            .decrypt([&bad as &dyn age_hybrid::IdentityTrait]),
        Err(DecryptError::NoMatchingKeys)
    ));
    // The work-factor limit stops a file choosing how long we compute.
    let strict = scrypt::Identity::new("correct horse").max_work_factor(9);
    assert!(matches!(
        age_hybrid::Decryptor::new(&file[..])
            .unwrap()
            .decrypt([&strict as &dyn age_hybrid::IdentityTrait]),
        Err(DecryptError::InvalidHeader)
    ));
    // Not with another passphrase recipient, nor a hybrid or X25519 one.
    let other = scrypt::Recipient::with_work_factor("x", 10);
    let h = Identity::generate().to_public();
    let x = age_hybrid::x25519::Identity::generate().to_public();
    assert!(matches!(
        encrypt(&[&rec, &other], b"x"),
        Err(EncryptError::IncompatibleRecipients)
    ));
    assert!(matches!(
        encrypt(&[&rec, &h], b"x"),
        Err(EncryptError::IncompatibleRecipients)
    ));
    assert!(matches!(
        encrypt(&[&rec, &x], b"x"),
        Err(EncryptError::IncompatibleRecipients)
    ));
    assert_eq!(format!("{rec:?}"), "scrypt::Recipient(<redacted>)");
}

// ---------- limits, validation and error behaviour (audit L2, L3, L6, L10, I5, I6) ----------

fn header_with(stanzas: usize, args: usize) -> Vec<u8> {
    let mut h = b"age-encryption.org/v1\n".to_vec();
    for _ in 0..stanzas {
        h.extend_from_slice(b"-> grease");
        for _ in 0..args {
            h.extend_from_slice(b" a");
        }
        h.extend_from_slice(b"\n\n");
    }
    h.extend_from_slice(b"--- ");
    h.extend_from_slice("A".repeat(43).as_bytes());
    h.extend_from_slice(b"\n");
    h.extend_from_slice(&[0u8; 16]);
    h
}

#[test]
fn stanza_and_argument_counts_are_capped_like_go_age() {
    // At the limits the header parses; one past them it does not.
    assert!(age_hybrid::Decryptor::new(&header_with(1024, 1)[..]).is_ok());
    assert!(matches!(
        age_hybrid::Decryptor::new(&header_with(1025, 1)[..]),
        Err(DecryptError::InvalidHeader)
    ));
    assert!(age_hybrid::Decryptor::new(&header_with(1, 128)[..]).is_ok());
    assert!(matches!(
        age_hybrid::Decryptor::new(&header_with(1, 129)[..]),
        Err(DecryptError::InvalidHeader)
    ));
}

struct Fixed(Vec<age_hybrid::Stanza>);
impl age_hybrid::RecipientTrait for Fixed {
    fn wrap_file_key(
        &self,
        _: &age_hybrid::FileKey,
    ) -> Result<(Vec<age_hybrid::Stanza>, std::collections::BTreeSet<String>), EncryptError> {
        Ok((self.0.clone(), Default::default()))
    }
}

fn stanza(tag: &str, args: &[&str], body: usize) -> age_hybrid::Stanza {
    age_hybrid::Stanza {
        tag: tag.into(),
        args: args.iter().map(|a| (*a).into()).collect(),
        body: vec![0; body],
    }
}

#[test]
fn the_encryptor_refuses_stanzas_that_would_corrupt_or_exceed_the_header() {
    let bad = |st: age_hybrid::Stanza| {
        matches!(
            age_hybrid::Encryptor::with_recipients([
                &Fixed(vec![st]) as &dyn age_hybrid::RecipientTrait
            ]),
            Err(EncryptError::InvalidStanza)
        )
    };
    let ok = |st: age_hybrid::Stanza| {
        age_hybrid::Encryptor::with_recipients(
            [&Fixed(vec![st]) as &dyn age_hybrid::RecipientTrait],
        )
        .is_ok()
    };
    assert!(ok(stanza("example.com/enigma", &["arg"], 32)));
    // Header injection and malformed words: newline, space, empty, control, non-ASCII.
    assert!(bad(stanza("x\n-> y", &[], 0)));
    assert!(bad(stanza("a b", &[], 0)));
    assert!(bad(stanza("", &[], 0)));
    assert!(bad(stanza("t", &["a\nb"], 0)));
    assert!(bad(stanza("t", &[""], 0)));
    assert!(bad(stanza("t", &["a b"], 0)));
    assert!(bad(stanza("t", &["\u{e9}"], 0)));
    assert!(bad(stanza("t", &["\x7f"], 0)));
    // Too many arguments, too many stanzas, a header over 2 MiB.
    let many: Vec<&str> = vec!["a"; 129];
    assert!(bad(stanza("t", &many, 0)));
    assert!(matches!(
        age_hybrid::Encryptor::with_recipients([&Fixed(
            (0..1025).map(|_| stanza("t", &[], 0)).collect()
        ) as &dyn age_hybrid::RecipientTrait]),
        Err(EncryptError::InvalidStanza)
    ));
    assert!(bad(stanza("t", &[], 2 << 20)));
    // A file that is written can always be read back by this crate.
    let st = stanza("t", &[], 100_000);
    let enc = age_hybrid::Encryptor::with_recipients([
        &Fixed(vec![st]) as &dyn age_hybrid::RecipientTrait
    ])
    .unwrap();
    let mut out = Vec::new();
    enc.wrap_output(&mut out).unwrap().finish().unwrap();
    assert!(age_hybrid::Decryptor::new(&out[..]).is_ok());
}

#[test]
fn a_stanza_with_a_scrypt_work_factor_above_the_default_ceiling_is_refused_unread() {
    use age_hybrid::{scrypt, IdentityTrait as _};
    let id = scrypt::Identity::new("pw");
    let st = |wf: &str| age_hybrid::Stanza {
        tag: "scrypt".into(),
        args: vec!["AAAAAAAAAAAAAAAAAAAAAA".into(), wf.into()],
        body: vec![0; 32],
    };
    for wf in ["21", "22", "40", "255"] {
        assert!(
            matches!(
                id.unwrap_stanza(&st(wf)),
                Some(Err(DecryptError::InvalidHeader))
            ),
            "{wf}"
        );
    }
    // Malformed work factors are refused too.
    for wf in ["", "0", "019", "+20", "2e1", "256", "-1"] {
        assert!(
            matches!(
                id.unwrap_stanza(&st(wf)),
                Some(Err(DecryptError::InvalidHeader))
            ),
            "{wf}"
        );
    }
}

#[test]
fn a_large_single_write_round_trips_without_quadratic_work() {
    // 48 MiB in one `write` call: before the fix each sealed chunk shifted the whole rest.
    let id = Identity::generate();
    let msg: Vec<u8> = (0..48 * 1024 * 1024usize)
        .map(|i| (i % 253) as u8)
        .collect();
    let mut file = Vec::new();
    let mut w = age_hybrid::encryptor([&id.to_public()])
        .unwrap()
        .wrap_output(&mut file)
        .unwrap();
    let t = std::time::Instant::now();
    w.write_all(&msg).unwrap();
    w.finish().unwrap();
    assert!(t.elapsed().as_secs() < 30, "writing took {:?}", t.elapsed());
    let mut plain = Vec::new();
    age_hybrid::decrypt(&file[..], &id)
        .unwrap()
        .read_to_end(&mut plain)
        .unwrap();
    assert!(plain == msg);
}

#[test]
fn a_payload_error_is_sticky() {
    let id = Identity::generate();
    let msg = vec![5u8; 3 * 65_536];
    let mut file = Vec::new();
    let mut w = age_hybrid::encryptor([&id.to_public()])
        .unwrap()
        .wrap_output(&mut file)
        .unwrap();
    w.write_all(&msg).unwrap();
    w.finish().unwrap();
    // Corrupt the second chunk.
    let chunk = 65_536 + 16;
    let start = file.len() - 3 * chunk;
    file[start + chunk + 10] ^= 1;
    let mut r = age_hybrid::decrypt(&file[..], &id).unwrap();
    let mut buf = vec![0u8; 65_536];
    assert_eq!(r.read(&mut buf).unwrap(), 65_536); // chunk 0 is fine
    assert!(r.read(&mut buf).is_err()); // chunk 1 fails
                                        // Every later read keeps failing; it must never resume or report a clean end of file.
    for _ in 0..3 {
        assert!(r.read(&mut buf).is_err());
    }
}

struct Failing {
    data: Vec<u8>,
    pos: usize,
    fail_after: usize,
}
impl Read for Failing {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.fail_after {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "reset",
            ));
        }
        let n = buf
            .len()
            .min(self.data.len() - self.pos)
            .min(self.fail_after - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[test]
fn real_io_errors_are_reported_as_io_not_as_a_bad_header() {
    let id = Identity::generate();
    let mut file = Vec::new();
    let mut w = age_hybrid::encryptor([&id.to_public()])
        .unwrap()
        .wrap_output(&mut file)
        .unwrap();
    w.write_all(b"x").unwrap();
    w.finish().unwrap();
    // A reset in the middle of the header, and one while reading the nonce.
    let header_end = file.windows(4).position(|w| w == b"\n---").unwrap() + 4 + 1 + 43 + 1;
    for fail_after in [20, header_end + 5] {
        let r = Failing {
            data: file.clone(),
            pos: 0,
            fail_after,
        };
        assert!(
            matches!(age_hybrid::Decryptor::new(r), Err(DecryptError::Io(_))),
            "fail_after {fail_after}"
        );
    }
    // A file that simply ends early is a bad header, not an I/O error.
    assert!(matches!(
        age_hybrid::Decryptor::new(&file[..header_end + 5]),
        Err(DecryptError::InvalidHeader)
    ));
    assert!(matches!(
        age_hybrid::Decryptor::new(&file[..20]),
        Err(DecryptError::InvalidHeader)
    ));
}

#[test]
fn decrypt_exclusive_accepts_only_hybrid_only_headers() {
    let id = Identity::generate();
    let mut file = Vec::new();
    let mut w = age_hybrid::encryptor([&id.to_public()])
        .unwrap()
        .wrap_output(&mut file)
        .unwrap();
    w.write_all(b"only hybrid").unwrap();
    w.finish().unwrap();
    let mut plain = Vec::new();
    age_hybrid::decrypt_exclusive(&file[..], &id)
        .unwrap()
        .read_to_end(&mut plain)
        .unwrap();
    assert_eq!(plain, b"only hybrid");
    // The accepted/rejected split for headers with extra stanzas is covered by the CCTV vectors
    // (tests/cctv.rs): grease and X25519 stanzas are refused by the exclusive form.
}
