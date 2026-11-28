//! Interop with the reference Go `age` (1.3 or later).
//!
//! Set `AGE_BIN_DIR` to a directory holding the `age` and `age-keygen`
//! binaries. Without it the tests skip on a developer machine, but they FAIL when
//! `AGE_INTEROP_REQUIRED` or `CI` is set (GitHub Actions sets `CI`), so a missing or
//! misplaced Go binary can never turn the interop job into a silent pass. The ordinary test
//! job sets `AGE_INTEROP_OPTIONAL=1`, since it has no Go binary and the interop job covers it.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use age_hybrid::Identity;

fn bin(name: &str) -> Option<PathBuf> {
    match std::env::var_os("AGE_BIN_DIR") {
        Some(d) => Some(PathBuf::from(d).join(name)),
        None if (std::env::var_os("AGE_INTEROP_REQUIRED").is_some()
            || std::env::var_os("CI").is_some())
            && std::env::var_os("AGE_INTEROP_OPTIONAL").is_none() =>
        {
            panic!("interop is required here (AGE_INTEROP_REQUIRED or CI is set) but AGE_BIN_DIR is not")
        }
        None => {
            eprintln!("skipping: AGE_BIN_DIR not set");
            None
        }
    }
}

fn run(cmd: &mut Command, stdin: &[u8]) -> Vec<u8> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    // Write stdin on its own thread: the child streams its output while it reads, and a
    // large input would otherwise deadlock against a full stdout pipe.
    let mut pipe = child.stdin.take().unwrap();
    let input = stdin.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = pipe.write_all(&input);
    });
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(
        out.status.success(),
        "{:?} failed: {}",
        cmd,
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn scratch(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("age-hybrid-interop-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Go generates the key; Rust encrypts to it; Go decrypts.
#[test]
fn rust_encrypts_go_decrypts() {
    let (Some(age), Some(keygen)) = (bin("age"), bin("age-keygen")) else {
        return;
    };
    let dir = scratch("r2g");
    let key = dir.join("key.txt");
    run(Command::new(keygen).arg("-pq").arg("-o").arg(&key), b"");
    let text = std::fs::read_to_string(&key).unwrap();
    let recipient: age_hybrid::Recipient = text
        .lines()
        .find_map(|l| l.strip_prefix("# public key: "))
        .expect("public key line")
        .parse()
        .expect("Go recipient parses");

    let msg = vec![0x5au8; 200_000];
    let mut file = Vec::new();
    let mut w = age_hybrid::encryptor([&recipient])
        .unwrap()
        .wrap_output(&mut file)
        .unwrap();
    w.write_all(&msg).unwrap();
    w.finish().unwrap();

    let plain = run(Command::new(age).arg("-d").arg("-i").arg(&key), &file);
    assert_eq!(plain, msg);
    std::fs::remove_dir_all(dir).ok();
}

/// Go generates the key; Go encrypts; Rust decrypts with the Go identity.
#[test]
fn go_encrypts_rust_decrypts() {
    let (Some(age), Some(keygen)) = (bin("age"), bin("age-keygen")) else {
        return;
    };
    let dir = scratch("g2r");
    let key = dir.join("key.txt");
    run(Command::new(keygen).arg("-pq").arg("-o").arg(&key), b"");
    let text = std::fs::read_to_string(&key).unwrap();
    let identity: Identity = text
        .lines()
        .find(|l| l.starts_with("AGE-SECRET-KEY-PQ-1"))
        .unwrap()
        .parse()
        .expect("Go identity parses");

    let msg = b"from go to rust".to_vec();
    let file = run(
        Command::new(age)
            .arg("-r")
            .arg(identity.to_public().to_string()),
        &msg,
    );
    let mut plain = Vec::new();
    age_hybrid::decrypt(&file[..], &identity)
        .unwrap()
        .read_to_end(&mut plain)
        .unwrap();
    assert_eq!(plain, msg);
    std::fs::remove_dir_all(dir).ok();
}

/// A Rust-generated identity, written to a file, is accepted by Go both ways,
/// and Go derives the same recipient string.
#[test]
fn rust_identity_works_in_go() {
    let Some(age) = bin("age") else { return };
    let dir = scratch("rid");
    let identity = Identity::generate();
    let key = dir.join("key.txt");
    std::fs::write(
        &key,
        format!("{}\n", identity.to_secret_string().expose_secret()),
    )
    .unwrap();
    let recipient = identity.to_public().to_string();

    let msg = b"rust identity in go".to_vec();
    let file = run(Command::new(&age).arg("-r").arg(&recipient), &msg);
    assert_eq!(
        run(Command::new(&age).arg("-d").arg("-i").arg(&key), &file),
        msg
    );

    let mut rust_file = Vec::new();
    let mut w = age_hybrid::encryptor([&identity.to_public()])
        .unwrap()
        .wrap_output(&mut rust_file)
        .unwrap();
    w.write_all(&msg).unwrap();
    w.finish().unwrap();
    assert_eq!(
        run(Command::new(&age).arg("-d").arg("-i").arg(&key), &rust_file),
        msg
    );
    std::fs::remove_dir_all(dir).ok();
}

/// Go age's classical X25519 files interoperate with the legacy recipient.
#[test]
fn x25519_interop() {
    let (Some(age), Some(keygen)) = (bin("age"), bin("age-keygen")) else {
        return;
    };
    let dir = scratch("x25519");
    let key = dir.join("key.txt");
    run(Command::new(keygen).arg("-o").arg(&key), b"");
    let text = std::fs::read_to_string(&key).unwrap();
    let identity: age_hybrid::x25519::Identity = text
        .lines()
        .find(|l| l.starts_with("AGE-SECRET-KEY-1"))
        .unwrap()
        .parse()
        .unwrap();
    let msg = vec![3u8; 150_000];
    // Go encrypts to the Rust-derived recipient; Rust decrypts.
    let file = run(
        Command::new(&age)
            .arg("-r")
            .arg(identity.to_public().to_string()),
        &msg,
    );
    let mut plain = Vec::new();
    age_hybrid::Decryptor::new(&file[..])
        .unwrap()
        .decrypt([&identity as &dyn age_hybrid::IdentityTrait])
        .unwrap()
        .read_to_end(&mut plain)
        .unwrap();
    assert_eq!(plain, msg);
    // Rust encrypts; Go decrypts.
    let mut out = Vec::new();
    let rec = identity.to_public();
    let mut w = age_hybrid::Encryptor::with_recipients([&rec as &dyn age_hybrid::RecipientTrait])
        .unwrap()
        .wrap_output(&mut out)
        .unwrap();
    w.write_all(&msg).unwrap();
    w.finish().unwrap();
    assert_eq!(
        run(Command::new(&age).arg("-d").arg("-i").arg(&key), &out),
        msg
    );
    std::fs::remove_dir_all(dir).ok();
}
