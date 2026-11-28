//! Encrypt a message to a fresh hybrid recipient and decrypt it again.
//!
//! Run with `cargo run --example roundtrip`. The identity is generated in memory and never
//! printed; only the public recipient is.

use std::io::{Read, Write};

use age_hybrid::Identity;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let identity = Identity::generate();
    let recipient = identity.to_public();
    let text = recipient.to_string();
    println!("recipient: {}... ({} characters)", &text[..24], text.len());

    let mut file = Vec::new();
    let mut w = age_hybrid::encryptor([&recipient])?.wrap_output(&mut file)?;
    w.write_all(b"hello, post-quantum world")?;
    w.finish()?;
    println!("encrypted file: {} bytes", file.len());

    let mut plain = Vec::new();
    age_hybrid::decrypt(&file[..], &identity)?.read_to_end(&mut plain)?;
    assert_eq!(plain, b"hello, post-quantum world");
    println!("decrypted: {}", String::from_utf8(plain)?);
    Ok(())
}
