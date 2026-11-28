# Threat model

## Why hybrid, and why now

An attacker can record age files today and decrypt them later, once a
cryptographically relevant quantum computer exists. This is harvest now,
decrypt later. A file that must stay secret for longer than that horizon cannot
rely on X25519 alone, because Shor's algorithm breaks elliptic-curve
Diffie-Hellman. The symmetric layer is unaffected in practice: age's
ChaCha20-Poly1305 with 256-bit keys keeps a large margin against Grover's
algorithm.

## What this crate does

The `mlkem768x25519` recipient wraps the 16-byte age file key with HPKE. The KEM
is X-Wing: ML-KEM-768 (FIPS 203) and X25519 combined so that the shared secret
is safe if either component holds. Breaking the file key needs breaking both.
There is no pure post-quantum mode: ML-KEM is young, and its implementations
have had less review than X25519, so it is never used alone.

## What it defends against

- A passive attacker with a quantum computer and a recorded file.
- A classical attacker who finds a flaw in ML-KEM, as long as X25519 holds.
- Downgrade: a file encrypted to a hybrid recipient cannot also be opened by an
  X25519 key through this API.
  - `encryptor` accepts only hybrid recipients, and the recipient carries the
    `postquantum` label, so age refuses to mix it with any classical recipient.
  - `decrypt` passes only the hybrid identity, and rejects a header that holds a
    hybrid stanza next to a stanza of a **known** classical type (`X25519`,
    `scrypt`, `ssh-*`, `piv-p256`, `p256tag`, `mlkem768p256tag`). It is a
    deny-list: a stanza with a tag it does not know (a future recipient type, or
    Go age's random "grease" stanza) is ignored, as the specification requires.
  - `decrypt_exclusive` is the allow-list: every stanza must be `mlkem768x25519`,
    or the file is refused. Use it for files this crate wrote to hybrid
    recipients, such as a vault. It also refuses Go age's grease stanza.
- Resource limits, the same as Go age's so both sides accept the same files: a header
  is at most 2 MiB, 1024 stanzas, and 128 arguments per stanza, enforced on reading
  and on writing (a recipient that returns an invalid or oversized stanza is
  refused, so a file this crate writes can always be read back). An scrypt stanza
  asking for a work factor above 20 is refused unread (Go age's ceiling is 22;
  raise it with `max_work_factor`).
- Malformed input: the identity checks the stanza shape, the canonical base64
  encoding, the 1120-byte `enc` length and the exactly 32-byte body before it
  decrypts anything, and rejects an X25519 component that gives an all-zero
  shared secret. Parsers return errors and never panic; fuzz targets cover them.

## What it does not defend against

- Anyone who holds the identity. The identity is a 32-byte seed; protect it as
  you would an age X25519 identity. It is zeroized on drop and never printed,
  but a process dump or a copy on disk is out of scope.
- Side channels beyond what the underlying crates provide. Constant-time
  behaviour of ML-KEM, X25519 and the combiner is the underlying crates' job.
- Authentication. age recipients are unauthenticated: anyone with the public
  recipient can create a file for it. Signatures are out of scope and this
  crate does not use ML-DSA.
- Compromise of the underlying crates. None of `hpke`, `x-wing` or `ml-kem` has
  been independently audited (see the README), and the specifications are
  recent. Treat this as defence in depth, not as a replacement for protecting
  the identity.
- Metadata. The `enc` value is large and the recipient type is visible in the
  header.

## Spec choices worth knowing

- The X25519 non-contributory case. The X-Wing draft makes rejection of the
  all-zero shared secret a MAY. Go age and the age test vectors reject it, so
  this crate does too, by decapsulating with `x_wing`'s
  `DecapsulationKeyRejectNonContrib`.
- Mixed files. The spec says a file SHOULD NOT be encrypted to a hybrid and a
  classical recipient. The plain `Identity` implementation still decrypts
  such a file, as the `hybrid_and_x25519` vector requires; `decrypt` does not.
