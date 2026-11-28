# Security policy

nyuchi-age-hybrid (the `age-hybrid` repository) is cryptographic glue for a post-quantum age recipient, so
vulnerabilities matter. Please report them privately.

## Reporting

Do not open a public issue or pull request for a suspected vulnerability. Use
a [GitHub private security advisory](https://github.com/bundu-labs/age-hybrid/security/advisories/new)
on this repository (Security tab, Report a vulnerability), or email **<security@nyuchi.com>**. Include the version or commit, a description, the impact
and steps to reproduce. Never include real keys; use dummy values.

## Scope

In scope: anything that exposes identity or file-key material (through logs,
errors or `Debug` output), accepts a malformed or downgraded stanza, panics on
untrusted input, or deviates from the C2SP age `mlkem768x25519` recipient type.

Out of scope: weaknesses in the underlying crates (`hpke`, `ml-kem`, `x-wing`);
report those upstream. This crate and its dependencies have not been
independently audited; see the README.

## Supported versions

Only the latest release and `main` receive fixes while the project is pre-1.0.
