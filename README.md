# authkeys-audit

[![CI](https://github.com/thanhan92f1/authkeys-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/authkeys-audit/actions/workflows/ci.yml)

Audit OpenSSH `authorized_keys` files: who can log in, with what kind of key,
and under which restrictions. authkeys-audit decodes every key blob, prints
the key type, size and `SHA256:` fingerprint (identical to `ssh-keygen -l`),
and flags DSA and small RSA keys, duplicate keys, options sshd does not know,
expired `expiry-time` keys and unrestricted keys. Read-only, offline, one
static binary.

```console
$ authkeys-audit /home/deploy/.ssh/authorized_keys
/home/deploy/.ssh/authorized_keys:2: ED25519 256  SHA256:HghSb7gxx1RjBpRsV4sxoVtwCkdtkQUm9lil4NJUdj8  ed25519@example.com  [from,restrict,pty]
/home/deploy/.ssh/authorized_keys:4: RSA 2048     SHA256:vaq0o4i5Km7m3NkFzfoXLhpWAbR0vzjPgsHUVaAPjCk  rsab2048@example.com
    warning[rsa-small]: RSA key has 2048 bits; 3072 or more is recommended
    info[no-restrictions]: no from=, command= or restrict option
/home/deploy/.ssh/authorized_keys:5: RSA 1024     SHA256:XuC2jOuZl/cszyKedk7qmuDKuhHDrwFPQN+YKiwMsV4  rsab1024@example.com  [restrict,expiry-time]
    error[rsa-too-small]: RSA key has 1024 bits (minimum 2048)
    warning[expired]: expiry-time 20240101 has passed; the key no longer works and can be removed
/home/deploy/.ssh/authorized_keys:6: DSA 1024     SHA256:+pWckCQMTJv6w//rTf6ikJGZwqlsPF48jtMmsipm4zI  legacy@example.com
    error[dsa-key]: DSA keys are limited to 1024 bits and were removed from OpenSSH
...
7 key(s) in 1 file(s): 2 error(s), 4 warning(s)
```

## Install

Download a binary for Linux (static musl), macOS or Windows from the
[releases page](https://github.com/thanhan92f1/authkeys-audit/releases), or
build with Rust 1.80+:

```sh
cargo install --git https://github.com/thanhan92f1/authkeys-audit --tag v0.1.0
```

## Usage

```sh
authkeys-audit                                   # ~/.ssh/authorized_keys
sudo authkeys-audit /home/*/.ssh/authorized_keys /root/.ssh/authorized_keys
authkeys-audit -f json /etc/ssh/authorized_keys/* > keys.json
authkeys-audit --strict -q keys                  # CI: fail on warnings too
authkeys-audit --min-rsa-bits 4096 keys
authkeys-audit --ignore no-restrictions keys
cat keys | authkeys-audit -
authkeys-audit --list-codes
```

Exit status: `0` no errors, `1` errors (or warnings with `--strict`), `2`
usage or I/O error.

The JSON output contains one object per key with `line`, `key_type`,
`algorithm`, `bits`, `fingerprint`, `comment`, parsed `options` and
`findings`, which makes it easy to build an inventory of keys across hosts.

## Findings

| Code | Severity | Meaning |
| --- | --- | --- |
| `invalid-line` | error | not `[options] keytype base64 [comment]` |
| `invalid-base64` | error | key data is not base64 |
| `invalid-key` | error | blob is truncated or malformed |
| `type-mismatch` | error | type on the line differs from the type in the blob |
| `dsa-key` | error | DSA (`ssh-dss`) key |
| `rsa-too-small` | error | RSA below `--fail-rsa-bits` (2048) |
| `rsa-small` | warning | RSA below `--min-rsa-bits` (3072) |
| `duplicate-key` | warning | same key on more than one line |
| `unknown-option` | warning | option sshd does not know; sshd skips the whole line |
| `expired` | warning | `expiry-time` has passed |
| `bad-expiry` | warning | `expiry-time` is not `YYYYMMDD[HHMM[SS]]` |
| `unknown-key-type` | warning | key type not recognised |
| `no-restrictions` | info | no `from=`, `command=` or `restrict` |
| `no-comment` | info | no comment identifying the owner |
| `cert-authority` | info | line trusts a certificate authority |

Supported key types: `ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256/384/521`,
`ssh-dss`, `ssh-ed448`, the FIDO `sk-` variants and all
`*-cert-v01@openssh.com` certificates. `expiry-time` values are compared as
UTC.

## Library

```rust
use authkeys_audit::{audit, Options};

let report = audit(&std::fs::read_to_string("authorized_keys")?, &Options::default());
for key in &report.keys {
    println!("{:?} {:?}", key.fingerprint, key.findings);
}
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
