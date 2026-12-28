# Contributing

Thanks for your interest in improving authkeys-audit!

* Open an issue first for larger changes or new findings.
* Finding codes are part of the interface; do not rename them.
* Every behaviour change needs a test. Fixtures contain **public** keys only,
  generated for this repository with `ssh-keygen` (private halves discarded)
  or synthesised in the tests; never commit real users' keys.
* Fingerprints must stay identical to `ssh-keygen -lf`.

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```

Write descriptive commit messages in the imperative mood and add an entry to
`CHANGELOG.md` under `[Unreleased]`.
