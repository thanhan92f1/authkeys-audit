# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-28

### Added

- `authorized_keys` parser with quoted options, comments and all OpenSSH key
  types including FIDO security keys and certificates.
- Wire-format decoding for key size, OpenSSH-compatible `SHA256:` fingerprints.
- Findings for DSA and small RSA keys, duplicates, unknown options, expired
  or malformed `expiry-time`, type mismatches, unrestricted and anonymous keys.
- CLI with text and JSON output, `--strict`, `--quiet`, `--ignore`,
  configurable RSA thresholds and standard input support.
- Release binaries for Linux (musl), macOS and Windows.

[Unreleased]: https://github.com/thanhan92f1/authkeys-audit/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/authkeys-audit/releases/tag/v0.1.0
