# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.2.0 (2026-12-16)
### Security
- Use constant-time `ctutils::CtEq` for `PartialEq` on
  `hazmat::DecryptionKey` and `hazmat::SharedSecret` ([#367]).
- Use `ctutils::CtEq` and `ctutils::CtSelect` for the constant-time
  re-encryption check and fallback selection ([#367]).
- Redact `DecryptionKey` and `SharedSecret` bytes from `Debug` output and
  zeroize their buffers on drop, including the `hazmat` types ([#367]).
- Zeroize the `fin_k` buffer after deriving the shared secret during
  decapsulation ([#367]).
- Require `ctutils` v0.4.5 or later for its constant-time fixes ([#405]).
- Stop returning the decrypted message from decapsulation. Previously,
  callers could read the message even when the re-encryption check
  failed. Implicit rejection still returns a fallback shared secret
  ([GHSA-gfxp-hqjc-m8x2], [#484]).

### Fixed
- Reject mismatched parameter sets during encapsulation and decapsulation.
  Return `InvalidSaltLength` for an incorrectly sized salt ([#367]).
- Fix builds with `std` enabled and `serde` disabled. Algorithm names
  can now be displayed and parsed without `std` ([#485]).

### Added
- Implement the `kem` v0.3 traits for all twelve FrodoKEM and eFrodoKEM
  parameter sets ([#367]).
- Re-export the parameter sets and `kem` traits at the crate root. Enable
  `getrandom` to generate keys and encapsulate with the system RNG ([#488]).
- Import and export typed decapsulation keys as seeds with `KeyInit`
  and `KeyExport`. Use `FromSeed::from_seed` to restore both keys
  without enabling `hazmat` ([#490]).

### Changed
- Upgrade `sha3` to v0.12 and use `shake` v0.1 for SHAKE ([#326]).
- `Algorithm::encryption_key_from_decryption_key` now returns
  `FrodoResult<EncryptionKey>` and rejects decryption keys with the wrong
  algorithm or length ([#384]).
- Raise the MSRV to Rust 1.89 ([#405], [#464]).
- `Algorithm::decapsulate` and `DecryptionKey::decapsulate` now return
  `FrodoResult<SharedSecret>`. `hazmat::Kem::decapsulate` also returns only
  the shared secret. Replace `let (ss, _) = alg.decapsulate(&dk, &ct)?;`
  with `let ss = alg.decapsulate(&dk, &ct)?;` ([#484]).
- Enable `serdect` only with the `serde` feature ([#485]).
- Import runtime-selected types such as `Algorithm` and `DecryptionKey`
  from `frodo_kem::dynamic`. Their algorithm tags and expanded key
  encodings are unchanged ([#488]).
- Replace `let (ek, dk) = alg.generate_keypair(&mut rng);` with
  `let (dk, ek) = alg.generate_keypair_from_rng(&mut rng);` to match
  the private-key-first order of `kem::Kem` ([#489]).

### Removed
- Remove the direct dependency on `thiserror` and the test dependency
  on `rstest` ([#486], [#487]).

[GHSA-gfxp-hqjc-m8x2]: https://github.com/RustCrypto/KEMs/security/advisories/GHSA-gfxp-hqjc-m8x2
[#326]: https://github.com/RustCrypto/KEMs/pull/326
[#367]: https://github.com/RustCrypto/KEMs/pull/367
[#384]: https://github.com/RustCrypto/KEMs/pull/384
[#405]: https://github.com/RustCrypto/KEMs/pull/405
[#464]: https://github.com/RustCrypto/KEMs/pull/464
[#484]: https://github.com/RustCrypto/KEMs/pull/484
[#485]: https://github.com/RustCrypto/KEMs/pull/485
[#486]: https://github.com/RustCrypto/KEMs/pull/486
[#487]: https://github.com/RustCrypto/KEMs/pull/487
[#488]: https://github.com/RustCrypto/KEMs/pull/488
[#489]: https://github.com/RustCrypto/KEMs/pull/489
[#490]: https://github.com/RustCrypto/KEMs/pull/490

## 0.1.0 (2026-04-28)
### Added
- Preliminary `no_std` support ([#238])

### Changed
- Edition changed to 2024 and MSRV bumped to 1.85 ([#118])
- Relax MSRV policy and allow MSRV bumps in patch releases
- Bump `hybrid-array` dependency to v0.4 ([#129])
- Bump `serdect` dependency to v0.4 ([#130])
- Bump `getrandom` dependency to v0.4 ([#245])
- Bump `rand_core` dependency to v0.10 ([#245])
- Bump `sha3` dependency to v0.11 ([#282])
- Bump `aes` to v0.9 ([#294])
- Bump `getrandom` to v0.4 ([#294])
- Bump `chacha20` to v0.10 ([#294])
- Bump `toml` to v1 ([#294])
  
### Removed
- `safe-oqs` equivalence tests ([#166])

### Fixed
- Return error instead of panicking on empty `serde` input ([#259])
- OpenSSL EVP contexts memory leak ([#260])

[#118]: https://github.com/RustCrypto/KEMs/pull/118
[#129]: https://github.com/RustCrypto/KEMs/pull/129
[#130]: https://github.com/RustCrypto/KEMs/pull/130
[#166]: https://github.com/RustCrypto/KEMs/pull/166
[#238]: https://github.com/RustCrypto/KEMs/pull/238
[#245]: https://github.com/RustCrypto/KEMs/pull/245
[#259]: https://github.com/RustCrypto/KEMs/pull/259
[#260]: https://github.com/RustCrypto/KEMs/pull/260
[#282]: https://github.com/RustCrypto/KEMs/pull/282
[#294]: https://github.com/RustCrypto/KEMs/pull/294

## 0.0.1 (2025-01-19)
- Initial release
