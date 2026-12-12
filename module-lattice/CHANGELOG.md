# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.2.7 (2026-12-12)
### Added
- Add `FixedWidthInt`, `FixedWidthPolynomial`, and `FixedWidthVector` for coefficients
  modulo `2^D`. The new `encode_fixed_width` and `decode_fixed_width` functions pack
  and unpack these coefficients without reducing them modulo the field prime ([#458]).

[#458]: https://github.com/RustCrypto/KEMs/pull/458

## 0.2.6 (2026-12-08)
### Security
- Use fixed-iteration multiplication for Montgomery arithmetic on plain RV32I.

## 0.2.5 (2026-12-08)
### Added
- Add signed `i16` and `i32` Montgomery arithmetic for forward and inverse NTTs
  and pointwise multiply-accumulate ([#427]).
- Add pointwise polynomial products and vector dot products for fully split NTTs.
  The typed methods require the new `FullySplitNtt` trait ([#435], [#436]).

[#427]: https://github.com/RustCrypto/KEMs/pull/427
[#435]: https://github.com/RustCrypto/KEMs/pull/435
[#436]: https://github.com/RustCrypto/KEMs/pull/436

## 0.2.4 (2026-10-31)
### Changed
- Bump `ctutils` to v0.4.5; MSRV 1.87 ([#405])

### Security
- Harden reduction using `ctutils::{CtLt, CtSelect}` ([#409])

[#405]: https://github.com/RustCrypto/KEMs/pull/405
[#409]: https://github.com/RustCrypto/KEMs/pull/409

## 0.2.3 (2026-05-10)
### Added
- `MaybeBox` type ([#309])

[#309]: https://github.com/RustCrypto/KEMs/pull/309

## 0.2.2 (2026-04-28)
### Fixed
- Avoid UDIV in compiled output on ARM targets ([#289])

[#289]: https://github.com/RustCrypto/KEMs/pull/289

## 0.2.1 (2026-04-03)
### Added
- Impl `ctutils::CtEq` for `Polynomial`, `Vector`, and `NttMatrix` ([#285])

[#285]: https://github.com/RustCrypto/KEMs/pull/285

## 0.2.0 (2026-03-26)
### Changed
- Migrate from `subtle` to `ctutils` ([#277])

### Removed
- `subtle` support ([#277])

[#277]: https://github.com/RustCrypto/KEMs/pull/277

## 0.1.0 (2026-02-05)
Initial release
