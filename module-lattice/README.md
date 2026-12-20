# [RustCrypto]: Module Lattice

[![crate][crate-image]][crate-link]
[![Docs][docs-image]][docs-link]
[![Build Status][build-image]][build-link]
![Licensed][license-image]
![Rust Version][rustc-image]
[![Project Chat][chat-image]][chat-link]
[![HAZMAT][hazmat-image]][hazmat-link]

Reusable field arithmetic, polynomial encodings, number-theoretic transforms
(NTTs), and samplers for module-lattice constructions in `no_std` Rust.
The APIs can be used independently; [`ml-kem`], [`ml-dsa`], and [`lav-vrf`] are
consumers of these building blocks.

## About

Start with the [API documentation][docs-link] for the representation contracts
and examples:

- [Fields and coefficients][field-docs]: define a prime field and use typed
  coefficients, polynomials, vectors, and matrices.
- [Transforms][ntt-docs]: connect a caller's forward transform, inverse, and
  factor multiplication to typed polynomials and vectors.
- [Montgomery arithmetic][montgomery-docs]: signed arithmetic and twiddle
  tables for caller-selected moduli, roots, and power-of-two factor counts.
- [SIMD arithmetic][simd-docs]: AVX2 and NEON fixed-factor multiplication,
  butterflies, and lane rearrangements, parameterized by modulus and lane width.
- [Encodings][encoding-docs]: pack field coefficients or preserve fixed-width
  integers with [fixed-width polynomials][fixed-width-docs].
- [Gaussian sampling][gaussian-docs]: process caller-supplied bytes without
  choosing a hash, PRG, or seed format.

`Polynomial<F, D>` and `NttPolynomial<F, D>` hold `D` coefficients; vectors
and matrices also accept a trailing degree parameter. `D` defaults to 256.
The transform implementation chooses the polynomial modulus, factor order,
and scale. Generic pointwise helpers accept fixed-size arrays, and Gaussian
samplers fill caller-owned slices. Existing packed encoding formats and the
scalar Montgomery array helpers, including the transform kernels and pointwise
accumulator, remain specialized to 256 coefficients. Other degrees use the
generic algebra and a caller-supplied transform implementation.

## What is shared

The public modules describe arithmetic operations. They do not select a
signature, KEM, or VRF. Applications keep their protocol parameters, transform
schedules, reduction schedules, wire formats, and hash-domain separation.

| Building block | Reuse boundary |
|----------------|----------------|
| Field and polynomial types | Caller-defined prime fields and coefficient counts. |
| Montgomery constants and twiddles | Modulus, root, and power-of-two factor count are inputs. |
| 16-bit SIMD arithmetic | Signed lanes with the documented modulus and operand bounds. |
| 32-bit SIMD arithmetic | Shared by ML-DSA and `LaV`'s smaller field, with consumer-owned scaling and reduction schedules. |
| Gaussian sampler | The existing finite-precision reference profiles, driven by a caller's byte stream. |

ML-KEM's quadratic factor products, ML-DSA's modulus-specific wide
accumulation, and `LaV`'s quartic factor products remain in their respective
crates. `LaV`'s larger CRT limb exceeds the signed 32-bit SIMD modulus range;
it continues to use its existing arithmetic. These differences are explicit
in the consumer implementations.

## Features

No features are enabled by default. All configurations remain `no_std`.

| Feature | Adds |
|---------|------|
| `gaussian` | Four fixed discrete Gaussian distributions and two response rejection coins, with checked CPU selection. |
| `alloc` | Heap-backed storage for `MaybeBox`; without it, the value is stored inline. |
| `zeroize` | `Zeroize` implementations for supported coefficient and polynomial storage. |
| `ctutils` | Constant-time equality trait implementations for supported types. |

SIMD primitives are available on their supported target architectures without
a feature flag. Callers establish the required CPU features before invoking
them. The Gaussian profiles have fixed scales `7`, `308`, `258_812`, and `1_227_652`,
matching the finite-precision `LaV` reference sampler. `gaussian::Sampler::new`
checks for AVX2, FMA, and SSE4.1 on x86 and x86-64, or NEON on `AArch64` targets,
and returns `None` on unsupported CPUs or targets. Sampling needs neither
`std` nor allocation. See its [module documentation][gaussian-docs] for random
byte requirements, retry behavior, and response-coin input bounds.

## Using the building blocks

Field arithmetic requires only this crate. For example, modulo 17,
`15 + 4 = 2` and `15 * 4 = 9`:

```rust
use module_lattice::{Elem, define_field};

define_field!(F17, u16, u32, u64, 17);

let a = Elem::<F17>::new(15);
let b = Elem::<F17>::new(4);
assert_eq!((a + b).0, 2);
assert_eq!((a * b).0, 9);
```

The coefficient count is independent of the field. This degree-128 example
uses the same coefficient arithmetic:

```rust
use module_lattice::{Elem, Polynomial, define_field, typenum::U128};

define_field!(F17, u16, u32, u64, 17);
let mut polynomial = Polynomial::<F17, U128>::default();
polynomial.0[0] = Elem::new(15);
let doubled = Elem::<F17>::new(2) * &polynomial;
assert_eq!(doubled.0[0].0, 13);
```

To use the typed transform operations, implement `MultiplyNtt<D>` and
`ntt::NttField<D>` for the field marker. Those implementations define the
factor order, scale, and polynomial modulus. Implement `FullySplitNtt<D>`
only when multiplying individual field coordinates gives the correct
transform-domain product. Separate marker types distinguish incompatible
representations over the same modulus.

## Low-level API contracts

These are [hazmat][hazmat-link] components. Callers select the construction,
parameters, encoding rules, and randomness source. Field arithmetic expects
canonical coefficients, and transform-domain operands must share their field,
order, and scale. SIMD factor constructors validate their modulus and factor
representation; arithmetic callers must also respect the documented operand
bounds. Defining another field does not automatically provide a valid
transform or reduction schedule.

## Minimum Supported Rust Version (MSRV) Policy

MSRV increases are not considered breaking changes and can happen in patch
releases.

The crate MSRV accounts for all supported targets and crate feature
combinations, excluding explicitly unstable features.

## License

Licensed under either of:

- [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0)
- [MIT license](http://opensource.org/licenses/MIT)

at your option.

The Gaussian sampler translated from Raymond K. Zhao's `LaV` reference code is
also covered by the [BSD Zero Clause License][0bsd-license].

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.

[//]: # (badges)

[crate-image]: https://img.shields.io/crates/v/module-lattice?logo=rust
[crate-link]: https://crates.io/crates/module-lattice
[docs-image]: https://docs.rs/module-lattice/badge.svg
[docs-link]: https://docs.rs/module-lattice/
[build-image]: https://github.com/RustCrypto/KEMs/actions/workflows/module-lattice.yml/badge.svg
[build-link]: https://github.com/RustCrypto/KEMs/actions/workflows/module-lattice.yml
[license-image]: https://img.shields.io/crates/l/module-lattice.svg
[rustc-image]: https://img.shields.io/badge/rustc-1.87+-blue.svg
[chat-image]: https://img.shields.io/badge/zulip-join_chat-blue.svg
[chat-link]: https://rustcrypto.zulipchat.com/#narrow/stream/406484-KEMs
[hazmat-image]: https://img.shields.io/badge/crypto-hazmat%E2%9A%A0-red.svg
[hazmat-link]: https://github.com/RustCrypto/meta/blob/master/HAZMAT.md

[//]: # (links)

[RustCrypto]: https://github.com/rustcrypto
[`ml-kem`]: https://docs.rs/ml-kem
[`ml-dsa`]: https://docs.rs/ml-dsa
[`lav-vrf`]: https://docs.rs/lav-vrf
[field-docs]: https://docs.rs/module-lattice/latest/module_lattice/trait.Field.html
[ntt-docs]: https://docs.rs/module-lattice/latest/module_lattice/ntt/index.html
[montgomery-docs]: https://docs.rs/module-lattice/latest/module_lattice/montgomery/index.html
[encoding-docs]: https://docs.rs/module-lattice/latest/module_lattice/trait.Encode.html
[fixed-width-docs]: https://docs.rs/module-lattice/latest/module_lattice/struct.FixedWidthPolynomial.html
[simd-docs]: https://docs.rs/module-lattice/latest/module_lattice/simd/index.html
[gaussian-docs]: https://docs.rs/module-lattice/latest/module_lattice/gaussian/index.html
[0bsd-license]: https://github.com/RustCrypto/KEMs/blob/master/module-lattice/LICENSE-0BSD
