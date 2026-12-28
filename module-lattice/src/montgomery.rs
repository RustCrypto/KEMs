//! Signed Montgomery arithmetic, twiddle construction, and scalar NTT kernels.
//!
//! Implement [`MontgomeryField`] to supply a modulus and its bounded reduction.
//! [`Params`] derives the radix constants, and [`Zetas`] derives the twiddles
//! for power-of-two transforms. Callers own the modulus, root, transform
//! schedule, and reduction policy. The table accessors also support custom
//! schedules built with [`crate::simd`].
//!
//! Lanes are `i16` (`R = 2^16`) or `i32` (`R = 2^32`). Reduction uses multiply,
//! shift, and add operations. The documented input bounds keep intermediate
//! values within those lanes. The transform kernels take and return canonical
//! [`Elem`] values, while their internal signed residues may be negative.
//!
//! # Representation
//!
//! A Montgomery product computes `a * b * R^-1 mod q`. Twiddle tables include
//! the appropriate factors of `R`, so callers pass ordinary canonical
//! coefficients to [`ntt`] and [`ntt_inverse`]. A field's transform-domain
//! multiplication must match that transform's factorization and scaling.
//! [`pointwise_multiply_accumulate`] requires [`FullySplitNtt`]; incomplete
//! transforms supply their own products for each polynomial factor.
//!
//! The existing [`ntt`] and [`ntt_inverse`] convenience kernels use 256
//! coefficients. They accept `N = 128` for seven layers with quadratic
//! factors, or `N = 256` for eight layers with linear factors. [`Params`],
//! [`Zetas`], and the individual arithmetic operations do not select a
//! polynomial degree.

use crate::algebra::{Elem, Field, FullySplitNtt, NttPolynomial};
use array::{Array, typenum::U256};
use core::fmt::Debug;
use core::ops::{Add, BitAnd, Sub};

mod sealed {
    pub trait Sealed {}

    impl Sealed for i16 {}
    impl Sealed for i32 {}
}

/// Signed coefficient lane with radix `R = 2^BITS`.
pub trait Lane:
    sealed::Sealed
    + Copy
    + Debug
    + Default
    + Eq
    + Add<Output = Self>
    + Sub<Output = Self>
    + BitAnd<Output = Self>
{
    /// Storage type of canonical elements.
    type Unsigned: Copy + Debug + Eq;
    /// Product type.
    type Wide: Copy;

    /// `log2(R)`.
    const BITS: u32;
    /// `2^(BITS - 1)`.
    const LIMIT: i64;

    /// Cast of a value below `2^(BITS - 1)`.
    fn from_unsigned(x: Self::Unsigned) -> Self;
    /// Cast of a non-negative value.
    fn to_unsigned(self) -> Self::Unsigned;
    /// All ones if negative, else zero.
    #[must_use]
    fn sign_mask(self) -> Self;
    /// Full product, without long multiplies on 32-bit targets.
    fn widening_mul(a: Self, b: Self) -> Self::Wide;
    /// `a * R^-1 mod q` in `(-q, q)`, for `|a| < q * 2^(BITS - 1)`.
    fn montgomery_reduce(a: Self::Wide, q: Self, qinv: Self) -> Self;
    /// `a * b * R^-1 mod q` in `(-q, q)`, for `|b| <= (q - 1) / 2` and `b_qinv = b * q^-1 mod R`.
    /// Lane-width multiplies only (Seiler, ePrint 2018/039).
    fn fqmul(a: Self, b: Self, b_qinv: Self, q: Self) -> Self;
}

// Rust versions that accept +zmmul without exposing it in cfg also take the
// software path on Zmmul-only targets.
#[allow(
    unexpected_cfgs,
    reason = "older rustc does not recognize zmmul in cfg"
)]
const USE_SOFT_MUL: bool = cfg!(all(
    target_arch = "riscv32",
    not(any(target_feature = "m", target_feature = "zmmul"))
));

/// Returns the low 32 bits of `a * b`.
///
/// On plain RV32I, use fixed-iteration shift-and-add multiplication. The
/// compiler's software multiply (`__mulsi3`) can exit early on secret operands.
#[must_use]
#[inline(always)]
pub const fn wrapping_mul_u32(a: u32, b: u32) -> u32 {
    if USE_SOFT_MUL {
        mul_u32_soft::<32>(a, b)
    } else {
        a.wrapping_mul(b)
    }
}

// Keep one copy of the shift-and-add loop per operand width.
#[inline(never)]
const fn mul_u32_soft<const BITS: u32>(mut a: u32, mut b: u32) -> u32 {
    let mut product = 0u32;
    let mut bits = BITS;
    while bits != 0 {
        let mask = 0u32.wrapping_sub(a & 1);
        product = product.wrapping_add(b & mask);
        a >>= 1;
        b <<= 1;
        bits -= 1;
    }
    product
}

#[inline(always)]
const fn mul_i32_low(a: i32, b: i32) -> i32 {
    wrapping_mul_u32(a.cast_unsigned(), b.cast_unsigned()).cast_signed()
}

#[inline(always)]
#[allow(
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    reason = "const conversion and reduction modulo 2^16"
)]
const fn mul_i16_low(a: i16, b: i16) -> i16 {
    if USE_SOFT_MUL {
        mul_u32_soft::<16>(a.cast_unsigned() as u32, b.cast_unsigned() as u32) as i16
    } else {
        a.wrapping_mul(b)
    }
}

/// Full product of two signed 16-bit lanes.
#[inline(always)]
fn mul_i16(a: i16, b: i16) -> i32 {
    if USE_SOFT_MUL {
        mul_i32_low(i32::from(a), i32::from(b))
    } else {
        i32::from(a) * i32::from(b)
    }
}

/// Full product of two `i32` lanes. 32-bit targets avoid long multiplies (`SMULL`, `UMULL`),
/// whose latency depends on the operands on Cortex-M3.
#[inline(always)]
fn mul_i32(a: i32, b: i32) -> i64 {
    if cfg!(target_pointer_width = "64") {
        i64::from(a) * i64::from(b)
    } else {
        mul_i32_halves(a, b)
    }
}

/// `a * b` from 16-bit halves. Each partial product is exact in 32 bits.
#[inline(always)]
#[allow(clippy::cast_sign_loss, reason = "low halves are below 2^16")]
fn mul_i32_halves(a: i32, b: i32) -> i64 {
    let (a_hi, a_lo) = (a >> 16, a & 0xffff);
    let (b_hi, b_lo) = (b >> 16, b & 0xffff);
    let lo = wrapping_mul_u32(a_lo as u32, b_lo as u32);
    let mid = i64::from(mul_i32_low(a_hi, b_lo)) + i64::from(mul_i32_low(a_lo, b_hi));
    (i64::from(mul_i32_low(a_hi, b_hi)) << 32) + (mid << 16) + i64::from(lo)
}

macro_rules! impl_lane {
    ($lane:ty, $unsigned:ty, $wide:ty, $mul:ident, $mul_low:ident) => {
        impl Lane for $lane {
            type Unsigned = $unsigned;
            type Wide = $wide;

            const BITS: u32 = <$lane>::BITS;
            const LIMIT: i64 = 1 << (<$lane>::BITS - 1);

            #[inline(always)]
            #[allow(clippy::cast_possible_wrap, reason = "below 2^(BITS - 1)")]
            fn from_unsigned(x: $unsigned) -> Self {
                x as $lane
            }

            #[inline(always)]
            #[allow(clippy::cast_sign_loss, reason = "non-negative")]
            fn to_unsigned(self) -> $unsigned {
                self as $unsigned
            }

            #[inline(always)]
            fn sign_mask(self) -> Self {
                self >> (<$lane>::BITS - 1)
            }

            #[inline(always)]
            fn widening_mul(a: Self, b: Self) -> $wide {
                $mul(a, b)
            }

            #[inline(always)]
            #[allow(
                clippy::cast_possible_truncation,
                reason = "mod R by design, and the quotient fits"
            )]
            fn montgomery_reduce(a: $wide, q: Self, qinv: Self) -> Self {
                let t = $mul_low(a as $lane, qinv);
                ((a - $mul(t, q)) >> <$lane>::BITS) as $lane
            }

            #[inline(always)]
            #[allow(clippy::cast_possible_truncation, reason = "the high half fits")]
            fn fqmul(a: Self, b: Self, b_qinv: Self, q: Self) -> Self {
                let mulhi = |x: $lane, y: $lane| ($mul(x, y) >> <$lane>::BITS) as $lane;
                mulhi(a, b) - mulhi($mul_low(a, b_qinv), q)
            }
        }
    };
}

impl_lane!(i16, u16, i32, mul_i16, mul_i16_low);
impl_lane!(i32, u32, i64, mul_i32, mul_i32_low);

/// Montgomery constants for one modulus.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Params<L: Lane> {
    q: L,
    /// `q^-1 mod R`.
    qinv: L,
    /// `R mod q`, canonical.
    r_mod_q: L::Unsigned,
    /// `R^2 mod q`, centered.
    r2: L,
    r2_qinv: L,
    q_i64: i64,
}

/// Twiddles `zeta^BitRev(i) * R mod q` and the inverse scale `N^-1 * R mod q`.
///
/// `N` is a power of two and counts the transform's factors, including the
/// unused identity entry at index zero. `BitRev` reverses `log2(N)` bits.
/// It does not choose a coefficient count: a degree-128 transform with
/// 32 quartic factors, for example, needs `Zetas<_, 32>`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Zetas<L: Lane, const N: usize> {
    q: L,
    zetas: [L; N],
    zetas_qinv: [L; N],
    /// `2^-layers * R mod q`.
    inv_scale: L,
    inv_scale_qinv: L,
    /// Last inverse twiddle times `2^-layers`, in Montgomery form.
    last_scale: L,
    last_scale_qinv: L,
}

impl<L: Lane, const N: usize> Zetas<L, N> {
    /// Centered Montgomery twiddles, in bit-reversed exponent order.
    #[must_use]
    pub const fn values(&self) -> &[L; N] {
        &self.zetas
    }

    /// Each corresponding twiddle multiplied by `q^-1 mod R`.
    #[must_use]
    pub const fn qinv_values(&self) -> &[L; N] {
        &self.zetas_qinv
    }

    /// Centered `N^-1 * R mod q`, for the inverse transform's final scaling.
    #[must_use]
    pub const fn inverse_scale(&self) -> L {
        self.inv_scale
    }

    /// [`Self::inverse_scale`] multiplied by `q^-1 mod R`.
    #[must_use]
    pub const fn inverse_scale_qinv(&self) -> L {
        self.inv_scale_qinv
    }
}

/// `x mod q` in `[-(q - 1) / 2, (q - 1) / 2]`, for `x < q`.
#[allow(clippy::cast_possible_wrap, reason = "q is below 2^30")]
#[allow(clippy::integer_division_remainder_used, reason = "public constant")]
pub(crate) const fn centered(x: u64, q: u64) -> i64 {
    assert!(x < q);
    if x > (q - 1) / 2 {
        x as i64 - q as i64
    } else {
        x as i64
    }
}

/// `x` with its low `bits` bits reversed.
const fn bitrev(x: usize, bits: u32) -> usize {
    assert!(x < 1 << bits);
    let mut out = 0;
    let mut i = 0;
    while i < bits {
        out |= ((x >> i) & 1) << (bits - 1 - i);
        i += 1;
    }
    out
}

/// Ordinary twiddles `zeta^BitRev(i) mod q` for a radix-two transform.
///
/// `N` counts factors and is a power of two of at least two. The caller supplies
/// a prime `q` and a primitive `2*N`-th root `zeta`. The routine checks the
/// root's order, but does not check primality. Values are canonical in `0..q`.
///
/// # Panics
///
/// Panics if `N` is not a power of two of at least two, `q` exceeds `u32::MAX`,
/// `zeta` is outside `1 < zeta < q`, or `zeta^N != -1 mod q`.
#[must_use]
#[allow(clippy::integer_division_remainder_used, reason = "public constants")]
pub const fn powers<const N: usize>(q: u64, zeta: u64) -> [u64; N] {
    assert!(
        N >= 2 && N.is_power_of_two(),
        "N must be a power of two of at least two"
    );
    assert!(
        q <= u32::MAX as u64 && zeta > 1 && zeta < q,
        "zeta must be in (1, q)"
    );

    // Bit reversal is its own inverse. Writing zeta^i at BitRev(i) gives
    // table[j] = zeta^BitRev(j) with just one modular product per entry.
    let mut table = [0; N];
    let mut acc = 1;
    let mut i = 0;
    while i < N {
        table[bitrev(i, N.trailing_zeros())] = acc;
        acc = (acc * zeta) % q;
        i += 1;
    }

    // The order divides 2N but not N. Since 2N is a power of two, it is exactly 2N.
    assert!(acc == q - 1, "zeta^N must be -1 mod q");
    table
}

macro_rules! impl_tables {
    ($lane:ty, $unsigned:ty, $mul_low:ident) => {
        impl Params<$lane> {
            /// Constants for an odd prime `3 <= q < 2^(BITS - 2)`. Primality is not checked.
            ///
            /// # Panics
            ///
            /// If `q` is even or out of range.
            #[must_use]
            #[allow(
                clippy::cast_possible_truncation,
                clippy::cast_possible_wrap,
                reason = "below q, or mod R by design"
            )]
            #[allow(clippy::integer_division_remainder_used, reason = "public constant")]
            pub const fn new(q: $unsigned) -> Self {
                let q64 = q as u64;
                assert!(q64 % 2 == 1, "q must be odd");
                assert!(q64 >= 3, "q must be at least 3");
                assert!(
                    q64 < 1 << (<$lane>::BITS - 2),
                    "q must be below 2^(BITS - 2)"
                );

                // Newton: `q` is its own inverse mod 8, and each step doubles the correct bits.
                let mut inv = q64;
                let mut i = 0;
                while i < 5 {
                    inv = inv.wrapping_mul(2u64.wrapping_sub(q64.wrapping_mul(inv)));
                    i += 1;
                }
                let qinv = inv as $lane;
                assert!(
                    (q as $lane).wrapping_mul(qinv) == 1,
                    "q * q^-1 must be 1 mod R"
                );

                let r_mod_q = (1u64 << <$lane>::BITS) % q64;
                let r2 = centered((r_mod_q * r_mod_q) % q64, q64) as $lane;
                Self {
                    q: q as $lane,
                    qinv,
                    r_mod_q: r_mod_q as $unsigned,
                    r2,
                    r2_qinv: r2.wrapping_mul(qinv),
                    q_i64: q64 as i64,
                }
            }

            /// `q`.
            #[must_use]
            pub const fn q(self) -> $lane {
                self.q
            }

            /// `q^-1 mod R`.
            #[must_use]
            pub const fn qinv(self) -> $lane {
                self.qinv
            }

            /// `R mod q`, canonical.
            #[must_use]
            pub const fn r_mod_q(self) -> $unsigned {
                self.r_mod_q
            }

            /// `R^2 mod q`, centered.
            #[must_use]
            pub const fn r2(self) -> $lane {
                self.r2
            }

            /// `b * q^-1 mod R`, for [`Lane::fqmul`].
            #[must_use]
            pub const fn qinv_multiple(self, b: $lane) -> $lane {
                $mul_low(b, self.qinv)
            }
        }

        impl<const N: usize> Zetas<$lane, N> {
            /// Tables for a primitive `2N`-th root of unity `zeta`.
            ///
            /// # Panics
            ///
            /// If `N` is not a power of two of at least two, or
            /// `zeta^N != -1 mod q`.
            #[must_use]
            #[allow(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "values are below q"
            )]
            #[allow(clippy::cast_lossless, reason = "`i64::from` is not const")]
            #[allow(clippy::integer_division_remainder_used, reason = "public constant")]
            pub const fn new(params: Params<$lane>, zeta: $unsigned) -> Self {
                let q = params.q_i64 as u64;
                let pow = powers::<N>(q, zeta as u64);
                let layers = N.trailing_zeros();

                let r = params.r_mod_q as u64;
                let mut zetas = [0; N];
                let mut zetas_qinv = [0; N];
                let mut i = 0;
                while i < N {
                    zetas[i] = centered((pow[i] * r) % q, q) as $lane;
                    zetas_qinv[i] = params.qinv_multiple(zetas[i]);
                    i += 1;
                }

                // `2^-1 = (q + 1) / 2`.
                let mut scale = 1;
                let mut i = 0;
                while i < layers {
                    scale = (scale * q.div_ceil(2)) % q;
                    i += 1;
                }
                let inv_scale = centered((scale * r) % q, q) as $lane;

                // Last twiddle and scale in one factor.
                let last_scale = centered((((pow[1] * scale) % q) * r) % q, q) as $lane;
                // `last_scale * R = zetas[1] * inv_scale mod q`, both products fit `i64`.
                let lhs = last_scale as i64 * params.r_mod_q as i64;
                let rhs = zetas[1] as i64 * inv_scale as i64;
                assert!(
                    (lhs - rhs).rem_euclid(params.q_i64) == 0,
                    "the folded factor must match the last twiddle and the scale"
                );

                Self {
                    q: params.q,
                    zetas,
                    zetas_qinv,
                    inv_scale,
                    inv_scale_qinv: params.qinv_multiple(inv_scale),
                    last_scale,
                    last_scale_qinv: params.qinv_multiple(last_scale),
                }
            }
        }
    };
}

impl_tables!(i16, u16, mul_i16_low);
impl_tables!(i32, u32, mul_i32_low);

/// A prime field with signed Montgomery arithmetic.
pub trait MontgomeryField: Field {
    /// Coefficient lane.
    type Lane: Lane<Unsigned = Self::Int>;

    /// `Params::new(Self::Q)`.
    const MONTGOMERY: Params<Self::Lane>;

    /// `a mod q` with `|result| < q`, for `|a| < 9q`.
    fn reduce(a: Self::Lane) -> Self::Lane;
}

/// `F::MONTGOMERY`, checked against `F::Q`. The check folds away.
#[inline(always)]
fn params<F: MontgomeryField>() -> Params<F::Lane> {
    let params = F::MONTGOMERY;
    assert!(params.q == F::Lane::from_unsigned(F::Q));
    params
}

/// A canonical element as a lane.
#[inline(always)]
#[must_use]
pub fn signed<F: MontgomeryField>(x: Elem<F>) -> F::Lane {
    F::Lane::from_unsigned(x.0)
}

/// `a * R^-1 mod q` in `(-q, q)`, for `|a| < q * 2^(BITS - 1)`.
#[inline(always)]
#[must_use]
pub fn montgomery_reduce<F: MontgomeryField>(a: <F::Lane as Lane>::Wide) -> F::Lane {
    let params = params::<F>();
    F::Lane::montgomery_reduce(a, params.q, params.qinv)
}

/// [`Lane::fqmul`] for `F`.
#[inline(always)]
#[must_use]
pub fn fqmul<F: MontgomeryField>(a: F::Lane, b: F::Lane, b_qinv: F::Lane) -> F::Lane {
    F::Lane::fqmul(a, b, b_qinv, params::<F>().q)
}

/// Maps `[-q, q)` to `[0, q)`.
///
/// The barrier stops LLVM from branching on the masks where there is no conditional move
/// (thumbv6m).
#[inline(never)]
#[must_use]
pub fn canonicalize<F: MontgomeryField>(f: &[F::Lane; 256]) -> Array<Elem<F>, U256> {
    let q = params::<F>().q;
    let mut masks: [F::Lane; 256] = core::array::from_fn(|i| f[i].sign_mask());
    core::hint::black_box(&mut masks);
    Array::from_fn(|i| Elem::new((f[i] + (masks[i] & q)).to_unsigned()))
}

/// `a + b`. Out of line, or generic instances are inlined at every call site.
#[inline(never)]
#[must_use]
pub fn add<F: MontgomeryField>(
    a: &Array<Elem<F>, U256>,
    b: &Array<Elem<F>, U256>,
) -> Array<Elem<F>, U256> {
    let q = params::<F>().q;
    // In `[-q, q - 2]`.
    let f: [F::Lane; 256] = core::array::from_fn(|i| signed(a[i]) + signed(b[i]) - q);
    canonicalize::<F>(&f)
}

/// `a - b`. Out of line, like [`add`].
#[inline(never)]
#[must_use]
pub fn sub<F: MontgomeryField>(
    a: &Array<Elem<F>, U256>,
    b: &Array<Elem<F>, U256>,
) -> Array<Elem<F>, U256> {
    // In `(-q, q)`.
    let f: [F::Lane; 256] = core::array::from_fn(|i| signed(a[i]) - signed(b[i]));
    canonicalize::<F>(&f)
}

/// One forward layer: values grow by less than `q`.
#[inline(always)]
fn ntt_layer<F: MontgomeryField, const N: usize, const LEN: usize, const ITERATIONS: usize>(
    f: &mut [F::Lane; 256],
    zetas: &Zetas<F::Lane, N>,
    k: &mut usize,
) {
    let q = params::<F>().q;
    for block in f.chunks_exact_mut(2 * LEN).take(ITERATIONS) {
        let (zeta, zeta_qinv) = (zetas.zetas[*k], zetas.zetas_qinv[*k]);
        *k += 1;

        let (lo, hi) = block.split_at_mut(LEN);
        for (a, b) in lo.iter_mut().zip(hi.iter_mut()) {
            let t = F::Lane::fqmul(*b, zeta, zeta_qinv, q);
            *b = *a - t;
            *a = *a + t;
        }
    }
}

/// NTT: FIPS 203 Algorithm 9 (`N = 128`) or FIPS 204 Algorithm 41 (`N = 256`).
///
/// Values stay below `(layers + 1) q`. Always inlined so a `const` table folds into the
/// butterflies: call it from one wrapper per field.
///
/// # Panics
///
/// If `zetas` are for another modulus.
#[inline(always)]
#[must_use]
pub fn ntt<F: MontgomeryField, const N: usize>(
    input: &Array<Elem<F>, U256>,
    zetas: &Zetas<F::Lane, N>,
) -> Array<Elem<F>, U256> {
    const { assert!(N == 128 || N == 256) };
    const {
        assert!(
            (N.trailing_zeros() as i64 + 1) * F::MONTGOMERY.q_i64 < <F::Lane as Lane>::LIMIT,
            "lazy NTT values must fit in a lane"
        );
    };
    assert!(zetas.q == params::<F>().q, "zetas are for another modulus");

    let mut f: [F::Lane; 256] = core::array::from_fn(|i| signed(input[i]));
    let mut k = 1;

    ntt_layer::<F, N, 128, 1>(&mut f, zetas, &mut k);
    ntt_layer::<F, N, 64, 2>(&mut f, zetas, &mut k);
    ntt_layer::<F, N, 32, 4>(&mut f, zetas, &mut k);
    ntt_layer::<F, N, 16, 8>(&mut f, zetas, &mut k);
    ntt_layer::<F, N, 8, 16>(&mut f, zetas, &mut k);
    ntt_layer::<F, N, 4, 32>(&mut f, zetas, &mut k);
    ntt_layer::<F, N, 2, 64>(&mut f, zetas, &mut k);
    if N == 256 {
        ntt_layer::<F, N, 1, 128>(&mut f, zetas, &mut k);
    }
    assert!(k == N);

    for x in &mut f {
        *x = F::reduce(*x);
    }
    canonicalize::<F>(&f)
}

/// Bit mask of the inverse layers that reduce their sums, bit 0 first.
///
/// A layer skips if doubling up to the last layer stays in the lane, or if the next sum fits
/// the lane and the `|a| < 9q` domain of [`MontgomeryField::reduce`]. The last never reduces.
const fn inverse_schedule(q: i64, limit: i64, layers: u32) -> u32 {
    assert!(layers >= 1, "at least one layer");
    assert!(layers <= 8, "at most eight layers");
    assert!(q >= 3, "q must be at least 3");
    assert!(2 * q < limit, "q must be below 2^(BITS - 2)");
    let reducible = if 9 * q < limit { 9 * q } else { limit };

    let mut mask = 0;
    // Invariant: `|x| < bound`.
    let mut bound = q;
    let mut layer = 0;
    while layer + 1 < layers {
        let sum = 2 * bound;
        assert!(sum <= limit, "inverse NTT sums must fit in a lane");
        let rest = layers - 1 - layer;
        if sum << rest <= limit || 2 * sum <= reducible {
            bound = sum;
        } else {
            assert!(sum <= 9 * q, "reduce takes |a| < 9q");
            mask |= 1 << layer;
            bound = q;
        }
        layer += 1;
    }
    assert!(
        2 * bound <= limit,
        "last inverse NTT sums must fit in a lane"
    );
    mask
}

/// Whether the layer of half-length `len` reduces its sums. Layer 0 is `len = 256 / n`.
const fn inverse_reduces(q: i64, limit: i64, n: usize, len: usize) -> bool {
    let layers = n.trailing_zeros();
    let shift = len.trailing_zeros() + layers;
    shift >= 8 && inverse_schedule(q, limit, layers) & (1 << (shift - 8)) != 0
}

/// One inverse layer, reducing sums per [`inverse_schedule`].
#[inline(always)]
fn ntt_inverse_layer<
    F: MontgomeryField,
    const N: usize,
    const LEN: usize,
    const ITERATIONS: usize,
>(
    f: &mut [F::Lane; 256],
    zetas: &Zetas<F::Lane, N>,
    k: &mut usize,
) {
    let reduce = const { inverse_reduces(F::MONTGOMERY.q_i64, <F::Lane as Lane>::LIMIT, N, LEN) };
    let q = params::<F>().q;
    for block in f.chunks_exact_mut(2 * LEN).take(ITERATIONS) {
        let (zeta, zeta_qinv) = (zetas.zetas[*k], zetas.zetas_qinv[*k]);
        *k -= 1;

        let (lo, hi) = block.split_at_mut(LEN);
        for (a, b) in lo.iter_mut().zip(hi.iter_mut()) {
            let t = *a;
            let sum = t + *b;
            *a = if reduce { F::reduce(sum) } else { sum };
            *b = F::Lane::fqmul(*b - t, zeta, zeta_qinv, q);
        }
    }
}

/// Inverse NTT: FIPS 203 Algorithm 10 (`N = 128`) or FIPS 204 Algorithm 42 (`N = 256`).
///
/// Inputs must be canonical.
///
/// # Panics
///
/// If `zetas` are for another modulus.
#[inline(always)]
#[must_use]
pub fn ntt_inverse<F: MontgomeryField, const N: usize>(
    input: &Array<Elem<F>, U256>,
    zetas: &Zetas<F::Lane, N>,
) -> Array<Elem<F>, U256> {
    const { assert!(N == 128 || N == 256) };
    const {
        let layers = N.trailing_zeros();
        let schedule = inverse_schedule(F::MONTGOMERY.q_i64, <F::Lane as Lane>::LIMIT, layers);
        assert!(
            schedule >> (layers - 1) == 0,
            "the last layer must not reduce"
        );
    };
    let params = params::<F>();
    assert!(zetas.q == params.q, "zetas are for another modulus");

    let mut f: [F::Lane; 256] = core::array::from_fn(|i| signed(input[i]));
    let mut k = N - 1;

    if N == 256 {
        ntt_inverse_layer::<F, N, 1, 128>(&mut f, zetas, &mut k);
    }
    ntt_inverse_layer::<F, N, 2, 64>(&mut f, zetas, &mut k);
    ntt_inverse_layer::<F, N, 4, 32>(&mut f, zetas, &mut k);
    ntt_inverse_layer::<F, N, 8, 16>(&mut f, zetas, &mut k);
    ntt_inverse_layer::<F, N, 16, 8>(&mut f, zetas, &mut k);
    ntt_inverse_layer::<F, N, 32, 4>(&mut f, zetas, &mut k);
    ntt_inverse_layer::<F, N, 64, 2>(&mut f, zetas, &mut k);
    assert!(k == 1);

    let (lo, hi) = f.split_at_mut(128);
    for (a, b) in lo.iter_mut().zip(hi.iter_mut()) {
        let t = *a;
        *a = F::Lane::fqmul(t + *b, zetas.inv_scale, zetas.inv_scale_qinv, params.q);
        *b = F::Lane::fqmul(*b - t, zetas.last_scale, zetas.last_scale_qinv, params.q);
    }
    canonicalize::<F>(&f)
}

/// Term limit of [`pointwise_multiply_accumulate`]: `(2^(BITS - 1) - 1) / (q - 1)`.
#[must_use]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "at most 2^31"
)]
#[allow(clippy::integer_division_remainder_used, reason = "public constant")]
pub const fn pointwise_max_terms<F: MontgomeryField>() -> usize {
    ((<F::Lane as Lane>::LIMIT - 1) / (F::MONTGOMERY.q_i64 - 1)) as usize
}

/// `sum_j a[j] * b[j]` with pointwise products (FIPS 204 Algorithm 45 over a row).
///
/// Each product is reduced, so there is no prepared copy and no wide accumulator.
///
/// ```compile_fail
/// use module_lattice::NttPolynomial;
/// use module_lattice::montgomery::{MontgomeryField, pointwise_multiply_accumulate};
/// fn dot<F: MontgomeryField>(a: &[NttPolynomial<F>]) -> NttPolynomial<F> {
///     pointwise_multiply_accumulate(a, a)
/// }
/// ```
///
/// # Panics
///
/// If the lengths differ or exceed [`pointwise_max_terms`].
#[must_use]
pub fn pointwise_multiply_accumulate<F: MontgomeryField + FullySplitNtt>(
    a: &[NttPolynomial<F>],
    b: &[NttPolynomial<F>],
) -> NttPolynomial<F> {
    let params = params::<F>();
    assert_eq!(a.len(), b.len(), "operands must have the same length");
    assert!(a.len() <= pointwise_max_terms::<F>(), "too many terms");

    let mut acc = [F::Lane::default(); 256];
    for (a, b) in a.iter().zip(b) {
        for i in 0..256 {
            let product = F::Lane::widening_mul(signed(a.0[i]), signed(b.0[i]));
            acc[i] = acc[i] + F::Lane::montgomery_reduce(product, params.q, params.qinv);
        }
    }
    for x in &mut acc {
        *x = F::Lane::fqmul(*x, params.r2, params.r2_qinv, params.q);
    }
    NttPolynomial::new(canonicalize::<F>(&acc))
}

#[cfg(test)]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::integer_division_remainder_used,
    reason = "test oracle on public values"
)]
#[allow(unreachable_pub, reason = "`define_field!` emits public items")]
mod tests {
    extern crate alloc;

    use super::*;
    use crate::{MultiplyNtt, Truncate};
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicUsize, Ordering};

    crate::define_field!(KemField, u16, u32, u64, 3329);
    crate::define_field!(DsaField, u32, u64, u128, 8_380_417);

    impl MontgomeryField for KemField {
        type Lane = i16;
        const MONTGOMERY: Params<i16> = Params::<i16>::new(3329);

        /// ml-kem's Barrett.
        fn reduce(a: i16) -> i16 {
            let t = ((i32::from(a) * 20159) >> 16) as i16;
            let t = (t + (1 << 9)) >> 10;
            a.wrapping_sub(t.wrapping_mul(3329))
        }
    }

    impl MontgomeryField for DsaField {
        type Lane = i32;
        const MONTGOMERY: Params<i32> = Params::<i32>::new(8_380_417);

        /// ml-dsa's shift-only Barrett.
        fn reduce(a: i32) -> i32 {
            let t = (a + (1 << 22)) >> 23;
            a - t * 8_380_417
        }
    }

    impl MultiplyNtt for DsaField {
        fn multiply_ntt(
            lhs: &NttPolynomial<Self>,
            rhs: &NttPolynomial<Self>,
        ) -> NttPolynomial<Self> {
            NttPolynomial::new(crate::ntt::pointwise_mul(lhs.0.as_ref(), rhs.0.as_ref()).into())
        }
    }

    impl FullySplitNtt for DsaField {}

    const KEM_ZETAS: Zetas<i16, 128> = Zetas::<i16, 128>::new(KemField::MONTGOMERY, 17);
    const DSA_ZETAS: Zetas<i32, 256> = Zetas::<i32, 256>::new(DsaField::MONTGOMERY, 1753);

    /// `i64` views for the reference arithmetic.
    trait Wide64: Lane {
        fn to_i64(self) -> i64;
        fn from_i64(x: i64) -> Self;
        fn wide_from_i64(x: i64) -> Self::Wide;
    }

    impl Wide64 for i16 {
        fn to_i64(self) -> i64 {
            self.into()
        }
        fn from_i64(x: i64) -> Self {
            Self::try_from(x).expect("value fits in i16")
        }
        fn wide_from_i64(x: i64) -> i32 {
            i32::try_from(x).expect("value fits in i32")
        }
    }

    impl Wide64 for i32 {
        fn to_i64(self) -> i64 {
            self.into()
        }
        fn from_i64(x: i64) -> Self {
            Self::try_from(x).expect("value fits in i32")
        }
        fn wide_from_i64(x: i64) -> i64 {
            x
        }
    }

    /// `SplitMix64`, seeded per test.
    struct Rng {
        state: u64,
    }

    impl Rng {
        fn new(seed: u64) -> Self {
            Self { state: seed }
        }

        fn next_u64(&mut self) -> u64 {
            self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn range(&mut self, lo: i64, hi: i64) -> i64 {
            assert!(lo < hi);
            lo + (self.next_u64() % (hi - lo) as u64) as i64
        }

        fn poly<F: MontgomeryField>(&mut self) -> Array<Elem<F>, U256> {
            Array::from_fn(|_| elem::<F>(self.range(0, q::<F>())))
        }
    }

    fn q<F: MontgomeryField>() -> i64 {
        F::MONTGOMERY.q_i64
    }

    fn modq<F: MontgomeryField>(x: i128) -> i64 {
        x.rem_euclid(i128::from(q::<F>())) as i64
    }

    fn value<F: MontgomeryField>(x: Elem<F>) -> i64 {
        let x: u128 = x.0.into();
        x as i64
    }

    fn elem<F: MontgomeryField>(x: i64) -> Elem<F> {
        assert!((0..q::<F>()).contains(&x));
        Elem::new(Truncate::truncate(x as u128))
    }

    fn pow<F: MontgomeryField>(base: i64, exponent: usize) -> i64 {
        (0..exponent).fold(1, |acc, _| modq::<F>(i128::from(acc) * i128::from(base)))
    }

    /// Reference bit reversal.
    fn reversed(i: usize, bits: u32) -> usize {
        i.reverse_bits() >> (usize::BITS - bits)
    }

    /// Extremes plus seeded random inputs.
    fn ntt_inputs<F: MontgomeryField>(rng: &mut Rng) -> Vec<Array<Elem<F>, U256>> {
        let top = q::<F>() - 1;
        let mut inputs = Vec::from([
            Array::from_fn(|_| elem::<F>(top)),
            Array::from_fn(|_| elem::<F>(0)),
            Array::from_fn(|i| elem::<F>(if i == 0 { 1 } else { 0 })),
            Array::from_fn(|i| elem::<F>(if i % 2 == 0 { top } else { 0 })),
        ]);
        inputs.extend((0..6).map(|_| rng.poly::<F>()));
        inputs
    }

    fn check_params<F: MontgomeryField>()
    where
        F::Lane: Wide64,
    {
        let params = F::MONTGOMERY;
        let q = i128::from(params.q_i64);
        let r = 1i128 << F::Lane::BITS;
        let r_mod_q: u128 = params.r_mod_q.into();

        assert_eq!(params.q.to_i64(), params.q_i64);
        assert_eq!((q * i128::from(params.qinv.to_i64())).rem_euclid(r), 1);
        assert_eq!(r_mod_q as i128, r.rem_euclid(q));
        assert_eq!(
            i128::from(params.r2.to_i64()).rem_euclid(q),
            (r * r).rem_euclid(q)
        );
        assert!(params.r2.to_i64().abs() <= (params.q_i64 - 1) / 2);
    }

    #[test]
    fn params_match_reference() {
        check_params::<KemField>();
        check_params::<DsaField>();
    }

    #[test]
    #[should_panic(expected = "q must be odd")]
    fn params_reject_even_modulus() {
        let _ = Params::<i16>::new(3330);
    }

    #[test]
    #[should_panic(expected = "q must be below 2^(BITS - 2)")]
    fn params_reject_wide_modulus() {
        let _ = Params::<i16>::new(16_411);
    }

    fn check_zetas<F: MontgomeryField, const N: usize>(zetas: &Zetas<F::Lane, N>, zeta: i64)
    where
        F::Lane: Wide64,
    {
        let layers = N.trailing_zeros();
        let r = 1i128 << F::Lane::BITS;
        for i in 0..N {
            let expected = modq::<F>(i128::from(pow::<F>(zeta, reversed(i, layers))) * r);
            let actual = zetas.zetas[i].to_i64();
            assert_eq!(modq::<F>(actual.into()), expected, "i = {i}");
            assert!(actual.abs() <= (q::<F>() - 1) / 2, "i = {i}");
        }
        let scaled = i128::from(zetas.inv_scale.to_i64()) << layers;
        assert_eq!(modq::<F>(scaled), modq::<F>(r));

        // `last_scale = zeta^BitRev(1) * 2^-layers * R`.
        let last = zetas.last_scale.to_i64();
        let last_twiddle = i128::from(pow::<F>(zeta, reversed(1, layers)));
        assert_eq!(
            modq::<F>(i128::from(last) << layers),
            modq::<F>(last_twiddle * r)
        );
        assert!(last.abs() <= (q::<F>() - 1) / 2);
    }

    #[test]
    fn zetas_match_reference() {
        check_zetas::<KemField, 128>(&KEM_ZETAS, 17);
        check_zetas::<DsaField, 256>(&DSA_ZETAS, 1753);

        // Taking powers of a primitive 256th root yields the roots needed by
        // shorter schedules. The same constructor must preserve bit order,
        // Montgomery scaling, and the final inverse scale at each length.
        check_zetas::<KemField, 64>(&Zetas::<i16, 64>::new(KemField::MONTGOMERY, 289), 289);
        check_zetas::<KemField, 32>(&Zetas::<i16, 32>::new(KemField::MONTGOMERY, 296), 296);
        check_zetas::<Field257, 128>(&ZETAS_257, 3);
        check_zetas::<Field7681, 256>(&ZETAS_7681, 62);
        check_zetas::<Field12289, 256>(&ZETAS_12289, 3);
    }

    #[test]
    #[should_panic(expected = "zeta^N must be -1 mod q")]
    fn zetas_reject_root_of_lower_order() {
        // Order 128, so `zeta^128 = 1`.
        let _ = Zetas::<i16, 128>::new(KemField::MONTGOMERY, 289);
    }

    #[test]
    #[should_panic(expected = "N must be a power of two of at least two")]
    fn zetas_reject_non_radix_two_lengths() {
        let _ = Zetas::<i16, 48>::new(KemField::MONTGOMERY, 17);
    }

    #[test]
    #[should_panic(expected = "zetas are for another modulus")]
    fn ntt_rejects_zetas_of_another_modulus() {
        // `7681 = 30 * 256 + 1`.
        let other = Params::<i16>::new(7681);
        let zeta = (2..7681)
            .map(|g| modpow(g, 30, 7681))
            .find(|&z| modpow(z, 128, 7681) == 7680)
            .expect("primitive root exists");
        let zetas = Zetas::<i16, 128>::new(other, zeta as u16);
        let _ = ntt::<KemField, 128>(&Array::default(), &zetas);
    }

    fn modpow(base: i64, exponent: u32, modulus: i64) -> i64 {
        (0..exponent).fold(1, |acc, _| (acc * base) % modulus)
    }

    fn check_montgomery_reduce<F: MontgomeryField>(a: i64)
    where
        F::Lane: Wide64,
    {
        let r = montgomery_reduce::<F>(F::Lane::wide_from_i64(a)).to_i64();
        assert!(r.abs() < q::<F>(), "a = {a}");
        assert_eq!(
            modq::<F>(i128::from(r) << F::Lane::BITS),
            modq::<F>(a.into()),
            "a = {a}"
        );
    }

    #[test]
    fn montgomery_reduce_domain() {
        let bound = q::<KemField>() << 15;
        let mut a = -bound + 1;
        while a < bound {
            check_montgomery_reduce::<KemField>(a);
            a += 97;
        }
        for a in [-bound + 1, -bound + 2, -1, 0, 1, bound - 2, bound - 1] {
            check_montgomery_reduce::<KemField>(a);
        }

        let mut rng = Rng::new(0x6d6f_6e74_0001);
        let bound = q::<DsaField>() << 31;
        for a in [-bound + 1, -bound + 2, -1, 0, 1, bound - 2, bound - 1] {
            check_montgomery_reduce::<DsaField>(a);
        }
        for _ in 0..200_000 {
            let a = rng.range(-bound + 1, bound);
            check_montgomery_reduce::<DsaField>(a);
        }
    }

    /// All table constants with their `q^-1` multiples.
    fn constants<L: Lane, const N: usize>(zetas: &Zetas<L, N>, params: Params<L>) -> Vec<(L, L)> {
        let mut out: Vec<(L, L)> = zetas
            .zetas
            .iter()
            .copied()
            .zip(zetas.zetas_qinv.iter().copied())
            .collect();
        out.push((zetas.inv_scale, zetas.inv_scale_qinv));
        out.push((zetas.last_scale, zetas.last_scale_qinv));
        out.push((params.r2, params.r2_qinv));
        out
    }

    fn check_fqmul<F: MontgomeryField>(a: i64, b: F::Lane, b_qinv: F::Lane)
    where
        F::Lane: Wide64,
    {
        let r = fqmul::<F>(F::Lane::from_i64(a), b, b_qinv).to_i64();
        let reference = montgomery_reduce::<F>(F::Lane::wide_from_i64(a * b.to_i64())).to_i64();
        assert_eq!(r, reference, "a = {a}, b = {b:?}");
        assert!(r.abs() < q::<F>(), "a = {a}, b = {b:?}");
        assert_eq!(
            modq::<F>(i128::from(r) << F::Lane::BITS),
            modq::<F>(i128::from(a) * i128::from(b.to_i64())),
            "a = {a}, b = {b:?}"
        );
    }

    #[test]
    fn fqmul_matches_reference() {
        for (b, b_qinv) in constants(&KEM_ZETAS, KemField::MONTGOMERY) {
            for a in i16::MIN..=i16::MAX {
                check_fqmul::<KemField>(a.into(), b, b_qinv);
            }
        }

        let mut rng = Rng::new(0x6671_6d75_6c32);
        let edges = [
            i32::MIN,
            i32::MIN + 1,
            -8_380_417,
            -1,
            0,
            1,
            8_380_417,
            i32::MAX,
        ];
        for (b, b_qinv) in constants(&DSA_ZETAS, DsaField::MONTGOMERY) {
            for a in edges {
                check_fqmul::<DsaField>(a.into(), b, b_qinv);
            }
            for _ in 0..4_000 {
                let a = rng.range(i32::MIN.into(), i64::from(i32::MAX) + 1);
                check_fqmul::<DsaField>(a, b, b_qinv);
            }
        }
    }

    fn check_canonicalize<F: MontgomeryField>(inputs: &[i64])
    where
        F::Lane: Wide64,
    {
        for chunk in inputs.chunks(256) {
            let mut f = [F::Lane::default(); 256];
            for (lane, &x) in f.iter_mut().zip(chunk) {
                *lane = F::Lane::from_i64(x);
            }
            let out = canonicalize::<F>(&f);
            for (x, r) in f.iter().zip(out.iter()) {
                assert_eq!(value(*r), modq::<F>(x.to_i64().into()), "x = {x:?}");
            }
        }
    }

    #[test]
    fn canonicalize_matches_reference() {
        let q_kem = q::<KemField>();
        let all: Vec<i64> = (-q_kem..q_kem).collect();
        check_canonicalize::<KemField>(&all);

        let mut rng = Rng::new(0x6361_6e6f_6e31);
        let q_dsa = q::<DsaField>();
        let mut inputs = Vec::from([-q_dsa, -q_dsa + 1, -1, 0, 1, q_dsa - 1]);
        inputs.extend((0..64 * 256).map(|_| rng.range(-q_dsa, q_dsa)));
        check_canonicalize::<DsaField>(&inputs);
    }

    fn check_add_sub<F: MontgomeryField>(lhs: &Array<Elem<F>, U256>, rhs: &Array<Elem<F>, U256>) {
        let sum = add(lhs, rhs);
        let difference = sub(lhs, rhs);
        for i in 0..256 {
            assert_eq!(sum[i], lhs[i] + rhs[i], "{:?} + {:?}", lhs[i], rhs[i]);
            assert_eq!(
                difference[i],
                lhs[i] - rhs[i],
                "{:?} - {:?}",
                lhs[i],
                rhs[i]
            );
        }
    }

    #[test]
    fn add_sub_match_elem() {
        let q_kem = q::<KemField>();
        for a in 0..q_kem {
            let lhs = Array::from_fn(|_| elem::<KemField>(a));
            for chunk in 0..(q_kem as usize).div_ceil(256) {
                let rhs = Array::from_fn(|i| elem::<KemField>((chunk * 256 + i) as i64 % q_kem));
                check_add_sub(&lhs, &rhs);
            }
        }

        let mut rng = Rng::new(0x6164_6473_7562);
        let top = q::<DsaField>() - 1;
        let edges = Array::from_fn(|i| elem::<DsaField>([0, 1, top - 1, top][i % 4]));
        let edges_shifted = Array::from_fn(|i| elem::<DsaField>([0, 1, top - 1, top][(i / 4) % 4]));
        check_add_sub::<DsaField>(&edges, &edges_shifted);
        for _ in 0..512 {
            check_add_sub::<DsaField>(&rng.poly(), &rng.poly());
        }
    }

    /// NTT by definition: evaluation at `zeta^(2 BitRev(i) + 1)` (FIPS 204), or reduction mod
    /// `X^2 - zeta^(2 BitRev(i) + 1)` (FIPS 203).
    fn reference_ntt<F: MontgomeryField>(
        a: &Array<Elem<F>, U256>,
        zeta: i64,
        n: usize,
    ) -> [i64; 256] {
        let layers = n.trailing_zeros();
        let a: [i128; 256] = core::array::from_fn(|i| value(a[i]).into());
        let mut out = [0; 256];
        if n == 256 {
            for (i, out) in out.iter_mut().enumerate() {
                let point = pow::<F>(zeta, 2 * reversed(i, layers) + 1);
                let mut acc = 0i128;
                for &coefficient in a.iter().rev() {
                    acc = i128::from(modq::<F>(acc * i128::from(point))) + coefficient;
                }
                *out = modq::<F>(acc);
            }
        } else {
            for i in 0..128 {
                let gamma = pow::<F>(zeta, 2 * reversed(i, layers) + 1);
                let (mut even, mut odd) = (0i128, 0i128);
                for j in (0..128).rev() {
                    even = i128::from(modq::<F>(even * i128::from(gamma))) + a[2 * j];
                    odd = i128::from(modq::<F>(odd * i128::from(gamma))) + a[2 * j + 1];
                }
                out[2 * i] = modq::<F>(even);
                out[2 * i + 1] = modq::<F>(odd);
            }
        }
        out
    }

    fn check_ntt<F: MontgomeryField, const N: usize>(
        zetas: &Zetas<F::Lane, N>,
        zeta: i64,
        seed: u64,
    ) {
        let mut rng = Rng::new(seed);
        for input in ntt_inputs::<F>(&mut rng) {
            let transformed = ntt(&input, zetas);
            let expected = reference_ntt(&input, zeta, N);
            for i in 0..256 {
                assert_eq!(
                    value(transformed[i]),
                    expected[i],
                    "seed = {seed:#x}, i = {i}"
                );
            }
            assert_eq!(ntt_inverse(&transformed, zetas), input, "seed = {seed:#x}");
        }
    }

    #[test]
    fn ntt_matches_definition_and_inverts() {
        check_ntt::<KemField, 128>(&KEM_ZETAS, 17, 0x6e74_7431_3238);
        check_ntt::<DsaField, 256>(&DSA_ZETAS, 1753, 0x6e74_7432_3536);
        check_ntt::<Field257, 128>(&ZETAS_257, 3, 0x6e74_7432_3537);
    }

    /// `i16` fields with other schedules.
    macro_rules! schedule_field {
        ($name:ident, $q:literal) => {
            crate::define_field!($name, u16, u32, u64, $q);

            impl MontgomeryField for $name {
                type Lane = i16;
                const MONTGOMERY: Params<i16> = Params::<i16>::new($q);

                fn reduce(a: i16) -> i16 {
                    a % $q
                }
            }
        };
    }

    // Reduces after layer 3.
    schedule_field!(Field257, 257);
    // Reduces after layers 2, 4 and 6.
    schedule_field!(Field7681, 7681);
    // Reduces after every layer but the last.
    schedule_field!(Field12289, 12289);

    const ZETAS_257: Zetas<i16, 128> = Zetas::<i16, 128>::new(Field257::MONTGOMERY, 3);
    const ZETAS_7681: Zetas<i16, 256> = Zetas::<i16, 256>::new(Field7681::MONTGOMERY, 62);
    const ZETAS_12289: Zetas<i16, 256> = Zetas::<i16, 256>::new(Field12289::MONTGOMERY, 3);

    /// Extreme and seeded random NTT-domain inputs.
    fn inverse_inputs<F: MontgomeryField>(rng: &mut Rng) -> Vec<Array<Elem<F>, U256>> {
        let top = q::<F>() - 1;
        let mut inputs = ntt_inputs::<F>(rng);
        inputs.extend([
            Array::from_fn(|i| elem::<F>(if i % 2 == 0 { top } else { 1 })),
            Array::from_fn(|i| elem::<F>(if i < 128 { top } else { 0 })),
            Array::from_fn(|i| elem::<F>(if i == 255 { 1 } else { 0 })),
        ]);
        inputs
    }

    /// `ntt_inverse` against the forward definition. Debug builds catch overflow.
    fn check_ntt_inverse<F: MontgomeryField, const N: usize>(
        zetas: &Zetas<F::Lane, N>,
        zeta: i64,
        seed: u64,
    ) {
        let mut rng = Rng::new(seed);
        for input in inverse_inputs::<F>(&mut rng) {
            let transformed = reference_ntt(&ntt_inverse(&input, zetas), zeta, N);
            for i in 0..256 {
                assert_eq!(transformed[i], value(input[i]), "seed = {seed:#x}, i = {i}");
            }
        }
    }

    #[test]
    fn ntt_inverse_matches_definition() {
        check_ntt_inverse::<KemField, 128>(&KEM_ZETAS, 17, 0x696e_7631_3238);
        check_ntt_inverse::<DsaField, 256>(&DSA_ZETAS, 1753, 0x696e_7632_3536);
        check_ntt_inverse::<Field257, 128>(&ZETAS_257, 3, 0x696e_7632_3537);
        check_ntt_inverse::<Field7681, 256>(&ZETAS_7681, 62, 0x696e_7637_3638);
        check_ntt_inverse::<Field12289, 256>(&ZETAS_12289, 3, 0x696e_7631_3232);
    }

    /// Sums fit the lane, reductions stay within `9q` and are never last.
    fn schedule_is_valid(mask: u32, q: i64, limit: i64, layers: u32) -> bool {
        let mut bound = q;
        for layer in 0..layers {
            let sum = 2 * bound;
            if sum > limit {
                return false;
            }
            if mask >> layer & 1 == 1 {
                if layer + 1 == layers || sum > 9 * q {
                    return false;
                }
                bound = q;
            } else {
                bound = sum;
            }
        }
        true
    }

    #[test]
    fn inverse_schedule_is_valid_and_minimal() {
        let check = |q: i64, limit: i64| {
            for layers in [7, 8] {
                let mask = inverse_schedule(q, limit, layers);
                assert!(
                    schedule_is_valid(mask, q, limit, layers),
                    "q = {q}, layers = {layers}"
                );
                // Each reduction is needed.
                for layer in (0..layers).filter(|layer| mask >> layer & 1 == 1) {
                    assert!(
                        !schedule_is_valid(mask & !(1 << layer), q, limit, layers),
                        "q = {q}, layers = {layers}, layer = {layer}"
                    );
                }
            }
        };
        for q in (3..1 << 14).step_by(2) {
            check(q, 1 << 15);
        }
        for q in [3, 17, 257, 3329, 7681, 12_289, 8_380_417, (1 << 30) - 1] {
            check(q, 1 << 31);
        }
    }

    /// Fields that count `reduce` calls.
    macro_rules! counting_field {
        ($name:ident, $count:ident, $lane:ty, $int:ty, $long:ty, $longlong:ty, $q:literal) => {
            crate::define_field!($name, $int, $long, $longlong, $q);

            static $count: AtomicUsize = AtomicUsize::new(0);

            impl MontgomeryField for $name {
                type Lane = $lane;
                const MONTGOMERY: Params<$lane> = Params::<$lane>::new($q);

                fn reduce(a: $lane) -> $lane {
                    $count.fetch_add(1, Ordering::Relaxed);
                    a % $q
                }
            }
        };
    }

    counting_field!(Count3329, COUNT_3329, i16, u16, u32, u64, 3329);
    counting_field!(Count7681, COUNT_7681, i16, u16, u32, u64, 7681);
    counting_field!(Count8380417, COUNT_8380417, i32, u32, u64, u128, 8_380_417);

    /// 128 reductions per scheduled layer.
    fn check_reductions<F: MontgomeryField, const N: usize>(
        zetas: &Zetas<F::Lane, N>,
        count: &AtomicUsize,
        reduced_layers: u32,
    ) {
        let schedule = inverse_schedule(q::<F>(), <F::Lane as Lane>::LIMIT, N.trailing_zeros());
        assert_eq!(schedule.count_ones(), reduced_layers, "q = {}", q::<F>());
        count.store(0, Ordering::Relaxed);
        let _ = ntt_inverse(&Array::from_fn(|_| elem::<F>(q::<F>() - 1)), zetas);
        assert_eq!(
            count.load(Ordering::Relaxed),
            128 * schedule.count_ones() as usize,
            "q = {}",
            q::<F>()
        );
    }

    #[test]
    fn ntt_inverse_reduces_as_scheduled() {
        check_reductions::<Count3329, 128>(
            &Zetas::<i16, 128>::new(Count3329::MONTGOMERY, 17),
            &COUNT_3329,
            2,
        );
        check_reductions::<Count7681, 256>(
            &Zetas::<i16, 256>::new(Count7681::MONTGOMERY, 62),
            &COUNT_7681,
            3,
        );
        check_reductions::<Count8380417, 256>(
            &Zetas::<i32, 256>::new(Count8380417::MONTGOMERY, 1753),
            &COUNT_8380417,
            0,
        );
    }

    fn check_pointwise<F: MontgomeryField + FullySplitNtt>(
        a: &[NttPolynomial<F>],
        b: &[NttPolynomial<F>],
    ) {
        let out = pointwise_multiply_accumulate(a, b);
        for i in 0..256 {
            let expected = a.iter().zip(b).fold(0i128, |acc, (a, b)| {
                acc + i128::from(value(a.0[i]) * value(b.0[i]))
            });
            assert_eq!(
                value(out.0[i]),
                modq::<F>(expected),
                "terms = {}, i = {i}",
                a.len()
            );
        }
    }

    fn check_pointwise_field<F: MontgomeryField + FullySplitNtt>(seed: u64) {
        let mut rng = Rng::new(seed);
        let max = pointwise_max_terms::<F>();
        let top = NttPolynomial::new(Array::from_fn(|_| elem::<F>(q::<F>() - 1)));
        let tops: Vec<_> = core::iter::repeat_n(top, max).collect();
        check_pointwise(&tops, &tops);
        check_pointwise::<F>(&[], &[]);
        for terms in [1, 2, max] {
            let a: Vec<_> = (0..terms)
                .map(|_| NttPolynomial::new(rng.poly::<F>()))
                .collect();
            let b: Vec<_> = (0..terms)
                .map(|_| NttPolynomial::new(rng.poly::<F>()))
                .collect();
            check_pointwise(&a, &b);
        }
    }

    #[test]
    fn pointwise_multiply_accumulate_matches_reference() {
        check_pointwise_field::<TinyField>(0x7077_6d61_6331);
        check_pointwise_field::<DsaField>(0x7077_6d61_6332);
    }

    #[test]
    #[should_panic(expected = "operands must have the same length")]
    fn pointwise_rejects_mismatched_lengths() {
        let a = [NttPolynomial::<DsaField>::new(Array::default())];
        let _ = pointwise_multiply_accumulate::<DsaField>(&a, &[]);
    }

    #[test]
    fn mul_u32_soft_matches_native() {
        fn check(a: u32, b: u32) {
            assert_eq!(mul_u32_soft::<32>(a, b), a.wrapping_mul(b));
            assert_eq!(
                mul_u32_soft::<16>(a, b) as u16,
                (a as u16).wrapping_mul(b as u16)
            );
        }
        let edges = [
            0,
            1,
            2,
            u16::MAX.into(),
            i32::MAX as u32,
            1 << 31,
            0xaaaa_aaaa,
            u32::MAX,
        ];
        for a in edges {
            for b in edges {
                check(a, b);
            }
        }
        let mut rng = Rng::new(3329);
        for _ in 0..1024 {
            let a = rng.next_u64() as u32;
            let b = rng.next_u64() as u32;
            check(a, b);
        }
    }

    /// The product used on 32-bit targets, against the native one.
    #[test]
    fn mul_i32_halves_matches_native() {
        let edges = [
            i32::MIN,
            i32::MIN + 1,
            -65_537,
            -65_536,
            -65_535,
            -32_769,
            -32_768,
            -1,
            0,
            1,
            32_767,
            32_768,
            65_535,
            65_536,
            65_537,
            i32::MAX - 1,
            i32::MAX,
        ];
        for a in edges {
            for b in edges {
                assert_eq!(
                    mul_i32_halves(a, b),
                    i64::from(a) * i64::from(b),
                    "{a} * {b}"
                );
            }
        }
        let mut rng = Rng::new(0x6d75_6c33_3200);
        for _ in 0..1_000_000 {
            let (a, b) = (rng.next_u64() as i32, (rng.next_u64() >> 32) as i32);
            assert_eq!(
                mul_i32_halves(a, b),
                i64::from(a) * i64::from(b),
                "{a} * {b}"
            );
        }
    }

    #[test]
    fn centered_boundaries() {
        for q in [17u64, 3329, 8_380_417] {
            let half = (q - 1) / 2;
            assert_eq!(centered(0, q), 0);
            assert_eq!(centered(half, q), half as i64, "q = {q}");
            assert_eq!(centered(half + 1, q), half as i64 + 1 - q as i64, "q = {q}");
            assert_eq!(centered(q - 1, q), -1, "q = {q}");
        }
    }

    crate::define_field!(TinyField, u16, u32, u64, 17);

    /// Small `q`, so the term limit is testable at its edge.
    impl MontgomeryField for TinyField {
        type Lane = i16;
        const MONTGOMERY: Params<i16> = Params::<i16>::new(17);

        fn reduce(a: i16) -> i16 {
            a % 17
        }
    }

    impl MultiplyNtt for TinyField {
        fn multiply_ntt(
            lhs: &NttPolynomial<Self>,
            rhs: &NttPolynomial<Self>,
        ) -> NttPolynomial<Self> {
            NttPolynomial::new(crate::ntt::pointwise_mul(lhs.0.as_ref(), rhs.0.as_ref()).into())
        }
    }

    /// Fixture only: the marker opens the pointwise API to the `i16` lane.
    impl FullySplitNtt for TinyField {}

    /// `(2^15 - 1) / (17 - 1)`.
    const TINY_MAX_TERMS: usize = 2047;

    #[test]
    fn pointwise_accepts_the_term_bound() {
        let mut rng = Rng::new(0x7469_6e79_0001);
        let a: Vec<_> = (0..TINY_MAX_TERMS)
            .map(|_| NttPolynomial::new(rng.poly::<TinyField>()))
            .collect();
        let b: Vec<_> = (0..TINY_MAX_TERMS)
            .map(|_| NttPolynomial::new(rng.poly::<TinyField>()))
            .collect();
        check_pointwise(&a, &b);
    }

    #[test]
    #[should_panic(expected = "too many terms")]
    fn pointwise_rejects_one_term_past_the_bound() {
        let a: Vec<_> = core::iter::repeat_n(
            NttPolynomial::<TinyField>::new(Array::default()),
            TINY_MAX_TERMS + 1,
        )
        .collect();
        let _ = pointwise_multiply_accumulate::<TinyField>(&a, &a);
    }
}
