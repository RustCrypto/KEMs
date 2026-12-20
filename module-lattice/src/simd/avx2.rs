//! AVX2 arithmetic for sixteen signed 16-bit or eight signed 32-bit lanes.
//!
//! Every function requires AVX2 at its call site. A consumer dispatches once for
//! its complete operation, then calls these primitives from an AVX2 function.
//! No function selects a transform size, root, field, or reduction schedule.
//!
//! The signed Montgomery reductions follow Becker et al., ["Neon NTT",
//! Section 2.4.2, Algorithms 2 and 5]. The formulas below use the positive
//! inverse of the modulus and subtract its multiple, so equal low halves cancel.
//!
//! ["Neon NTT", Section 2.4.2, Algorithms 2 and 5]: https://eprint.iacr.org/2021/986

#![allow(unsafe_code, reason = "AVX2 intrinsics and bounded vector loads")]

use super::{MontgomeryFactor16, MontgomeryFactor32};
use crate::montgomery::Params;
#[cfg(target_arch = "x86")]
use core::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;

/// Sixteen independent Montgomery multipliers in vector registers.
#[derive(Clone, Copy, Debug)]
pub struct Factor16<const Q: u16> {
    value: __m256i,
    qinv_multiple: __m256i,
}

impl<const Q: u16> Factor16<Q> {
    /// Repeat one precomputed multiplier in all sixteen lanes.
    ///
    /// # Safety
    ///
    /// The executing CPU must support AVX2.
    #[inline]
    #[must_use]
    #[target_feature(enable = "avx2")]
    pub fn splat(factor: MontgomeryFactor16<Q>) -> Self {
        Self {
            value: _mm256_set1_epi16(factor.value()),
            qinv_multiple: _mm256_set1_epi16(factor.qinv_multiple()),
        }
    }
}

/// Four Montgomery multipliers, each shared by two adjacent 32-bit lanes.
///
/// AVX2 widening multiplication reads the even lane of each 64-bit pair. Keeping
/// a factor for each pair lets the same precomputation serve both coefficient
/// lanes. Use [`PairedFactors32`] to construct a nonuniform factor vector.
#[derive(Clone, Copy, Debug)]
pub struct Factor32<const Q: u32> {
    value: __m256i,
    qinv_multiple: __m256i,
}

impl<const Q: u32> Factor32<Q> {
    /// Repeat one precomputed multiplier in all eight lanes.
    ///
    /// # Safety
    ///
    /// The executing CPU must support AVX2.
    #[inline]
    #[must_use]
    #[target_feature(enable = "avx2")]
    pub fn splat(factor: MontgomeryFactor32<Q>) -> Self {
        Self {
            value: _mm256_set1_epi32(factor.value()),
            qinv_multiple: _mm256_set1_epi32(factor.qinv_multiple()),
        }
    }
}

/// Compile-time storage for sixteen independent 16-bit multipliers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Factors16<const Q: u16> {
    values: [i16; 16],
    qinv_multiples: [i16; 16],
}

impl<const Q: u16> Factors16<Q> {
    /// Lay out precomputed factors for two contiguous vector loads.
    #[must_use]
    pub const fn new(factors: [MontgomeryFactor16<Q>; 16]) -> Self {
        let mut out = Self {
            values: [0; 16],
            qinv_multiples: [0; 16],
        };
        let mut i = 0;
        while i < 16 {
            out.values[i] = factors[i].value();
            out.qinv_multiples[i] = factors[i].qinv_multiple();
            i += 1;
        }
        out
    }

    /// The centered Montgomery multipliers, in lane order.
    #[must_use]
    pub const fn values(&self) -> &[i16; 16] {
        &self.values
    }

    /// The products with `Q^-1 mod 2^16`, in lane order.
    #[must_use]
    pub const fn qinv_multiples(&self) -> &[i16; 16] {
        &self.qinv_multiples
    }

    /// Load all sixteen multipliers without recomputing their precomputation.
    ///
    /// # Safety
    ///
    /// The executing CPU must support AVX2.
    #[inline]
    #[must_use]
    #[target_feature(enable = "avx2")]
    pub fn load(&self) -> Factor16<Q> {
        // SAFETY: each array supplies exactly 32 initialized bytes.
        unsafe {
            Factor16 {
                value: _mm256_loadu_si256(self.values.as_ptr().cast()),
                qinv_multiple: _mm256_loadu_si256(self.qinv_multiples.as_ptr().cast()),
            }
        }
    }
}

/// Compile-time storage for four factors repeated in adjacent 32-bit lane pairs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PairedFactors32<const Q: u32> {
    values: [i32; 8],
    qinv_multiples: [i32; 8],
}

impl<const Q: u32> PairedFactors32<Q> {
    /// Expand factors `[a, b, c, d]` to lane order `[a, a, b, b, c, c, d, d]`.
    #[must_use]
    #[allow(
        clippy::integer_division_remainder_used,
        reason = "constant lane index"
    )]
    pub const fn new(factors: [MontgomeryFactor32<Q>; 4]) -> Self {
        let mut out = Self {
            values: [0; 8],
            qinv_multiples: [0; 8],
        };
        let mut i = 0;
        while i < 8 {
            out.values[i] = factors[i / 2].value();
            out.qinv_multiples[i] = factors[i / 2].qinv_multiple();
            i += 1;
        }
        out
    }

    /// The centered Montgomery multipliers, including each adjacent duplicate.
    #[must_use]
    pub const fn values(&self) -> &[i32; 8] {
        &self.values
    }

    /// The products with `Q^-1 mod 2^32`, including each adjacent duplicate.
    #[must_use]
    pub const fn qinv_multiples(&self) -> &[i32; 8] {
        &self.qinv_multiples
    }

    /// Load the four paired multipliers without recomputing their precomputation.
    ///
    /// # Safety
    ///
    /// The executing CPU must support AVX2.
    #[inline]
    #[must_use]
    #[target_feature(enable = "avx2")]
    pub fn load(&self) -> Factor32<Q> {
        // SAFETY: each array supplies exactly 32 initialized bytes.
        unsafe {
            Factor32 {
                value: _mm256_loadu_si256(self.values.as_ptr().cast()),
                qinv_multiple: _mm256_loadu_si256(self.qinv_multiples.as_ptr().cast()),
            }
        }
    }
}

/// Multiply every signed 16-bit lane by its fixed factor, returning a residue in `(-Q, Q)`.
///
/// Write `R = 2^16`, and let `b` be the centered Montgomery factor. The signed
/// low half `t = a*b*Q^-1 mod R` makes `a*b - t*Q` divisible by `R`.
/// Since `|a| <= R/2`, `|b| < Q/2`, and `|t| <= R/2`, the quotient has
/// magnitude below `3Q/4`, hence below `Q`, for every signed input lane.
///
/// # Safety
///
/// The executing CPU must support AVX2.
#[inline]
#[must_use]
#[target_feature(enable = "avx2")]
pub fn multiply16<const Q: u16>(a: __m256i, b: Factor16<Q>) -> __m256i {
    let t = _mm256_mullo_epi16(a, b.qinv_multiple);
    // The low halves of a*b and t*Q agree, so their high halves subtract without a borrow.
    _mm256_sub_epi16(
        _mm256_mulhi_epi16(a, b.value),
        _mm256_mulhi_epi16(t, _mm256_set1_epi16(const { Params::<i16>::new(Q).q() })),
    )
}

/// Multiply the even 32-bit lanes, placing each result in the odd lane above it.
///
/// The even output lanes are zero. The fixed factor belongs to the adjacent pair,
/// as encoded by [`Factor32`]. Every signed input is accepted and each result is in
/// `(-Q, Q)`, by the same argument as [`multiply16`] with `R = 2^32`.
///
/// # Safety
///
/// The executing CPU must support AVX2.
#[inline]
#[must_use]
#[target_feature(enable = "avx2")]
pub fn multiply_even32<const Q: u32>(a: __m256i, b: Factor32<Q>) -> __m256i {
    let t = _mm256_mul_epi32(a, b.qinv_multiple);
    // Equal low halves cancel. The high-half subtraction is the Montgomery quotient.
    _mm256_sub_epi32(
        _mm256_mul_epi32(a, b.value),
        _mm256_mul_epi32(t, _mm256_set1_epi32(const { Params::<i32>::new(Q).q() })),
    )
}

/// Copy each odd 32-bit lane to the even lane below it.
#[inline]
#[target_feature(enable = "avx2")]
fn odd_lanes(a: __m256i) -> __m256i {
    _mm256_castps_si256(_mm256_movehdup_ps(_mm256_castsi256_ps(a)))
}

/// Multiply eight signed 32-bit lanes by four paired factors, with results in `(-Q, Q)`.
///
/// # Safety
///
/// The executing CPU must support AVX2.
#[inline]
#[must_use]
#[target_feature(enable = "avx2")]
pub fn multiply32<const Q: u32>(a: __m256i, b: Factor32<Q>) -> __m256i {
    // Widening multiplication only reads even lanes. Moving odd coefficients down
    // gives them the same factor as their even neighbor, then the results interleave.
    let even = multiply_even32(a, b);
    let odd = multiply_even32(odd_lanes(a), b);
    _mm256_blend_epi32::<0b1010_1010>(odd_lanes(even), odd)
}

macro_rules! butterflies {
    ($forward:ident, $inverse:ident, $multiply:ident, $factor:ident, $unsigned:ty, $add:ident, $sub:ident) => {
        /// Return `(a + b*c, a - b*c)`, with a fixed-factor modular product.
        ///
        /// Each product lies in `(-Q, Q)`. Both final sums must fit in a signed
        /// lane; a sufficient condition is `abs(a) + Q <= 2^(w-1)`.
        ///
        /// # Safety
        ///
        /// The executing CPU must support AVX2.
        #[inline]
        #[must_use]
        #[target_feature(enable = "avx2")]
        pub fn $forward<const Q: $unsigned>(
            a: __m256i,
            b: __m256i,
            c: $factor<Q>,
        ) -> (__m256i, __m256i) {
            let product = $multiply(b, c);
            ($add(a, product), $sub(a, product))
        }

        /// Return `(a + b, (a - b)*c)`, reversing the difference when `REVERSE` is true.
        ///
        /// The sum and the selected difference must fit in a signed lane before
        /// multiplication. The second result then lies in `(-Q, Q)`.
        ///
        /// # Safety
        ///
        /// The executing CPU must support AVX2.
        #[inline]
        #[must_use]
        #[target_feature(enable = "avx2")]
        pub fn $inverse<const Q: $unsigned, const REVERSE: bool>(
            a: __m256i,
            b: __m256i,
            c: $factor<Q>,
        ) -> (__m256i, __m256i) {
            let difference = if REVERSE { $sub(b, a) } else { $sub(a, b) };
            ($add(a, b), $multiply(difference, c))
        }
    };
}

butterflies!(
    butterfly16,
    inverse_butterfly16,
    multiply16,
    Factor16,
    u16,
    _mm256_add_epi16,
    _mm256_sub_epi16
);
butterflies!(
    butterfly32,
    inverse_butterfly32,
    multiply32,
    Factor32,
    u32,
    _mm256_add_epi32,
    _mm256_sub_epi32
);

/// Map eight residues in `[-Q, Q)` to canonical representatives in `[0, Q)`.
///
/// # Safety
///
/// The executing CPU must support AVX2.
#[inline]
#[must_use]
#[target_feature(enable = "avx2")]
pub fn canonical32<const Q: u32>(a: __m256i) -> __m256i {
    // A negative signed lane is the larger unsigned value; a nonnegative one is
    // already smaller than a+Q. Both candidates fit because Q < 2^30.
    _mm256_min_epu32(
        a,
        _mm256_add_epi32(a, _mm256_set1_epi32(const { Params::<i32>::new(Q).q() })),
    )
}

/// Widen eight signed products to two vectors of four signed 64-bit lanes.
///
/// The first result holds products at indices `0, 2, 4, 6`, and the second at
/// `1, 3, 5, 7`. Every signed 32-bit input is accepted.
///
/// # Safety
///
/// The executing CPU must support AVX2.
#[inline]
#[must_use]
#[target_feature(enable = "avx2")]
pub fn widening_multiply32(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    (
        _mm256_mul_epi32(a, b),
        _mm256_mul_epi32(_mm256_srli_epi64::<32>(a), _mm256_srli_epi64::<32>(b)),
    )
}

/// Reduce eight 64-bit values to `a / 2^32 mod Q` in `(-Q, Q)`.
///
/// `even` and `odd` use the ordering of [`widening_multiply32`]. Each input must
/// satisfy `|a| < 2^31 * Q`. A signed low-half quotient `t` has `|t| <= 2^31`,
/// so `a - t*Q` has magnitude below `2^32 * Q`; dividing by `2^32` gives the
/// stated output bound. The modulus bound also keeps this subtraction in `i64`.
///
/// # Safety
///
/// The executing CPU must support AVX2.
#[inline]
#[must_use]
#[target_feature(enable = "avx2")]
pub fn montgomery_reduce32<const Q: u32>(even: __m256i, odd: __m256i) -> __m256i {
    let q = _mm256_set1_epi32(const { Params::<i32>::new(Q).q() });
    let qinv = _mm256_set1_epi32(const { Params::<i32>::new(Q).qinv() });
    let quotient = |a: __m256i| _mm256_sub_epi64(a, _mm256_mul_epi32(_mm256_mul_epi32(a, qinv), q));
    _mm256_blend_epi32::<0b1010_1010>(_mm256_srli_epi64::<32>(quotient(even)), quotient(odd))
}

/// Exchange the high 128 bits of `a` with the low 128 bits of `b`.
///
/// # Safety
///
/// The executing CPU must support AVX2.
#[inline]
#[must_use]
#[target_feature(enable = "avx2")]
pub fn swap_halves(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    (
        _mm256_permute2x128_si256::<0x20>(a, b),
        _mm256_permute2x128_si256::<0x31>(a, b),
    )
}

/// Interleave 64-bit groups within each 128-bit half.
///
/// In each half, the first output contains the low group of `a` and of `b`,
/// and the second output contains their high groups.
///
/// # Safety
///
/// The executing CPU must support AVX2.
#[inline]
#[must_use]
#[target_feature(enable = "avx2")]
pub fn interleave_64(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    (_mm256_unpacklo_epi64(a, b), _mm256_unpackhi_epi64(a, b))
}
