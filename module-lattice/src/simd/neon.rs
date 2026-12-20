//! NEON fixed-factor multiplication with rounded doubling-high products.
//!
//! For `w`-bit lanes, let `b` be the centered multiplier and
//! `h = round(b * 2^(w-1) / Q)`. Write `h = b * 2^(w-1) / Q + e`.
//! An odd `Q` prevents a half-integer tie, so `|e| < 1/2`. The rounded-high
//! product estimates `a*b/Q` with error at most
//! `1/2 + |a*e| / 2^(w-1) < 1`, even for the smallest signed input.
//! Consequently `a*b - Q*estimate` lies in `(-Q, Q)`.
//!
//! Centering also makes `|h| <= 2^(w-2)`, so the saturating multiply cannot
//! saturate. Low-half multiplication and subtraction recover the same residue
//! because its final representative fits in a signed lane. This is the
//! fixed-factor construction of Becker et al., ["Neon NTT", Section 3.2.1,
//! Algorithm 10]. The wide Montgomery reduction follows its Algorithm 14.
//!
//! ["Neon NTT", Section 3.2.1, Algorithm 10]: https://eprint.iacr.org/2021/986

#![allow(unsafe_code, reason = "NEON intrinsics and bounded vector loads")]

use super::{RoundedFactor16, RoundedFactor32};
use crate::montgomery::Params;
use core::arch::aarch64::*;

macro_rules! factors {
    ($factor:ident, $storage:ident, $scalar:ident, $lane:ty, $unsigned:ty, $vector:ty, $width:literal, $splat:ident, $load:ident) => {
        /// Independent rounded-high multipliers held in vector registers.
        #[derive(Clone, Copy, Debug)]
        pub struct $factor<const Q: $unsigned> {
            value: $vector,
            reciprocal: $vector,
        }

        impl<const Q: $unsigned> $factor<Q> {
            /// Repeat one precomputed multiplier in every lane.
            ///
            /// # Safety
            ///
            /// The executing CPU must support NEON.
            #[inline]
            #[must_use]
            #[target_feature(enable = "neon")]
            pub fn splat(factor: $scalar<Q>) -> Self {
                Self {
                    value: $splat(factor.value()),
                    reciprocal: $splat(factor.reciprocal()),
                }
            }
        }

        /// Compile-time factors laid out for two contiguous vector loads.
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub struct $storage<const Q: $unsigned> {
            values: [$lane; $width],
            reciprocals: [$lane; $width],
        }

        impl<const Q: $unsigned> $storage<Q> {
            /// Store one validated multiplier per lane.
            #[must_use]
            pub const fn new(factors: [$scalar<Q>; $width]) -> Self {
                let mut out = Self {
                    values: [0; $width],
                    reciprocals: [0; $width],
                };
                let mut i = 0;
                while i < $width {
                    out.values[i] = factors[i].value();
                    out.reciprocals[i] = factors[i].reciprocal();
                    i += 1;
                }
                out
            }

            /// The centered multipliers in lane order.
            #[must_use]
            pub const fn values(&self) -> &[$lane; $width] {
                &self.values
            }

            /// The rounded reciprocals in lane order.
            #[must_use]
            pub const fn reciprocals(&self) -> &[$lane; $width] {
                &self.reciprocals
            }

            /// Recover the precomputed scalar factors in lane order.
            #[must_use]
            pub const fn factors(&self) -> [$scalar<Q>; $width] {
                let mut out = [$scalar::from_residue(0); $width];
                let mut i = 0;
                while i < $width {
                    out[i] = $scalar {
                        value: self.values[i],
                        reciprocal: self.reciprocals[i],
                    };
                    i += 1;
                }
                out
            }

            /// Load the factors without recomputing their precomputation.
            ///
            /// # Safety
            ///
            /// The executing CPU must support NEON.
            #[inline]
            #[must_use]
            #[target_feature(enable = "neon")]
            pub fn load(&self) -> $factor<Q> {
                // SAFETY: each fixed array supplies exactly one initialized vector.
                unsafe {
                    $factor {
                        value: $load(self.values.as_ptr()),
                        reciprocal: $load(self.reciprocals.as_ptr()),
                    }
                }
            }
        }
    };
}

factors!(
    Factor16,
    Factors16,
    RoundedFactor16,
    i16,
    u16,
    int16x8_t,
    8,
    vdupq_n_s16,
    vld1q_s16
);
factors!(
    Factor32,
    Factors32,
    RoundedFactor32,
    i32,
    u32,
    int32x4_t,
    4,
    vdupq_n_s32,
    vld1q_s32
);

/// Multiply all eight signed 16-bit lanes by their factors, returning residues in `(-Q, Q)`.
///
/// Every signed input is accepted, by the rounded-high error bound in the module documentation.
///
/// # Safety
///
/// The executing CPU must support NEON.
#[inline]
#[must_use]
#[target_feature(enable = "neon")]
pub fn multiply16<const Q: u16>(a: int16x8_t, b: Factor16<Q>) -> int16x8_t {
    let quotient = vqrdmulhq_s16(a, b.reciprocal);
    vmlsq_s16(
        vmulq_s16(a, b.value),
        quotient,
        vdupq_n_s16(const { Params::<i16>::new(Q).q() }),
    )
}

/// Multiply all four signed 32-bit lanes by their factors, returning residues in `(-Q, Q)`.
///
/// Every signed input is accepted, by the rounded-high error bound in the module documentation.
///
/// # Safety
///
/// The executing CPU must support NEON.
#[inline]
#[must_use]
#[target_feature(enable = "neon")]
pub fn multiply32<const Q: u32>(a: int32x4_t, b: Factor32<Q>) -> int32x4_t {
    let quotient = vqrdmulhq_s32(a, b.reciprocal);
    vmlsq_s32(
        vmulq_s32(a, b.value),
        quotient,
        vdupq_n_s32(const { Params::<i32>::new(Q).q() }),
    )
}

/// Multiply four signed lanes by factor `LANE` of `b`, returning residues in `(-Q, Q)`.
///
/// Every signed input is accepted. `LANE` is an immediate in `0..4`, as required
/// by the lane-selection intrinsics.
///
/// # Safety
///
/// The executing CPU must support NEON.
#[inline]
#[must_use]
#[target_feature(enable = "neon")]
pub fn multiply_lane32<const Q: u32, const LANE: i32>(a: int32x4_t, b: Factor32<Q>) -> int32x4_t {
    let quotient = vqrdmulhq_laneq_s32::<LANE>(a, b.reciprocal);
    vmlsq_s32(
        vmulq_laneq_s32::<LANE>(a, b.value),
        quotient,
        vdupq_n_s32(const { Params::<i32>::new(Q).q() }),
    )
}

macro_rules! butterflies {
    ($forward:ident, $inverse:ident, $multiply:ident, $factor:ident, $unsigned:ty, $vector:ty, $add:ident, $sub:ident) => {
        /// Return `(a + b*c, a - b*c)`, with a fixed-factor modular product.
        ///
        /// Each product lies in `(-Q, Q)`. Both final sums must fit in a signed
        /// lane; a sufficient condition is `abs(a) + Q <= 2^(w-1)`.
        ///
        /// # Safety
        ///
        /// The executing CPU must support NEON.
        #[inline]
        #[must_use]
        #[target_feature(enable = "neon")]
        pub fn $forward<const Q: $unsigned>(
            a: $vector,
            b: $vector,
            c: $factor<Q>,
        ) -> ($vector, $vector) {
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
        /// The executing CPU must support NEON.
        #[inline]
        #[must_use]
        #[target_feature(enable = "neon")]
        pub fn $inverse<const Q: $unsigned, const REVERSE: bool>(
            a: $vector,
            b: $vector,
            c: $factor<Q>,
        ) -> ($vector, $vector) {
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
    int16x8_t,
    vaddq_s16,
    vsubq_s16
);
butterflies!(
    butterfly32,
    inverse_butterfly32,
    multiply32,
    Factor32,
    u32,
    int32x4_t,
    vaddq_s32,
    vsubq_s32
);

/// Map four residues in `[-Q, Q)` to canonical representatives in `[0, Q)`.
///
/// # Safety
///
/// The executing CPU must support NEON.
#[inline]
#[must_use]
#[target_feature(enable = "neon")]
pub fn canonical32<const Q: u32>(a: int32x4_t) -> uint32x4_t {
    // A negative input has sign mask -1 and gains Q. A nonnegative input is unchanged.
    vreinterpretq_u32_s32(vmlsq_s32(
        a,
        vshrq_n_s32::<31>(a),
        vdupq_n_s32(const { Params::<i32>::new(Q).q() }),
    ))
}

/// Reduce four 64-bit values to `a / 2^32 mod Q` in `(-Q, Q)`.
///
/// `low` contains coefficients `0, 1`, and `high` contains `2, 3`. Each input
/// must satisfy `|a| < 2^31 * Q`. The signed low-half quotient `t` satisfies
/// `|t| <= 2^31`, so `|a - t*Q| < 2^32 * Q`. Its quotient by `2^32` therefore
/// has the stated range, and the modulus bound keeps the subtraction in `i64`.
///
/// # Safety
///
/// The executing CPU must support NEON.
#[inline]
#[must_use]
#[target_feature(enable = "neon")]
pub fn montgomery_reduce32<const Q: u32>(low: int64x2_t, high: int64x2_t) -> int32x4_t {
    let low_halves = vuzp1q_s32(vreinterpretq_s32_s64(low), vreinterpretq_s32_s64(high));
    let t = vmulq_s32(
        low_halves,
        vdupq_n_s32(const { Params::<i32>::new(Q).qinv() }),
    );
    // Subtract t*Q before selecting the high halves; every corrected low half is zero.
    let low = vmlsl_s32(
        low,
        vget_low_s32(t),
        vdup_n_s32(const { Params::<i32>::new(Q).q() }),
    );
    let high = vmlsl_high_s32(high, t, vdupq_n_s32(const { Params::<i32>::new(Q).q() }));
    vuzp2q_s32(vreinterpretq_s32_s64(low), vreinterpretq_s32_s64(high))
}

/// Exchange the high 64 bits of `a` with the low 64 bits of `b` in 16-bit vectors.
///
/// # Safety
///
/// The executing CPU must support NEON.
#[inline]
#[must_use]
#[target_feature(enable = "neon")]
pub fn swap_halves16(a: int16x8_t, b: int16x8_t) -> (int16x8_t, int16x8_t) {
    let (a, b) = (vreinterpretq_s64_s16(a), vreinterpretq_s64_s16(b));
    (
        vreinterpretq_s16_s64(vtrn1q_s64(a, b)),
        vreinterpretq_s16_s64(vtrn2q_s64(a, b)),
    )
}

/// Exchange the high 64 bits of `a` with the low 64 bits of `b` in 32-bit vectors.
///
/// # Safety
///
/// The executing CPU must support NEON.
#[inline]
#[must_use]
#[target_feature(enable = "neon")]
pub fn swap_halves32(a: int32x4_t, b: int32x4_t) -> (int32x4_t, int32x4_t) {
    let (a, b) = (vreinterpretq_s64_s32(a), vreinterpretq_s64_s32(b));
    (
        vreinterpretq_s32_s64(vtrn1q_s64(a, b)),
        vreinterpretq_s32_s64(vtrn2q_s64(a, b)),
    )
}

/// Interleave adjacent pairs of 16-bit coefficients from `a` and `b`.
///
/// # Safety
///
/// The executing CPU must support NEON.
#[inline]
#[must_use]
#[target_feature(enable = "neon")]
pub fn swap_pairs16(a: int16x8_t, b: int16x8_t) -> (int16x8_t, int16x8_t) {
    let (a, b) = (vreinterpretq_s32_s16(a), vreinterpretq_s32_s16(b));
    (
        vreinterpretq_s16_s32(vtrn1q_s32(a, b)),
        vreinterpretq_s16_s32(vtrn2q_s32(a, b)),
    )
}
