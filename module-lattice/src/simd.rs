//! Fixed-factor modular arithmetic for SIMD transform kernels.
//!
//! A kernel chooses its coefficient count, factor order, reduction schedule, and
//! representation. This module supplies the lane arithmetic independently of those
//! choices. The modulus is a const parameter, so broadcasts and arithmetic constants
//! remain visible when the compiler instantiates a consumer's kernel.
//!
//! [`MontgomeryFactor16`] and [`MontgomeryFactor32`] encode an ordinary multiplier
//! `c` as the centered residue `b = c * R mod q`, with `R = 2^w` for `w`-bit lanes.
//! The AVX2 operations compute `a * b / R mod q`, hence `a * c mod q`. They preserve
//! any scale already carried by `a`; that scale is a property of the consumer.
//!
//! [`RoundedFactor16`] and [`RoundedFactor32`] instead store centered `c` and
//! `round(c * 2^(w-1) / q)` for NEON rounded-high multiplication. Their constructors
//! follow the fixed-factor multiplication of Becker et al., ["Neon NTT",
//! Section 3.2.1, Algorithm 10]. Both
//! families require an odd modulus `3 <= q < 2^(w-2)`, as [`crate::montgomery::Params`]
//! does. Construction is intended for public constants and may run at compile time.
//!
//! Multiplication accepts every signed lane value and returns a residue in
//! `(-q, q)`. Butterflies additionally require each sum and difference to fit in a
//! signed lane. This is a caller obligation: a modulus accepted by a multiplication
//! primitive does not by itself justify an unreduced sequence of transform stages.
//!
//! ["Neon NTT", Section 3.2.1, Algorithm 10]: https://eprint.iacr.org/2021/986

#![allow(clippy::cast_lossless, reason = "integer From is not const")]

use crate::montgomery::{Params, centered};

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_feature = "sse2"
))]
pub mod avx2;

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_feature = "sse2"
))]
pub mod avx512;

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
pub mod neon;

// Const traits do not yet provide the integer operations needed by the two lane
// widths. Keep their formulas identical, and narrow only bounded public constants.
macro_rules! factors {
    ($montgomery:ident, $rounded:ident, $lane:ty, $unsigned:ty) => {
        /// A centered Montgomery multiplier and its product with `q^-1 mod 2^w`.
        ///
        /// `Q` is an odd modulus in `3..2^(w-2)`, where `w` is the lane width.
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub struct $montgomery<const Q: $unsigned> {
            value: $lane,
            qinv_multiple: $lane,
        }

        impl<const Q: $unsigned> $montgomery<Q> {
            const PARAMS: Params<$lane> = Params::<$lane>::new(Q);

            /// Encode the ordinary multiplier `value` as `value * 2^w mod Q`.
            ///
            /// # Panics
            ///
            /// If `Q` is not an odd modulus in `3..2^(w-2)`, or `value >= Q`.
            #[must_use]
            #[allow(clippy::integer_division_remainder_used, reason = "public constant")]
            #[allow(
                clippy::cast_possible_truncation,
                reason = "centered value fits the lane"
            )]
            pub const fn from_residue(value: $unsigned) -> Self {
                let params = Self::PARAMS;
                assert!(value < Q, "multiplier must be canonical");
                let encoded = (value as u64 * params.r_mod_q() as u64) % Q as u64;
                Self::from_montgomery(centered(encoded, Q as u64) as $lane)
            }

            /// Use an already centered Montgomery multiplier.
            ///
            /// Its semantic multiplier is `value / 2^w mod Q`. This constructor
            /// preserves existing precomputed transform tables without re-encoding.
            ///
            /// # Panics
            ///
            /// If `Q` is not an odd modulus in `3..2^(w-2)`, or
            /// `value` is outside `[-(Q-1)/2, (Q-1)/2]`.
            #[must_use]
            #[allow(clippy::integer_division_remainder_used, reason = "public constant")]
            pub const fn from_montgomery(value: $lane) -> Self {
                let params = Self::PARAMS;
                let half = (Q as i64 - 1) / 2;
                assert!(
                    value as i64 >= -half && value as i64 <= half,
                    "multiplier must be centered"
                );
                Self {
                    value,
                    qinv_multiple: params.qinv_multiple(value),
                }
            }

            /// The centered Montgomery multiplier.
            #[must_use]
            pub const fn value(self) -> $lane {
                self.value
            }

            /// `value() * Q^-1 mod 2^w`, interpreted as a signed lane.
            #[must_use]
            pub const fn qinv_multiple(self) -> $lane {
                self.qinv_multiple
            }

            /// The multiplier with the opposite sign.
            #[must_use]
            pub const fn negated(self) -> Self {
                Self {
                    value: -self.value,
                    qinv_multiple: self.qinv_multiple.wrapping_neg(),
                }
            }
        }

        /// A centered multiplier and rounded reciprocal for NEON multiplication.
        ///
        /// `Q` is an odd modulus in `3..2^(w-2)`, where `w` is the lane width.
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub struct $rounded<const Q: $unsigned> {
            value: $lane,
            reciprocal: $lane,
        }

        impl<const Q: $unsigned> $rounded<Q> {
            /// Precompute the ordinary multiplier `value`.
            ///
            /// # Panics
            ///
            /// If `Q` is not an odd modulus in `3..2^(w-2)`, or `value >= Q`.
            #[must_use]
            #[allow(clippy::integer_division_remainder_used, reason = "public constant")]
            #[allow(
                clippy::cast_possible_truncation,
                reason = "both constants fit signed lanes"
            )]
            pub const fn from_residue(value: $unsigned) -> Self {
                let _ = Params::<$lane>::new(Q);
                assert!(value < Q, "multiplier must be canonical");
                let q = Q as i64;
                let value = centered(value as u64, Q as u64);

                // For w-bit lanes, rounded doubling-high multiplication divides by
                // 2^(w-1). Its reciprocal approximates value/q on that scale.
                // Adding q before division implements rounding to the nearest integer:
                // round(value * 2^(w-1) / q) = floor((value * 2^w + q) / (2q)).
                let reciprocal = ((value << <$lane>::BITS) + q).div_euclid(2 * q);
                Self {
                    value: value as $lane,
                    reciprocal: reciprocal as $lane,
                }
            }

            /// The centered ordinary multiplier.
            #[must_use]
            pub const fn value(self) -> $lane {
                self.value
            }

            /// `round(value() * 2^(w-1) / Q)`.
            #[must_use]
            pub const fn reciprocal(self) -> $lane {
                self.reciprocal
            }

            /// The multiplier with the opposite sign.
            ///
            /// An odd modulus prevents a half-integer tie when the reciprocal is
            /// rounded, so negating both constants is the exact precomputation.
            #[must_use]
            pub const fn negated(self) -> Self {
                Self {
                    value: -self.value,
                    reciprocal: -self.reciprocal,
                }
            }
        }
    };
}

factors!(MontgomeryFactor16, RoundedFactor16, i16, u16);
factors!(MontgomeryFactor32, RoundedFactor32, i32, u32);

/// A centered 32-bit multiplier and its Shoup/Barrett quotient multiplier
/// `round(value * 2^32 / Q)` for AVX-512 fixed-factor modular multiplication.
///
/// `Q` is an odd modulus in `3..2^30`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShoupFactor32<const Q: u32> {
    value: i32,
    bar: i32,
}

impl<const Q: u32> ShoupFactor32<Q> {
    /// Precompute the ordinary canonical multiplier `value < Q`.
    ///
    /// # Panics
    ///
    /// If `Q` is not an odd modulus in `3..2^30`, or `value >= Q`.
    #[must_use]
    #[allow(
        clippy::integer_division_remainder_used,
        clippy::cast_possible_truncation,
        reason = "public constant"
    )]
    pub const fn from_residue(value: u32) -> Self {
        let _ = Params::<i32>::new(Q);
        assert!(value < Q, "multiplier must be canonical");
        Self::from_centered(centered(value as u64, Q as u64) as i32)
    }

    /// Precompute from an already centered multiplier in `[-(Q-1)/2, (Q-1)/2]`.
    ///
    /// # Panics
    ///
    /// If `Q` is not an odd modulus in `3..2^30`, or `value` is outside `[-(Q-1)/2, (Q-1)/2]`.
    #[must_use]
    #[allow(
        clippy::integer_division_remainder_used,
        clippy::cast_possible_truncation,
        reason = "public constant"
    )]
    pub const fn from_centered(value: i32) -> Self {
        let _ = Params::<i32>::new(Q);
        let q = Q as i64;
        let half = (q - 1) / 2;
        assert!(
            value as i64 >= -half && value as i64 <= half,
            "multiplier must be centered"
        );
        let v = value as i64;
        let bar = if v >= 0 {
            ((v << 32) + (q / 2)) / q
        } else {
            -((((-v) << 32) + (q / 2)) / q)
        };
        Self {
            value,
            bar: bar as i32,
        }
    }

    /// The centered ordinary multiplier.
    #[must_use]
    pub const fn value(self) -> i32 {
        self.value
    }

    /// `round(value() * 2^32 / Q)`.
    #[must_use]
    pub const fn bar(self) -> i32 {
        self.bar
    }

    /// The multiplier with the opposite sign.
    #[must_use]
    pub const fn negated(self) -> Self {
        Self {
            value: -self.value,
            bar: -self.bar,
        }
    }
}

#[cfg(test)]
mod tests;
