//! ML-KEM's seven-layer NTT and quadratic products (FIPS 203, Algorithms 9-12).
//!
//! The NTT splits `X^256 + 1` into 128 quadratic factors. Each consecutive pair
//! of coordinates represents the constant and linear terms modulo one factor.
//! Use [`prepare`] to reuse a transformed vector across several products.

use super::{BaseField, Elem, NttPolynomial, NttVector, Polynomial};
use array::{
    Array, ArraySize,
    typenum::{U1, U256},
};
use module_lattice::{
    Field, MultiplyNtt,
    montgomery::{self, Lane, MontgomeryField, Params, canonicalize},
};

#[cfg(any(
    test,
    not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ))
))]
use module_lattice::montgomery::Zetas;

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_feature = "sse2"
))]
mod avx2;

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod neon;

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_feature = "sse2"
))]
cpufeatures::new!(avx2_cpuid, "avx2");

impl module_lattice::ntt::NttField for BaseField {
    #[inline]
    fn forward(f: &Polynomial) -> NttPolynomial {
        ntt(&f.0)
    }

    #[inline]
    fn inverse(f: &NttPolynomial) -> Polynomial {
        Polynomial::new(ntt_inverse(&f.0))
    }
}

impl MultiplyNtt for BaseField {
    fn multiply_ntt(lhs: &NttPolynomial, rhs: &NttPolynomial) -> NttPolynomial {
        let lhs = NttVector::<U1>::new(Array([lhs.clone()]));
        multiply_accumulate(&lhs, &Array([PreparedNtt::new(rhs)]))
    }
}

impl MontgomeryField for BaseField {
    type Lane = i16;

    const MONTGOMERY: Params<i16> = Params::<i16>::new(<Self as Field>::Q);

    fn reduce(a: i16) -> i16 {
        barrett_reduce(a)
    }
}

const Q: i16 = BaseField::MONTGOMERY.q();

const R2: i16 = BaseField::MONTGOMERY.r2();

/// FIPS 203 `zeta = 17`.
#[cfg(any(
    test,
    not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ))
))]
const ZETAS: Zetas<i16, 128> = Zetas::<i16, 128>::new(BaseField::MONTGOMERY, 17);

/// The first table in FIPS 203, Appendix A, in ordinary representation.
const POWERS: [u64; 128] = montgomery::powers(BaseField::QLL, 17);

/// In factor `i`, reduce `X^2` to `gamma = 17^(2 BitRev_7(i) + 1)`.
/// Squaring the corresponding root doubles the exponent. Multiplying by
/// 17 adds one, giving the second table of FIPS 203, Appendix A.
#[allow(clippy::cast_possible_truncation, reason = "residues are below 3329")]
#[allow(clippy::integer_division_remainder_used, reason = "constant")]
const GAMMA: [Elem; 128] = {
    let mut gamma = [Elem::new(0); 128];
    let mut i = 0;
    while i < 128 {
        let g = (POWERS[i] * POWERS[i] * 17) % BaseField::QLL;
        gamma[i] = Elem::new(g as u16);
        i += 1;
    }
    gamma
};

/// Maps `[0, q)` to `[-(q-1)/2, (q-1)/2]`.
#[allow(clippy::cast_possible_truncation, reason = "the value is below q")]
#[allow(clippy::integer_division_remainder_used, reason = "constant")]
const fn centered(x: i32) -> i16 {
    if x > (Q as i32 - 1) / 2 {
        (x - Q as i32) as i16
    } else {
        x as i16
    }
}

/// `GAMMA[i] * R^2 mod q`, centered.
#[allow(clippy::cast_lossless, reason = "`i32::from` is not const")]
#[allow(clippy::integer_division_remainder_used, reason = "constant")]
const GAMMAS_R2: [i16; 128] = {
    let r = BaseField::MONTGOMERY.r_mod_q() as i32;
    let r2 = (r * r) % Q as i32;
    let mut out = [0; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = centered((GAMMA[i].0 as i32 * r2) % Q as i32);
        i += 1;
    }
    out
};

const GAMMAS_R2_QINV: [i16; 128] = {
    let mut out = [0; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = BaseField::MONTGOMERY.qinv_multiple(GAMMAS_R2[i]);
        i += 1;
    }
    out
};

#[inline(always)]
fn mul(a: i32, b: i32) -> i32 {
    montgomery::wrapping_mul_u32(a.cast_unsigned(), b.cast_unsigned()).cast_signed()
}

/// `a mod q` in `[-(q-1)/2, (q-1)/2]`, exact for every `i16`.
#[inline(always)]
#[allow(
    clippy::cast_possible_truncation,
    reason = "V and the high half fit in i16"
)]
fn barrett_reduce(a: i16) -> i16 {
    #[allow(clippy::integer_division_remainder_used, reason = "constant")]
    const V: i16 = (((1 << 26) + Q as i32 / 2) / Q as i32) as i16;
    let t = (<i16 as Lane>::widening_mul(a, V) >> 16) as i16;
    let t = (t + (1 << 9)) >> 10;
    a.wrapping_sub(<i16 as Lane>::widening_mul(t, Q) as i16)
}

/// Algorithm 9: `NTT`.
fn ntt(input: &Array<Elem, U256>) -> NttPolynomial {
    #[cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature = "sse2"
    ))]
    if avx2_cpuid::get() {
        #[allow(unsafe_code)]
        // SAFETY: AVX2 support was detected above.
        return unsafe { avx2::ntt(input) };
    }

    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ))]
    return neon::ntt(input);

    #[cfg(not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )))]
    NttPolynomial::new(montgomery::ntt(input, &ZETAS))
}

/// Algorithm 10: `NTT^-1`.
fn ntt_inverse(input: &Array<Elem, U256>) -> Array<Elem, U256> {
    #[cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature = "sse2"
    ))]
    if avx2_cpuid::get() {
        #[allow(unsafe_code)]
        // SAFETY: AVX2 support was detected above.
        return unsafe { avx2::ntt_inverse(input) };
    }

    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ))]
    return neon::ntt_inverse(input);

    #[cfg(not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )))]
    montgomery::ntt_inverse(input, &ZETAS)
}

/// A right operand for FIPS 203, Algorithm 11, computed once by [`prepare`].
///
/// For each pair `b0 + b1 X`, store `b0 R`, `b1 R`, and `b1 gamma R` modulo
/// `q`, where `R = 2^16` and `X^2 = gamma` in that factor. This folds the
/// reduction of the quadratic term into the prepared operand.
#[derive(Clone)]
pub(crate) struct PreparedNtt {
    b0: [i16; 128],
    b1: [i16; 128],
    b1_gamma: [i16; 128],
}

impl core::fmt::Debug for PreparedNtt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedNtt").finish_non_exhaustive()
    }
}

impl PreparedNtt {
    fn new(b: &NttPolynomial) -> Self {
        #[cfg(all(
            any(target_arch = "x86", target_arch = "x86_64"),
            target_feature = "sse2"
        ))]
        #[allow(unsafe_code)]
        {
            #[target_feature(enable = "avx2")]
            unsafe fn new_avx2(b: &NttPolynomial) -> PreparedNtt {
                PreparedNtt::new_inner(b)
            }

            if avx2_cpuid::get() {
                // SAFETY: AVX2 support was detected above.
                return unsafe { new_avx2(b) };
            }
        }

        Self::new_inner(b)
    }

    // Compile the same arithmetic in both the baseline and AVX2 callers.
    #[inline(always)]
    fn new_inner(b: &NttPolynomial) -> Self {
        const R2_QINV: i16 = BaseField::MONTGOMERY.qinv_multiple(R2);
        let mut out = Self {
            b0: [0; 128],
            b1: [0; 128],
            b1_gamma: [0; 128],
        };

        for (i, pair) in b.0.chunks_exact(2).enumerate() {
            let (b0, b1) = (montgomery::signed(pair[0]), montgomery::signed(pair[1]));
            out.b0[i] = montgomery::fqmul::<BaseField>(b0, R2, R2_QINV);
            out.b1[i] = montgomery::fqmul::<BaseField>(b1, R2, R2_QINV);
            out.b1_gamma[i] = montgomery::fqmul::<BaseField>(b1, GAMMAS_R2[i], GAMMAS_R2_QINV[i]);
        }

        out
    }
}

/// Prepare a vector of NTT polynomials for use as a right operand in products.
#[must_use]
pub(crate) fn prepare<K: ArraySize>(v: &NttVector<K>) -> Array<PreparedNtt, K> {
    Array::from_fn(|i| PreparedNtt::new(&v.0[i]))
}

/// Compute the dot product `sum_j a[j] * b[j]` using FIPS 203, Algorithms 11 and 12.
///
/// Each output sums two products per pair. For canonical inputs and
/// `K <= 4`, the magnitude stays below `8 q^2 < q * 2^15`, so one final
/// Montgomery reduction suffices. Larger dimensions fail at compile time.
#[must_use]
pub(crate) fn multiply_accumulate<K: ArraySize>(
    a: &NttVector<K>,
    b: &Array<PreparedNtt, K>,
) -> NttPolynomial {
    const { assert!(K::USIZE <= 4) };
    accumulate(a.0.iter().zip(b.iter()))
}

/// Sum of products of at most four `(a, b)` pairs.
fn accumulate<'a>(
    terms: impl Iterator<Item = (&'a NttPolynomial, &'a PreparedNtt)>,
) -> NttPolynomial {
    #[cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature = "sse2"
    ))]
    #[allow(unsafe_code)]
    {
        #[target_feature(enable = "avx2")]
        unsafe fn accumulate_avx2<'a>(
            terms: impl Iterator<Item = (&'a NttPolynomial, &'a PreparedNtt)>,
        ) -> NttPolynomial {
            accumulate_inner(terms)
        }

        if avx2_cpuid::get() {
            // SAFETY: AVX2 support was detected above.
            return unsafe { accumulate_avx2(terms) };
        }
    }

    accumulate_inner(terms)
}

// Compile the same arithmetic in both the baseline and AVX2 callers.
#[inline(always)]
fn accumulate_inner<'a>(
    terms: impl Iterator<Item = (&'a NttPolynomial, &'a PreparedNtt)>,
) -> NttPolynomial {
    let mut c0 = [0i32; 128];
    let mut c1 = [0i32; 128];

    for (a, b) in terms {
        for (i, pair) in a.0.chunks_exact(2).enumerate() {
            let a0 = i32::from(pair[0].0);
            let a1 = i32::from(pair[1].0);
            c0[i] += mul(a0, i32::from(b.b0[i])) + mul(a1, i32::from(b.b1_gamma[i]));
            c1[i] += mul(a0, i32::from(b.b1[i])) + mul(a1, i32::from(b.b0[i]));
        }
    }

    let mut out = [0i16; 256];
    for (i, pair) in out.chunks_exact_mut(2).enumerate() {
        pair[0] = montgomery::montgomery_reduce::<BaseField>(c0[i]);
        pair[1] = montgomery::montgomery_reduce::<BaseField>(c1[i]);
    }
    NttPolynomial::new(canonicalize(&out))
}

/// Compute `A * v` for a matrix given by rows and a [prepared](prepare) vector.
/// The dimension bound of [`multiply_accumulate`] applies.
#[must_use]
pub(crate) fn matrix_multiply<K: ArraySize>(
    rows: &Array<NttVector<K>, K>,
    v: &Array<PreparedNtt, K>,
) -> NttVector<K> {
    NttVector::new(Array::from_fn(|i| multiply_accumulate(&rows[i], v)))
}

/// Compute `A^T * v` without materializing the transpose of the row matrix.
/// The dimension bound of [`multiply_accumulate`] applies.
#[must_use]
pub(crate) fn matrix_transpose_multiply<K: ArraySize>(
    rows: &Array<NttVector<K>, K>,
    v: &Array<PreparedNtt, K>,
) -> NttVector<K> {
    const { assert!(K::USIZE <= 4) };
    NttVector::new(Array::from_fn(|i| {
        accumulate(rows.iter().map(|row| &row.0[i]).zip(v.iter()))
    }))
}

#[cfg(test)]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "tests"
)]
#[allow(
    clippy::integer_division_remainder_used,
    reason = "test oracle on public values"
)]
mod tests {
    use super::*;

    fn modq(x: i64) -> i64 {
        x.rem_euclid(i64::from(Q))
    }

    fn pseudo_random_poly(seed: u64) -> Array<Elem, U256> {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        Array::from_fn(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            Elem::new(((x >> 16) % BaseField::QLL) as u16)
        })
    }

    #[test]
    fn constants() {
        assert_eq!(modq(i64::from(R2)), modq(1 << 32));
        for i in 0..128 {
            let g = i64::from(GAMMA[i].0);
            assert_eq!(modq(i64::from(GAMMAS_R2[i])), modq(modq(g << 16) << 16));
            assert!(GAMMAS_R2[i].abs() <= (Q - 1) / 2);
        }
    }

    #[test]
    fn centered_boundaries() {
        assert_eq!(centered(0), 0);
        assert_eq!(centered(1664), 1664);
        assert_eq!(centered(1665), -1664);
        assert_eq!(centered(3328), -1);
    }

    #[test]
    fn barrett_reduce_exhaustive() {
        for a in i16::MIN..=i16::MAX {
            let r = barrett_reduce(a);
            let t = (20159 * i32::from(a) + (1 << 25)) >> 26;
            assert_eq!(i32::from(r), i32::from(a) - t * i32::from(Q), "a = {a}");
            assert!(r.abs() <= (Q - 1) / 2, "a = {a}");
            assert_eq!(modq(i64::from(r)), modq(i64::from(a)), "a = {a}");
        }
    }

    /// Compare the dispatched transform to the portable kernel in both directions.
    #[test]
    #[allow(clippy::cast_sign_loss, reason = "q is positive")]
    fn ntt_matches_the_kernel() {
        let extremes = [
            Array::from_fn(|_| Elem::new(0)),
            Array::from_fn(|_| Elem::new(Q as u16 - 1)),
        ];
        for input in extremes.into_iter().chain((0..64).map(pseudo_random_poly)) {
            assert_eq!(
                ntt(&input),
                NttPolynomial::new(montgomery::ntt(&input, &ZETAS))
            );
            assert_eq!(ntt_inverse(&input), montgomery::ntt_inverse(&input, &ZETAS));
        }
    }

    #[test]
    fn dispatch_matches_portable() {
        use array::typenum::{U1, U2, U3, U4};

        fn check<K: ArraySize>() {
            for seed in 0..64 {
                let a: NttVector<K> = NttVector::new(Array::from_fn(|i| {
                    NttPolynomial::new(pseudo_random_poly(seed * 8 + i as u64))
                }));
                let b: NttVector<K> = NttVector::new(Array::from_fn(|i| {
                    NttPolynomial::new(pseudo_random_poly(seed * 8 + 4 + i as u64))
                }));
                let prepared = prepare(&b);
                let portable: Array<PreparedNtt, K> =
                    Array::from_fn(|i| PreparedNtt::new_inner(&b.0[i]));
                for (actual, expected) in prepared.iter().zip(portable.iter()) {
                    assert_eq!(actual.b0, expected.b0);
                    assert_eq!(actual.b1, expected.b1);
                    assert_eq!(actual.b1_gamma, expected.b1_gamma);
                }
                assert_eq!(
                    multiply_accumulate(&a, &prepared),
                    accumulate_inner(a.0.iter().zip(portable.iter()))
                );
            }
        }

        check::<U1>();
        check::<U2>();
        check::<U3>();
        check::<U4>();
    }

    /// Largest possible sums stay inside the Montgomery domain.
    #[test]
    fn multiply_accumulate_extremes() {
        use array::typenum::U4;

        let max = Elem::new(BaseField::Q - 1);
        let a: NttVector<U4> = NttVector::new(Array::from_fn(|_| {
            NttPolynomial::new(Array::from_fn(|_| max))
        }));
        for b in [max, Elem::new(1), Elem::new(0), Elem::new(1665)] {
            let v: NttVector<U4> = NttVector::new(Array::from_fn(|_| {
                NttPolynomial::new(Array::from_fn(|_| b))
            }));
            let prepared = prepare(&v);
            let fast = multiply_accumulate(&a, &prepared);
            let portable = accumulate_inner(a.0.iter().zip(prepared.iter()));

            // Each pair contributes (-1 - X) b (1 + X) modulo X^2 - gamma.
            // Sum four identical pairs directly over the field.
            let t = -Elem::new(4) * b;
            for (pair, gamma) in fast.0.chunks_exact(2).zip(GAMMA) {
                assert_eq!(pair, [t * (Elem::new(1) + gamma), t + t]);
            }
            assert_eq!(portable, fast);
        }
    }
}
