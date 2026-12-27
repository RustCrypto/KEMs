//! Arithmetic checks use ordinary integer remainders, independently of the SIMD reductions.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::integer_division_remainder_used,
    reason = "public arithmetic test inputs and reference calculations"
)]
#![allow(unsafe_code, reason = "tests call SIMD after checking target support")]

use super::*;

fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

macro_rules! check_factors {
    ($name:ident, $montgomery:ident, $rounded:ident, $lane:ty, $unsigned:ty) => {
        fn $name<const Q: $unsigned>() {
            let q = i128::from(Q);
            let r = 1i128 << <$lane>::BITS;
            let factors = [0, 1, 2, Q / 2, Q / 2 + 1, Q - 2, Q - 1];
            let edges = [
                <$lane>::MIN,
                <$lane>::MIN + 1,
                -1,
                0,
                1,
                <$lane>::MAX - 1,
                <$lane>::MAX,
            ];
            let mut state = 0x9e37_79b9_7f4a_7c15;
            for c in factors {
                let montgomery = $montgomery::<Q>::from_residue(c);
                let rounded = $rounded::<Q>::from_residue(c);
                let b = i128::from(montgomery.value());
                assert_eq!((b - i128::from(c) * r).rem_euclid(q), 0);
                assert_eq!(
                    (i128::from(montgomery.qinv_multiple()) * q - b).rem_euclid(r),
                    0
                );

                let b = i128::from(rounded.value());
                let h = i128::from(rounded.reciprocal());
                assert_eq!((b - i128::from(c)).rem_euclid(q), 0);
                assert!((2 * q * h - b * r).abs() < q);
                assert_eq!(rounded.negated().value(), -rounded.value());
                assert_eq!(rounded.negated().reciprocal(), -rounded.reciprocal());

                // Model the rounded doubling-high instruction in wider integers.
                // This tests the all-signed-input bound on every host, including
                // the minimum lane, where its magnitude is one larger than MAX.
                for a in edges
                    .into_iter()
                    .chain((0..256).map(|_| next(&mut state) as $lane))
                {
                    let a = i128::from(a);
                    let quotient = (2 * a * h + r / 2).div_euclid(r);
                    let reduced = a * b - quotient * q;
                    assert!(reduced.abs() < q, "a={a}, b={b}, q={q}");
                    assert_eq!(reduced.rem_euclid(q), (a * i128::from(c)).rem_euclid(q));
                }
            }
        }
    };
}

check_factors!(
    check_factors16,
    MontgomeryFactor16,
    RoundedFactor16,
    i16,
    u16
);
check_factors!(
    check_factors32,
    MontgomeryFactor32,
    RoundedFactor32,
    i32,
    u32
);

#[test]
fn precomputation_matches_integer_arithmetic() {
    check_factors16::<61>();
    check_factors16::<3329>();
    check_factors32::<8_380_417>();
    check_factors32::<67_112_897>();
    // The largest accepted odd modulus exercises the width bound independently
    // of a transform. These primitives require oddness, not primality.
    check_factors16::<16_383>();
    check_factors32::<1_073_741_823>();
}

#[test]
#[should_panic(expected = "multiplier must be canonical")]
fn noncanonical_factor_is_rejected() {
    let _ = RoundedFactor32::<8_380_417>::from_residue(8_380_417);
}

#[test]
#[should_panic(expected = "multiplier must be centered")]
fn uncentered_montgomery_factor_is_rejected() {
    let _ = MontgomeryFactor16::<3329>::from_montgomery(1665);
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_feature = "sse2"
))]
mod x86 {
    use super::*;
    use crate::simd::avx2::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;

    #[target_feature(enable = "avx2")]
    fn check16<const Q: u16>() {
        let mut state = 0x243f_6a88_85a3_08d3;
        for iteration in 0..256 {
            let inputs: [i16; 16] = core::array::from_fn(|i| match (iteration, i) {
                (0, 0) => i16::MIN,
                (0, 1) => i16::MAX,
                (0, 2) => 0,
                (0, 3) => -1,
                _ => next(&mut state) as i16,
            });
            let values: [u16; 16] = core::array::from_fn(|i| match i {
                0 => Q - 1,
                1 => Q / 2,
                2 => 0,
                3 => 1,
                _ => (next(&mut state) % u64::from(Q)) as u16,
            });
            let factors = Factors16::new(values.map(MontgomeryFactor16::<Q>::from_residue));
            // SAFETY: both representations contain exactly 32 bytes with every bit pattern valid.
            let vector = unsafe { core::mem::transmute::<[i16; 16], __m256i>(inputs) };
            let product = multiply16(vector, factors.load());
            // SAFETY: the output has sixteen initialized signed lanes.
            let output: [i16; 16] = unsafe { core::mem::transmute(product) };
            for i in 0..16 {
                let actual = i64::from(output[i]);
                let expected = i64::from(inputs[i]) * i64::from(values[i]);
                assert!(actual.abs() < i64::from(Q));
                assert_eq!(
                    actual.rem_euclid(i64::from(Q)),
                    expected.rem_euclid(i64::from(Q))
                );
            }
        }
    }

    #[target_feature(enable = "avx2")]
    fn check32<const Q: u32>() {
        let mut state = 0x1319_8a2e_0370_7344;
        let q = i64::from(Q);
        let limit = (1i64 << 31) * q;
        let edges = [-q, -q + 1, -1, 0, 1, q - 1, -q, q - 1].map(|x| x as i32);
        // SAFETY: the input and output each have exactly eight initialized 32-bit lanes.
        let canonical: [i32; 8] = unsafe {
            core::mem::transmute(canonical32::<Q>(core::mem::transmute::<[i32; 8], __m256i>(
                edges,
            )))
        };
        for (input, output) in edges.into_iter().zip(canonical) {
            assert_eq!(i64::from(output), i64::from(input).rem_euclid(q));
        }
        for iteration in 0..256 {
            let inputs: [i32; 8] = core::array::from_fn(|i| match (iteration, i) {
                (0, 0) => i32::MIN,
                (0, 1) => i32::MAX,
                (0, 2) => 0,
                (0, 3) => -1,
                _ => next(&mut state) as i32,
            });
            let values: [u32; 4] = core::array::from_fn(|i| match (iteration, i) {
                (0, 0) => Q - 1,
                (0, 1) => 0,
                (0, 2) => Q / 2,
                (0, 3) => 1,
                _ => (next(&mut state) % u64::from(Q)) as u32,
            });
            let factors = PairedFactors32::new(values.map(MontgomeryFactor32::<Q>::from_residue));
            for pair in 0..4 {
                assert_eq!(factors.values()[2 * pair], factors.values()[2 * pair + 1]);
                assert_eq!(
                    factors.qinv_multiples()[2 * pair],
                    factors.qinv_multiples()[2 * pair + 1]
                );
            }
            // SAFETY: both representations contain exactly 32 bytes with every bit pattern valid.
            let vector = unsafe { core::mem::transmute::<[i32; 8], __m256i>(inputs) };
            // SAFETY: the result has eight initialized signed lanes.
            let output: [i32; 8] =
                unsafe { core::mem::transmute(multiply32(vector, factors.load())) };
            for i in 0..8 {
                let actual = i64::from(output[i]);
                let expected = i64::from(inputs[i]) * i64::from(values[i / 2]);
                assert!(actual.abs() < q);
                assert_eq!(actual.rem_euclid(q), expected.rem_euclid(q));
            }

            let sums: [i64; 8] = core::array::from_fn(|i| match (iteration, i) {
                (0, 0) => -limit + 1,
                (0, 1) => limit - 1,
                (0, 2) => -1,
                (0, 3) => 0,
                _ => (next(&mut state) % (2 * limit - 1) as u64) as i64 - limit + 1,
            });
            let even = [sums[0], sums[2], sums[4], sums[6]];
            let odd = [sums[1], sums[3], sums[5], sums[7]];
            // SAFETY: both inputs and the output have exactly 32 initialized bytes.
            let reduced: [i32; 8] = unsafe {
                core::mem::transmute(montgomery_reduce32::<Q>(
                    core::mem::transmute::<[i64; 4], __m256i>(even),
                    core::mem::transmute::<[i64; 4], __m256i>(odd),
                ))
            };
            for (input, output) in sums.into_iter().zip(reduced) {
                assert!(i64::from(output).abs() < q);
                assert_eq!(
                    ((i128::from(output) << 32) - i128::from(input)).rem_euclid(i128::from(q)),
                    0
                );
            }
        }
    }

    #[test]
    fn arithmetic_matches_multiple_moduli() {
        if !std::is_x86_feature_detected!("avx2") {
            return;
        }
        // SAFETY: AVX2 support was checked above.
        unsafe {
            check16::<61>();
            check16::<3329>();
            check16::<16_383>();
            check32::<8_380_417>();
            check32::<67_112_897>();
            check32::<1_073_741_823>();
        }
    }
}

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod arm {
    use super::*;
    use crate::simd::neon::*;
    use core::arch::aarch64::*;

    #[target_feature(enable = "neon")]
    fn check16<const Q: u16>() {
        let mut state = 0x243f_6a88_85a3_08d3;
        for iteration in 0..256 {
            let inputs: [i16; 8] = core::array::from_fn(|i| match (iteration, i) {
                (0, 0) => i16::MIN,
                (0, 1) => i16::MAX,
                _ => next(&mut state) as i16,
            });
            let values: [u16; 8] = core::array::from_fn(|i| match i {
                0 => Q - 1,
                1 => Q / 2,
                2 => 0,
                3 => 1,
                _ => (next(&mut state) % u64::from(Q)) as u16,
            });
            let factors = Factors16::new(values.map(RoundedFactor16::<Q>::from_residue));
            // SAFETY: the reference contains eight initialized lanes.
            let product = multiply16(unsafe { vld1q_s16(inputs.as_ptr()) }, factors.load());
            // SAFETY: both representations have sixteen initialized bytes.
            let output: [i16; 8] = unsafe { core::mem::transmute(product) };
            for i in 0..8 {
                assert!(i64::from(output[i]).abs() < i64::from(Q));
                assert_eq!(
                    i64::from(output[i]).rem_euclid(i64::from(Q)),
                    (i64::from(inputs[i]) * i64::from(values[i])).rem_euclid(i64::from(Q))
                );
            }
        }
    }

    #[target_feature(enable = "neon")]
    fn check32<const Q: u32>() {
        let mut state = 0x1319_8a2e_0370_7344;
        let q = i64::from(Q);
        let limit = (1i64 << 31) * q;
        let edges = [-q, -1, 0, q - 1].map(|x| x as i32);
        // SAFETY: the input and output each have exactly four initialized 32-bit lanes.
        let canonical: [u32; 4] =
            unsafe { core::mem::transmute(canonical32::<Q>(vld1q_s32(edges.as_ptr()))) };
        for (input, output) in edges.into_iter().zip(canonical) {
            assert_eq!(i64::from(output), i64::from(input).rem_euclid(q));
        }
        for iteration in 0..256 {
            let inputs: [i32; 4] = core::array::from_fn(|i| match (iteration, i) {
                (0, 0) => i32::MIN,
                (0, 1) => i32::MAX,
                _ => next(&mut state) as i32,
            });
            let values: [u32; 4] = core::array::from_fn(|i| match (iteration, i) {
                (0, 0) => Q - 1,
                (0, 1) => Q / 2,
                (0, 2) => 0,
                (0, 3) => 1,
                _ => (next(&mut state) % u64::from(Q)) as u32,
            });
            let factors = Factors32::new(values.map(RoundedFactor32::<Q>::from_residue));
            // SAFETY: the reference contains four initialized lanes.
            let vector = unsafe { vld1q_s32(inputs.as_ptr()) };
            let products = [
                multiply32(vector, factors.load()),
                multiply_lane32::<Q, 0>(vector, factors.load()),
                multiply_lane32::<Q, 1>(vector, factors.load()),
                multiply_lane32::<Q, 2>(vector, factors.load()),
                multiply_lane32::<Q, 3>(vector, factors.load()),
            ];
            for (mode, product) in products.into_iter().enumerate() {
                // SAFETY: both representations have sixteen initialized bytes.
                let output: [i32; 4] = unsafe { core::mem::transmute(product) };
                for i in 0..4 {
                    let factor = values[if mode == 0 { i } else { mode - 1 }];
                    assert!(i64::from(output[i]).abs() < q);
                    assert_eq!(
                        i64::from(output[i]).rem_euclid(q),
                        (i64::from(inputs[i]) * i64::from(factor)).rem_euclid(q)
                    );
                }
            }

            let sums: [i64; 4] = core::array::from_fn(|i| match (iteration, i) {
                (0, 0) => -limit + 1,
                (0, 1) => limit - 1,
                (0, 2) => -1,
                (0, 3) => 0,
                _ => (next(&mut state) % (2 * limit - 1) as u64) as i64 - limit + 1,
            });
            // SAFETY: both loads read two initialized values and the result has sixteen bytes.
            let reduced: [i32; 4] = unsafe {
                core::mem::transmute(montgomery_reduce32::<Q>(
                    vld1q_s64(sums.as_ptr()),
                    vld1q_s64(sums[2..].as_ptr()),
                ))
            };
            for (input, output) in sums.into_iter().zip(reduced) {
                assert!(i64::from(output).abs() < q);
                assert_eq!(
                    ((i128::from(output) << 32) - i128::from(input)).rem_euclid(i128::from(q)),
                    0
                );
            }
        }
    }

    #[test]
    fn arithmetic_matches_multiple_moduli() {
        // SAFETY: this module is available only when NEON is part of the target.
        unsafe {
            check16::<61>();
            check16::<3329>();
            check16::<16_383>();
            check32::<8_380_417>();
            check32::<67_112_897>();
            check32::<1_073_741_823>();
        }
    }
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_feature = "sse2"
))]
#[test]
fn avx512_shoup_and_montgomery_match_reference() {
    use super::avx512::{
        PairedShoupFactors32, ShoupFactor32x16, ShoupFactors32, butterfly32_shoup_paired,
        canonical32, inverse_butterfly32_shoup_paired, montgomery_reduce32, multiply32_shoup,
        multiply32_shoup_paired, widening_multiply32,
    };
    use ShoupFactor32;
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::{_mm512_loadu_si512, _mm512_storeu_si512};
    if !std::arch::is_x86_feature_detected!("avx512f") {
        return;
    }
    const Q: u32 = 8_380_417;
    const QI: i64 = Q as i64;
    let mod_q = |x: i64| x.rem_euclid(QI);
    let a_vals: [i32; 16] = core::array::from_fn(|i| ((i as i32 - 8) * 999_983) % (4 * Q as i32));
    let b_vals: [i32; 16] =
        core::array::from_fn(|i| ((i as i32 * 3 - 21) * 777_773) % (4 * Q as i32));
    let factors8: [ShoupFactor32<Q>; 8] = core::array::from_fn(|i| {
        ShoupFactor32::<Q>::from_residue((1753 * (i as u32 + 1) * 31337) % Q)
    });
    let factors16: [ShoupFactor32<Q>; 16] = core::array::from_fn(|i| {
        ShoupFactor32::<Q>::from_residue((1753 * (i as u32 + 1) * 99991) % Q)
    });
    let paired = PairedShoupFactors32::new(factors8);
    let indep = ShoupFactors32::new(factors16);
    let single = ShoupFactor32::<Q>::from_residue(4_808_194);
    // SAFETY: AVX-512F detected above.
    unsafe {
        let va = _mm512_loadu_si512(a_vals.as_ptr().cast());
        let vb = _mm512_loadu_si512(b_vals.as_ptr().cast());
        let mut out = [0i32; 16];
        _mm512_storeu_si512(
            out.as_mut_ptr().cast(),
            multiply32_shoup_paired::<Q>(va, ShoupFactor32x16::splat(single)),
        );
        for i in 0..16 {
            assert!(out[i].abs() < Q as i32);
            assert_eq!(
                mod_q(out[i] as i64),
                mod_q(a_vals[i] as i64 * single.value() as i64)
            );
        }
        _mm512_storeu_si512(
            out.as_mut_ptr().cast(),
            multiply32_shoup_paired::<Q>(va, paired.load()),
        );
        for i in 0..16 {
            assert!(out[i].abs() < Q as i32);
            assert_eq!(
                mod_q(out[i] as i64),
                mod_q(a_vals[i] as i64 * factors8[i / 2].value() as i64)
            );
        }
        _mm512_storeu_si512(
            out.as_mut_ptr().cast(),
            multiply32_shoup::<Q>(va, indep.load()),
        );
        for i in 0..16 {
            assert!(out[i].abs() < Q as i32);
            assert_eq!(
                mod_q(out[i] as i64),
                mod_q(a_vals[i] as i64 * factors16[i].value() as i64)
            );
        }
        let (sum, diff) = butterfly32_shoup_paired::<Q>(va, vb, paired.load());
        let (mut s_out, mut d_out) = ([0i32; 16], [0i32; 16]);
        _mm512_storeu_si512(s_out.as_mut_ptr().cast(), sum);
        _mm512_storeu_si512(d_out.as_mut_ptr().cast(), diff);
        for i in 0..16 {
            let prod = mod_q(b_vals[i] as i64 * factors8[i / 2].value() as i64);
            assert_eq!(mod_q(s_out[i] as i64), mod_q(a_vals[i] as i64 + prod));
            assert_eq!(mod_q(d_out[i] as i64), mod_q(a_vals[i] as i64 - prod));
        }
        let (isum, idiff) = inverse_butterfly32_shoup_paired::<Q, false>(va, vb, paired.load());
        _mm512_storeu_si512(s_out.as_mut_ptr().cast(), isum);
        _mm512_storeu_si512(d_out.as_mut_ptr().cast(), canonical32::<Q>(idiff));
        for i in 0..16 {
            assert!(d_out[i] >= 0 && d_out[i] < Q as i32);
            assert_eq!(
                mod_q(s_out[i] as i64),
                mod_q(a_vals[i] as i64 + b_vals[i] as i64)
            );
            assert_eq!(
                d_out[i] as i64,
                mod_q((a_vals[i] as i64 - b_vals[i] as i64) * factors8[i / 2].value() as i64)
            );
        }
        let (even, odd) = widening_multiply32(va, vb);
        _mm512_storeu_si512(out.as_mut_ptr().cast(), montgomery_reduce32::<Q>(even, odd));
        let r_mod_q = (1i64 << 32) % QI;
        for i in 0..16 {
            assert!(out[i].abs() < Q as i32);
            assert_eq!(
                mod_q(out[i] as i64 * r_mod_q),
                mod_q(a_vals[i] as i64 * b_vals[i] as i64)
            );
        }
    }
}

#[test]
fn shoup_factor32_precomputation_and_negation() {
    use ShoupFactor32;

    fn check_mod<const Q: u32>() {
        let q = i64::from(Q);
        for &r in &[0u32, 1, 2, Q / 2, Q / 2 + 1, Q - 2, Q - 1] {
            let f = ShoupFactor32::<Q>::from_residue(r);
            let v = i64::from(f.value());
            assert!(v >= -(q - 1) / 2 && v <= (q - 1) / 2);
            assert_eq!(v.rem_euclid(q), i64::from(r));
            let expected_bar = ((v << 32) + if v >= 0 { q / 2 } else { -(q / 2) }) / q;
            assert_eq!(i64::from(f.bar()), expected_bar);
            let neg = f.negated();
            assert_eq!(neg.value(), -f.value());
            assert_eq!(neg.bar(), -f.bar());
        }
    }

    check_mod::<3329>();
    check_mod::<12289>();
    check_mod::<8_380_417>();
}

#[test]
#[should_panic(expected = "multiplier must be canonical")]
fn shoup_factor32_rejects_noncanonical() {
    let _ = ShoupFactor32::<8_380_417>::from_residue(8_380_417);
}

#[test]
#[should_panic(expected = "multiplier must be centered")]
fn shoup_factor32_rejects_uncentered() {
    let _ = ShoupFactor32::<3329>::from_centered(1665);
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_feature = "sse2"
))]
#[test]
fn avx512_shoup_matches_multiple_moduli() {
    use super::avx512::{
        PairedShoupFactors32, ShoupFactor32x16, butterfly32_shoup_paired, canonical32,
        inverse_butterfly32_shoup_paired, montgomery_reduce32, multiply32_shoup_paired,
        widening_multiply32,
    };
    use ShoupFactor32;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::{_mm512_loadu_si512, _mm512_storeu_si512};
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::{_mm512_loadu_si512, _mm512_storeu_si512};

    if !std::arch::is_x86_feature_detected!("avx512f") {
        return;
    }

    fn check_mod<const Q: u32>() {
        let qi = i64::from(Q);
        let mod_q = |x: i64| x.rem_euclid(qi);
        let a_vals: [i32; 16] = core::array::from_fn(|i| ((i as i32 - 8) * 1997) % (4 * Q as i32));
        let b_vals: [i32; 16] =
            core::array::from_fn(|i| ((i as i32 * 5 - 31) * 1499) % (4 * Q as i32));
        let f8: [ShoupFactor32<Q>; 8] =
            core::array::from_fn(|i| ShoupFactor32::<Q>::from_residue(((i as u32 + 1) * 1753) % Q));
        let paired = PairedShoupFactors32::new(f8);
        let single = ShoupFactor32::<Q>::from_residue(Q - 1);

        // SAFETY: AVX-512F detected above.
        unsafe {
            let va = _mm512_loadu_si512(a_vals.as_ptr().cast());
            let vb = _mm512_loadu_si512(b_vals.as_ptr().cast());
            let mut out = [0i32; 16];
            _mm512_storeu_si512(
                out.as_mut_ptr().cast(),
                multiply32_shoup_paired::<Q>(va, ShoupFactor32x16::splat(single)),
            );
            for i in 0..16 {
                assert!(out[i].abs() < Q as i32);
                assert_eq!(
                    mod_q(i64::from(out[i])),
                    mod_q(i64::from(a_vals[i]) * i64::from(single.value()))
                );
            }
            let (s, d) = butterfly32_shoup_paired::<Q>(va, vb, paired.load());
            let (mut so, mut do_) = ([0i32; 16], [0i32; 16]);
            _mm512_storeu_si512(so.as_mut_ptr().cast(), s);
            _mm512_storeu_si512(do_.as_mut_ptr().cast(), d);
            for i in 0..16 {
                let p = mod_q(i64::from(b_vals[i]) * i64::from(f8[i / 2].value()));
                assert_eq!(mod_q(i64::from(so[i])), mod_q(i64::from(a_vals[i]) + p));
                assert_eq!(mod_q(i64::from(do_[i])), mod_q(i64::from(a_vals[i]) - p));
            }
            let (_, idiff) = inverse_butterfly32_shoup_paired::<Q, true>(va, vb, paired.load());
            _mm512_storeu_si512(do_.as_mut_ptr().cast(), canonical32::<Q>(idiff));
            for i in 0..16 {
                assert!(do_[i] >= 0 && do_[i] < Q as i32);
                assert_eq!(
                    i64::from(do_[i]),
                    mod_q(
                        (i64::from(b_vals[i]) - i64::from(a_vals[i]))
                            * i64::from(f8[i / 2].value())
                    )
                );
            }
            let (even, odd) = widening_multiply32(va, vb);
            _mm512_storeu_si512(out.as_mut_ptr().cast(), montgomery_reduce32::<Q>(even, odd));
            let r_mod_q = (1i64 << 32) % qi;
            for i in 0..16 {
                assert!(out[i].abs() < Q as i32);
                assert_eq!(
                    mod_q(i64::from(out[i]) * r_mod_q),
                    mod_q(i64::from(a_vals[i]) * i64::from(b_vals[i]))
                );
            }
        }
    }

    check_mod::<3329>();
    check_mod::<12289>();
    check_mod::<8_380_417>();
}
