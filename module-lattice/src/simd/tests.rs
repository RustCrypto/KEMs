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
