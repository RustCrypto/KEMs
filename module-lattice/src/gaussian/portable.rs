//! Scalar Gaussian proposals for `AArch64`, also tested against AVX2 on x86.
//!
//! The reference uses two different rounding rules for its polynomials.
//! Fused multiply-add rounds once per stage when proposing a sample. The
//! response coin rounds each product and sum separately. Use this backend
//! on targets with hardware fused multiply-add, since a software fallback
//! can have different timing behavior.

#![allow(
    clippy::unwrap_used,
    reason = "byte-array inputs have fixed compile-time sizes"
)]
#![allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "the shared coin interface borrows its input block"
)]

use super::{
    CDT, DRAW_MASK, Distribution, EXP_BIAS, EXP_COEFFS, LEADING_BIT, REJ_MU, rej_bernoulli_compare,
};

// Keep the same single rounding per fused stage without linking std or a
// software math library. The one-lane NEON operations map directly to the
// AArch64 hardware operations used by the original hosted implementation.
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod math {
    use core::arch::aarch64::{vdup_n_f64, vfma_f64, vget_lane_f64, vrndm_f64};

    #[inline]
    #[allow(unsafe_code)]
    pub(super) fn floor(x: f64) -> f64 {
        // SAFETY: this module is only compiled on targets with NEON enabled.
        unsafe { vget_lane_f64::<0>(vrndm_f64(vdup_n_f64(x))) }
    }

    #[inline]
    #[allow(unsafe_code)]
    pub(super) fn mul_add(x: f64, y: f64, z: f64) -> f64 {
        // SAFETY: this module is only compiled on targets with NEON enabled.
        unsafe { vget_lane_f64::<0>(vfma_f64(vdup_n_f64(z), vdup_n_f64(x), vdup_n_f64(y))) }
    }
}

// The scalar oracle is available on hosted test targets only. Production
// sampling never falls back to software fused multiply-add.
#[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
use core::primitive::f64 as math;

type U64x4 = [u64; 4];

/// All ones if `a == b`, else zero (`_mm256_cmpeq_epi64`).
#[inline(always)]
fn eq_mask(a: u64, b: u64) -> u64 {
    // If d is nonzero, either d or -d has its high bit set. Subtracting
    // one from that bit yields all ones only when the words agree.
    let d = a ^ b;
    ((d | d.wrapping_neg()) >> 63).wrapping_sub(1)
}

/// `1 << count`, or zero if `count >= 64` (`_mm256_sllv_epi64`).
#[inline(always)]
fn shl1_or_zero(count: u64) -> u64 {
    // A shift fits exactly when the bits above the low six are all zero.
    // Mask the count for Rust, then zero the result for oversized shifts.
    let in_range = (count >> 6).wrapping_sub(1) >> 63;
    (1 << (count & 63)) & in_range.wrapping_neg()
}

/// Low 32 bits of `_mm_cvtpd_epi32` for an integral `x`. Out-of-range values
/// and NaN give `0x8000_0000`, where Rust's `as` would saturate.
#[inline(always)]
#[allow(
    clippy::cast_possible_truncation,
    reason = "x is integral and out-of-range results are masked below"
)]
fn cvt_i32(x: f64) -> u32 {
    // Evaluate both bounds, including for NaN, with no short circuit.
    let lower = u32::from(x >= -2_147_483_648.0);
    let upper = u32::from(x < 2_147_483_648.0);
    let out_of_range = (lower & upper).wrapping_sub(1);
    (x as i32).cast_unsigned() & !out_of_range | 0x8000_0000 & out_of_range
}

#[inline(always)]
fn load_le(bytes: &[u8; 32]) -> U64x4 {
    core::array::from_fn(|i| u64::from_le_bytes(bytes[8 * i..8 * (i + 1)].try_into().unwrap()))
}

#[inline]
pub(super) fn cdt_sampler(draw: &[u8; 64]) -> U64x4 {
    // Each integer is formed from two 63-bit limbs. The first four
    // words hold the low limbs and the last four hold the high limbs.
    let low = load_le(draw.first_chunk().unwrap());
    let high = load_le(draw.last_chunk().unwrap());
    core::array::from_fn(|i| {
        let low = low[i] & i64::MAX as u64;
        let high = high[i] & i64::MAX as u64;

        // A difference of two limbs has its high bit set on underflow.
        // Use the low limbs only to break ties, and visit every threshold.
        let mut t = 0;
        for &[lo, hi] in CDT {
            let lt_lo = low.wrapping_sub(lo.cast_unsigned());
            let lt_hi = high.wrapping_sub(hi.cast_unsigned());
            t += (lt_hi | (lt_lo & eq_mask(high, hi.cast_unsigned()))) >> 63;
        }
        t
    })
}

/// Form z = k*t + y and its correction exponent -(z + k*t)*y/k^2.
#[inline]
pub(super) fn propose(
    d: Distribution,
    base: &[u8; 64],
    coins: &[u8; 36],
    y: U64x4,
) -> (U64x4, U64x4) {
    let x = cdt_sampler(base).map(|t| d.k * t);
    let z = core::array::from_fn(|i| x[i] + y[i]);
    let delta = core::array::from_fn(|i| (z[i] + x[i]) * y[i]);
    (z, bernoulli_sampler(delta, coins, -d.inv_square))
}

/// One 72-bit Bernoulli draw per lane. A set high bit accepts the proposal.
#[inline]
#[allow(clippy::cast_precision_loss, reason = "proposal deltas are below 2^53")]
#[allow(
    clippy::cast_possible_truncation,
    reason = "floor produces an integral exponent"
)]
fn bernoulli_sampler(delta: U64x4, coins: &[u8; 36], neg_inv_square: f64) -> U64x4 {
    let words = load_le(coins.first_chunk().unwrap());
    core::array::from_fn(|i| {
        // The integer product is exact in binary64 since delta < 19*k^2
        // and k < 2^21. Round the scaled exponent before splitting it.
        let power = delta[i] as f64 * neg_inv_square;
        let whole = math::floor(power);
        let fraction = power - whole;

        // Horner's rule approximates 2^fraction with one rounding per stage.
        // Incrementing the biased exponent by whole supplies 2^whole.
        let mut sum = EXP_COEFFS[0];
        for &coefficient in &EXP_COEFFS[1..] {
            sum = math::mul_add(sum, fraction, coefficient);
        }
        let bits = sum
            .to_bits()
            .wrapping_add((whole as i64).cast_unsigned() << 52);

        // Split the draw into 53 and 19 independent bits. For probability
        // p = m * 2^(e-52), compare against m and 2^(e+20) respectively.
        // The chance both pass is (m/2^53) * (2^(e+20)/2^19) = p.
        let m = bits & (LEADING_BIT - 1) | LEADING_BIT;
        let threshold = shl1_or_zero((bits >> 52).wrapping_sub((EXP_BIAS - 20) as u64));
        let draw_m = words[i] & DRAW_MASK;
        let draw_e = words[i] >> 53 | u64::from(coins[32 + i]) << 11;
        let both = draw_m.wrapping_sub(m) & draw_e.wrapping_sub(threshold);
        both | eq_mask(bits, 1f64.to_bits())
    })
}

/// The response coin uses a positive reciprocal and the rejection factor.
#[inline]
#[allow(
    clippy::cast_precision_loss,
    reason = "matches the reference binary64 conversion"
)]
pub(super) fn rej_bernoulli(x: i64, bytes: &[u8; 8], inv_square: f64) -> u64 {
    let power = x as f64 * inv_square - REJ_MU;
    let whole = math::floor(power);
    let fraction = power - whole;

    // Here each stage rounds twice, once after multiplication and again
    // after addition. The same exponent adjustment restores 2^whole.
    let mut sum = EXP_COEFFS[0];
    for &coefficient in &EXP_COEFFS[1..] {
        sum = sum * fraction + coefficient;
    }
    let bits = sum.to_bits().wrapping_add(u64::from(cvt_i32(whole)) << 52);
    rej_bernoulli_compare(bits, bytes)
}

#[cfg(test)]
mod reference_tests {
    use super::super::{PHIETA, S1, S2};
    use super::*;

    #[test]
    fn cdt_thresholds() {
        // The C table is in descending order with two 63-bit limbs per entry.
        for (i, &[lo, hi]) in CDT.iter().enumerate() {
            let (lo, hi) = (lo.cast_unsigned(), hi.cast_unsigned());
            let lows = [lo - 1, lo, lo + 1, u64::MAX];
            let highs = [hi, hi | (1 << 63), hi, u64::MAX];
            let mut draws = [0; 64];
            for (dst, word) in draws.chunks_exact_mut(8).zip(lows.into_iter().chain(highs)) {
                dst.copy_from_slice(&word.to_le_bytes());
            }
            let i = i as u64;
            assert_eq!(cdt_sampler(&draws), [i + 1, i, i, 0]);
        }
    }

    #[test]
    fn bernoulli_rounding() {
        // Decisions from bernoulli_sampler and rej_bernoulli_sampler in
        // https://github.com/tarcieri/lav/blob/64574f85c576679eb3216ca71079829b0ede2b11/prg/gaussian_avx.c
        // At these draws changing either kernel's rounding flips an acceptance decision.
        // For S1, t = 1 and y = 5 give delta = (2 * 7 + 5) * 5 = 95.
        // Rounding the scale and subtraction together moves this cutoff.
        let s1_cutoff = 0x0010_b190_beec_1247_u64;
        let mut draws = [0; 36];
        draws[..8].copy_from_slice(&s1_cutoff.to_le_bytes());
        let masks = bernoulli_sampler([95; 4], &draws, -S1.inv_square);
        assert_eq!(masks[0] >> 63, 0);

        let s2_cutoff = 0x001f_fff0_ad3c_1a4f_u64;
        let words = [s2_cutoff - 1, s2_cutoff, s2_cutoff + 1, u64::MAX];
        for (dst, word) in draws[..32].chunks_exact_mut(8).zip(words) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
        let masks = bernoulli_sampler([1, 1, 1, 0], &draws, -S2.inv_square);
        assert_eq!(masks.map(|m| m >> 63), [1, 0, 0, 1]);

        let rej_cutoff = 0x0017_7671_debc_7176_u64;
        for (draw, rejected) in [(rej_cutoff - 1, 0), (rej_cutoff, 1)] {
            let mask = rej_bernoulli(27, &draw.to_le_bytes(), PHIETA.inv_square);
            assert_eq!(mask >> 63, rejected);
        }
    }
}

#[cfg(all(test, any(target_arch = "x86", target_arch = "x86_64")))]
#[allow(
    clippy::cast_possible_truncation,
    reason = "test input generation and signed lane encoding"
)]
#[allow(
    clippy::cast_possible_wrap,
    reason = "test input generation and signed lane encoding"
)]
#[allow(clippy::cast_precision_loss, reason = "test input generation")]
#[allow(clippy::integer_division_remainder_used, reason = "public test inputs")]
mod tests {
    //! The portable backend must match the AVX2 backend bit for bit.

    use super::super::{PHIETA, PHIETA_M, S1, S2, avx2, reject};
    use super::*;

    fn has_avx2() -> bool {
        crate::gaussian::Sampler::new().is_some()
    }

    fn rng(seed: u64) -> impl FnMut(&mut [u8]) {
        // A deterministic, non-cryptographic test stream. Production callers
        // provide their own cryptographically secure byte source.
        let mut state = seed;
        move |out| {
            for chunk in out.chunks_mut(8) {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                chunk.copy_from_slice(&state.to_le_bytes()[..chunk.len()]);
            }
        }
    }

    fn next_u64(ctx: &mut impl FnMut(&mut [u8])) -> u64 {
        let mut bytes = [0; 8];
        ctx(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    #[test]
    #[expect(unsafe_code)]
    fn samplers_match_avx2() {
        if !has_avx2() {
            return;
        }
        for seed in 0..64 {
            for d in [S1, S2] {
                let (mut a, mut b) = ([0; 4096], [0; 4096]);
                d.sample_with(
                    &mut a,
                    &mut rng(seed),
                    |t, r, y| propose(d, t, r, y),
                    |x| x as i16,
                );
                // SAFETY: `has_avx2` checked every target feature of the AVX2 backend.
                unsafe { d.sample(&mut b, &mut rng(seed), |x| x as i16) };
                assert_eq!(a, b, "seed {seed}");
            }
            for d in [PHIETA, PHIETA_M] {
                let (mut a, mut b) = (rng(seed), rng(seed));
                for x in (-1i64 << 36..1 << 40).step_by(1 << 30) {
                    let mut block = [0; 64];
                    a(&mut block);
                    let actual = rej_bernoulli(x, block.first_chunk().unwrap(), d.inv_square);
                    // SAFETY: `has_avx2` checked every target feature of the AVX2 backend.
                    let expected = unsafe { reject(x, &mut b, d.inv_square) };
                    assert_eq!(actual, expected, "seed {seed}, x {x}");
                }
            }
            for d in [PHIETA, PHIETA_M] {
                let (mut a, mut b) = ([0; 4096], [0; 4096]);
                d.sample_with(
                    &mut a,
                    &mut rng(seed),
                    |t, r, y| propose(d, t, r, y),
                    |x| x as i64,
                );
                // SAFETY: `has_avx2` checked every target feature of the AVX2 backend.
                unsafe { d.sample(&mut b, &mut rng(seed), |x| x as i64) };
                assert_eq!(a, b, "seed {seed}");
            }
        }
    }

    #[test]
    #[expect(unsafe_code)]
    fn conversion_matches_avx2() {
        if !has_avx2() {
            return;
        }
        let edges = [
            2_147_483_647.0,
            2_147_483_648.0,
            -2_147_483_648.0,
            -2_147_483_649.0,
        ];
        let specials = [
            0.0,
            -0.0,
            1e300,
            -1e300,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
        ];
        let mut ctx = rng(7);
        let random = (0..100_000).map(|i| (next_u64(&mut ctx) as i64 >> (i % 64)) as f64);
        for x in edges.into_iter().chain(specials).chain(random) {
            // SAFETY: `has_avx2` checked every target feature of the AVX2 backend.
            let expected = unsafe { avx2::cvt_i32(x) };
            assert_eq!(cvt_i32(x), expected, "{x}");
        }
    }

    // Also drive the floating-point kernels with inputs outside the ranges the
    // samplers produce, to cover shift counts of 64 or more and out-of-range
    // integer conversions.
    #[test]
    #[expect(unsafe_code)]
    fn kernels_match_avx2() {
        if !has_avx2() {
            return;
        }
        let k_2_invs = [S1, S2, PHIETA_M, PHIETA].map(|d| -d.inv_square);
        let mut ctx = rng(u64::MAX);
        for i in 0..200_000u64 {
            let bits = (i % 53) as u32;
            let x: [u64; 4] = core::array::from_fn(|_| next_u64(&mut ctx) >> (63 - bits) >> 1);
            let mut r = [0; 36];
            ctx(&mut r);
            let k_2_inv = k_2_invs[i as usize % 4];
            // SAFETY: `has_avx2` checked every target feature of the AVX2 backend.
            let expected = unsafe { avx2::bernoulli_lanes(x, &r, k_2_inv) };
            assert_eq!(bernoulli_sampler(x, &r, k_2_inv), expected, "{x:?}");

            let r = r.first_chunk().unwrap();
            for d in [PHIETA_M, PHIETA] {
                let k = d.k;
                // The shared comparison shifts by `12 + floor(x / k^2 - REJ_MU)`,
                // which must lie in 0..64.
                let unit = (next_u64(&mut ctx) >> 11) as f64 / (1u64 << 53) as f64;
                let x = ((unit * 62.0 - 10.5) * (k * k) as f64) as i64;
                let k_2_inv = d.inv_square;
                // SAFETY: `has_avx2` checked every target feature of the AVX2 backend.
                let expected = unsafe { avx2::rej_bernoulli(x, r, k_2_inv) };
                assert_eq!(rej_bernoulli(x, r, k_2_inv), expected, "{x}");
            }
        }
    }
}
