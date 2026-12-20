//! Four Gaussian proposals in parallel, plus the scalar SSE4.1 rejection coin.
//! See the parent module for the derivation of the proposal distribution.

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
use arch::{
    __m128i, __m256i, _mm_add_epi64, _mm_add_sd, _mm_castpd_si128, _mm_cvtpd_epi32,
    _mm_extract_epi32, _mm_floor_pd, _mm_mul_sd, _mm_set_sd, _mm_slli_epi64, _mm_srli_si128,
    _mm_sub_sd, _mm256_add_epi64, _mm256_add_pd, _mm256_and_si256, _mm256_castpd_si256,
    _mm256_castsi256_pd, _mm256_cmpeq_epi64, _mm256_extracti128_si256, _mm256_floor_pd,
    _mm256_fmadd_pd, _mm256_mul_epu32, _mm256_mul_pd, _mm256_or_si256, _mm256_set1_epi64x,
    _mm256_set1_pd, _mm256_setr_epi64x, _mm256_setzero_si256, _mm256_slli_epi64, _mm256_sllv_epi64,
    _mm256_srli_epi64, _mm256_sub_epi64, _mm256_sub_pd,
};
#[cfg(target_arch = "x86")]
use core::arch::x86 as arch;
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64 as arch;

#[inline]
#[target_feature(enable = "avx2")]
fn load_le(bytes: &[u8; 32]) -> __m256i {
    let [a, b, c, d] =
        core::array::from_fn(|i| i64::from_le_bytes(bytes[8 * i..8 * (i + 1)].try_into().unwrap()));
    _mm256_setr_epi64x(a, b, c, d)
}

// `_mm_extract_epi64` is x86_64-only.
#[inline]
#[target_feature(enable = "sse4.1")]
fn low_u64(v: __m128i) -> u64 {
    let lo = _mm_extract_epi32::<0>(v).cast_unsigned();
    let hi = _mm_extract_epi32::<1>(v).cast_unsigned();
    u64::from(lo) | (u64::from(hi) << 32)
}

#[inline]
#[target_feature(enable = "avx2")]
pub(super) fn to_words(v: __m256i) -> [u64; 4] {
    let lo = _mm256_extracti128_si256::<0>(v);
    let hi = _mm256_extracti128_si256::<1>(v);
    [
        low_u64(lo),
        low_u64(_mm_srli_si128::<8>(lo)),
        low_u64(hi),
        low_u64(_mm_srli_si128::<8>(hi)),
    ]
}

#[inline]
#[target_feature(enable = "avx2,fma")]
pub(super) fn cdt_sampler(draw: &[u8; 64]) -> __m256i {
    // Four low limbs precede the four high limbs. Clearing each top bit
    // makes the sign of a difference an unsigned less-than test.
    let mask = _mm256_set1_epi64x(i64::MAX);
    let low = _mm256_and_si256(load_le(draw.first_chunk().unwrap()), mask);
    let high = _mm256_and_si256(load_le(draw.last_chunk().unwrap()), mask);

    // Compare the low limbs only on a tie in the high limbs. Summing the
    // comparison bits in each lane inverts the cumulative distribution.
    let mut t = _mm256_setzero_si256();
    for &[lo, hi] in CDT {
        let hi = _mm256_set1_epi64x(hi);
        let lt_lo = _mm256_sub_epi64(low, _mm256_set1_epi64x(lo));
        let lt_hi = _mm256_sub_epi64(high, hi);
        let eq_hi = _mm256_cmpeq_epi64(high, hi);
        let lt = _mm256_or_si256(lt_hi, _mm256_and_si256(lt_lo, eq_hi));
        t = _mm256_add_epi64(t, _mm256_srli_epi64::<63>(lt));
    }
    t
}

/// Return four magnitudes and their acceptance masks in reference order.
#[inline]
#[target_feature(enable = "avx2,fma")]
pub(super) fn propose(
    d: Distribution,
    base: &[u8; 64],
    coins: &[u8; 36],
    uniform: [u64; 4],
) -> ([u64; 4], [u64; 4]) {
    // With x = k*t and z = x + y, the coin exponent is -(z+x)*y/k^2.
    // Both factors fit the low 32 bits since t <= 9 and k < 2^21.
    let x = _mm256_mul_epu32(cdt_sampler(base), _mm256_set1_epi64x(d.k.cast_signed()));
    let [a, b, c, e] = uniform.map(u64::cast_signed);
    let y = _mm256_setr_epi64x(a, b, c, e);
    let z = _mm256_add_epi64(x, y);
    let delta = _mm256_mul_epu32(_mm256_add_epi64(z, x), y);
    let masks = bernoulli_sampler(delta, coins, -d.inv_square);
    (to_words(z), to_words(masks))
}

/// Evaluate four 72-bit Bernoulli coins with probabilities near
/// `2^(-delta/k^2)`, using the reference's fused polynomial evaluation.
#[inline]
#[target_feature(enable = "avx2,fma")]
#[allow(
    clippy::cast_precision_loss,
    reason = "both biases are exactly representable in binary64"
)]
fn bernoulli_sampler(delta: __m256i, coins: &[u8; 36], neg_inv_square: f64) -> __m256i {
    // In [2^52, 2^53) consecutive doubles are one apart. Since delta is
    // below 2^52, placing it in the fraction bits and subtracting 2^52
    // converts it exactly. AVX2 lacks a packed u64 to f64 conversion.
    let bias = _mm256_set1_pd(LEADING_BIT as f64);
    let biased = _mm256_or_si256(delta, _mm256_castpd_si256(bias));
    let delta = _mm256_sub_pd(_mm256_castsi256_pd(biased), bias);
    let power = _mm256_mul_pd(delta, _mm256_set1_pd(neg_inv_square));

    // Split power into integer and fractional parts. Horner's rule with
    // one rounding per stage approximates 2^fraction on [0, 1).
    let whole = _mm256_floor_pd(power);
    let fraction = _mm256_sub_pd(power, whole);
    let mut sum = _mm256_set1_pd(EXP_COEFFS[0]);
    for &coefficient in &EXP_COEFFS[1..] {
        sum = _mm256_fmadd_pd(sum, fraction, _mm256_set1_pd(coefficient));
    }

    // Adding 3*2^51 places even a negative whole part inside the same
    // unit-spaced interval. The difference of the bit patterns gives the
    // signed integer. Add it to the exponent to multiply by 2^whole.
    let bias = _mm256_set1_pd((3u64 << 51) as f64);
    let whole = _mm256_sub_epi64(
        _mm256_castpd_si256(_mm256_add_pd(whole, bias)),
        _mm256_castpd_si256(bias),
    );
    let bits = _mm256_add_epi64(_mm256_slli_epi64::<52>(whole), _mm256_castpd_si256(sum));

    // For p = m * 2^(e-52), split 72 random bits into independent 53-
    // and 19-bit draws. Their thresholds give joint probability
    // (m/2^53) * (2^(e+20)/2^19) = p. Handle p = 1 separately.
    let leading = _mm256_set1_epi64x(LEADING_BIT.cast_signed());
    let m = _mm256_or_si256(
        _mm256_and_si256(bits, _mm256_set1_epi64x((LEADING_BIT - 1).cast_signed())),
        leading,
    );
    let shift = _mm256_add_epi64(
        _mm256_srli_epi64::<52>(bits),
        _mm256_set1_epi64x(20 - EXP_BIAS),
    );
    let threshold = _mm256_sllv_epi64(_mm256_set1_epi64x(1), shift);

    // The first 64 bits per lane contain the low 11 bits of the second
    // draw. Its remaining eight bits follow all four words.
    let words = load_le(coins.first_chunk().unwrap());
    let [a, b, c, d] = coins.last_chunk().unwrap().map(i64::from);
    let extra = _mm256_setr_epi64x(a, b, c, d);
    let draw_m = _mm256_and_si256(words, _mm256_set1_epi64x(DRAW_MASK.cast_signed()));
    let draw_e = _mm256_or_si256(
        _mm256_srli_epi64::<53>(words),
        _mm256_slli_epi64::<11>(extra),
    );

    // Both subtractions must underflow for the acceptance bit to be set.
    let below_m = _mm256_sub_epi64(draw_m, m);
    let below_e = _mm256_sub_epi64(draw_e, threshold);
    let one = _mm256_cmpeq_epi64(bits, _mm256_castpd_si256(_mm256_set1_pd(1.0)));
    _mm256_or_si256(_mm256_and_si256(below_m, below_e), one)
}

/// Compare the response coin to 2^(x/k^2 - log2(mu)).
#[target_feature(enable = "sse4.1")]
#[allow(
    clippy::cast_precision_loss,
    reason = "matches the reference binary64 conversion"
)]
pub(super) fn rej_bernoulli(x: i64, bytes: &[u8; 8], inv_square: f64) -> u64 {
    let scaled = _mm_mul_sd(_mm_set_sd(x as f64), _mm_set_sd(inv_square));
    let power = _mm_sub_sd(scaled, _mm_set_sd(REJ_MU));
    let whole = _mm_floor_pd(power);
    let fraction = _mm_sub_sd(power, whole);

    // This polynomial rounds the multiplication before each addition.
    // A fused operation here can change a decision at a boundary.
    let mut sum = _mm_set_sd(EXP_COEFFS[0]);
    for &coefficient in &EXP_COEFFS[1..] {
        sum = _mm_add_sd(_mm_mul_sd(sum, fraction), _mm_set_sd(coefficient));
    }

    // Scale by 2^whole using the same exponent adjustment as above.
    let scale = _mm_slli_epi64::<52>(_mm_cvtpd_epi32(whole));
    let bits = _mm_add_epi64(scale, _mm_castpd_si128(sum));
    rej_bernoulli_compare(low_u64(bits), bytes)
}

/// Lane-wise view of the acceptance test for comparison with the scalar backend.
#[cfg(test)]
#[target_feature(enable = "avx2,fma")]
pub(super) fn bernoulli_lanes(x: [u64; 4], r: &[u8; 36], neg_inv_square: f64) -> [u64; 4] {
    let [a, b, c, d] = x.map(u64::cast_signed);
    to_words(bernoulli_sampler(
        _mm256_setr_epi64x(a, b, c, d),
        r,
        neg_inv_square,
    ))
}

/// Low 32 bits of `_mm_cvtpd_epi32` for comparison with the portable backend.
#[cfg(test)]
#[target_feature(enable = "sse4.1")]
#[allow(
    clippy::cast_possible_truncation,
    reason = "extracts the low 32 bits of the conversion"
)]
pub(super) fn cvt_i32(x: f64) -> u32 {
    low_u64(_mm_cvtpd_epi32(_mm_set_sd(x))) as u32
}
