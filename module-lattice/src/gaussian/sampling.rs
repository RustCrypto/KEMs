//! `LaV`'s four discrete Gaussians and the response rejection coin.
//!
//! Start with a nonnegative integer `t` of weight `2^(-t^2)`. To sample at
//! scale `k`, propose `z = k*t + y` with `y` uniform in `0..k`. The desired
//! weight is `2^(-(z/k)^2)`, so keep the proposal with probability
//! `2^(-((z + k*t)*y)/k^2)`. This follows from
//! `z^2 - (k*t)^2 = (z + k*t)*(z - k*t)`. An independent sign gives the
//! symmetric distribution once we discard one of the two encodings of zero.
//!
//! This describes the ideal distribution. The [reference sampler] truncates
//! the base distribution at nine, uses finite precision for its Bernoulli
//! tests, and fixes both the byte order and the floating-point rounding.
//! A single changed decision can shift the rest of the proof stream.
//!
//! [reference sampler]: https://gitlab.com/raykzhao/lav/-/blob/6d8a10c51cbedddbc315409a2308d48d874519cd/prg/gaussian_avx.c

#![allow(
    clippy::unwrap_used,
    reason = "slices split fixed-size batches at fixed boundaries"
)]
#![allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "the shared coin interface borrows its input block"
)]

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[path = "avx2.rs"]
mod avx2;
#[cfg(any(target_arch = "aarch64", test))]
#[path = "portable.rs"]
mod portable;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use avx2 as backend;
#[cfg(target_arch = "aarch64")]
use portable as backend;

// Cumulative distribution table (CDT) entry i approximates 2^126 * Pr[t > i],
// stored as low and high 63-bit limbs. Count how many thresholds exceed a
// uniform 126-bit draw to get t.
const CDT: &[[i64; 2]; 9] = &[
    [2200310400551559144, 3327841033070651387],
    [7912151619254726620, 380075531178589176],
    [5167367257772081627, 11604843442081400],
    [5081592746475748971, 90134450315532],
    [6522074513864805092, 175786317361],
    [2579734681240182346, 85801740],
    [8175784047440310133, 10472],
    [2947787991558061753, 0],
    [22489665999543, 0],
];

// Reference coefficients for 2^x on [0, 1], in descending degree order.
const EXP_COEFFS: &[f64; 10] = &[
    f64::from_bits(0x3e83_3b70_ffa2_c5d4),
    f64::from_bits(0x3eb4_a480_fda7_e6e1),
    f64::from_bits(0x3ef0_1b25_4493_363f),
    f64::from_bits(0x3f24_2e0e_0aa2_73cc),
    f64::from_bits(0x3f55_d8a2_334e_d31b),
    f64::from_bits(0x3f83_b2aa_56db_0f1a),
    f64::from_bits(0x3fac_6b08_e11f_c57e),
    f64::from_bits(0x3fce_bfbd_ff55_6072),
    f64::from_bits(0x3fe6_2e42_fefa_7fe6),
    1.0,
];

// For a normal binary64 number p = (m / 2^52) * 2^e, the leading bit of
// the 53-bit significand m is implicit, and the stored exponent is e + 1023.
const LEADING_BIT: u64 = 1 << 52;
const DRAW_MASK: u64 = (1 << 53) - 1;
const EXP_BIAS: i64 = 1023;

/// For target standard deviation `sigma`, equating `2^(-(z/k)^2)` and
/// `exp(-z^2/(2 sigma^2))` gives `k = sigma * sqrt(2 ln 2)`. The reference
/// rounds k to an integer and reserves `words` attempts of `width` bytes
/// each to obtain eight uniform offsets.
#[derive(Clone, Copy)]
struct Distribution {
    k: u64,
    width: usize,
    words: usize,
    reciprocal: u64,
    inv_square: f64,
}

const S1: Distribution = Distribution::new(7, 1, 34);
const S2: Distribution = Distribution::new(308, 3, 17);
const PHIETA: Distribution = Distribution::new(258_812, 5, 15);
const PHIETA_M: Distribution = Distribution::new(1_227_652, 5, 15);

impl Distribution {
    #[allow(
        clippy::integer_division_remainder_used,
        reason = "evaluated for four fixed parameter sets"
    )]
    #[allow(
        clippy::cast_precision_loss,
        reason = "the fixed squares are below 2^53"
    )]
    const fn new(k: u64, width: usize, words: usize) -> Self {
        let reciprocal = (1 << (8 * width)) / k;
        Self {
            k,
            width,
            words,
            reciprocal,
            inv_square: 1.0 / (k * k) as f64,
        }
    }

    /// Barrett reduction of one word `x < R = 2^(8*width)` modulo k.
    #[inline]
    fn reduce(self, x: u64) -> u64 {
        // R/k - floor(R/k) < 1. Multiplying by x/R < 1 shows that
        // the estimated quotient is at most one too small. The largest
        // product here uses a 40-bit word and a 23-bit reciprocal.
        let quotient = (x * self.reciprocal) >> (8 * self.width);
        let remainder = x - quotient * self.k;

        // The remainder is in [0, 2k). Subtract k once, adding it back
        // exactly when the subtraction wrapped.
        let diff = remainder.wrapping_sub(self.k);
        diff.wrapping_add((diff >> 63).wrapping_neg() & self.k)
    }

    /// Each value in `0..k` occurs `floor(2^(8*width)/k)` times below the
    /// limit. Stop before the sign byte, even when repeated rejections
    /// exhaust the reserved words.
    #[inline]
    fn uniform(self, tail: &[u8]) -> Option<([u64; 8], u8)> {
        let (draws, rest) = tail.split_at(self.words * self.width);
        let limit = self.reciprocal * self.k;
        let mut words = draws.chunks_exact(self.width);
        let mut samples = [0; 8];
        for sample in &mut samples {
            loop {
                let mut word = [0; 8];
                word[..self.width].copy_from_slice(words.next()?);
                let x = u64::from_le_bytes(word);
                if x < limit {
                    *sample = self.reduce(x);
                    break;
                }
            }
        }
        Some((samples, rest[0]))
    }

    /// Use the architecture's four-lane proposal with the common batch layout.
    #[cfg_attr(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature(enable = "avx2,fma")
    )]
    fn sample<T>(self, out: &mut [T], fill: &mut impl FnMut(&mut [u8]), cast: impl Fn(u64) -> T) {
        self.sample_with(out, fill, |t, r, y| backend::propose(self, t, r, y), cast);
    }

    /// Each backend consumes identical bytes, including on a retry.
    #[inline(always)]
    fn sample_with<T>(
        self,
        out: &mut [T],
        fill: &mut impl FnMut(&mut [u8]),
        propose: impl Fn(&[u8; 64], &[u8; 36], [u64; 4]) -> ([u64; 4], [u64; 4]),
        cast: impl Fn(u64) -> T,
    ) {
        // Each half contains four 16-byte base draws and four 9-byte coins.
        // Add the uniform words and one sign byte, then round up to a whole
        // number of 64-byte squeeze blocks (256 or 320 bytes).
        let len = (200 + self.words * self.width + 1).next_multiple_of(64);
        let mut random = [0; 320];
        let mut written = 0;
        while written < out.len() {
            fill(&mut random[..len]);
            let (halves, tail) = random[..len].split_at(200);
            let Some((uniform, mut signs)) = self.uniform(tail) else {
                continue;
            };

            // Each proposal consumes one sign, including rejected proposals.
            // Discard the rest of the batch when the output is full.
            for (half, offsets) in halves.chunks_exact(100).zip(uniform.chunks_exact(4)) {
                let (base, coins) = half.split_first_chunk::<64>().unwrap();
                let (magnitudes, masks) =
                    propose(base, coins.try_into().unwrap(), offsets.try_into().unwrap());

                for (z, mask) in magnitudes.into_iter().zip(masks) {
                    let sign = u64::from(signs & 1);
                    signs >>= 1;

                    // Keep just the sign-one encoding of zero. A sign of one
                    // negates z by complementing all its bits and adding one.
                    if (mask >> 63 != 0) & ((z | sign) != 0) {
                        out[written] = cast((z ^ sign.wrapping_neg()).wrapping_add(sign));
                        written += 1;
                        if written == out.len() {
                            return;
                        }
                    }
                }
            }
        }
    }
}

/// Sample the LANES commitment randomness.
#[cfg_attr(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_feature(enable = "avx2,fma")
)]
pub(super) fn sample_s1(out: &mut [i16], fill: &mut impl FnMut(&mut [u8])) {
    // Magnitudes are below 10*k = 70; narrowing retains the sign encoding.
    #[allow(clippy::cast_possible_truncation)]
    S1.sample(out, fill, |x| x as i16);
}

/// Sample the LANES opening mask.
#[cfg_attr(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_feature(enable = "avx2,fma")
)]
pub(super) fn sample_s2(out: &mut [i16], fill: &mut impl FnMut(&mut [u8])) {
    // Magnitudes are below 10*k = 3080; narrowing retains the sign encoding.
    #[allow(clippy::cast_possible_truncation)]
    S2.sample(out, fill, |x| x as i16);
}

/// Sample the mask for the LANES+ secret vector.
#[cfg_attr(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_feature(enable = "avx2,fma")
)]
pub(super) fn sample_phieta(out: &mut [i64], fill: &mut impl FnMut(&mut [u8])) {
    PHIETA.sample(out, fill, u64::cast_signed);
}

/// Sample the mask for the centered rounding error.
#[cfg_attr(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_feature(enable = "avx2,fma")
)]
pub(super) fn sample_phieta_m(out: &mut [i64], fill: &mut impl FnMut(&mut [u8])) {
    PHIETA_M.sample(out, fill, u64::cast_signed);
}

// Esgin et al., ePrint 2022/141, Appendix A.3, Algorithm 5. For phi = 12,
// log2(mu) = (12/phi + 1/(2 phi^2)) / ln(2). Subtract this from x/k^2,
// where x = ||c||^2 - 2<z,c> and c is the shift of the response z.
const REJ_MU: f64 = (1.0 + 1.0 / (2.0 * 12.0 * 12.0)) / core::f64::consts::LN_2;

/// Return a mask whose high bit signals rejection. A 64-bit coin uses
/// 53 bits for the significand and the remaining 11 bits for the exponent.
#[inline]
fn rej_bernoulli_compare(bits: u64, bytes: &[u8; 8]) -> u64 {
    // For a normal probability p = m * 2^(e-52), the two independent
    // comparisons have joint probability (m/2^53) * (2^(e+12)/2^11) = p
    // when -12 <= e <= -1. A probability of one always passes.
    let m = bits & (LEADING_BIT - 1) | LEADING_BIT;
    let shift = (bits >> 52).wrapping_sub((EXP_BIAS - 12) as u64);
    let draw = u64::from_le_bytes(*bytes);
    let below_m = (draw & DRAW_MASK).wrapping_sub(m);
    let below_e = (draw >> 53).wrapping_sub(1u64 << shift);

    // Each difference has its high bit set on underflow. Flip the bit of
    // their conjunction for rejection, retaining the reference's low bits.
    let one = 1f64.to_bits();
    let not_one = bits.wrapping_sub(one) | one.wrapping_sub(bits);
    not_one & ((1 << 63) ^ (below_m & below_e))
}

/// The reference dedicates a full squeeze block to each response coin.
#[cfg_attr(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_feature(enable = "sse4.1")
)]
fn reject(x: i64, fill: &mut impl FnMut(&mut [u8]), inv_square: f64) -> u64 {
    let mut block = [0; 64];
    fill(&mut block);
    backend::rej_bernoulli(x, block.first_chunk().unwrap(), inv_square)
}

#[cfg_attr(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_feature(enable = "sse4.1")
)]
pub(super) fn rej_phieta(x: i64, fill: &mut impl FnMut(&mut [u8])) -> u64 {
    reject(x, fill, PHIETA.inv_square)
}

#[cfg_attr(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_feature(enable = "sse4.1")
)]
pub(super) fn rej_phieta_m(x: i64, fill: &mut impl FnMut(&mut [u8])) -> u64 {
    reject(x, fill, PHIETA_M.inv_square)
}

#[cfg(all(
    module_lattice_checkct,
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[path = "checkct.rs"]
pub mod checkct;

#[cfg(test)]
#[allow(
    clippy::integer_division_remainder_used,
    reason = "reference results for public test inputs"
)]
mod tests {
    use super::*;

    #[test]
    fn uniform_reduction_matches_remainder() {
        for d in [S1, S2, PHIETA, PHIETA_M] {
            let limit = d.reciprocal * d.k;
            for x in [0, 1, d.k - 1, d.k, d.k + 1, limit - 1] {
                assert_eq!(d.reduce(x), x % d.k);
            }
        }
    }

    #[test]
    fn s2_uniform_draws_stop_at_the_sign_byte() {
        // The S2 tail has seventeen 24-bit draws, one sign byte, and four padding bytes.
        let mut tail = [0; 56];
        tail[..51].fill(0xff);
        tail[51] = 0xa5;
        let expected = core::array::from_fn(|i| 0x01_0200 + i as u64);
        for (draw, x) in tail.chunks_exact_mut(3).take(7).zip(expected) {
            draw.copy_from_slice(&x.to_le_bytes()[..3]);
        }
        assert_eq!(S2.uniform(&tail), None);

        // The final complete draw supplies the eighth value and leaves the sign byte intact.
        tail[48..51].copy_from_slice(&expected[7].to_le_bytes()[..3]);
        assert_eq!(S2.uniform(&tail), Some((expected.map(|x| x % 308), 0xa5)));
    }
}
