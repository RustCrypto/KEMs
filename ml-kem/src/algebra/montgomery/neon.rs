//! Algorithms 9 and 10 with NEON intrinsics.
//!
//! Twiddle factors are plain residues, and a product with one takes three instructions
//! (Becker, Hwang, Kannwischer, Yang and Yang, "Neon NTT", ePrint 2021/986).

use super::{Q, canonicalize};
use crate::algebra::{Elem, NttPolynomial, ZETA_POW_BITREV};
use array::{Array, typenum::U256};
use core::arch::aarch64::{
    int16x8_t, vaddq_s16, vdupq_n_s16, vld1q_s16, vmlsq_s16, vmulq_s16, vqdmulhq_s16,
    vqrdmulhq_s16, vreinterpretq_s16_s32, vreinterpretq_s16_s64, vreinterpretq_s32_s16,
    vreinterpretq_s64_s16, vrshrq_n_s16, vsubq_s16, vtrn1q_s32, vtrn1q_s64, vtrn2q_s32, vtrn2q_s64,
};

/// Coefficients in vectors of eight.
type Vectors = [int16x8_t; 32];

/// A factor `b` in `[-(q-1)/2, (q-1)/2]` and `round(b * 2^15 / q)`.
#[derive(Clone, Copy)]
struct Factor {
    plain: i16,
    twisted: i16,
}

impl Factor {
    #[allow(
        clippy::cast_possible_truncation,
        reason = "both values are below 2^14"
    )]
    #[allow(clippy::integer_division_remainder_used, reason = "constant")]
    const fn new(residue: u16) -> Self {
        let q = Q as i32;
        let plain = if residue as i32 > (q - 1) / 2 {
            residue as i32 - q
        } else {
            residue as i32
        };
        Self {
            plain: plain as i16,
            twisted: ((2 * plain * (1 << 15) + q).div_euclid(2 * q)) as i16,
        }
    }
}

/// `ZETA_POW_BITREV` as factors.
const ZETAS: [Factor; 128] = {
    let mut out = [Factor::new(0); 128];
    let mut i = 0;
    while i < 128 {
        out[i] = Factor::new(ZETA_POW_BITREV[i].0);
        i += 1;
    }
    out
};

/// `128^-1 mod q`, the final scaling of `NTT^-1`.
const INV_NTT_SCALE: Factor = Factor::new(3303);

/// Factors of a layer shorter than a vector, for one pair of vectors each.
struct Lanes {
    plain: [[i16; 8]; 16],
    twisted: [[i16; 8]; 16],
}

impl Lanes {
    /// Takes the factors from `first` on, upwards or downwards, each for `repeat` lanes.
    #[allow(clippy::integer_division_remainder_used, reason = "constant")]
    const fn new(first: usize, repeat: usize, descending: bool) -> Self {
        let mut out = Self {
            plain: [[0; 8]; 16],
            twisted: [[0; 8]; 16],
        };
        let mut pair = 0;
        while pair < 16 {
            let mut lane = 0;
            while lane < 8 {
                let offset = pair * (8 / repeat) + lane / repeat;
                let zeta = ZETAS[if descending {
                    first - offset
                } else {
                    first + offset
                }];
                out.plain[pair][lane] = zeta.plain;
                out.twisted[pair][lane] = zeta.twisted;
                lane += 1;
            }
            pair += 1;
        }
        out
    }
}

const NTT_LEN_4: Lanes = Lanes::new(32, 4, false);
const NTT_LEN_2: Lanes = Lanes::new(64, 2, false);
const NTT_INVERSE_LEN_2: Lanes = Lanes::new(127, 2, true);
const NTT_INVERSE_LEN_4: Lanes = Lanes::new(63, 4, true);

#[allow(unsafe_code, reason = "reinterprets plain data")]
#[allow(clippy::cast_possible_wrap, reason = "the value is below q")]
fn load(input: &Array<Elem, U256>) -> Vectors {
    let f: [i16; 256] = core::array::from_fn(|i| input[i].0 as i16);
    // SAFETY: both types are 512 bytes without padding, and every bit pattern is valid. On a
    // little-endian target the lanes of a vector are in memory order.
    unsafe { core::mem::transmute(f) }
}

#[allow(unsafe_code, reason = "reinterprets plain data")]
fn store(v: Vectors) -> [i16; 256] {
    // SAFETY: as in `load`.
    unsafe { core::mem::transmute(v) }
}

#[allow(unsafe_code, reason = "loads from a reference")]
#[inline]
#[target_feature(enable = "neon")]
fn lanes(values: &[i16; 8]) -> int16x8_t {
    // SAFETY: the reference is valid for eight values.
    unsafe { vld1q_s16(values.as_ptr()) }
}

/// `a * b mod q` in `(-q, q)`, for every `a`.
#[inline]
#[target_feature(enable = "neon")]
fn multiply(a: int16x8_t, plain: int16x8_t, twisted: int16x8_t) -> int16x8_t {
    let quotient = vqrdmulhq_s16(a, twisted);
    vmlsq_s16(vmulq_s16(a, plain), quotient, vdupq_n_s16(Q))
}

/// `a mod q` in `[-(q-1)/2, (q-1)/2]`.
#[inline]
#[target_feature(enable = "neon")]
fn reduce(a: int16x8_t) -> int16x8_t {
    let quotient = vrshrq_n_s16::<11>(vqdmulhq_s16(a, vdupq_n_s16(20159)));
    vmlsq_s16(a, quotient, vdupq_n_s16(Q))
}

/// `(a + b * zeta, a - b * zeta)`. Values grow by less than `q`.
#[inline]
#[target_feature(enable = "neon")]
fn butterfly(
    a: int16x8_t,
    b: int16x8_t,
    plain: int16x8_t,
    twisted: int16x8_t,
) -> (int16x8_t, int16x8_t) {
    let t = multiply(b, plain, twisted);
    (vaddq_s16(a, t), vsubq_s16(a, t))
}

/// `(a + b, (b - a) * zeta)`. The sum at most doubles, and the product is in `(-q, q)`.
#[inline]
#[target_feature(enable = "neon")]
fn inverse_butterfly(
    a: int16x8_t,
    b: int16x8_t,
    plain: int16x8_t,
    twisted: int16x8_t,
) -> (int16x8_t, int16x8_t) {
    (vaddq_s16(a, b), multiply(vsubq_s16(b, a), plain, twisted))
}

/// Swaps the high half of `a` with the low half of `b`. Its own inverse.
#[inline]
#[target_feature(enable = "neon")]
fn swap_halves(a: int16x8_t, b: int16x8_t) -> (int16x8_t, int16x8_t) {
    let (a, b) = (vreinterpretq_s64_s16(a), vreinterpretq_s64_s16(b));
    (
        vreinterpretq_s16_s64(vtrn1q_s64(a, b)),
        vreinterpretq_s16_s64(vtrn2q_s64(a, b)),
    )
}

/// Swaps the odd pairs of `a` with the even pairs of `b`. Its own inverse.
#[inline]
#[target_feature(enable = "neon")]
fn swap_pairs(a: int16x8_t, b: int16x8_t) -> (int16x8_t, int16x8_t) {
    let (a, b) = (vreinterpretq_s32_s16(a), vreinterpretq_s32_s16(b));
    (
        vreinterpretq_s16_s32(vtrn1q_s32(a, b)),
        vreinterpretq_s16_s32(vtrn2q_s32(a, b)),
    )
}

/// One NTT layer of blocks of `2 * WIDTH` vectors.
#[inline]
#[target_feature(enable = "neon")]
fn ntt_layer<const WIDTH: usize>(v: &mut Vectors, k: &mut usize) {
    for block in v.chunks_exact_mut(2 * WIDTH) {
        let zeta = ZETAS[*k];
        *k += 1;

        let (lo, hi) = block.split_at_mut(WIDTH);
        for (a, b) in lo.iter_mut().zip(hi) {
            (*a, *b) = butterfly(*a, *b, vdupq_n_s16(zeta.plain), vdupq_n_s16(zeta.twisted));
        }
    }
}

/// One inverse NTT layer of blocks of `2 * WIDTH` vectors.
#[inline]
#[target_feature(enable = "neon")]
fn ntt_inverse_layer<const WIDTH: usize>(v: &mut Vectors, k: &mut usize) {
    for block in v.chunks_exact_mut(2 * WIDTH) {
        let zeta = ZETAS[*k];
        *k -= 1;

        let (lo, hi) = block.split_at_mut(WIDTH);
        for (a, b) in lo.iter_mut().zip(hi) {
            (*a, *b) =
                inverse_butterfly(*a, *b, vdupq_n_s16(zeta.plain), vdupq_n_s16(zeta.twisted));
        }
    }
}

/// Algorithm 9: `NTT`.
#[allow(unsafe_code, reason = "NEON is part of the target")]
pub(super) fn ntt(input: &Array<Elem, U256>) -> NttPolynomial {
    // SAFETY: this module is compiled only with NEON in the target features.
    unsafe { ntt_neon(input) }
}

#[target_feature(enable = "neon")]
fn ntt_neon(input: &Array<Elem, U256>) -> NttPolynomial {
    let mut v = load(input);
    let mut k = 1;

    // Seven layers take canonical values to below `8q < 2^15`.
    ntt_layer::<16>(&mut v, &mut k);
    ntt_layer::<8>(&mut v, &mut k);
    ntt_layer::<4>(&mut v, &mut k);
    ntt_layer::<2>(&mut v, &mut k);
    ntt_layer::<1>(&mut v, &mut k);

    for (i, pair) in v.chunks_exact_mut(2).enumerate() {
        let (a, b) = swap_halves(pair[0], pair[1]);
        let zeta = (lanes(&NTT_LEN_4.plain[i]), lanes(&NTT_LEN_4.twisted[i]));
        let (a, b) = butterfly(a, b, zeta.0, zeta.1);

        let (a, b) = swap_pairs(a, b);
        let zeta = (lanes(&NTT_LEN_2.plain[i]), lanes(&NTT_LEN_2.twisted[i]));
        let (a, b) = butterfly(a, b, zeta.0, zeta.1);

        let (a, b) = swap_pairs(a, b);
        (pair[0], pair[1]) = swap_halves(a, b);
    }

    for x in &mut v {
        *x = reduce(*x);
    }
    NttPolynomial::new(canonicalize(&store(v)))
}

/// Algorithm 10: `NTT^-1`.
#[allow(unsafe_code, reason = "NEON is part of the target")]
pub(super) fn ntt_inverse(input: &Array<Elem, U256>) -> Array<Elem, U256> {
    // SAFETY: this module is compiled only with NEON in the target features.
    unsafe { ntt_inverse_neon(input) }
}

#[target_feature(enable = "neon")]
fn ntt_inverse_neon(input: &Array<Elem, U256>) -> Array<Elem, U256> {
    let mut v = load(input);

    // Three layers take canonical values to at most `8 (q - 1) < 2^15`.
    for (i, pair) in v.chunks_exact_mut(2).enumerate() {
        let (a, b) = swap_halves(pair[0], pair[1]);
        let (a, b) = swap_pairs(a, b);
        let zeta = (
            lanes(&NTT_INVERSE_LEN_2.plain[i]),
            lanes(&NTT_INVERSE_LEN_2.twisted[i]),
        );
        let (a, b) = inverse_butterfly(a, b, zeta.0, zeta.1);

        let (a, b) = swap_pairs(a, b);
        let zeta = (
            lanes(&NTT_INVERSE_LEN_4.plain[i]),
            lanes(&NTT_INVERSE_LEN_4.twisted[i]),
        );
        let (a, b) = inverse_butterfly(a, b, zeta.0, zeta.1);

        (pair[0], pair[1]) = swap_halves(a, b);
    }
    let mut k = 31;
    ntt_inverse_layer::<1>(&mut v, &mut k);

    // Four more layers take values of at most `(q - 1) / 2` to below `8q`.
    for x in &mut v {
        *x = reduce(*x);
    }
    ntt_inverse_layer::<2>(&mut v, &mut k);
    ntt_inverse_layer::<4>(&mut v, &mut k);
    ntt_inverse_layer::<8>(&mut v, &mut k);
    ntt_inverse_layer::<16>(&mut v, &mut k);

    let scale = (
        vdupq_n_s16(INV_NTT_SCALE.plain),
        vdupq_n_s16(INV_NTT_SCALE.twisted),
    );
    for x in &mut v {
        *x = multiply(*x, scale.0, scale.1);
    }
    canonicalize(&store(v))
}

#[cfg(test)]
#[allow(unsafe_code, reason = "tests")]
#[allow(clippy::cast_possible_truncation, reason = "tests")]
#[allow(
    clippy::integer_division_remainder_used,
    reason = "test oracle on public values"
)]
mod tests {
    use super::*;

    /// Calls `check` with every `i16` and the lane `f` returns for it.
    #[target_feature(enable = "neon")]
    fn each_lane(f: &dyn Fn(int16x8_t) -> int16x8_t, check: &dyn Fn(i16, i16)) {
        let inputs: [i16; 65536] = core::array::from_fn(|i| (i as u16).cast_signed());
        for chunk in inputs.chunks_exact(8) {
            let mut values = [0; 8];
            values.copy_from_slice(chunk);
            // SAFETY: both types are 16 bytes of plain data.
            let out = unsafe { core::mem::transmute::<int16x8_t, [i16; 8]>(f(lanes(&values))) };
            for (a, r) in values.iter().zip(out) {
                check(*a, r);
            }
        }
    }

    #[test]
    fn multiply_every_input_by_every_factor() {
        for factor in ZETAS.iter().chain([&INV_NTT_SCALE]) {
            // SAFETY: this module is compiled only with NEON in the target features.
            unsafe {
                each_lane(
                    &|a| multiply(a, vdupq_n_s16(factor.plain), vdupq_n_s16(factor.twisted)),
                    &|a, r| {
                        assert!(r.abs() < Q, "a = {a}");
                        let product = i64::from(a) * i64::from(factor.plain);
                        assert_eq!(
                            i64::from(r).rem_euclid(i64::from(Q)),
                            product.rem_euclid(i64::from(Q)),
                            "a = {a}"
                        );
                    },
                );
            }
        }
    }

    #[test]
    fn reduce_every_input() {
        // SAFETY: this module is compiled only with NEON in the target features.
        unsafe {
            each_lane(&|a| reduce(a), &|a, r| {
                assert!(r.abs() <= (Q - 1) / 2, "a = {a}");
                assert_eq!(
                    i32::from(r).rem_euclid(i32::from(Q)),
                    i32::from(a).rem_euclid(i32::from(Q)),
                    "a = {a}"
                );
            });
        }
    }
}
