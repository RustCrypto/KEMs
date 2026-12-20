//! Algorithms 9 and 10 with NEON intrinsics.
//!
//! Twiddle factors are plain residues, and a product with one takes three instructions
//! (Becker, Hwang, Kannwischer, Yang and Yang, "Neon NTT", ePrint 2021/986).

use super::{Elem, NttPolynomial, POWERS, Q, canonicalize};
use array::{Array, typenum::U256};
use core::arch::aarch64::{int16x8_t, vdupq_n_s16, vmlsq_s16, vqdmulhq_s16, vrshrq_n_s16};
use module_lattice::simd::{
    RoundedFactor16,
    neon::{
        self as simd, butterfly16 as butterfly, multiply16 as multiply,
        swap_halves16 as swap_halves, swap_pairs16 as swap_pairs,
    },
};

#[cfg(test)]
use core::arch::aarch64::vld1q_s16;

/// Coefficients in vectors of eight.
type Vectors = [int16x8_t; 32];

type Factor = RoundedFactor16<3329>;
type VectorFactor = simd::Factor16<3329>;
type Factors = simd::Factors16<3329>;

/// Factors for the short layers in their lane order.
struct Lanes {
    factors: [Factors; 16],
}

impl Lanes {
    #[allow(clippy::integer_division_remainder_used, reason = "constant")]
    const fn new(table: &[Factor], first: usize, repeat: usize, inverse: bool) -> Self {
        assert!(8 % repeat == 0);
        let mut out = Self {
            factors: [const { Factors::new([Factor::from_residue(0); 8]) }; 16],
        };
        let mut pair = 0;
        while pair < 16 {
            let mut factors = [Factor::from_residue(0); 8];
            let mut lane = 0;
            while lane < 8 {
                let offset = (pair * 8 + lane) / repeat;
                factors[lane] = table[if inverse {
                    first - offset
                } else {
                    first + offset
                }];
                lane += 1;
            }
            out.factors[pair] = Factors::new(factors);
            pair += 1;
        }
        out
    }
}

#[allow(
    clippy::cast_possible_truncation,
    reason = "canonical residues modulo 3329"
)]
const ZETAS: [Factor; 128] = {
    let mut out = [Factor::from_residue(0); 128];
    let mut i = 0;
    while i < out.len() {
        out[i] = Factor::from_residue(POWERS[i] as u16);
        i += 1;
    }
    out
};

/// `128^-1 mod q`, the final scaling of `NTT^-1`.
const INV_NTT_SCALE: Factor = Factor::from_residue(3303);

const NTT_LEN_4: Lanes = Lanes::new(&ZETAS, 32, 4, false);
const NTT_LEN_2: Lanes = Lanes::new(&ZETAS, 64, 2, false);
const NTT_INVERSE_LEN_2: Lanes = Lanes::new(&ZETAS, 127, 2, true);
const NTT_INVERSE_LEN_4: Lanes = Lanes::new(&ZETAS, 63, 4, true);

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

#[cfg(test)]
#[allow(unsafe_code, reason = "loads from a reference")]
#[inline]
#[target_feature(enable = "neon")]
fn lanes(values: &[i16; 8]) -> int16x8_t {
    // SAFETY: the reference is valid for eight values.
    unsafe { vld1q_s16(values.as_ptr()) }
}

/// `a mod q` in `[-(q-1)/2, (q-1)/2]`.
#[inline]
#[target_feature(enable = "neon")]
fn reduce(a: int16x8_t) -> int16x8_t {
    let quotient = vrshrq_n_s16::<11>(vqdmulhq_s16(a, vdupq_n_s16(20159)));
    vmlsq_s16(a, quotient, vdupq_n_s16(Q))
}

/// `(a + b, (b - a) * zeta)`. The sum at most doubles.
#[inline]
#[target_feature(enable = "neon")]
fn inverse_butterfly(a: int16x8_t, b: int16x8_t, zeta: VectorFactor) -> (int16x8_t, int16x8_t) {
    simd::inverse_butterfly16::<3329, true>(a, b, zeta)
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
            (*a, *b) = butterfly(*a, *b, VectorFactor::splat(zeta));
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
            (*a, *b) = inverse_butterfly(*a, *b, VectorFactor::splat(zeta));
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
        let zeta = NTT_LEN_4.factors[i].load();
        let (a, b) = butterfly(a, b, zeta);

        let (a, b) = swap_pairs(a, b);
        let zeta = NTT_LEN_2.factors[i].load();
        let (a, b) = butterfly(a, b, zeta);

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
        let zeta = NTT_INVERSE_LEN_2.factors[i].load();
        let (a, b) = inverse_butterfly(a, b, zeta);

        let (a, b) = swap_pairs(a, b);
        let zeta = NTT_INVERSE_LEN_4.factors[i].load();
        let (a, b) = inverse_butterfly(a, b, zeta);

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

    let scale = VectorFactor::splat(INV_NTT_SCALE);
    for x in &mut v {
        *x = multiply(*x, scale);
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
                each_lane(&|a| multiply(a, VectorFactor::splat(*factor)), &|a, r| {
                    assert!(r.abs() < Q, "a = {a}");
                    let product = i64::from(a) * i64::from(factor.value());
                    assert_eq!(
                        i64::from(r).rem_euclid(i64::from(Q)),
                        product.rem_euclid(i64::from(Q)),
                        "a = {a}"
                    );
                });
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
