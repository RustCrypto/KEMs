//! Algorithms 9 and 10 with AVX2 intrinsics.
//!
//! The arithmetic is the portable one. The layers shorter than a vector move their operands
//! into whole vectors first, which the compiler does not do by itself.

use super::{Q, canonicalize, centered};
use crate::algebra::{BaseField, Elem, NttPolynomial, ZETA_POW_BITREV};
use array::{Array, typenum::U256};
#[cfg(target_arch = "x86")]
use core::arch::x86 as arch;
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64 as arch;
use module_lattice::montgomery::MontgomeryField;

use arch::{
    __m256i, _mm256_add_epi16, _mm256_loadu_si256, _mm256_mulhi_epi16, _mm256_mullo_epi16,
    _mm256_permute2x128_si256, _mm256_set1_epi16, _mm256_shuffle_epi32, _mm256_srai_epi16,
    _mm256_sub_epi16, _mm256_unpackhi_epi32, _mm256_unpackhi_epi64, _mm256_unpacklo_epi32,
    _mm256_unpacklo_epi64,
};

/// `b * q^-1 mod 2^16`.
const fn qinv_multiple(b: i16) -> i16 {
    BaseField::MONTGOMERY.qinv_multiple(b)
}

/// `R / 128 mod q`, the final scaling of `NTT^-1` in Montgomery form.
#[allow(clippy::cast_possible_wrap, reason = "the value is below q")]
#[allow(clippy::integer_division_remainder_used, reason = "constant")]
const INV_NTT_SCALE: i16 = centered((3303 * BaseField::MONTGOMERY.r_mod_q() as i32) % Q as i32);

/// `ZETA_POW_BITREV[i] * R mod q`, centered.
#[allow(clippy::cast_lossless, reason = "`i32::from` is not const")]
#[allow(clippy::integer_division_remainder_used, reason = "constant")]
const ZETAS: [i16; 128] = {
    let r = BaseField::MONTGOMERY.r_mod_q() as i32;
    let mut out = [0; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = centered((ZETA_POW_BITREV[i].0 as i32 * r) % Q as i32);
        i += 1;
    }
    out
};

const ZETAS_QINV: [i16; 128] = {
    let mut out = [0; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = qinv_multiple(ZETAS[i]);
        i += 1;
    }
    out
};

/// Coefficients in vectors of sixteen.
type Vectors = [__m256i; 16];

/// Factors of a layer shorter than a vector, for one pair of vectors each.
struct Lanes {
    zeta: [[i16; 16]; 8],
    zeta_qinv: [[i16; 16]; 8],
}

impl Lanes {
    /// Takes the factors from `first` on, upwards or downwards, each for `repeat` lanes.
    #[allow(clippy::integer_division_remainder_used, reason = "constant")]
    const fn new(first: usize, repeat: usize, descending: bool) -> Self {
        let mut out = Self {
            zeta: [[0; 16]; 8],
            zeta_qinv: [[0; 16]; 8],
        };
        let mut pair = 0;
        while pair < 8 {
            let mut lane = 0;
            while lane < 16 {
                let offset = pair * (16 / repeat) + lane / repeat;
                let k = if descending {
                    first - offset
                } else {
                    first + offset
                };
                out.zeta[pair][lane] = ZETAS[k];
                out.zeta_qinv[pair][lane] = ZETAS_QINV[k];
                lane += 1;
            }
            pair += 1;
        }
        out
    }
}

const NTT_LEN_8: Lanes = Lanes::new(16, 8, false);
const NTT_LEN_4: Lanes = Lanes::new(32, 4, false);
const NTT_LEN_2: Lanes = Lanes::new(64, 2, false);
const NTT_INVERSE_LEN_2: Lanes = Lanes::new(127, 2, true);
const NTT_INVERSE_LEN_4: Lanes = Lanes::new(63, 4, true);
const NTT_INVERSE_LEN_8: Lanes = Lanes::new(31, 8, true);

#[allow(unsafe_code, reason = "reinterprets plain data")]
#[allow(clippy::cast_possible_wrap, reason = "the value is below q")]
fn load(input: &Array<Elem, U256>) -> Vectors {
    let f: [i16; 256] = core::array::from_fn(|i| input[i].0 as i16);
    // SAFETY: both types are 512 bytes without padding, and every bit pattern is valid. The
    // lanes of a vector are in memory order.
    unsafe { core::mem::transmute(f) }
}

#[allow(unsafe_code, reason = "reinterprets plain data")]
fn store(v: Vectors) -> [i16; 256] {
    // SAFETY: as in `load`.
    unsafe { core::mem::transmute(v) }
}

/// The factors of pair `i` of a short layer.
#[allow(unsafe_code, reason = "loads from references")]
#[inline]
#[target_feature(enable = "avx2")]
fn lanes(table: &Lanes, i: usize) -> (__m256i, __m256i) {
    // SAFETY: each reference is valid for sixteen values.
    unsafe {
        (
            _mm256_loadu_si256(table.zeta[i].as_ptr().cast()),
            _mm256_loadu_si256(table.zeta_qinv[i].as_ptr().cast()),
        )
    }
}

/// `fqmul_const` on sixteen values.
#[inline]
#[target_feature(enable = "avx2")]
fn multiply(a: __m256i, (b, b_qinv): (__m256i, __m256i)) -> __m256i {
    let t = _mm256_mullo_epi16(a, b_qinv);
    _mm256_sub_epi16(
        _mm256_mulhi_epi16(a, b),
        _mm256_mulhi_epi16(t, _mm256_set1_epi16(Q)),
    )
}

/// `barrett_reduce` on sixteen values.
#[inline]
#[target_feature(enable = "avx2")]
fn reduce(a: __m256i) -> __m256i {
    let t = _mm256_mulhi_epi16(a, _mm256_set1_epi16(20159));
    let t = _mm256_srai_epi16::<10>(_mm256_add_epi16(t, _mm256_set1_epi16(1 << 9)));
    _mm256_sub_epi16(a, _mm256_mullo_epi16(t, _mm256_set1_epi16(Q)))
}

/// `(a + b * zeta, a - b * zeta)`. Values grow by less than `q`.
#[inline]
#[target_feature(enable = "avx2")]
fn butterfly(a: __m256i, b: __m256i, zeta: (__m256i, __m256i)) -> (__m256i, __m256i) {
    let t = multiply(b, zeta);
    (_mm256_add_epi16(a, t), _mm256_sub_epi16(a, t))
}

/// `(a + b, (b - a) * zeta)`. The sum at most doubles, and the product is in `(-q, q)`.
#[inline]
#[target_feature(enable = "avx2")]
fn inverse_butterfly(a: __m256i, b: __m256i, zeta: (__m256i, __m256i)) -> (__m256i, __m256i) {
    (
        _mm256_add_epi16(a, b),
        multiply(_mm256_sub_epi16(b, a), zeta),
    )
}

/// Swaps the high half of `a` with the low half of `b`. Its own inverse.
#[inline]
#[target_feature(enable = "avx2")]
fn swap_halves(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    (
        _mm256_permute2x128_si256::<0x20>(a, b),
        _mm256_permute2x128_si256::<0x31>(a, b),
    )
}

/// Swaps the odd quarters of `a` with the even quarters of `b`. Its own inverse.
#[inline]
#[target_feature(enable = "avx2")]
fn swap_quarters(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    (_mm256_unpacklo_epi64(a, b), _mm256_unpackhi_epi64(a, b))
}

/// Gathers the even eighths of `a` and `b` in the first result and the odd ones in the second.
#[inline]
#[target_feature(enable = "avx2")]
fn split_eighths(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    let a = _mm256_shuffle_epi32::<0b11_01_10_00>(a);
    let b = _mm256_shuffle_epi32::<0b11_01_10_00>(b);
    (_mm256_unpacklo_epi32(a, b), _mm256_unpackhi_epi32(a, b))
}

/// Inverse of [`split_eighths`].
#[inline]
#[target_feature(enable = "avx2")]
fn join_eighths(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    swap_quarters(_mm256_unpacklo_epi32(a, b), _mm256_unpackhi_epi32(a, b))
}

/// One NTT layer of blocks of `2 * WIDTH` vectors.
#[inline]
#[target_feature(enable = "avx2")]
fn ntt_layer<const WIDTH: usize>(v: &mut Vectors, k: &mut usize) {
    for block in v.chunks_exact_mut(2 * WIDTH) {
        let zeta = (
            _mm256_set1_epi16(ZETAS[*k]),
            _mm256_set1_epi16(ZETAS_QINV[*k]),
        );
        *k += 1;

        let (lo, hi) = block.split_at_mut(WIDTH);
        for (a, b) in lo.iter_mut().zip(hi) {
            (*a, *b) = butterfly(*a, *b, zeta);
        }
    }
}

/// One inverse NTT layer of blocks of `2 * WIDTH` vectors.
#[inline]
#[target_feature(enable = "avx2")]
fn ntt_inverse_layer<const WIDTH: usize>(v: &mut Vectors, k: &mut usize) {
    for block in v.chunks_exact_mut(2 * WIDTH) {
        let zeta = (
            _mm256_set1_epi16(ZETAS[*k]),
            _mm256_set1_epi16(ZETAS_QINV[*k]),
        );
        *k -= 1;

        let (lo, hi) = block.split_at_mut(WIDTH);
        for (a, b) in lo.iter_mut().zip(hi) {
            (*a, *b) = inverse_butterfly(*a, *b, zeta);
        }
    }
}

/// Algorithm 9: `NTT`.
#[target_feature(enable = "avx2")]
pub(super) fn ntt(input: &Array<Elem, U256>) -> NttPolynomial {
    let mut v = load(input);
    let mut k = 1;

    // Seven layers take canonical values to below `8q < 2^15`.
    ntt_layer::<8>(&mut v, &mut k);
    ntt_layer::<4>(&mut v, &mut k);
    ntt_layer::<2>(&mut v, &mut k);
    ntt_layer::<1>(&mut v, &mut k);

    for (i, pair) in v.chunks_exact_mut(2).enumerate() {
        let (a, b) = swap_halves(pair[0], pair[1]);
        let (a, b) = butterfly(a, b, lanes(&NTT_LEN_8, i));

        let (a, b) = swap_quarters(a, b);
        let (a, b) = butterfly(a, b, lanes(&NTT_LEN_4, i));

        let (a, b) = split_eighths(a, b);
        let (a, b) = butterfly(a, b, lanes(&NTT_LEN_2, i));

        let (a, b) = join_eighths(a, b);
        let (a, b) = swap_quarters(a, b);
        (pair[0], pair[1]) = swap_halves(a, b);
    }

    for x in &mut v {
        *x = reduce(*x);
    }
    NttPolynomial::new(canonicalize(&store(v)))
}

/// Algorithm 10: `NTT^-1`.
#[target_feature(enable = "avx2")]
pub(super) fn ntt_inverse(input: &Array<Elem, U256>) -> Array<Elem, U256> {
    let mut v = load(input);

    // Three layers take canonical values to at most `8 (q - 1) < 2^15`.
    for (i, pair) in v.chunks_exact_mut(2).enumerate() {
        let (a, b) = swap_halves(pair[0], pair[1]);
        let (a, b) = swap_quarters(a, b);
        let (a, b) = split_eighths(a, b);
        let (a, b) = inverse_butterfly(a, b, lanes(&NTT_INVERSE_LEN_2, i));

        let (a, b) = join_eighths(a, b);
        let (a, b) = inverse_butterfly(a, b, lanes(&NTT_INVERSE_LEN_4, i));

        let (a, b) = swap_quarters(a, b);
        let (a, b) = inverse_butterfly(a, b, lanes(&NTT_INVERSE_LEN_8, i));

        (pair[0], pair[1]) = swap_halves(a, b);
    }

    // Four more layers take values of at most `(q - 1) / 2` to below `8q`.
    for x in &mut v {
        *x = reduce(*x);
    }
    let mut k = 15;
    ntt_inverse_layer::<1>(&mut v, &mut k);
    ntt_inverse_layer::<2>(&mut v, &mut k);
    ntt_inverse_layer::<4>(&mut v, &mut k);
    ntt_inverse_layer::<8>(&mut v, &mut k);

    let scale = (
        _mm256_set1_epi16(INV_NTT_SCALE),
        _mm256_set1_epi16(qinv_multiple(INV_NTT_SCALE)),
    );
    for x in &mut v {
        *x = multiply(*x, scale);
    }
    canonicalize(&store(v))
}

#[cfg(test)]
#[allow(unsafe_code, reason = "tests")]
#[allow(clippy::cast_possible_truncation, reason = "tests")]
mod tests {
    use super::super::{avx2_cpuid, barrett_reduce};
    use super::*;
    use module_lattice::montgomery::fqmul;

    /// Calls `check` with every `i16` and the lane `f` returns for it.
    #[target_feature(enable = "avx2")]
    fn each_lane(f: &dyn Fn(__m256i) -> __m256i, check: &dyn Fn(i16, i16)) {
        let inputs: [i16; 65536] = core::array::from_fn(|i| (i as u16).cast_signed());
        for chunk in inputs.chunks_exact(16) {
            let mut values = [0i16; 16];
            values.copy_from_slice(chunk);
            // SAFETY: both types are 32 bytes of plain data.
            let out = unsafe {
                let a = core::mem::transmute::<[i16; 16], __m256i>(values);
                core::mem::transmute::<__m256i, [i16; 16]>(f(a))
            };
            for (a, r) in values.iter().zip(out) {
                check(*a, r);
            }
        }
    }

    #[test]
    fn multiply_every_input_by_every_factor() {
        if !avx2_cpuid::get() {
            return;
        }
        for &b in ZETAS.iter().chain([&INV_NTT_SCALE]) {
            let b_qinv = qinv_multiple(b);
            // SAFETY: the CPU supports AVX2.
            unsafe {
                each_lane(
                    &|a| multiply(a, (_mm256_set1_epi16(b), _mm256_set1_epi16(b_qinv))),
                    &|a, r| assert_eq!(r, fqmul::<BaseField>(a, b, b_qinv), "a = {a}, b = {b}"),
                );
            }
        }
    }

    #[test]
    fn reduce_every_input() {
        if !avx2_cpuid::get() {
            return;
        }
        // SAFETY: the CPU supports AVX2.
        unsafe {
            each_lane(&|a| reduce(a), &|a, r| {
                assert_eq!(r, barrett_reduce(a), "a = {a}");
            });
        }
    }
}
