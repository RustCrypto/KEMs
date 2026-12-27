//! AVX-512F arithmetic for sixteen signed 32-bit lanes.
//!
//! Mirrors [`super::avx2`] at 512-bit width using Shoup/Barrett fixed-factor modular
//! multiplication (2 `vpmuldq` + 2 `vpmulld` per 16-lane product) and 1-cycle
//! `vpsrlq + vpternlogd` half-packing (avoiding double-pumped `vpermt2d` on Zen 4).

use super::ShoupFactor32;
use crate::montgomery::Params;
#[cfg(target_arch = "x86")]
use core::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;

/// Sixteen 32-bit Shoup/Barrett multipliers in ZMM registers.
#[derive(Clone, Copy, Debug)]
pub struct ShoupFactor32x16<const Q: u32> {
    value: __m512i,
    bar: __m512i,
}

impl<const Q: u32> ShoupFactor32x16<Q> {
    /// Repeat one precomputed Shoup multiplier in all sixteen lanes.
    ///
    /// # Safety
    ///
    /// The executing CPU must support AVX-512F.
    #[inline]
    #[must_use]
    #[target_feature(enable = "avx512f")]
    pub fn splat(factor: ShoupFactor32<Q>) -> Self {
        Self {
            value: _mm512_set1_epi32(factor.value()),
            bar: _mm512_set1_epi32(factor.bar()),
        }
    }
}

/// Compile-time storage for eight Shoup factors repeated in adjacent 32-bit lane pairs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PairedShoupFactors32<const Q: u32> {
    values: [i32; 16],
    bars: [i32; 16],
}

impl<const Q: u32> PairedShoupFactors32<Q> {
    /// Expand eight factors into sixteen lanes `[f0, f0, f1, f1, ..., f7, f7]`.
    #[must_use]
    #[allow(
        clippy::integer_division_remainder_used,
        reason = "constant lane index"
    )]
    pub const fn new(factors: [ShoupFactor32<Q>; 8]) -> Self {
        let mut out = Self {
            values: [0; 16],
            bars: [0; 16],
        };
        let mut i = 0;
        while i < 16 {
            out.values[i] = factors[i / 2].value();
            out.bars[i] = factors[i / 2].bar();
            i += 1;
        }
        out
    }

    /// Load all sixteen paired multipliers into ZMM registers.
    ///
    /// # Safety
    ///
    /// The executing CPU must support AVX-512F.
    #[inline]
    #[must_use]
    #[allow(unsafe_code, reason = "64-byte bounded ZMM load")]
    #[target_feature(enable = "avx512f")]
    pub fn load(&self) -> ShoupFactor32x16<Q> {
        // SAFETY: each array supplies 64 initialized bytes.
        unsafe {
            ShoupFactor32x16 {
                value: _mm512_loadu_si512(self.values.as_ptr().cast()),
                bar: _mm512_loadu_si512(self.bars.as_ptr().cast()),
            }
        }
    }
}

/// Compile-time storage for sixteen independent 32-bit Shoup factors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShoupFactors32<const Q: u32> {
    values: [i32; 16],
    bars: [i32; 16],
}

impl<const Q: u32> ShoupFactors32<Q> {
    /// Lay out sixteen precomputed factors for two contiguous ZMM loads.
    #[must_use]
    pub const fn new(factors: [ShoupFactor32<Q>; 16]) -> Self {
        let mut out = Self {
            values: [0; 16],
            bars: [0; 16],
        };
        let mut i = 0;
        while i < 16 {
            out.values[i] = factors[i].value();
            out.bars[i] = factors[i].bar();
            i += 1;
        }
        out
    }

    /// Load all sixteen independent multipliers into ZMM registers.
    ///
    /// # Safety
    ///
    /// The executing CPU must support AVX-512F.
    #[inline]
    #[must_use]
    #[allow(unsafe_code, reason = "64-byte bounded ZMM load")]
    #[target_feature(enable = "avx512f")]
    pub fn load(&self) -> ShoupFactor32x16<Q> {
        // SAFETY: each array supplies 64 initialized bytes.
        unsafe {
            ShoupFactor32x16 {
                value: _mm512_loadu_si512(self.values.as_ptr().cast()),
                bar: _mm512_loadu_si512(self.bars.as_ptr().cast()),
            }
        }
    }
}

/// Combine high 32 bits of each 64-bit lane in `even` and `odd` via `vpsrlq + vpternlogd`.
#[inline]
#[target_feature(enable = "avx512f")]
fn pack_hi32(even: __m512i, odd: __m512i) -> __m512i {
    let re = _mm512_srli_epi64::<32>(even);
    #[allow(clippy::cast_possible_wrap, reason = "bitmask pattern")]
    let hi32 = _mm512_set1_epi64(0xFFFF_FFFF_0000_0000u64 as i64);
    _mm512_ternarylogic_epi32::<0xF8>(re, odd, hi32)
}

/// Multiply sixteen signed 32-bit lanes by paired Shoup factors (adjacent lanes share `bar`).
///
/// # Safety
///
/// The executing CPU must support AVX-512F.
#[inline]
#[must_use]
#[target_feature(enable = "avx512f")]
pub fn multiply32_shoup_paired<const Q: u32>(a: __m512i, b: ShoupFactor32x16<Q>) -> __m512i {
    let q = _mm512_set1_epi32(const { Params::<i32>::new(Q).q() });
    let a_odd = _mm512_srli_epi64::<32>(a);
    let pe = _mm512_mul_epi32(a, b.bar);
    let po = _mm512_mul_epi32(a_odd, b.bar);
    let qhat = pack_hi32(pe, po);
    _mm512_sub_epi32(_mm512_mullo_epi32(a, b.value), _mm512_mullo_epi32(qhat, q))
}

/// Multiply sixteen signed 32-bit lanes by sixteen independent Shoup factors.
///
/// # Safety
///
/// The executing CPU must support AVX-512F.
#[inline]
#[must_use]
#[target_feature(enable = "avx512f")]
pub fn multiply32_shoup<const Q: u32>(a: __m512i, b: ShoupFactor32x16<Q>) -> __m512i {
    let q = _mm512_set1_epi32(const { Params::<i32>::new(Q).q() });
    let a_odd = _mm512_srli_epi64::<32>(a);
    let bar_odd = _mm512_srli_epi64::<32>(b.bar);
    let pe = _mm512_mul_epi32(a, b.bar);
    let po = _mm512_mul_epi32(a_odd, bar_odd);
    let qhat = pack_hi32(pe, po);
    _mm512_sub_epi32(_mm512_mullo_epi32(a, b.value), _mm512_mullo_epi32(qhat, q))
}

/// Return `(a + b*c, a - b*c)` using paired Shoup multiplication.
///
/// # Safety
///
/// The executing CPU must support AVX-512F.
#[inline]
#[must_use]
#[target_feature(enable = "avx512f")]
pub fn butterfly32_shoup_paired<const Q: u32>(
    a: __m512i,
    b: __m512i,
    c: ShoupFactor32x16<Q>,
) -> (__m512i, __m512i) {
    let p = multiply32_shoup_paired(b, c);
    (_mm512_add_epi32(a, p), _mm512_sub_epi32(a, p))
}

/// Return `(a + b, (a - b)*c)` (reversing when `REVERSE` is true) using paired Shoup multiply.
///
/// # Safety
///
/// The executing CPU must support AVX-512F.
#[inline]
#[must_use]
#[target_feature(enable = "avx512f")]
pub fn inverse_butterfly32_shoup_paired<const Q: u32, const REVERSE: bool>(
    a: __m512i,
    b: __m512i,
    c: ShoupFactor32x16<Q>,
) -> (__m512i, __m512i) {
    let diff = if REVERSE {
        _mm512_sub_epi32(b, a)
    } else {
        _mm512_sub_epi32(a, b)
    };
    (_mm512_add_epi32(a, b), multiply32_shoup_paired(diff, c))
}

/// Map sixteen residues in `[-Q, Q)` to canonical representatives in `[0, Q)`.
///
/// # Safety
///
/// The executing CPU must support AVX-512F.
#[inline]
#[must_use]
#[target_feature(enable = "avx512f")]
pub fn canonical32<const Q: u32>(a: __m512i) -> __m512i {
    let q = _mm512_set1_epi32(const { Params::<i32>::new(Q).q() });
    let neg = _mm512_cmplt_epi32_mask(a, _mm512_setzero_si512());
    _mm512_mask_add_epi32(a, neg, a, q)
}

/// Widen sixteen signed 32-bit products into two vectors of eight signed 64-bit lanes.
///
/// # Safety
///
/// The executing CPU must support AVX-512F.
#[inline]
#[must_use]
#[target_feature(enable = "avx512f")]
pub fn widening_multiply32(a: __m512i, b: __m512i) -> (__m512i, __m512i) {
    (
        _mm512_mul_epi32(a, b),
        _mm512_mul_epi32(_mm512_srli_epi64::<32>(a), _mm512_srli_epi64::<32>(b)),
    )
}

/// Reduce sixteen 64-bit values to `a / 2^32 mod Q` in `(-Q, Q)`.
///
/// # Safety
///
/// The executing CPU must support AVX-512F.
#[inline]
#[must_use]
#[target_feature(enable = "avx512f")]
pub fn montgomery_reduce32<const Q: u32>(even: __m512i, odd: __m512i) -> __m512i {
    let q = _mm512_set1_epi32(const { Params::<i32>::new(Q).q() });
    let qinv = _mm512_set1_epi32(const { Params::<i32>::new(Q).qinv() });
    let me = _mm512_mullo_epi32(even, qinv);
    let mo = _mm512_mullo_epi32(odd, qinv);
    let te = _mm512_mul_epi32(me, q);
    let to = _mm512_mul_epi32(mo, q);
    pack_hi32(_mm512_sub_epi64(even, te), _mm512_sub_epi64(odd, to))
}
