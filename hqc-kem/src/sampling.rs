/// Fixed-weight vector sampling (official reference @ commit 161cd4f).
///
/// - `sample_fixed_wt_mod`: modular mapping, used in encrypt (r2, e, r1).
/// - `sample_fixed_wt_rej`: rejection sampling, used in keygen (y, x) and
///   in decapsulation (y).
/// - `sample_vect`: uniform random vector via XOF.
///
/// The modular sampler and the rejection sampler's fixed pass scan public
/// lengths. The rare rejection fallback is variable-time. See
/// [`sample_fixed_wt_rej_many`].
use crate::params::{HqcParameters, MAX_W};
use crate::shake::SeedExpander;
use core::hint::black_box;
use ctutils::Choice;
use zeroize::Zeroize;

/// Sample a random binary vector of n bits via XOF.
///
/// `rand_bytes` is a caller-provided buffer of at least `p.n_bytes` bytes
/// ([`HqcParams::NBytesBuf`](crate::params::HqcParams)).
pub(crate) fn sample_vect(
    xof: &mut SeedExpander,
    v: &mut [u64],
    rand_bytes: &mut [u8],
    p: &HqcParameters,
) {
    let rand_bytes = &mut rand_bytes[..p.n_bytes];
    xof.get_bytes(rand_bytes);
    crate::poly::load8_arr(v, rand_bytes);
    if p.vec_n_size_64 > 0 {
        v[p.vec_n_size_64 - 1] &= p.red_mask;
    }
}

/// Sample a fixed-weight vector using modular mapping (encrypt path).
///
/// Reads 4*weight bytes from the XOF, maps each u32 to a position via
/// multiplication-based reduction, deduplicates.
pub(crate) fn sample_fixed_wt_mod(
    xof: &mut SeedExpander,
    v: &mut [u64],
    weight: usize,
    p: &HqcParameters,
) {
    debug_assert!(weight <= MAX_W);
    let mut rand_bytes = [0u8; 4 * MAX_W];
    let rand_bytes = &mut rand_bytes[..4 * weight];
    xof.get_bytes(rand_bytes);

    let mut pos = [0u32; MAX_W];
    let pos = &mut pos[..weight];
    for i in 0..weight {
        let u = u32::from_le_bytes([
            rand_bytes[4 * i],
            rand_bytes[4 * i + 1],
            rand_bytes[4 * i + 2],
            rand_bytes[4 * i + 3],
        ]);
        // Modular mapping: pos = ((u * (n-i)) >> 32) + i
        pos[i] = mul_high(u, (p.n - i) as u32) + i as u32;
    }

    // Dedup (reference `vect_generate_random_support2`): for each i from
    // weight-2 down to 0, if any LATER j holds the same position, set
    // pos[i] = i (keep-last semantics — the direction matters for KAT
    // equivalence whenever a sampling collision occurs).
    for i in (0..weight.saturating_sub(1)).rev() {
        let current = pos[i];
        // The top bit survives the AND only if every difference is nonzero.
        // Keep the full aggregate live until after all positions are read.
        let mut different = u32::MAX;
        for &later in &pos[i + 1..] {
            let d = later ^ current;
            different &= d | d.wrapping_neg();
        }
        let different = black_box(different) as i32;
        let keep = black_box((different >> 31) as u32);
        pos[i] = i as u32 ^ ((current ^ i as u32) & keep);
    }

    // Set bits in output vector. Every position is < n, so it lands in the
    // first `vec_n_size_64` words; `set_support` touches all of them.
    let end = p.vec_n_size_64.min(v.len());
    set_support(&mut v[..end], pos);

    // Zeroize transient secret material (raw XOF bytes and support positions).
    rand_bytes.zeroize();
    pos.zeroize();
}

/// High half of a 32-by-32-bit product. Long multiplies on Cortex-M3
/// can have operand-dependent latency, so use 16-bit limbs on 32-bit Arm.
#[inline]
fn mul_high(a: u32, b: u32) -> u32 {
    if cfg!(target_arch = "arm") {
        mul_high_halves(a, b)
    } else {
        (mul_by_public(a, b) >> 32) as u32
    }
}

/// Multiply a secret value by a public sampler parameter. On RV32I the
/// compiler's multiply helpers can loop over either operand. Shift only the
/// public factor to decide which terms to add and when to stop.
#[inline]
#[allow(
    unexpected_cfgs,
    reason = "older rustc does not recognize zmmul in cfg"
)]
fn mul_by_public(value: u32, factor: u32) -> u64 {
    if cfg!(all(
        target_arch = "riscv32",
        not(any(target_feature = "m", target_feature = "zmmul"))
    )) {
        mul_by_public_soft(value, factor)
    } else {
        u64::from(value) * u64::from(factor)
    }
}

#[inline]
fn mul_by_public_soft(value: u32, mut factor: u32) -> u64 {
    let mut term = u64::from(value);
    let mut product = 0;
    while factor != 0 {
        if factor & 1 != 0 {
            product += term;
        }
        term <<= 1;
        factor >>= 1;
    }
    product
}

#[inline]
fn mul_high_halves(a: u32, b: u32) -> u32 {
    let (a0, a1) = (a & 0xffff, a >> 16);
    // Keep LLVM from reconstructing a long multiply in Barrett reduction.
    // The multiplier b is a public parameter in both callers.
    let (b0, b1) = (u32::from(black_box(b as u16)), b >> 16);
    // Each cross product and its incoming 16-bit carry fit in a u32.
    let cross1 = a1 * b0 + ((a0 * b0) >> 16);
    let cross2 = a0 * b1 + (cross1 & 0xffff);
    a1 * b1 + (cross1 >> 16) + (cross2 >> 16)
}

/// Barrett reduction: val mod n using precomputed reciprocal.
///
/// Avoids variable-time `div` instruction. Uses `floor(2^32 / n)` as reciprocal.
/// Requires val < n * (2^32 / n), which holds for val < 2^24 and n < 2^17.
#[inline]
fn barrett_reduce(val: u32, n: u32, reciprocal: u32) -> u32 {
    let q = mul_high(val, reciprocal);
    let r = val.wrapping_sub(mul_by_public(q, n) as u32);
    // The remainder is below 2*n. Add n back if the subtraction underflows.
    let reduced = r.wrapping_sub(n);
    reduced.wrapping_add(n & black_box(sign_mask(reduced)))
}

/// Expand the top bit to a mask. Hiding the full intermediate on 32-bit
/// targets prevents LLVM from replacing a comparison with a branch.
#[inline]
fn sign_mask(value: u32) -> u32 {
    let value = if cfg!(target_pointer_width = "64") {
        value
    } else {
        black_box(value)
    };
    ((value as i32) >> 31) as u32
}

/// All ones if `a == b`, zero otherwise.
#[inline]
fn eq_mask(a: u32, b: u32) -> u32 {
    let d = a ^ b;
    !sign_mask(d | d.wrapping_neg())
}

/// All ones if `a < b`, for candidates and counters below 2^31.
#[inline]
fn lt_mask(a: u32, b: u32) -> u32 {
    sign_mask(a.wrapping_sub(b))
}

/// Sign-extend a comparison mask to both halves of an output word.
#[inline]
fn widen_mask(mask: u32) -> u64 {
    i64::from(mask as i32) as u64
}

/// Set one bit of a word without a secret-dependent wide-shift helper on
/// 32-bit targets. Bits 0..4 select the bit and bit 5 selects the half.
#[inline]
fn word_bit(pos: u32) -> u64 {
    if cfg!(target_pointer_width = "64") {
        1u64 << (pos & 63)
    } else {
        let bit = 1u32 << (pos & 31);
        let high = Choice::from_u32_lsb(pos >> 5).to_u32_mask();
        u64::from(bit & !high) | (u64::from(bit & high) << 32)
    }
}

/// Overwrite `v` with the vector whose set bits are `pos`.
///
/// Constant-time: every word of `v` is written once, and for every word every
/// entry of `pos` is read and compared with a mask, so the addresses touched
/// depend only on `v.len()` and `pos.len()`, never on the positions. A
/// position outside `v` sets nothing.
fn set_support(v: &mut [u64], pos: &[u32]) {
    for (j, word) in v.iter_mut().enumerate() {
        let mut acc = 0u64;
        for &position in pos {
            acc |= widen_mask(eq_mask(position >> 6, j as u32)) & word_bit(position);
        }
        *word = acc;
    }
}

/// Candidates read up front by the rejection sampler beyond `count * weight`.
///
/// Each 24-bit candidate is wasted (rejected, or a position already taken)
/// with probability at most `q = (2^24 mod n)/2^24 + (w-1)/n`, which is
/// 0.0042, 0.0048 and 0.0025 for HQC-1/3/5. With 40 spare candidates, more
/// than 40 wasted among `count * w + 40` happens with probability below
/// 2^-162 for every level and `count` in {1, 2} (binomial tail), and only
/// then does the sampler leave its constant-time path.
const REJ_MARGIN: usize = 40;

/// Most candidates the constant-time pass reads: two vectors of `MAX_W`.
const REJ_MAX_CANDIDATES: usize = 2 * MAX_W + REJ_MARGIN;

/// Sample a fixed-weight vector using rejection sampling (keygen and
/// decapsulation).
///
/// Read 24-bit little-endian candidates. Reject values at or above `n_rej`
/// and skip duplicate positions after Barrett reduction. As in the previous
/// Rust sampler, each vector has a limit of `16 * weight` attempts.
pub(crate) fn sample_fixed_wt_rej(
    xof: &mut SeedExpander,
    v: &mut [u64],
    weight: usize,
    p: &HqcParameters,
) {
    sample_fixed_wt_rej_many(xof, &mut [v], weight, p, weight + REJ_MARGIN);
}

/// Sample several fixed-weight vectors consecutively from the same XOF.
///
/// Read `outs.len() * weight + REJ_MARGIN` candidates up front, then offer
/// each candidate to every word of every output. A masked update inserts
/// a valid, previously unseen position into the current vector.
///
/// If the batch runs out before the vectors are full, resume the variable-time
/// rejection loop. This happens with probability below 2^-162 for uniform
/// draws and the production parameters. Reading ahead leaves the XOF past the
/// entire batch. Callers consume no more bytes after the last vector.
fn sample_fixed_wt_rej_many(
    xof: &mut SeedExpander,
    outs: &mut [&mut [u64]],
    weight: usize,
    p: &HqcParameters,
    candidates: usize,
) {
    let words = p.vec_n_size_64;
    for v in outs.iter_mut() {
        let end = words.min(v.len());
        v[..end].fill(0);
    }

    let candidates = candidates.min(REJ_MAX_CANDIDATES);
    let mut rand_bytes = [0u8; 3 * REJ_MAX_CANDIDATES];
    let rand_bytes = &mut rand_bytes[..3 * candidates];
    xof.get_bytes(rand_bytes);

    let (cur, mut count, mut iters) = rejection_pass(outs, weight, p, rand_bytes);
    rand_bytes.zeroize();

    // Probability below 2^-162: finish with the reference loop.
    if cur < outs.len() {
        for v in outs[cur..].iter_mut() {
            rej_continue(xof, v, weight, p, &mut count, &mut iters);
            count = 0;
            iters = 0;
        }
    }
}

/// Process the fixed batch of 24-bit candidates. Return the vector index,
/// weight so far and attempts consumed, so the fallback can resume there.
pub(super) fn rejection_pass(
    outs: &mut [&mut [u64]],
    weight: usize,
    p: &HqcParameters,
    candidates: &[u8],
) -> (usize, usize, usize) {
    let n = p.n as u32;
    let n_rej = ((1u32 << 24) / n) * n;
    let max_iters = (16 * weight) as u32;
    let vectors = outs.len() as u32;
    let words = p.vec_n_size_64;
    let mut cur = 0u32;
    let mut count = 0u32;
    let mut iters = 0u32;

    for bytes in candidates.chunks_exact(3) {
        let val = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], 0]);
        let active = black_box(lt_mask(cur, vectors));
        // Opaque masks keep LLVM from skipping the scan for an inactive
        // vector or a rejected candidate.
        let valid = black_box(lt_mask(val, n_rej));
        let pos = barrett_reduce(val, n, p.barrett_recip);
        let bit = word_bit(pos) & widen_mask(active & valid);
        // Number the words of all vectors consecutively so LLVM cannot skip
        // entire vectors based on cur. Two HQC-256 vectors total 1802 words.
        let target = mul_by_public(cur, words as u32) as u32 + (pos >> 6);
        let mut inserted = 0u64;
        for (k, v) in outs.iter_mut().enumerate() {
            let base = (k * words) as u32;
            let end = words.min(v.len());
            for (j, word) in v[..end].iter_mut().enumerate() {
                let mask = widen_mask(eq_mask(base + j as u32, target)) & bit;
                inserted |= !*word & mask;
                *word |= mask;
            }
        }
        let halves = inserted as u32 | (inserted >> 32) as u32;
        count += !eq_mask(halves, 0) & 1;
        iters += active & 1;
        let full = eq_mask(count, weight as u32) | eq_mask(iters, max_iters);
        // Keep the conditional counter reset branch-free on Thumb-1.
        let done = active & black_box(full);
        cur += done & 1;
        count &= !done;
        iters &= !done;
    }
    (cur as usize, count as usize, iters as usize)
}

/// The reference rejection loop, resumed at `count` positions after `iters`
/// candidates. Variable-time; reached only when the constant-time pass of
/// [`sample_fixed_wt_rej_many`] runs out of candidates.
fn rej_continue(
    xof: &mut SeedExpander,
    v: &mut [u64],
    weight: usize,
    p: &HqcParameters,
    count: &mut usize,
    iters: &mut usize,
) {
    let n = p.n as u32;
    let n_rej = ((1u32 << 24) / n) * n;
    let max_iters = 16 * weight;
    let mut rand_bytes = [0u8; 3];
    while *count < weight && *iters < max_iters {
        xof.get_bytes(&mut rand_bytes);
        *iters += 1;
        let val =
            (rand_bytes[0] as u32) | ((rand_bytes[1] as u32) << 8) | ((rand_bytes[2] as u32) << 16);
        if val < n_rej {
            let pos = barrett_reduce(val, n, p.barrett_recip) as usize;
            let idx = pos >> 6;
            let bit = pos & 0x3f;
            if idx < v.len() {
                let already_set = (v[idx] >> bit) & 1;
                v[idx] |= 1u64 << bit;
                *count += 1 - already_set as usize;
            }
        }
    }
    rand_bytes.zeroize();
}

/// Sample `y` then `x` for PKE key generation from the same stream.
pub(crate) fn sample_fixed_wt_rej_pair(
    xof: &mut SeedExpander,
    y: &mut [u64],
    x: &mut [u64],
    weight: usize,
    p: &HqcParameters,
) {
    sample_fixed_wt_rej_many(xof, &mut [y, x], weight, p, 2 * weight + REJ_MARGIN);
}

#[cfg(test)]
mod tests {
    //! The constant-time samplers against verbatim copies of the
    //! 0.1.0-rc.0 (reference-equivalent) variable-time ones.
    use super::*;
    use crate::params::{HQC_128, HQC_192, HQC_256};

    const LEVELS: [&HqcParameters; 3] = [&HQC_128, &HQC_192, &HQC_256];
    const MAX_WORDS: usize = 901;
    const SEEDS: u32 = 300;

    /// `sample_fixed_wt_mod` as published in 0.1.0-rc.0.
    fn orig_mod(xof: &mut SeedExpander, v: &mut [u64], weight: usize, p: &HqcParameters) {
        let mut rand_bytes = [0u8; 4 * MAX_W];
        let rand_bytes = &mut rand_bytes[..4 * weight];
        xof.get_bytes(rand_bytes);
        let mut pos = [0u32; MAX_W];
        let pos = &mut pos[..weight];
        for i in 0..weight {
            let u = u32::from_le_bytes([
                rand_bytes[4 * i],
                rand_bytes[4 * i + 1],
                rand_bytes[4 * i + 2],
                rand_bytes[4 * i + 3],
            ]);
            let n_minus_i = (p.n - i) as u64;
            pos[i] = (((u as u64 * n_minus_i) >> 32) + i as u64) as u32;
        }
        for i in (0..weight.saturating_sub(1)).rev() {
            let mut found = 0u32;
            for j in (i + 1)..weight {
                let diff = pos[j] ^ pos[i];
                let is_zero = (diff as u64 | (diff as u64).wrapping_neg()) >> 63;
                found |= 1u32.wrapping_sub(is_zero as u32);
            }
            let mask = 0u32.wrapping_sub(found & 1);
            pos[i] = (pos[i] & !mask) | (i as u32 & mask);
        }
        for i in 0..p.vec_n_size_64.min(v.len()) {
            v[i] = 0;
        }
        for &position in pos.iter().take(weight) {
            let idx = position as usize >> 6;
            let bit = position as usize & 0x3f;
            if idx < v.len() {
                v[idx] |= 1u64 << bit;
            }
        }
    }

    /// `sample_fixed_wt_rej` as published in 0.1.0-rc.0.
    fn orig_rej(xof: &mut SeedExpander, v: &mut [u64], weight: usize, p: &HqcParameters) {
        let n = p.n as u32;
        let n_rej = ((1u32 << 24) / n) * n;
        for i in 0..p.vec_n_size_64.min(v.len()) {
            v[i] = 0;
        }
        let mut count = 0usize;
        let mut rand_bytes = [0u8; 3];
        let max_iters = 16 * weight;
        let mut iters = 0usize;
        while count < weight && iters < max_iters {
            xof.get_bytes(&mut rand_bytes);
            iters += 1;
            let val = (rand_bytes[0] as u32)
                | ((rand_bytes[1] as u32) << 8)
                | ((rand_bytes[2] as u32) << 16);
            if val < n_rej {
                let pos = barrett_reduce(val, n, p.barrett_recip) as usize;
                let idx = pos >> 6;
                let bit = pos & 0x3f;
                if idx < v.len() {
                    let bit_mask = 1u64 << bit;
                    let already_set = (v[idx] >> bit) & 1;
                    let is_new = 1u64.wrapping_sub(already_set);
                    v[idx] |= bit_mask;
                    count += is_new as usize;
                }
            }
        }
    }

    fn seed(level: usize, i: u32) -> [u8; 32] {
        let mut s = [0u8; 32];
        s[0] = level as u8;
        s[1..5].copy_from_slice(&i.to_le_bytes());
        s
    }

    fn weight_of(v: &[u64]) -> u32 {
        v.iter().map(|w| w.count_ones()).sum()
    }

    #[test]
    fn mod_sampler_matches_the_original() {
        for (l, p) in LEVELS.iter().enumerate() {
            let words = p.vec_n_size_64;
            for i in 0..SEEDS {
                let s = seed(l, i);
                let (mut a, mut b) = (SeedExpander::new(&s), SeedExpander::new(&s));
                // r2, e, r1 in encryption order, from one stream.
                for weight in [p.w_r, p.w_e, p.w_r] {
                    // Pre-fill with garbage: both must overwrite every word.
                    let (mut va, mut vb) = ([!0u64; MAX_WORDS], [!0u64; MAX_WORDS]);
                    sample_fixed_wt_mod(&mut a, &mut va[..words], weight, p);
                    orig_mod(&mut b, &mut vb[..words], weight, p);
                    assert_eq!(va[..words], vb[..words], "level {l} seed {i}");
                }
                // Both read the same number of XOF bytes.
                let (mut na, mut nb) = ([0u8; 8], [0u8; 8]);
                a.get_bytes(&mut na);
                b.get_bytes(&mut nb);
                assert_eq!(na, nb);
            }
        }
    }

    #[test]
    fn mod_sampler_handles_colliding_positions_like_the_original() {
        // Positions repeated and out of order, as the dedup pass can leave.
        let pos = [5u32, 64, 5, 0, 63, 64, 17668];
        let mut ct = [!0u64; 277];
        set_support(&mut ct, &pos);
        let mut want = [0u64; 277];
        for &q in &pos {
            want[q as usize >> 6] |= 1 << (q & 63);
        }
        assert_eq!(ct, want);
    }

    #[test]
    fn rej_sampler_matches_the_original() {
        for (l, p) in LEVELS.iter().enumerate() {
            let words = p.vec_n_size_64;
            for i in 0..SEEDS {
                let s = seed(l, i);
                let (mut va, mut vb) = ([!0u64; MAX_WORDS], [!0u64; MAX_WORDS]);
                sample_fixed_wt_rej(&mut SeedExpander::new(&s), &mut va[..words], p.w, p);
                orig_rej(&mut SeedExpander::new(&s), &mut vb[..words], p.w, p);
                assert_eq!(va[..words], vb[..words], "level {l} seed {i}");
                assert_eq!(weight_of(&va[..words]), p.w as u32);
            }
        }
    }

    #[test]
    fn rej_pair_matches_two_original_calls() {
        for (l, p) in LEVELS.iter().enumerate() {
            let words = p.vec_n_size_64;
            for i in 0..SEEDS {
                let s = seed(l, i);
                let (mut ya, mut xa) = ([0u64; MAX_WORDS], [0u64; MAX_WORDS]);
                let (mut yb, mut xb) = ([0u64; MAX_WORDS], [0u64; MAX_WORDS]);
                sample_fixed_wt_rej_pair(
                    &mut SeedExpander::new(&s),
                    &mut ya[..words],
                    &mut xa[..words],
                    p.w,
                    p,
                );
                let mut b = SeedExpander::new(&s);
                orig_rej(&mut b, &mut yb[..words], p.w, p);
                orig_rej(&mut b, &mut xb[..words], p.w, p);
                assert_eq!(ya[..words], yb[..words], "y: level {l} seed {i}");
                assert_eq!(xa[..words], xb[..words], "x: level {l} seed {i}");
            }
        }
    }

    /// With too few candidates read up front, the sampler must finish on the
    /// reference loop and still agree with it, wherever the split falls:
    /// inside y, at its end, and inside x. Fewer than `weight` candidates
    /// always reach the fallback.
    #[test]
    fn the_fallback_path_matches_the_original() {
        for (l, p) in LEVELS.iter().enumerate() {
            let words = p.vec_n_size_64;
            for i in 0..20 {
                let s = seed(9, i);
                let (mut yb, mut xb) = ([0u64; MAX_WORDS], [0u64; MAX_WORDS]);
                let mut b = SeedExpander::new(&s);
                orig_rej(&mut b, &mut yb[..words], p.w, p);
                orig_rej(&mut b, &mut xb[..words], p.w, p);
                for candidates in [0, 1, p.w / 2, p.w - 1, p.w, p.w + 1, p.w + p.w / 2, 2 * p.w] {
                    let (mut ya, mut xa) = ([0u64; MAX_WORDS], [0u64; MAX_WORDS]);
                    sample_fixed_wt_rej_many(
                        &mut SeedExpander::new(&s),
                        &mut [&mut ya[..words], &mut xa[..words]],
                        p.w,
                        p,
                        candidates,
                    );
                    assert_eq!(ya[..words], yb[..words], "y: {l}/{i}/{candidates}");
                    assert_eq!(xa[..words], xb[..words], "x: {l}/{i}/{candidates}");
                }
            }
        }
    }

    /// The original Rust sampler's 16 * weight attempt cap is kept in the
    /// constant-time pass and in the fallback: on a toy ring of n = 8, weight
    /// 9 can never be reached, so each vector stops after 144 candidates.
    #[test]
    fn the_attempt_cap_matches_the_original() {
        let mut p = HQC_128;
        p.n = 8;
        p.vec_n_size_64 = 1;
        p.barrett_recip = ((1u64 << 32) / 8) as u32;
        for i in 0..50 {
            let s = seed(7, i);
            for weight in [3usize, 8, 9] {
                let (mut yb, mut xb) = ([0u64; 1], [0u64; 1]);
                let mut b = SeedExpander::new(&s);
                orig_rej(&mut b, &mut yb, weight, &p);
                orig_rej(&mut b, &mut xb, weight, &p);
                // 300 candidates cover both capped vectors (2 * 144) in the
                // constant-time pass; 50 force the fallback.
                for candidates in [300, 50] {
                    let (mut ya, mut xa) = ([0u64; 1], [0u64; 1]);
                    sample_fixed_wt_rej_many(
                        &mut SeedExpander::new(&s),
                        &mut [&mut ya, &mut xa],
                        weight,
                        &p,
                        candidates,
                    );
                    assert_eq!((ya, xa), (yb, xb), "seed {i} weight {weight} {candidates}");
                }
            }
        }
    }

    #[test]
    fn rejection_pass_counts_only_stored_bits() {
        let mut v = [0u64];
        // Position 64 is outside this slice and position 63 is repeated.
        let candidates = [64, 0, 0, 63, 0, 0, 63, 0, 0, 0, 0, 0];
        let state = rejection_pass(&mut [&mut v], 2, &HQC_128, &candidates);
        assert_eq!(state, (1, 0, 0));
        assert_eq!(v, [1 << 63 | 1]);
    }

    #[test]
    fn software_products_match_widening_multiply() {
        // Exercise both software paths on hosts with native multiplication.
        let edges = [0, 1, 0xfffe, 0xffff, 0x10000, 0x10001, 0xff_ffff, u32::MAX];
        for a in edges {
            for b in edges.into_iter().chain(
                LEVELS
                    .iter()
                    .flat_map(|p| [p.n as u32, (p.n - p.w_e) as u32, p.barrett_recip]),
            ) {
                let product = u64::from(a) * u64::from(b);
                assert_eq!(mul_by_public_soft(a, b), product);
                assert_eq!(mul_high_halves(a, b), (product >> 32) as u32);
            }
        }
    }

    #[test]
    fn masks() {
        for (a, b) in [(0u32, 0u32), (1, 0), (0, 1), (900, 900), (1 << 30, 3)] {
            assert_eq!(eq_mask(a, b), if a == b { !0 } else { 0 });
            assert_eq!(lt_mask(a, b), if a < b { !0 } else { 0 });
        }
    }
}
