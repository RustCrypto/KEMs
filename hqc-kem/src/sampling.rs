/// Fixed-weight vector sampling (official reference @ commit 161cd4f).
///
/// - `sample_fixed_wt_mod`: modular mapping, used in encrypt (r2, e, r1).
/// - `sample_fixed_wt_rej`: rejection sampling, used in keygen (y, x) and
///   in decapsulation (y).
/// - `sample_vect`: uniform random vector via XOF.
///
/// The fixed-weight samplers handle secret data (the decapsulation seed, and
/// theta during the FO re-encryption), so their memory access pattern and
/// control flow depend only on public parameters; see [`set_support`] and
/// [`sample_fixed_wt_rej_many`].
use crate::params::{HqcParameters, MAX_W};
use crate::shake::SeedExpander;
use ctutils::{CtLt, CtSelect};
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
        let n_minus_i = (p.n - i) as u64;
        pos[i] = (((u as u64 * n_minus_i) >> 32) + i as u64) as u32;
    }

    // Dedup (reference `vect_generate_random_support2`): for each i from
    // weight-2 down to 0, if any LATER j holds the same position, set
    // pos[i] = i (keep-last semantics — the direction matters for KAT
    // equivalence whenever a sampling collision occurs).
    for i in (0..weight.saturating_sub(1)).rev() {
        let mut found = 0u32;
        for j in (i + 1)..weight {
            // Constant-time equality check
            let diff = pos[j] ^ pos[i];
            let is_zero = (diff as u64 | (diff as u64).wrapping_neg()) >> 63; // 1 if non-zero
            found |= 1u32.wrapping_sub(is_zero as u32); // 1 if zero (equal)
        }
        let mask = 0u32.wrapping_sub(found & 1);
        pos[i] = (pos[i] & !mask) | (i as u32 & mask);
    }

    // Set bits in output vector. Every position is < n, so it lands in the
    // first `vec_n_size_64` words; `set_support` touches all of them.
    let end = p.vec_n_size_64.min(v.len());
    set_support(&mut v[..end], pos);

    // Zeroize transient secret material (raw XOF bytes and support positions).
    rand_bytes.zeroize();
    pos.zeroize();
}

/// Barrett reduction: val mod n using precomputed reciprocal.
///
/// Avoids variable-time `div` instruction. Uses `floor(2^32 / n)` as reciprocal.
/// Requires val < n * (2^32 / n), which holds for val < 2^24 and n < 2^17.
#[inline]
fn barrett_reduce(val: u32, n: u32, reciprocal: u32) -> u32 {
    let q = ((val as u64 * reciprocal as u64) >> 32) as u32;
    let r = val.wrapping_sub(q.wrapping_mul(n));
    // At most one correction needed: subtract n iff r >= n, selected
    // branchlessly via ctutils (no compare-flag-dependent instruction).
    r.wrapping_sub(u32::ct_select(&n, &0u32, r.ct_lt(&n)))
}

/// All-ones if `a == b`, else zero, by arithmetic only (no comparison flags).
#[inline(always)]
fn eq_mask(a: u64, b: u64) -> u64 {
    let d = a ^ b;
    // (d | -d) has its top bit set iff d != 0.
    ((d | d.wrapping_neg()) >> 63).wrapping_sub(1)
}

/// All-ones if `a < b`, else zero, for `a, b < 2^63`.
#[inline(always)]
fn lt_mask(a: u64, b: u64) -> u64 {
    0u64.wrapping_sub(a.wrapping_sub(b) >> 63)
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
            let position = u64::from(position);
            acc |= eq_mask(position >> 6, j as u64) & (1u64 << (position & 0x3f));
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
/// Reference commit 161cd4f semantics: reads exactly 3 bytes per candidate
/// from the XOF, assembles them little-endian (`b0 | b1<<8 | b2<<16`),
/// rejects candidates >= n_rej, Barrett-reduces, and skips duplicates,
/// giving up on a vector after `16 * weight` candidates. Constant-time; see
/// [`sample_fixed_wt_rej_many`].
pub(crate) fn sample_fixed_wt_rej(
    xof: &mut SeedExpander,
    v: &mut [u64],
    weight: usize,
    p: &HqcParameters,
) {
    sample_fixed_wt_rej_many(xof, &mut [v], weight, p, weight + REJ_MARGIN);
}

/// Sample several fixed-weight vectors, one after another, from one XOF
/// stream, exactly as calling the reference sampler once per vector would.
///
/// The output and the XOF bytes consumed by the samples are identical to the
/// reference's. The difference is how they are computed: the reference loop
/// runs a secret number of times and writes the word a secret position falls
/// in. Here `candidates` candidates (callers pass `outs.len() * weight +`
/// [`REJ_MARGIN`], capped at [`REJ_MAX_CANDIDATES`]) are read in one
/// squeeze, and every candidate is processed the same way: it is offered to
/// every output vector, scanning every word of each, and a mask decides
/// whether it is used (the vector is the one being filled, the candidate is
/// below `n_rej`, and its bit was not yet set). The loop bounds and the
/// addresses touched depend only on `candidates`, `outs.len()` and the vector
/// length.
///
/// Only if the candidates run out before every vector is full, an event of
/// probability below 2^-162 with [`REJ_MARGIN`], does it continue with the
/// reference's variable-time loop on further XOF output, so the result is
/// identical in that case too. The XOF is then left past the bytes read up
/// front rather than just past the last candidate used; no caller reads the
/// XOF after sampling.
fn sample_fixed_wt_rej_many(
    xof: &mut SeedExpander,
    outs: &mut [&mut [u64]],
    weight: usize,
    p: &HqcParameters,
    candidates: usize,
) {
    let n = p.n as u32;
    let n_rej = u64::from(((1u32 << 24) / n) * n);
    // Maximum attempt bound per vector, as in the reference (16x weight).
    let max_iters = (16 * weight) as u64;
    let vectors = outs.len() as u64;
    let words = p.vec_n_size_64;

    for v in outs.iter_mut() {
        let end = words.min(v.len());
        v[..end].fill(0);
    }

    let candidates = candidates.min(REJ_MAX_CANDIDATES);
    let mut rand_bytes = [0u8; 3 * REJ_MAX_CANDIDATES];
    let rand_bytes = &mut rand_bytes[..3 * candidates];
    xof.get_bytes(rand_bytes);

    // Secret state, only ever combined through masks.
    let mut cur = 0u64; // vector being filled; `vectors` once all are full
    let mut count = 0u64; // distinct positions in it so far
    let mut iters = 0u64; // candidates it has consumed

    for i in 0..candidates {
        let b = 3 * i;
        let val = u64::from(rand_bytes[b])
            | (u64::from(rand_bytes[b + 1]) << 8)
            | (u64::from(rand_bytes[b + 2]) << 16);
        let active = lt_mask(cur, vectors);
        let valid = lt_mask(val, n_rej);
        let pos = u64::from(barrett_reduce(val as u32, n, p.barrett_recip));
        let idx = pos >> 6;
        let bit_mask = 1u64 << (pos & 0x3f);
        let take = active & valid;

        // The candidate's word, numbering the words of all output vectors one
        // after another. Comparing each word's number against it, rather than
        // gating each vector on `k == cur`, leaves LLVM no condition on `cur`
        // alone to unswitch the scan on: with a per-vector gate it branched
        // past the scan of every vector but the one being filled, revealing
        // when each vector filled.
        let target = cur * words as u64 + idx;
        let mut already = 0u64;
        for (k, v) in outs.iter_mut().enumerate() {
            let base = (k * words) as u64;
            let end = words.min(v.len());
            for (j, word) in v[..end].iter_mut().enumerate() {
                let hit = take & eq_mask(base + j as u64, target);
                already |= *word & bit_mask & hit;
                *word |= bit_mask & hit;
            }
        }
        // `already` is either 0 or `bit_mask`; fold it to 0/1.
        let is_new = take & eq_mask(already, 0);
        count += is_new & 1;
        iters += active & 1;
        let done = active & (eq_mask(count, weight as u64) | eq_mask(iters, max_iters));
        cur += done & 1;
        count &= !done;
        iters &= !done;
    }
    rand_bytes.zeroize();

    // Probability below 2^-162: finish with the reference loop.
    let cur = cur as usize;
    if cur < outs.len() {
        let (mut count, mut iters) = (count as usize, iters as usize);
        for v in outs[cur..].iter_mut() {
            rej_continue(xof, v, weight, p, &mut count, &mut iters);
            count = 0;
            iters = 0;
        }
    }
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

/// Sample `y` then `x` for PKE key generation, as two consecutive
/// [`sample_fixed_wt_rej`] calls on one XOF would, in one constant-time pass.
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

    /// The reference's 16 * weight attempt cap is kept, inside the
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
    fn masks() {
        for (a, b) in [(0u64, 0u64), (1, 0), (0, 1), (900, 900), (1 << 40, 3)] {
            assert_eq!(eq_mask(a, b), if a == b { !0 } else { 0 });
            assert_eq!(lt_mask(a, b), if a < b { !0 } else { 0 });
        }
    }
}
