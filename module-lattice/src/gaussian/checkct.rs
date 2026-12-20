//! Probes of the uniform sampler and the Gaussian backend selected for this target.
use super::{PHIETA, S2};

/// Exercise the fixed-size uniform-draw stage for the S2 distribution.
pub fn s2_uniform_draws(tail: &[u8; 56]) -> Option<([u64; 8], u8)> {
    S2.uniform(tail)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma")]
/// Exercise all four AVX2 cumulative-distribution lanes.
pub fn cdt(bytes: &[u8; 64]) -> [u64; 4] {
    use super::avx2::{cdt_sampler, to_words};
    to_words(cdt_sampler(bytes))
}

#[cfg(target_arch = "aarch64")]
/// Exercise all four scalar cumulative-distribution lanes.
pub fn cdt(bytes: &[u8; 64]) -> [u64; 4] {
    super::portable::cdt_sampler(bytes)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.1")]
/// Exercise the SSE4.1 response coin with the fixed PHIETA scale.
pub fn bernoulli_phieta(x: i64, bytes: &[u8; 8]) -> u64 {
    super::avx2::rej_bernoulli(x, bytes, PHIETA.inv_square)
}

#[cfg(target_arch = "aarch64")]
/// Exercise the scalar response coin with the fixed PHIETA scale.
pub fn bernoulli_phieta(x: i64, bytes: &[u8; 8]) -> u64 {
    super::portable::rej_bernoulli(x, bytes, PHIETA.inv_square)
}
