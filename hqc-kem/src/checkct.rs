use crate::params::Buffer;
use crate::{Hqc128Params, HqcParams, gf256, sampling, shake::SeedExpander};

/// Sample a full HQC-128 encryption vector from a secret theta.
pub fn sample_fixed_wt_mod_128(theta: &[u8; 32]) -> <Hqc128Params as HqcParams>::VecN {
    let p = Hqc128Params::params();
    let mut out = <Hqc128Params as HqcParams>::VecN::zeroed();
    sampling::sample_fixed_wt_mod(&mut SeedExpander::new(theta), out.as_mut(), p.w_r, p);
    out
}

/// Multiply two field elements as used by the Reed-Solomon code.
pub fn gf_mul(lhs: u8, rhs: u8) -> u16 {
    gf256::gf_mul(lhs.into(), rhs.into())
}

/// Invert a field element as used by the Reed-Solomon decoder.
pub fn gf_inverse(input: u8) -> u16 {
    gf256::gf_inverse(input.into())
}
