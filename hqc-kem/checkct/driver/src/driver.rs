use crate::rng::{PrivateRng, PublicRng};
use checkct_macros::checkct;
use core::hint::black_box;
use hqc_kem::hqc128;

#[checkct]
pub fn shared_secret_eq() {
    let mut lhs = [0u8; hqc128::SHARED_SECRET_SIZE];
    let mut rhs = [0u8; hqc128::SHARED_SECRET_SIZE];
    PrivateRng.fill_bytes(&mut lhs);
    PrivateRng.fill_bytes(&mut rhs);
    let lhs = hqc128::SharedSecret::try_from(lhs.as_slice()).unwrap();
    let rhs = hqc128::SharedSecret::try_from(rhs.as_slice()).unwrap();
    black_box(lhs == rhs);

    // The generated BINSEC script references the public RNG hook as well.
    black_box(PublicRng.next_u32());
}

#[checkct]
pub fn gf_mul() {
    let mut operands = [0u8; 2];
    PrivateRng.fill_bytes(&mut operands);
    black_box(hqc_kem::checkct::gf_mul(operands[0], operands[1]));
}

#[checkct]
pub fn gf_inverse() {
    let mut operand = [0u8; 1];
    PrivateRng.fill_bytes(&mut operand);
    black_box(hqc_kem::checkct::gf_inverse(operand[0]));
}

#[checkct]
pub fn sample_fixed_wt_mod_128() {
    let mut theta = [0u8; 32];
    PrivateRng.fill_bytes(&mut theta);
    black_box(hqc_kem::checkct::sample_fixed_wt_mod_128(&theta));
}

#[checkct]
pub fn rejection_pass_128() {
    // Keep the full-size Thumb-1 scan well inside the per-entrypoint limit.
    const DRAWS: usize = if cfg!(all(target_arch = "arm", not(target_feature = "thumb2"))) {
        1
    } else {
        3
    };
    let mut candidates = [0u8; 3 * DRAWS];
    PrivateRng.fill_bytes(&mut candidates);
    let mut y = [0u64; 277];
    let mut x = [0u64; 277];
    // With three draws, weight one can fill both vectors and weight two can
    // encounter a duplicate before switching vectors.
    let weight = 1 + (PublicRng.next_u32() as usize & 1);
    let state = hqc_kem::checkct::rejection_pass_128(&mut y, &mut x, &candidates, weight);
    black_box((&y, &x, state));
}
