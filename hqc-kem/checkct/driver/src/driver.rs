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

#[cfg(any(
    target_arch = "riscv32",
    target_pointer_width = "64",
    target_feature = "thumb2"
))]
mod primitives {
    use crate::rng::PrivateRng;
    use checkct_macros::checkct;
    use core::hint::black_box;
    use hqc_kem::checkct;

    #[checkct]
    pub fn gf_mul() {
        let mut operands = [0u8; 2];
        PrivateRng.fill_bytes(&mut operands);
        black_box(checkct::gf_mul(operands[0], operands[1]));
    }

    #[checkct]
    pub fn gf_inverse() {
        let mut operand = [0u8; 1];
        PrivateRng.fill_bytes(&mut operand);
        black_box(checkct::gf_inverse(operand[0]));
    }

    #[checkct]
    pub fn sample_fixed_wt_mod_128() {
        let mut theta = [0u8; 32];
        PrivateRng.fill_bytes(&mut theta);
        black_box(checkct::sample_fixed_wt_mod_128(&theta));
    }
}
