use crate::rng::{PrivateRng, PublicRng};
use checkct_macros::checkct;
use core::hint::black_box;

macro_rules! check_encapsulation {
    ($name:ident, $kem:ident, $key_len:expr) => {
        // TODO: enable on RISC-V once full encapsulation fits the analysis budget.
        #[cfg(not(target_arch = "riscv32"))]
        #[checkct]
        pub fn $name() {
            use ml_kem::{B32, EncapsulationKey};

            // The generated BINSEC script references both RNG hooks.
            black_box(PublicRng.next_u32());

            // One accepted public key per parameter set. Keeping rho concrete
            // avoids symbolic SHAKE/rejection sampling during public-key expansion.
            let ek = EncapsulationKey::<ml_kem::$kem>::new(&[0u8; $key_len].into()).unwrap();
            let mut m = B32::default();
            PrivateRng.fill_bytes(&mut m);
            black_box(ek.encapsulate_deterministic(&m));
        }
    };
}

check_encapsulation!(encapsulate_deterministic, MlKem512, 800);
check_encapsulation!(encapsulate_768, MlKem768, 1184);
check_encapsulation!(encapsulate_1024, MlKem1024, 1568);

// Both incremental steps with a secret message. The header and the key come from the same
// concrete public key as above, so the key check in `encaps2` only compares public values.
macro_rules! check_incremental_encapsulation {
    ($name:ident, $kem:ident, $key_len:expr) => {
        // TODO: enable on RISC-V once full encapsulation fits the analysis budget.
        #[cfg(not(target_arch = "riscv32"))]
        #[checkct]
        pub fn $name() {
            use ml_kem::{B32, EncapsulationKey};

            // The generated BINSEC script references both RNG hooks.
            black_box(PublicRng.next_u32());

            let ek = EncapsulationKey::<ml_kem::$kem>::new(&[0u8; $key_len].into()).unwrap();
            let mut m = B32::default();
            PrivateRng.fill_bytes(&mut m);
            let (c1, state, k) = ek.header().encaps1_deterministic(&m);
            black_box((c1, k));
            black_box(ek.encaps2(state).unwrap());
        }
    };
}

check_incremental_encapsulation!(encaps_incremental_512, MlKem512, 800);
check_incremental_encapsulation!(encaps_incremental_768, MlKem768, 1184);
check_incremental_encapsulation!(encaps_incremental_1024, MlKem1024, 1568);

module_lattice::define_field!(KyberField, u16, u32, u64, 3329);
module_lattice::define_field!(DilithiumField, u32, u64, u128, 8_380_417);

#[checkct]
pub fn small_reduce_u16() {
    use module_lattice::Field;
    black_box(PublicRng.next_u32());
    black_box(KyberField::small_reduce(PrivateRng.next_u32() as u16));
}

#[checkct]
pub fn small_reduce_u32() {
    use module_lattice::Field;
    black_box(PublicRng.next_u32());
    black_box(DilithiumField::small_reduce(PrivateRng.next_u32()));
}

// Cover both possible operand orders of the software multiply on RV32I.
#[cfg(all(target_arch = "riscv32", not(target_feature = "m")))]
#[checkct]
pub fn kyber_montgomery_product() {
    use module_lattice::montgomery::Lane;

    black_box(PublicRng.next_u32());
    // Signed 13-bit inputs cover the Kyber coefficients and keep the product
    // within the documented Montgomery reduction bound.
    let a = (PrivateRng.next_u32() as i16) >> 3;
    let b = (PrivateRng.next_u32() as i16) >> 3;
    let product = <i16 as Lane>::widening_mul(a, b);
    black_box(<i16 as Lane>::montgomery_reduce(product, 3329, -3327));
}

// Public key and H(ek) are concrete; s_hat and z are independent secrets.
// Expanded-key import avoids treating key generation's public rho as secret.
macro_rules! check_decapsulation {
    ($name:ident, $kem:ident, $sk_len:expr, $fixture:literal) => {
        // TODO: enable on RISC-V once full decapsulation fits the analysis budget.
        #[cfg(not(target_arch = "riscv32"))]
        #[checkct]
        #[allow(deprecated)]
        pub fn $name() {
            use ml_kem::{Ciphertext, Decapsulate, DecapsulationKey, ExpandedDecapsulationKey};

            let public = include_bytes!($fixture);
            let mut expanded = ExpandedDecapsulationKey::<ml_kem::$kem>::default();
            PrivateRng.fill_bytes(&mut expanded[..$sk_len]);
            expanded[$sk_len..$sk_len + public.len()].copy_from_slice(public);
            PrivateRng.fill_bytes(&mut expanded[$sk_len + public.len()..]);
            let dk = DecapsulationKey::<ml_kem::$kem>::from_expanded(&expanded).unwrap();

            let mut ct = Ciphertext::<ml_kem::$kem>::default();
            PublicRng.fill_bytes(&mut ct);
            black_box(dk.decapsulate(&ct));
        }
    };
}

check_decapsulation!(decapsulate_512, MlKem512, 768, "fixtures/ek512.bin");
check_decapsulation!(decapsulate_768, MlKem768, 1152, "fixtures/ek768.bin");
check_decapsulation!(decapsulate_1024, MlKem1024, 1536, "fixtures/ek1024.bin");
