//! Regression for custom ciphertext compression widths.

use ml_kem::{
    B32, Decapsulate, DecapsulationKey, EncapsulationKey, Kem, ParameterSet, Seed,
    array::sizes::{U2, U3, U10, U15, U32, U1120},
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
struct WideDv;

impl ParameterSet for WideDv {
    type K = U2;
    type Eta1 = U3;
    type Eta2 = U2;
    type Du = U10;
    type Dv = U15;
}

impl Kem for WideDv {
    type DecapsulationKey = DecapsulationKey<Self>;
    type EncapsulationKey = EncapsulationKey<Self>;
    type CiphertextSize = U1120; // 32 * (2 * 10 + 15) bytes
    type SharedKeySize = U32;
}

#[test]
fn round_trip_with_15_bit_compression() {
    let dk = DecapsulationKey::<WideDv>::from_seed(Seed::default());
    let (ct, shared_key) = dk
        .encapsulation_key()
        .encapsulate_deterministic(&B32::default());
    assert_eq!(dk.decapsulate(&ct), shared_key);
}
