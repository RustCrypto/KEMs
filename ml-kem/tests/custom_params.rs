//! Regression for custom ciphertext compression widths.

use core::marker::PhantomData;
use ml_kem::{
    B32, Decapsulate, DecapsulationKey, EncapsulationKey, Kem, ParameterSet, Seed,
    array::sizes::{U2, U3, U10, U15, U32, U480, U640, U1120},
};
use module_lattice::{EncodingSize, VectorEncodingSize};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
struct Custom<Du, Dv>(PhantomData<(Du, Dv)>);

impl<Du: VectorEncodingSize<U2>, Dv: EncodingSize> ParameterSet for Custom<Du, Dv> {
    type K = U2;
    type Eta1 = U3;
    type Eta2 = U2;
    type Du = Du;
    type Dv = Dv;
}

impl<Du, Dv> Kem for Custom<Du, Dv>
where
    Du: VectorEncodingSize<U2, EncodedVectorSize = U640> + Ord + Send + Sync,
    Dv: EncodingSize<EncodedPolynomialSize = U480> + Ord + Send + Sync,
{
    type DecapsulationKey = DecapsulationKey<Self>;
    type EncapsulationKey = EncapsulationKey<Self>;
    type CiphertextSize = U1120; // 32 * (2 * 10 + 15) bytes
    type SharedKeySize = U32;
}

#[test]
fn round_trip_with_15_bit_compression() {
    let dk = DecapsulationKey::<Custom<U10, U15>>::from_seed(Seed::default());
    let (ct, shared_key) = dk
        .encapsulation_key()
        .encapsulate_deterministic(&B32::default());
    assert_eq!(dk.decapsulate(&ct), shared_key);
}
