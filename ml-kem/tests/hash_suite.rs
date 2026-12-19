//! Exercise the scalar path against the standard suite, with a distinct rejection secret.
#![cfg(feature = "hazmat")]

use ml_kem::{
    B32, Decapsulate, DecapsulationKey, EncapsulationKey, Fips202, HashSuite, Kem, KeyExport,
    MlKem512, ParameterSet, Seed,
};

#[test]
fn cbd_uses_the_input_length_to_select_eta() {
    for (len, first) in [(128, 1), (192, 3)] {
        let mut bytes = vec![0; len];
        bytes[0] = 0b111;
        bytes[len - 1] = 0x80;
        let mut expected = [0; 256];
        expected[0] = first;
        expected[255] = 3328;
        assert_eq!(ml_kem::sample_poly_cbd(&bytes), Some(expected));
    }
    assert_eq!(ml_kem::sample_poly_cbd(&[0; 160]), None);
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
struct Custom;

impl ParameterSet for Custom {
    type K = <MlKem512 as ParameterSet>::K;
    type Eta1 = <MlKem512 as ParameterSet>::Eta1;
    type Eta2 = <MlKem512 as ParameterSet>::Eta2;
    type Du = <MlKem512 as ParameterSet>::Du;
    type Dv = <MlKem512 as ParameterSet>::Dv;

    fn hash_suite() -> impl HashSuite {
        Self
    }
}

impl Kem for Custom {
    type DecapsulationKey = DecapsulationKey<Self>;
    type EncapsulationKey = EncapsulationKey<Self>;
    type CiphertextSize = <MlKem512 as Kem>::CiphertextSize;
    type SharedKeySize = <MlKem512 as Kem>::SharedKeySize;
}

// Check that batching never silently substitutes SHAKE for a custom PRF or XOF.
thread_local! {
    static CALLS: core::cell::Cell<[usize; 5]> = const { core::cell::Cell::new([0; 5]) };
}

fn record(i: usize) {
    let mut calls = CALLS.get();
    calls[i] += 1;
    CALLS.set(calls);
}

impl HashSuite for Custom {
    type Xof = <Fips202 as HashSuite>::Xof;

    fn g(&self, input: &[&[u8]]) -> (B32, B32) {
        record(0);
        Fips202.g(input)
    }
    fn h(&self, input: &[u8]) -> B32 {
        record(1);
        Fips202.h(input)
    }
    fn j(&self, _: &[&[u8]]) -> B32 {
        record(2);
        [42; 32].into()
    }
    fn prf(&self, seed: &B32, nonce: u8, out: &mut [u8]) {
        record(3);
        Fips202.prf(seed, nonce, out);
    }
    fn xof(&self, rho: &B32, i: u8, j: u8) -> Self::Xof {
        record(4);
        Fips202.xof(rho, i, j)
    }
}

#[test]
fn custom_hashes() {
    let dk = DecapsulationKey::<Custom>::from_seed(Seed::default());
    assert_eq!(CALLS.take(), [1, 1, 0, 4, 4]);
    let standard = DecapsulationKey::<MlKem512>::from_seed(Seed::default());
    let bytes = standard.encapsulation_key().to_bytes();
    assert_eq!(dk.encapsulation_key().to_bytes(), bytes);
    let ek = EncapsulationKey::<Custom>::new(&bytes).unwrap();
    let cached = cfg!(feature = "alloc");
    assert_eq!(CALLS.take(), [0, 1, 0, 0, if cached { 4 } else { 0 }]);
    let expand = if cached { 0 } else { 4 };
    let m = B32::default();
    let (mut ct, ss) = ek.encapsulate_deterministic(&m);
    assert_eq!(
        (ct, ss),
        standard.encapsulation_key().encapsulate_deterministic(&m)
    );
    assert_eq!(CALLS.take(), [1, 0, 0, 5, expand]);
    assert_eq!(dk.decapsulate(&ct), ss);
    assert_eq!(CALLS.take(), [1, 0, 1, 5, expand]);
    ct[0] ^= 1;
    assert_eq!(dk.decapsulate(&ct), [42; 32]);
    assert_eq!(CALLS.take(), [1, 0, 1, 5, expand]);
}
