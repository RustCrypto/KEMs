//! A custom suite must handle every hash, including calls that the standard suite batches.

use core::cell::RefCell;
use ml_kem::{
    B32, Decapsulate, DecapsulationKey, EncapsulationKey, Fips202, HashSuite, Kem, KeyExport,
    MlKem512, ParameterSet, Seed,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
struct Custom512;

impl ParameterSet for Custom512 {
    type K = <MlKem512 as ParameterSet>::K;
    type Eta1 = <MlKem512 as ParameterSet>::Eta1;
    type Eta2 = <MlKem512 as ParameterSet>::Eta2;
    type Du = <MlKem512 as ParameterSet>::Du;
    type Dv = <MlKem512 as ParameterSet>::Dv;

    fn hash_suite() -> impl HashSuite {
        Traced
    }
}

impl Kem for Custom512 {
    type DecapsulationKey = DecapsulationKey<Self>;
    type EncapsulationKey = EncapsulationKey<Self>;
    type CiphertextSize = <MlKem512 as Kem>::CiphertextSize;
    type SharedKeySize = <MlKem512 as Kem>::SharedKeySize;
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Call {
    G(usize),
    H,
    J,
    Prf(u8, usize),
    Xof(u8, u8),
}

use Call::{G, H, J, Prf, Xof};

thread_local! {
    static CALLS: RefCell<Vec<Call>> = const { RefCell::new(Vec::new()) };
}

fn record(call: Call) {
    CALLS.with_borrow_mut(|calls| calls.push(call));
}

// Sampling order can change without changing the key or ciphertext.
#[track_caller]
fn assert_calls(expected: &[Call]) {
    let mut expected = expected.to_vec();
    let mut actual = CALLS.take();
    expected.sort_unstable();
    actual.sort_unstable();
    assert_eq!(actual, expected);
}

struct Traced;

impl HashSuite for Traced {
    type Xof = <Fips202 as HashSuite>::Xof;

    fn g(&self, inputs: &[&[u8]]) -> (B32, B32) {
        record(G(inputs.iter().map(|part| part.len()).sum()));
        Fips202.g(inputs)
    }

    fn h(&self, input: &[u8]) -> B32 {
        record(H);
        Fips202.h(input)
    }

    fn j(&self, inputs: &[&[u8]]) -> B32 {
        record(J);
        let mut secret = Fips202.j(inputs);
        secret[0] ^= 1;
        secret
    }

    fn prf(&self, seed: &B32, nonce: u8, output: &mut [u8]) {
        record(Prf(nonce, output.len()));
        Fips202.prf(seed, nonce, output);
    }

    fn xof(&self, rho: &B32, i: u8, j: u8) -> Self::Xof {
        record(Xof(i, j));
        Fips202.xof(rho, i, j)
    }
}

#[test]
fn custom_suite_handles_key_generation_import_encapsulation_and_rejection() {
    const MATRIX: [Call; 4] = [Xof(0, 0), Xof(1, 0), Xof(0, 1), Xof(1, 1)];
    const NOISE: [Call; 5] = [
        Prf(0, 192),
        Prf(1, 192),
        Prf(2, 128),
        Prf(3, 128),
        Prf(4, 128),
    ];

    let reference = DecapsulationKey::<MlKem512>::from_seed(Seed::default());
    let dk = DecapsulationKey::<Custom512>::from_seed(Seed::default());
    let mut keygen = vec![G(33), H];
    keygen.extend(MATRIX);
    keygen.extend((0..4).map(|nonce| Prf(nonce, 192)));
    assert_calls(&keygen);
    let encoded = dk.encapsulation_key().to_bytes();
    assert_eq!(encoded, reference.encapsulation_key().to_bytes());

    // With alloc the imported key caches the matrix. Otherwise each encryption expands it.
    let ek = EncapsulationKey::<Custom512>::new(&encoded).unwrap();
    let mut import = Vec::new();
    let mut encrypt = vec![G(64)];
    if cfg!(feature = "alloc") {
        import.extend(MATRIX);
    } else {
        encrypt.extend(MATRIX);
    }
    import.push(H);
    encrypt.extend(NOISE);
    assert_calls(&import);

    let message = B32::default();
    let (mut ct, secret) = ek.encapsulate_deterministic(&message);
    assert_calls(&encrypt);
    let (expected_ct, expected_secret) = reference
        .encapsulation_key()
        .encapsulate_deterministic(&message);
    assert_eq!(ct, expected_ct);
    assert_eq!(secret, expected_secret);

    // Both cases compute J. Only the changed ciphertext selects its modified output.
    let mut decapsulate = encrypt;
    decapsulate.push(J);
    assert_eq!(dk.decapsulate(&ct), secret);
    assert_calls(&decapsulate);

    ct[0] ^= 1;
    let mut rejected = reference.decapsulate(&ct);
    rejected[0] ^= 1;
    assert_eq!(dk.decapsulate(&ct), rejected);
    assert_calls(&decapsulate);
}
