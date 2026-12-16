//! Tests for the incremental (split) encapsulation API.

#![allow(unreachable_pub, reason = "tests")]
#![allow(clippy::unwrap_used, reason = "tests")]

use array::Array;
use ml_kem::{
    incremental::{EncodedHeader, Header},
    *,
};
use serde::Deserialize;
use sha3::{Digest, Sha3_256};
use std::{fs::read_to_string, path::PathBuf};

#[derive(Deserialize)]
struct TestVectorFile {
    groups: Vec<TestGroup>,
}

#[derive(Deserialize)]
struct TestGroup {
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    tests: Vec<TestCase>,
}

#[derive(Deserialize)]
struct TestCase {
    #[serde(with = "hex::serde")]
    seed: Vec<u8>,
    #[serde(with = "hex::serde")]
    m: Vec<u8>,
    #[serde(with = "hex::serde")]
    header: Vec<u8>,
    #[serde(rename = "keyVector", with = "hex::serde")]
    key_vector: Vec<u8>,
    #[serde(with = "hex::serde")]
    c1: Vec<u8>,
    #[serde(with = "hex::serde")]
    c2: Vec<u8>,
    #[serde(with = "hex::serde")]
    k: Vec<u8>,
}

/// Deterministic seed number `n`.
fn seed(n: usize) -> Seed {
    Array::from_fn(|i| u8::try_from((i * 7 + n * 13 + 1) & 0xFF).unwrap())
}

/// Deterministic message number `n`.
fn message(n: usize) -> B32 {
    Array::from_fn(|i| u8::try_from((i * 5 + n * 31 + 3) & 0xFF).unwrap())
}

#[test]
fn libcrux_vectors() {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("tests/incremental.json");
    let tv: TestVectorFile = serde_json::from_str(&read_to_string(p).unwrap()).unwrap();

    let mut ran = 0;
    for tg in &tv.groups {
        for tc in &tg.tests {
            match tg.parameter_set.as_str() {
                "ML-KEM-512" => mlkem512::check_vector(tc),
                "ML-KEM-768" => mlkem768::check_vector(tc),
                "ML-KEM-1024" => mlkem1024::check_vector(tc),
                other => panic!("unknown parameter set {other}"),
            }
            ran += 1;
        }
    }
    assert!(ran >= 30, "only {ran} test vectors ran");
}

macro_rules! incremental_tests {
    ($modname:ident, $p:ty, $c1_len:expr, $c2_len:expr, $kv_len:expr) => {
        mod $modname {
            use super::*;
            use ml_kem::incremental::{Ciphertext1, Ciphertext2, KeyVector};

            type P = $p;

            fn keypair(n: usize) -> (DecapsulationKey<P>, EncapsulationKey<P>) {
                let dk = DecapsulationKey::<P>::from_seed(seed(n));
                let ek = dk.encapsulation_key().clone();
                (dk, ek)
            }

            pub(super) fn check_vector(tc: &TestCase) {
                let dk =
                    DecapsulationKey::<P>::from_seed(Array::try_from(tc.seed.as_slice()).unwrap());
                let ek = dk.encapsulation_key();
                let m: B32 = Array::try_from(tc.m.as_slice()).unwrap();
                let header_bytes: EncodedHeader = Array::try_from(tc.header.as_slice()).unwrap();

                assert_eq!(ek.header().to_bytes().as_slice(), tc.header.as_slice());
                assert_eq!(ek.key_vector().as_slice(), tc.key_vector.as_slice());

                let hdr = Header::<P>::from_bytes(&header_bytes);
                let (c1, state, k) = hdr.encaps1_deterministic(&m);
                assert_eq!(c1.as_slice(), tc.c1.as_slice());
                assert_eq!(k.as_slice(), tc.k.as_slice());

                let vector: KeyVector<P> = Array::try_from(tc.key_vector.as_slice()).unwrap();
                let ek2 = EncapsulationKey::<P>::from_header_and_vector(&hdr, &vector).unwrap();
                assert!(ek2 == *ek);

                let c2 = ek2.encaps2(state).unwrap();
                assert_eq!(c2.as_slice(), tc.c2.as_slice());
                assert_eq!(
                    dk.decapsulate_incremental(&c1, &c2).as_slice(),
                    tc.k.as_slice()
                );
            }

            #[test]
            fn split_matches_one_shot() {
                for n in 0..8 {
                    let (_, ek) = keypair(n);
                    let m = message(n);
                    let (ct, k) = ek.encapsulate_deterministic(&m);
                    let (c1, state, k1) = ek.header().encaps1_deterministic(&m);
                    let c2 = ek.encaps2(state).unwrap();
                    assert_eq!(ct.as_slice(), [c1.as_slice(), c2.as_slice()].concat());
                    assert_eq!(k, k1);
                }
            }

            #[test]
            fn decapsulate_incremental_matches_decapsulate() {
                for n in 0..4 {
                    let (dk, ek) = keypair(n);
                    let (c1, state, k) = ek.header().encaps1_deterministic(&message(n));
                    let c2 = ek.encaps2(state).unwrap();

                    let one_shot = |c1: &Ciphertext1<P>, c2: &Ciphertext2<P>| {
                        let ct = Ciphertext::<P>::try_from(
                            [c1.as_slice(), c2.as_slice()].concat().as_slice(),
                        )
                        .unwrap();
                        dk.decapsulate(&ct)
                    };

                    assert_eq!(dk.decapsulate_incremental(&c1, &c2), k);
                    assert_eq!(one_shot(&c1, &c2), k);

                    let mut bad1 = c1.clone();
                    bad1[n] ^= 1;
                    let r = dk.decapsulate_incremental(&bad1, &c2);
                    assert_eq!(r, one_shot(&bad1, &c2));
                    assert_ne!(r, k);

                    let mut bad2 = c2.clone();
                    bad2[n] ^= 1;
                    let r = dk.decapsulate_incremental(&c1, &bad2);
                    assert_eq!(r, one_shot(&c1, &bad2));
                    assert_ne!(r, k);
                }
            }

            #[test]
            fn header_round_trip() {
                for n in 0..4 {
                    let (_, ek) = keypair(n);
                    let h = ek.header();
                    assert!(Header::<P>::from_bytes(&h.to_bytes()) == h);

                    let ek_bytes = ek.to_bytes();
                    let hb = h.to_bytes();
                    assert_eq!(&hb[..32], &ek_bytes[ek_bytes.len() - 32..]);
                    assert_eq!(&hb[32..], Sha3_256::digest(ek_bytes.as_slice()).as_slice());
                    assert_eq!(ek.key_vector().as_slice(), &ek_bytes[..ek_bytes.len() - 32]);
                }
            }

            #[test]
            fn encaps2_rejects_other_key() {
                let (_, ek_a) = keypair(1);
                let (_, ek_b) = keypair(2);
                let (_, state, _) = ek_a.header().encaps1_deterministic(&message(1));
                assert!(ek_b.encaps2(state).is_err());
            }

            #[test]
            fn encaps2_rejects_tampered_header() {
                let (_, ek) = keypair(1);
                let bytes = ek.header().to_bytes();

                for (index, mask) in [(0usize, 1u8), (31, 0x80), (32, 1), (63, 0x80)] {
                    let mut tampered = bytes;
                    tampered[index] ^= mask;
                    let header = Header::<P>::from_bytes(&tampered);
                    let (_, state, _) = header.encaps1_deterministic(&message(1));
                    assert!(
                        ek.encaps2(state).is_err(),
                        "encaps2 accepted a header tampered at byte {index}"
                    );
                }

                let (_, state, _) = ek.header().encaps1_deterministic(&message(1));
                assert!(ek.encaps2(state).is_ok());
            }

            #[test]
            fn from_header_and_vector_rejects_mismatch() {
                let (_, ek_a) = keypair(1);
                let (_, ek_b) = keypair(2);
                let header = ek_a.header();

                // (a) header of A with the vector of B
                assert!(
                    EncapsulationKey::<P>::from_header_and_vector(&header, &ek_b.key_vector())
                        .is_err()
                );

                // (b) one bit of `h` flipped
                let mut hb = header.to_bytes();
                hb[63] ^= 1;
                let bad = Header::<P>::from_bytes(&hb);
                assert!(
                    EncapsulationKey::<P>::from_header_and_vector(&bad, &ek_a.key_vector())
                        .is_err()
                );

                // (c) one bit of `rho` flipped
                let mut hb = header.to_bytes();
                hb[0] ^= 1;
                let bad = Header::<P>::from_bytes(&hb);
                assert!(
                    EncapsulationKey::<P>::from_header_and_vector(&bad, &ek_a.key_vector())
                        .is_err()
                );

                // (d) coefficients that are not reduced modulo q
                let vector: KeyVector<P> = Array::from_fn(|_| 0xFF);
                assert!(EncapsulationKey::<P>::from_header_and_vector(&header, &vector).is_err());

                // The untouched pair is accepted.
                let ok = EncapsulationKey::<P>::from_header_and_vector(&header, &ek_a.key_vector())
                    .unwrap();
                assert!(ok == ek_a);
            }

            #[test]
            fn encaps1_needs_only_the_header() {
                for n in 0..4 {
                    let (_, ek) = keypair(n);
                    let m = message(n);

                    // Build the header from raw bytes, without asking the key for it.
                    let ek_bytes = ek.to_bytes();
                    let mut header_bytes = EncodedHeader::default();
                    header_bytes[..32].copy_from_slice(&ek_bytes[ek_bytes.len() - 32..]);
                    header_bytes[32..].copy_from_slice(&Sha3_256::digest(ek_bytes.as_slice()));
                    let header = Header::<P>::from_bytes(&header_bytes);

                    let (ct, k) = ek.encapsulate_deterministic(&m);
                    let (c1, _, k1) = header.encaps1_deterministic(&m);
                    assert_eq!(c1.as_slice(), &ct[..c1.len()]);
                    assert_eq!(k1, k);
                }
            }

            #[test]
            fn state_debug_is_opaque() {
                let (_, ek) = keypair(1);
                let (_, state, _) = ek.header().encaps1_deterministic(&message(1));
                assert_eq!(format!("{state:?}"), "EncapsulationState { .. }");
            }

            #[cfg(feature = "getrandom")]
            #[test]
            fn random_round_trip() {
                for _ in 0..16 {
                    let (dk, ek) = P::generate_keypair();
                    let (c1, state, k) = ek.header().encaps1();
                    let c2 = ek.encaps2(state).unwrap();
                    assert_eq!(dk.decapsulate_incremental(&c1, &c2), k);
                }
            }

            #[cfg(feature = "zeroize")]
            #[test]
            fn state_is_zeroize_on_drop() {
                use ml_kem::incremental::EncapsulationState;

                fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
                assert_zeroize_on_drop::<EncapsulationState<P>>();
            }

            #[test]
            fn sizes() {
                assert_eq!(Ciphertext1::<P>::default().len(), $c1_len);
                assert_eq!(Ciphertext2::<P>::default().len(), $c2_len);
                assert_eq!(KeyVector::<P>::default().len(), $kv_len);
                assert_eq!(EncodedHeader::default().len(), 64);
            }
        }
    };
}

incremental_tests!(mlkem512, MlKem512, 640, 128, 768);
incremental_tests!(mlkem768, MlKem768, 960, 128, 1152);
incremental_tests!(mlkem1024, MlKem1024, 1408, 160, 1536);
