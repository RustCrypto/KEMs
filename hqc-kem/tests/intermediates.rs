//! Single-vector checks against the intermediate values of the HQC v5.1.0
//! reference implementation (`kats/ref/hqc-*/intermediates_values`).
//!
//! These fix the KEM inputs (seed_kem, m, salt) directly, so they test key
//! generation, encapsulation and decapsulation without the KAT random number
//! generator.
#![cfg(all(feature = "kgen", feature = "ecap", feature = "dcap"))]

use hqc_kem::{hqc128, hqc192, hqc256};
use sha3::{Digest, Sha3_256};

/// First value of `name` after the `section` heading.
fn value(content: &str, section: &str, name: &str) -> Vec<u8> {
    let start = content.find(section).expect("section present");
    let line = content[start..]
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
        .expect("value present");
    hex::decode(line.trim()).expect("hex value")
}

/// Rejection key J of HQC v5.1: SHA3-256(H(ek) || sigma || c_kem || 0x03).
fn rejection_key(h_ek: &[u8], sigma: &[u8], c_kem: &[u8]) -> Vec<u8> {
    let mut hasher = Sha3_256::new();
    for part in [h_ek, sigma, c_kem, &[0x03]] {
        Digest::update(&mut hasher, part);
    }
    hasher.finalize().to_vec()
}

macro_rules! intermediates_test {
    ($name:ident, $level:ident, $file:literal) => {
        #[test]
        fn $name() {
            let content = include_str!($file);
            let seed_kem: [u8; 32] = value(content, "### KEYGEN", "seed_kem")
                .try_into()
                .expect("32-byte seed");
            let (ek, dk) = $level::generate_key_deterministic(&seed_kem);
            // In v5.1 the decapsulation key is the 32-byte KEM seed.
            assert_eq!($level::SECRET_KEY_SIZE, 32);
            assert_eq!(dk.as_ref(), seed_kem, "dk_kem");
            assert_eq!(
                ek.as_ref(),
                value(content, "### ENCAPS", "ek_kem"),
                "ek_kem"
            );

            let m = value(content, "### ENCAPS", "m");
            let salt: [u8; 16] = value(content, "### ENCAPS", "salt")
                .try_into()
                .expect("16-byte salt");
            let (ct, ss) = ek
                .encapsulate_deterministic(&m, &salt)
                .expect("message size");
            assert_eq!(ct.as_ref(), value(content, "### ENCAPS", "c_kem"), "c_kem");
            assert_eq!(ss.as_ref(), value(content, "### ENCAPS", "K"), "K");

            let ss_decaps = dk.decapsulate(&ct);
            assert_eq!(
                ss_decaps.as_ref(),
                value(content, "### DECAPS", "K_prime"),
                "K_prime"
            );

            // The reference's K_bar is J over the honest ciphertext. A tampered
            // ciphertext must be rejected with J over the tampered bytes.
            let h_ek = value(content, "### ENCAPS", "H(ek_kem)");
            let sigma = value(content, "### DECAPS", "sigma");
            assert_eq!(
                rejection_key(&h_ek, &sigma, ct.as_ref()),
                value(content, "### DECAPS", "K_bar"),
                "K_bar"
            );
            let len = ct.as_ref().len();
            for at in [0, len / 2, len - 1] {
                let mut bad = ct.as_ref().to_vec();
                bad[at] ^= 0x01;
                let bad_ct = $level::Ciphertext::try_from(bad.as_slice()).expect("same length");
                assert_eq!(
                    dk.decapsulate(&bad_ct).as_ref(),
                    rejection_key(&h_ek, &sigma, &bad),
                    "rejection key, byte {at}"
                );
            }
        }
    };
}

intermediates_test!(hqc1_intermediates, hqc128, "../kat/intermediates-hqc-1.txt");
intermediates_test!(hqc3_intermediates, hqc192, "../kat/intermediates-hqc-3.txt");
intermediates_test!(hqc5_intermediates, hqc256, "../kat/intermediates-hqc-5.txt");
