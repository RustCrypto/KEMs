//! SHAKE256-based seed expander and domain-separated hash functions.
//!
//! Tracks the official reference at tag v5.1.0: XOF reads
//! are plain sequential squeezes with no 8-byte alignment padding.
//!
//! Domain bytes:
//! - 0x00: G function (SHA3-512)
//! - 0x01: H function (SHA3-256)
//! - 0x02: I function (SHA3-512, PKE keygen)
//! - 0x03: J function (SHA3-256, rejection key)
//! - k (16, 24 or 32): KEM seed expander, `XOF(seed_kem || k)`

use sha3::{Digest, Sha3_256, Sha3_512};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

/// Domain separation bytes.
pub(crate) const DOMAIN_G: u8 = 0x00;
pub(crate) const DOMAIN_H: u8 = 0x01;
pub(crate) const DOMAIN_I: u8 = 0x02;
pub(crate) const DOMAIN_J: u8 = 0x03;

/// SHAKE256-based seed expander (plain sequential squeezing).
pub(crate) struct SeedExpander {
    reader: <Shake256 as ExtendableOutput>::Reader,
}

impl SeedExpander {
    /// Initialize: SHAKE256(seed), then finalize for squeezing.
    pub(crate) fn new(seed: &[u8]) -> Self {
        let mut hasher = Shake256::default();
        hasher.update(seed);
        Self {
            reader: hasher.finalize_xof(),
        }
    }

    /// Initialize for the KEM seed: SHAKE256(seed || k), with k the
    /// Reed-Solomon dimension in bytes (reference `xof_init_dom_sep`).
    pub(crate) fn new_kem(seed: &[u8], k: u8) -> Self {
        let mut hasher = Shake256::default();
        hasher.update(seed);
        hasher.update(&[k]);
        Self {
            reader: hasher.finalize_xof(),
        }
    }

    /// Read bytes from the XOF stream.
    ///
    /// Matches `xof_get_bytes` at reference tag v5.1.0: a plain squeeze with
    /// no alignment padding.
    pub(crate) fn get_bytes(&mut self, output: &mut [u8]) {
        self.reader.read(output);
    }
}

/// G function: `SHA3-512(parts[0] || parts[1] || ... || 0x00)`. Returns 64 bytes.
///
/// Streaming absorption of `parts` is byte-equivalent to hashing their
/// concatenation, without materializing a concatenated buffer.
pub(crate) fn hash_g(parts: &[&[u8]]) -> [u8; 64] {
    let mut hasher = Sha3_512::default();
    for part in parts {
        Update::update(&mut hasher, part);
    }
    Update::update(&mut hasher, &[DOMAIN_G]);
    let result = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&result);
    out
}

/// H function: SHA3-256(data || 0x01). Returns 32 bytes.
pub(crate) fn hash_h(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::default();
    Update::update(&mut hasher, data);
    Update::update(&mut hasher, &[DOMAIN_H]);
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// I function: SHA3-512(data || 0x02). Returns 64 bytes.
pub(crate) fn hash_i(data: &[u8]) -> [u8; 64] {
    let mut hasher = Sha3_512::default();
    Update::update(&mut hasher, data);
    Update::update(&mut hasher, &[DOMAIN_I]);
    let result = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&result);
    out
}

/// J function: `SHA3-256(parts[0] || parts[1] || ... || 0x03)`. Returns 32 bytes.
///
/// Streaming absorption of `parts` is byte-equivalent to hashing their
/// concatenation, without materializing a concatenated buffer.
pub(crate) fn hash_j(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha3_256::default();
    for part in parts {
        Update::update(&mut hasher, part);
    }
    Update::update(&mut hasher, &[DOMAIN_J]);
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        hex::decode_to_slice(s, &mut out).expect("32-byte hex");
        out
    }

    /// Intermediates from the HQC v5.1.0 reference
    /// (`kats/ref/hqc-*/intermediates_values`): k, seed_kem, seed_pke, seed_dk,
    /// seed_ek, sigma.
    const KEYGEN_SEEDS: [(u8, &str, &str, &str, &str, &str); 3] = [
        (
            16,
            "061550234d158c5ec95595fe04ef7a25767f2e24cc2bc479d09d86dc9abcfde7",
            "c9a3a240d0202b43737264e24aa4957a3c5d03508404716d0fb0518c5d674bb1",
            "ff439882e1a325dc5eac4819eb63d183f5e939b075ff9e5b2a920ab0638ac94d",
            "4e81f512aa3b5b34880ba1286e13cb69ddef07e2f1fd8d6cf846df74b96b0448",
            "8588012f32e8f5606fe872664229982d",
        ),
        (
            24,
            "061550234d158c5ec95595fe04ef7a25767f2e24cc2bc479d09d86dc9abcfde7",
            "c05e9134af70cfd415e6999f9a06e6bd779d260715881bcad65917d4258b3a0d",
            "18cebd26cdfb5a37324bd40461dbc9cb7ee1c1b14e8df12eb372da299d3d9ec3",
            "5207820c51c6e2031c295b765a10d86e7315b2a6eb9dcf15d1f9f2fa08d09607",
            "7211bb85730fd1d9acb30e019f8468ccde2a5bb446d8fefc",
        ),
        (
            32,
            "061550234d158c5ec95595fe04ef7a25767f2e24cc2bc479d09d86dc9abcfde7",
            "f314392dcffaf947736ef877197cf48bc1ea6377a79855ade6c123598f3e2b39",
            "b3d54e3cdebe5cb245bf74f45b43e47afcd1ab5086fc6afa86c2615a681d0254",
            "229fc48e7e43e9b17500c90ede1ec1f4abd35ea64a18940869497062dfbc2848",
            "13bb0451229fada2af8ef8011553945ce6e244e6e003e3fcf81924db611325f3",
        ),
    ];

    #[test]
    fn kem_seed_expansion_binds_k() {
        for (k, seed_kem, seed_pke, _, _, sigma) in KEYGEN_SEEDS {
            let mut xof = SeedExpander::new_kem(&hex32(seed_kem), k);
            let mut out = [0u8; 32];
            xof.get_bytes(&mut out);
            assert_eq!(out, hex32(seed_pke), "seed_pke, k = {k}");

            // sigma follows seed_pke in the same stream.
            let mut expected = [0u8; 32];
            hex::decode_to_slice(sigma, &mut expected[..usize::from(k)]).expect("hex");
            let mut out = [0u8; 32];
            xof.get_bytes(&mut out[..usize::from(k)]);
            assert_eq!(out, expected, "sigma, k = {k}");
        }
    }

    #[test]
    fn hash_i_splits_seed_pke() {
        for (k, _, seed_pke, seed_dk, seed_ek, _) in KEYGEN_SEEDS {
            let out = hash_i(&hex32(seed_pke));
            assert_eq!(out[..32], hex32(seed_dk), "k = {k}");
            assert_eq!(out[32..], hex32(seed_ek), "k = {k}");
        }
    }
}
