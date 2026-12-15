//! Known Answer Tests for HQC-KEM.
//!
//! The vectors are `kats/ref/hqc-*/PQCkemKAT_32.rsp` from the HQC v5.1.0
//! reference implementation. They draw randomness from the NIST AES-256
//! CTR DRBG (`lib/nist-rng`), seeded with each vector's 48-byte seed. All
//! 100 vectors per level are verified.
#![cfg(all(feature = "kgen", feature = "ecap", feature = "dcap"))]

use aes::Aes256Enc;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use hqc_kem::{hqc128, hqc192, hqc256};

/// NIST AES-256 CTR DRBG without derivation function or prediction
/// resistance, as in `randombytes_init(seed, NULL, 256)` and `randombytes`.
struct KatRng {
    key: [u8; 32],
    v: [u8; 16],
}

impl KatRng {
    fn new(seed: &[u8]) -> Self {
        let seed: &[u8; 48] = seed.try_into().expect("48-byte DRBG seed");
        let mut rng = Self {
            key: [0; 32],
            v: [0; 16],
        };
        rng.update(Some(seed));
        rng
    }

    /// Increment V as a 128-bit big-endian counter and encrypt it.
    fn next_block(&mut self, cipher: &Aes256Enc) -> [u8; 16] {
        for byte in self.v.iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
        let mut block = self.v.into();
        cipher.encrypt_block(&mut block);
        block.into()
    }

    fn update(&mut self, provided_data: Option<&[u8; 48]>) {
        let cipher = Aes256Enc::new(&self.key.into());
        let mut temp = [0u8; 48];
        for chunk in temp.chunks_exact_mut(16) {
            chunk.copy_from_slice(&self.next_block(&cipher));
        }
        if let Some(data) = provided_data {
            for (t, d) in temp.iter_mut().zip(data) {
                *t ^= d;
            }
        }
        self.key.copy_from_slice(&temp[..32]);
        self.v.copy_from_slice(&temp[32..]);
    }
}

impl rand::TryRng for KatRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    /// One `randombytes` call: generate, then update with no input.
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        let cipher = Aes256Enc::new(&self.key.into());
        for chunk in dest.chunks_mut(16) {
            let block = self.next_block(&cipher);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        self.update(None);
        Ok(())
    }
}

impl rand::TryCryptoRng for KatRng {}

struct KatVector {
    count: usize,
    seed: Vec<u8>,
    pk: Vec<u8>,
    sk: Vec<u8>,
    ct: Vec<u8>,
    ss: Vec<u8>,
}

/// Parse a KAT .rsp file into all of its test vectors.
fn parse_kat(content: &str) -> Vec<KatVector> {
    let mut vectors = Vec::new();
    let mut current: Option<KatVector> = None;

    for line in content.lines() {
        let line = line.trim();
        if let Some(val) = line.strip_prefix("count = ") {
            if let Some(v) = current.take() {
                vectors.push(v);
            }
            current = Some(KatVector {
                count: val.parse().expect("invalid count"),
                seed: Vec::new(),
                pk: Vec::new(),
                sk: Vec::new(),
                ct: Vec::new(),
                ss: Vec::new(),
            });
        } else if let Some(v) = current.as_mut() {
            if let Some(val) = line.strip_prefix("seed = ") {
                v.seed = hex::decode(val).expect("invalid hex in seed");
            } else if let Some(val) = line.strip_prefix("pk = ") {
                v.pk = hex::decode(val).expect("invalid hex in pk");
            } else if let Some(val) = line.strip_prefix("sk = ") {
                v.sk = hex::decode(val).expect("invalid hex in sk");
            } else if let Some(val) = line.strip_prefix("ct = ") {
                v.ct = hex::decode(val).expect("invalid hex in ct");
            } else if let Some(val) = line.strip_prefix("ss = ") {
                v.ss = hex::decode(val).expect("invalid hex in ss");
            }
        }
    }
    if let Some(v) = current.take() {
        vectors.push(v);
    }
    vectors
}

// Exercise the normal decapsulation entry point with one fixed, invalid ciphertext.
#[test]
#[ignore = "run by the release decoder branch check"]
fn checkct_hqc128_decoder() {
    let vectors = parse_kat(include_str!("../kat/hqc-1.rsp"));
    let case: usize = std::env::var("HQC_CHECKCT_KEY")
        .expect("select a KAT key")
        .parse()
        .expect("KAT key index");
    let dk = hqc128::DecapsulationKey::try_from(vectors[case].sk.as_slice()).expect("KAT key");
    let mut bytes = vectors[0].ct.clone();
    *bytes.last_mut().expect("KAT salt") ^= 1;
    let ct = hqc128::Ciphertext::try_from(bytes.as_slice()).expect("KAT ciphertext length");
    assert_ne!(dk.decapsulate(&ct).as_ref(), vectors[0].ss.as_slice());
}

#[test]
fn test_hqc128_kat() {
    let content = include_str!("../kat/hqc-1.rsp");
    let kats = parse_kat(content);
    assert_eq!(kats.len(), 100, "expected the full official vector set");
    for kat in &kats {
        let c = kat.count;
        let mut rng = KatRng::new(&kat.seed);
        let (ek, dk) = hqc128::generate_key(&mut rng);
        assert_eq!(ek.as_ref(), &kat.pk[..], "HQC-128 pk mismatch at count {c}");
        assert_eq!(dk.as_ref(), &kat.sk[..], "HQC-128 sk mismatch at count {c}");
        let (ct, ss) = ek.encapsulate(&mut rng);
        assert_eq!(ct.as_ref(), &kat.ct[..], "HQC-128 ct mismatch at count {c}");
        assert_eq!(ss.as_ref(), &kat.ss[..], "HQC-128 ss mismatch at count {c}");
        let ss2 = dk.decapsulate(&ct);
        assert_eq!(
            ss.as_ref(),
            ss2.as_ref(),
            "HQC-128 decaps mismatch at count {c}"
        );
    }
}

#[test]
fn test_hqc192_kat() {
    let content = include_str!("../kat/hqc-3.rsp");
    let kats = parse_kat(content);
    assert_eq!(kats.len(), 100, "expected the full official vector set");
    for kat in &kats {
        let c = kat.count;
        let mut rng = KatRng::new(&kat.seed);
        let (ek, dk) = hqc192::generate_key(&mut rng);
        assert_eq!(ek.as_ref(), &kat.pk[..], "HQC-192 pk mismatch at count {c}");
        assert_eq!(dk.as_ref(), &kat.sk[..], "HQC-192 sk mismatch at count {c}");
        let (ct, ss) = ek.encapsulate(&mut rng);
        assert_eq!(ct.as_ref(), &kat.ct[..], "HQC-192 ct mismatch at count {c}");
        assert_eq!(ss.as_ref(), &kat.ss[..], "HQC-192 ss mismatch at count {c}");
        let ss2 = dk.decapsulate(&ct);
        assert_eq!(
            ss.as_ref(),
            ss2.as_ref(),
            "HQC-192 decaps mismatch at count {c}"
        );
    }
}

#[test]
fn test_hqc256_kat() {
    let content = include_str!("../kat/hqc-5.rsp");
    let kats = parse_kat(content);
    assert_eq!(kats.len(), 100, "expected the full official vector set");
    for kat in &kats {
        let c = kat.count;
        let mut rng = KatRng::new(&kat.seed);
        let (ek, dk) = hqc256::generate_key(&mut rng);
        assert_eq!(ek.as_ref(), &kat.pk[..], "HQC-256 pk mismatch at count {c}");
        assert_eq!(dk.as_ref(), &kat.sk[..], "HQC-256 sk mismatch at count {c}");
        let (ct, ss) = ek.encapsulate(&mut rng);
        assert_eq!(ct.as_ref(), &kat.ct[..], "HQC-256 ct mismatch at count {c}");
        assert_eq!(ss.as_ref(), &kat.ss[..], "HQC-256 ss mismatch at count {c}");
        let ss2 = dk.decapsulate(&ct);
        assert_eq!(
            ss.as_ref(),
            ss2.as_ref(),
            "HQC-256 decaps mismatch at count {c}"
        );
    }
}

#[test]
fn test_hqc128_roundtrip() {
    let mut rng = KatRng::new(&[0x01; 48]);
    let (ek, dk) = hqc128::generate_key(&mut rng);
    let mut rng = KatRng::new(&[0x11; 48]);
    let (ct, ss1) = ek.encapsulate(&mut rng);
    let ss2 = dk.decapsulate(&ct);
    assert_eq!(ss1, ss2, "HQC-128 roundtrip failed");
}

#[test]
fn test_hqc192_roundtrip() {
    let mut rng = KatRng::new(&[0x02; 48]);
    let (ek, dk) = hqc192::generate_key(&mut rng);
    let mut rng = KatRng::new(&[0x12; 48]);
    let (ct, ss1) = ek.encapsulate(&mut rng);
    let ss2 = dk.decapsulate(&ct);
    assert_eq!(ss1, ss2, "HQC-192 roundtrip failed");
}

#[test]
fn test_hqc256_roundtrip() {
    let mut rng = KatRng::new(&[0x03; 48]);
    let (ek, dk) = hqc256::generate_key(&mut rng);
    let mut rng = KatRng::new(&[0x13; 48]);
    let (ct, ss1) = ek.encapsulate(&mut rng);
    let ss2 = dk.decapsulate(&ct);
    assert_eq!(ss1, ss2, "HQC-256 roundtrip failed");
}
