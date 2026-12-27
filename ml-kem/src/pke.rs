use crate::B32;
use crate::algebra::{
    Ntt, NttInverse, NttMatrix, NttVector, Polynomial, Vector, matrix_multiply, matrix_sample_ntt,
    matrix_transpose_multiply, multiply_accumulate, ntt_vector_add, poly_add, poly_sub, prepare,
    sample_poly_cbd, sample_poly_vec_cbd,
};
use crate::compress::{compress_encode, decode_decompress};
use crate::crypto::{HashSuite, prf_output};
use crate::param::{EncodedDecryptionKey, EncodedEncryptionKey, PkeParams};
use array::{
    Array,
    typenum::{U1, Unsigned},
};
use core::fmt;
use kem::{Ciphertext, InvalidKey};
use module_lattice::{
    VectorEncodingSize,
    ctutils::{Choice, CtEq},
};

#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

/// A `DecryptionKey` provides the ability to generate a new key pair, and decrypt an
/// encrypted value.
#[derive(Clone, Default)]
pub(crate) struct DecryptionKey<P>
where
    P: PkeParams,
{
    s_hat: NttVector<P::K>,
}

// Don't print the secret vector `s_hat`
impl<P> fmt::Debug for DecryptionKey<P>
where
    P: PkeParams,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptionKey").finish_non_exhaustive()
    }
}

impl<P> CtEq for DecryptionKey<P>
where
    P: PkeParams,
{
    fn ct_eq(&self, other: &Self) -> Choice {
        self.s_hat.ct_eq(&other.s_hat)
    }
}

impl<P> Eq for DecryptionKey<P> where P: PkeParams {}
impl<P> PartialEq for DecryptionKey<P>
where
    P: PkeParams,
{
    fn eq(&self, other: &Self) -> bool {
        // Compare decryption keys in constant-time
        self.ct_eq(other).into()
    }
}

#[cfg(feature = "zeroize")]
impl<P> Zeroize for DecryptionKey<P>
where
    P: PkeParams,
{
    fn zeroize(&mut self) {
        self.s_hat.zeroize();
    }
}

impl<P> DecryptionKey<P>
where
    P: PkeParams,
{
    /// Generate a new random decryption key according to the `K-PKE.KeyGen` procedure.
    // Algorithm 12. K-PKE.KeyGen()
    pub(crate) fn generate(d: &B32) -> (Self, EncryptionKey<P>) {
        // Generate random seeds
        let k = P::K::U8;
        let hashes = P::hash_suite();
        let (rho, sigma) = hashes.g(&[&d[..], &[k]]);

        // Sample pseudo-random matrix and vectors
        let A_hat: NttMatrix<P::K> = matrix_sample_ntt(&hashes, &rho);
        let s: Vector<P::K> = sample_poly_vec_cbd::<P::Eta1, P::K>(&hashes, &sigma, 0);
        let e: Vector<P::K> = sample_poly_vec_cbd::<P::Eta1, P::K>(&hashes, &sigma, P::K::U8);

        // NTT the vectors
        let s_hat = s.ntt();
        let e_hat = e.ntt();

        // Compute the public value
        let t_hat = ntt_vector_add(&matrix_multiply(&A_hat.0, &prepare(&s_hat)), &e_hat);

        // Assemble the keys
        let dk = DecryptionKey { s_hat };
        let ek = EncryptionKey {
            t_hat,
            rho,
            #[cfg(feature = "alloc")]
            A_hat,
        };
        (dk, ek)
    }

    /// Decrypt ciphertext to obtain the encrypted value, according to the K-PKE.Decrypt procedure.
    // Algorithm 14. kK-PKE.Decrypt(dk_PKE, c)
    pub(crate) fn decrypt(&self, ciphertext: &Ciphertext<P>) -> B32 {
        let (c1, c2) = P::split_ct(ciphertext);

        let u_hat =
            NttVector::new(P::Du::unflatten(c1).map(|enc| decode_decompress::<P::Du>(enc).ntt()));
        let sTu = multiply_accumulate(&self.s_hat, &prepare(&u_hat)).ntt_inverse();
        let v = decode_decompress::<P::Dv>(c2);
        let w = poly_sub(&v, &sTu);
        compress_encode::<U1>(&w)
    }

    /// Represent this decryption key as a byte array `(s_hat)`
    pub(crate) fn to_bytes(&self) -> EncodedDecryptionKey<P> {
        P::encode_u12(&self.s_hat)
    }

    /// Parse an decryption key from a byte array `(s_hat)`
    pub(crate) fn from_bytes(enc: &EncodedDecryptionKey<P>) -> Self {
        let s_hat = P::decode_u12(enc);
        Self { s_hat }
    }
}

/// An `EncryptionKey` provides the ability to encrypt a value so that it can only be
/// decrypted by the holder of the corresponding decapsulation key.
///
/// No `Default`: the cached matrix must match `rho`.
#[derive(Clone)]
pub(crate) struct EncryptionKey<P>
where
    P: PkeParams,
{
    t_hat: NttVector<P::K>,
    rho: B32,

    /// Public `A_hat` expanded from `rho`, cached because expanding it dominates `encrypt`.
    #[cfg(feature = "alloc")]
    A_hat: NttMatrix<P::K>,
}

// Leaves out `A_hat`, which follows from `rho`
impl<P> fmt::Debug for EncryptionKey<P>
where
    P: PkeParams,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptionKey")
            .field("t_hat", &self.t_hat)
            .field("rho", &self.rho)
            .finish()
    }
}

// Leaves out `A_hat`, which follows from `rho`
impl<P> PartialEq for EncryptionKey<P>
where
    P: PkeParams,
{
    fn eq(&self, other: &Self) -> bool {
        self.t_hat == other.t_hat && self.rho == other.rho
    }
}

impl<P> Eq for EncryptionKey<P> where P: PkeParams {}

impl<P> EncryptionKey<P>
where
    P: PkeParams,
{
    /// Encrypt the specified message for the holder of the corresponding decryption key, using the
    /// provided randomness, according the `K-PKE.Encrypt` procedure.
    pub(crate) fn encrypt(&self, message: &B32, randomness: &B32) -> Ciphertext<P> {
        let hashes = P::hash_suite();
        // Algorithm 14 order: the matrix (steps 4-8) before the secrets (steps 9-17).
        #[cfg(feature = "alloc")]
        let A_hat = &self.A_hat;
        #[cfg(not(feature = "alloc"))]
        let A_hat = &matrix_sample_ntt::<P::K>(&hashes, &self.rho);

        let r = sample_poly_vec_cbd::<P::Eta1, P::K>(&hashes, randomness, 0);
        let r_hat: NttVector<P::K> = r.ntt();
        let r_hat = prepare(&r_hat);

        // Finish the vector half of the ciphertext before building the scalar half.
        let ATr_hat = matrix_transpose_multiply(&A_hat.0, &r_hat);
        let e1 = sample_poly_vec_cbd::<P::Eta2, P::K>(&hashes, randomness, P::K::U8);
        let c1 = P::Du::flatten(Array::from_fn(|i| {
            let u = poly_add(&ATr_hat.0[i].ntt_inverse(), &e1.0[i]);
            compress_encode::<P::Du>(&u)
        }));

        let tTr: Polynomial = multiply_accumulate(&self.t_hat, &r_hat).ntt_inverse();
        let bytes = prf_output::<P::Eta2>(&hashes, randomness, 2 * P::K::U8);
        let e2 = sample_poly_cbd::<P::Eta2>(&bytes);
        let mu = decode_decompress::<U1>(message);
        let v = poly_add(&poly_add(&tTr, &e2), &mu);
        let c2 = compress_encode::<P::Dv>(&v);
        P::concat_ct(c1, c2)
    }

    /// Represent this encryption key as a byte array `(t_hat || rho)`
    pub(crate) fn to_bytes(&self) -> EncodedEncryptionKey<P> {
        let t_hat = P::encode_u12(&self.t_hat);
        P::concat_ek(t_hat, self.rho.clone())
    }

    /// Parse an encryption key from a byte array `(t_hat || rho)`.
    ///
    /// # Errors
    /// Returns [`InvalidKey`] in the event that the key fails the encapsulation key checks
    /// specified in FIPS 203 §7.2.
    pub(crate) fn from_bytes(enc: &EncodedEncryptionKey<P>) -> Result<Self, InvalidKey> {
        let (t_hat_enc, rho) = P::split_ek(enc);
        let t_hat = P::decode_u12(t_hat_enc);

        // Check the candidate encapsulation key is valid using the method specified in FIPS 203
        // §7.2 ML-KEM Encapsulation:
        //
        // > Encapsulation key check. To check a candidate encapsulation key `ek`, perform the
        // > following:
        // >
        // > 1. (Type check) If `ek` is not an array of bytes of length 384𝑘+32 for the value of 𝑘
        // >    specified by the relevant parameter set, then input checking failed.
        // > 2. (Modulus check) Perform the computation:
        // >
        // >    test ← ByteEncode₁₂(ByteDecode₁₂(ek[0:384𝑘]))
        // >
        // >    (see Section 4.2.1). If `test ≠ ek[0∶384𝑘]`, then input checking failed. This
        // >    check ensures that the integers encoded in the public key are in the valid range
        // >    `[0,q-1]`.
        // >
        // > If both checks pass, then `ML-KEM.Encaps` can be run with input `ek`. It is important
        // > to note that this checking process does not guarantee that ek is a properly produced
        // > output of `ML-KEM.KeyGen`.
        // >
        // > `ML-KEM.Encaps` shall not be run with an encapsulation key that has not been checked as
        // > above.
        //
        // #1 is performed by the `EncodedEncryptionKey` type, and the following check vicariously
        // performs #2 by encoding the integer-mod-q array using our implementation of ByteEncode₁₂
        // and comparing the resulting serialization to see if it round-trips. It runs before
        // expanding `A_hat`, so invalid keys are rejected cheaply.
        if P::encode_u12(&t_hat) != *t_hat_enc {
            return Err(InvalidKey);
        }

        Ok(Self {
            t_hat,
            rho: rho.clone(),
            #[cfg(feature = "alloc")]
            A_hat: matrix_sample_ntt(&P::hash_suite(), rho),
        })
    }
}

#[cfg(all(feature = "hazmat", feature = "alloc"))]
impl<P: crate::param::KemParams> crate::EncapsulationKey<P> {
    /// Returns the k × k public matrix A in row-major order (FIPS 203, Section 5.2).
    /// Coefficients are in increasing degree order, reduced modulo 3329.
    pub fn matrix_polynomials(&self) -> impl Iterator<Item = [u16; 256]> + '_ {
        let rows = &self.ek_pke().A_hat.0;
        rows.iter()
            .flat_map(|row| row.0.iter())
            .map(Self::coefficients)
    }

    /// Returns the k polynomials of the public vector t in index order (FIPS 203, Section 5.2).
    /// Coefficients are in increasing degree order, reduced modulo 3329.
    pub fn vector_polynomials(&self) -> impl Iterator<Item = [u16; 256]> + '_ {
        self.ek_pke().t_hat.0.iter().map(Self::coefficients)
    }

    fn coefficients(poly: &crate::algebra::NttPolynomial) -> [u16; 256] {
        poly.ntt_inverse().0.map(|x| x.0).into()
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{MlKem512, MlKem768, MlKem1024};
    use ::kem::Generate;
    use getrandom::{SysRng, rand_core::UnwrapErr};

    #[cfg(all(feature = "hazmat", feature = "alloc"))]
    #[test]
    fn public_polynomials_follow_key_order() {
        let dk = crate::DecapsulationKey::<MlKem512>::from_seed(crate::Seed::default());
        let ek = dk.encapsulation_key();
        let key = ek.ek_pke();
        let [a, b] = &key.A_hat.0.0;
        let [t0, t1] = &key.t_hat.0.0;
        let ntt = |values: [u16; 256]| {
            Polynomial::new(values.map(crate::algebra::Elem::new).into()).ntt()
        };
        let matrix = ek.matrix_polynomials().map(ntt);
        let vector = ek.vector_polynomials().map(ntt);
        assert!(matrix.eq([&a.0[0], &a.0[1], &b.0[0], &b.0[1]].into_iter().cloned()));
        assert!(vector.eq([t0, t1].into_iter().cloned()));
    }

    fn round_trip_test<P>()
    where
        P: PkeParams,
    {
        let mut rng = UnwrapErr(SysRng);
        let d = B32::generate_from_rng(&mut rng);
        let original = B32::default();
        let randomness = B32::default();

        let (dk, ek) = DecryptionKey::<P>::generate(&d);
        let encrypted = ek.encrypt(&original, &randomness);
        let decrypted = dk.decrypt(&encrypted);
        assert_eq!(original, decrypted);
    }

    #[test]
    fn round_trip() {
        round_trip_test::<MlKem512>();
        round_trip_test::<MlKem768>();
        round_trip_test::<MlKem1024>();
    }

    fn codec_test<P>()
    where
        P: PkeParams,
    {
        let mut rng = UnwrapErr(SysRng);
        let d = B32::generate_from_rng(&mut rng);
        let (dk_original, ek_original) = DecryptionKey::<P>::generate(&d);

        let dk_encoded = dk_original.to_bytes();
        let dk_decoded = DecryptionKey::from_bytes(&dk_encoded);
        assert_eq!(dk_original, dk_decoded);

        let ek_encoded = ek_original.to_bytes();
        let ek_decoded = EncryptionKey::from_bytes(&ek_encoded).unwrap();
        assert_eq!(ek_original, ek_decoded);
    }

    #[test]
    fn codec() {
        codec_test::<MlKem512>();
        codec_test::<MlKem768>();
        codec_test::<MlKem1024>();
    }

    #[test]
    fn reject_invalid_encryption_keys() {
        // Create an invalid key: all bytes set to 0xFF
        // When decoded as 12-bit coefficients, this produces values of 0xFFF = 4095 > 3329
        let invalid_key = [0xFF; 1184];
        assert!(EncryptionKey::<MlKem768>::from_bytes(&invalid_key.into()).is_err());
    }

    fn key_inequality_test<P>()
    where
        P: PkeParams,
    {
        let mut rng = UnwrapErr(SysRng);
        let d1 = B32::generate_from_rng(&mut rng);
        let d2 = B32::generate_from_rng(&mut rng);

        let (dk1, _) = DecryptionKey::<P>::generate(&d1);
        let (dk2, _) = DecryptionKey::<P>::generate(&d2);

        // Verify inequality (catches PartialEq mutation that returns true unconditionally)
        assert_ne!(dk1, dk2);
    }

    #[test]
    fn key_inequality() {
        key_inequality_test::<MlKem512>();
        key_inequality_test::<MlKem768>();
        key_inequality_test::<MlKem1024>();
    }

    /// `PartialEq` compares `t_hat` and `rho`.
    #[test]
    fn encryption_key_equality() {
        let (_, ek) = DecryptionKey::<MlKem768>::generate(&B32::from([1; 32]));
        assert_eq!(ek, ek.clone());

        let mut other_rho = ek.clone();
        other_rho.rho[0] ^= 1;
        assert_ne!(ek, other_rho);

        let mut other_t_hat = ek.clone();
        other_t_hat.t_hat.0[0].0[0].0 ^= 1;
        assert_ne!(ek, other_t_hat);
    }

    /// `Debug` matches the former derived output and omits the cache.
    #[test]
    fn encryption_key_debug() {
        extern crate alloc;
        use alloc::format;

        let (_, ek) = DecryptionKey::<MlKem768>::generate(&B32::from([1; 32]));
        let expected = format!(
            "EncryptionKey {{ t_hat: {:?}, rho: {:?} }}",
            ek.t_hat, ek.rho
        );
        assert_eq!(format!("{ek:?}"), expected);
    }
}
