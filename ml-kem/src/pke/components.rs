//! Coefficients and randomness for proving an encapsulation.

use crate::{
    B32, EncapsulationKey, HashSuite,
    algebra::{NttInverse, Polynomial, sample_poly_cbd},
    param::{CbdSamplingSize, KemParams},
    sampling,
};
use array::typenum::Unsigned;
use zeroize::Zeroizing;

impl<P: KemParams> EncapsulationKey<P> {
    /// Returns the polynomials of A^T in row-major order followed by those of t.
    /// Each polynomial has 256 coefficients in `0..3329`, in increasing degree order.
    pub fn encryption_polynomials(&self) -> impl Iterator<Item = [u16; 256]> + '_ {
        let key = self.ek_pke();
        (0..P::K::USIZE)
            .flat_map(move |i| key.A_hat.0.iter().map(move |row| &row.0[i]))
            .chain(key.t_hat.0.iter())
            .map(|poly| coefficients(&poly.ntt_inverse()))
    }

    /// Recomputes the samples for a deterministic encapsulation of `m` under this key.
    /// Calls `visit` in nonce order for the k polynomials of y, the k polynomials of e1,
    /// then e2. Each call receives the PRF output and the 256 coefficients sampled from
    /// it in increasing degree order, with negative values represented modulo 3329.
    ///
    /// # Warning
    /// The samples and PRF outputs can reveal the shared key. Keep them as secret as `m`.
    pub fn for_each_encryption_sample(&self, m: &B32, mut visit: impl FnMut(&[u8], &[u16; 256])) {
        let hashes = P::hash_suite();
        let output = Zeroizing::new(hashes.g(&[m, &self.h()]));
        let (_, coins) = &*output;
        let k = P::K::U8;
        for nonce in 0..k {
            sample::<P::Eta1>(&hashes, coins, nonce, &mut visit);
        }
        for nonce in k..=2 * k {
            sample::<P::Eta2>(&hashes, coins, nonce, &mut visit);
        }
    }
}

fn sample<Eta: CbdSamplingSize>(
    hashes: &impl HashSuite,
    coins: &B32,
    nonce: u8,
    visit: &mut impl FnMut(&[u8], &[u16; 256]),
) {
    let bytes = Zeroizing::new(sampling::prf::<Eta>(hashes, coins, nonce));
    let poly = Zeroizing::new(sample_poly_cbd::<Eta>(&bytes));
    let values = Zeroizing::new(coefficients(&poly));
    visit(&bytes, &values);
}

fn coefficients(poly: &Polynomial) -> [u16; 256] {
    core::array::from_fn(|i| poly.0[i].0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DecapsulationKey, Fips202, KeyExport, MlKem512, Seed,
        algebra::{matrix_sample_ntt, sample_poly_vec_cbd},
        param::PkeParams,
    };
    use array::sizes::{U2, U3};

    fn assert_coefficients(actual: &[u16; 256], expected: &Polynomial) {
        for (&value, coefficient) in actual.iter().zip(&expected.0) {
            assert_eq!(value, coefficient.0);
        }
    }

    #[test]
    fn coefficients_match_the_transposed_matrix_and_encoded_vector() {
        let dk = DecapsulationKey::<MlKem512>::from_seed(Seed::default());
        let key = dk.encapsulation_key();
        let encoded = key.to_bytes();
        let (t, rho) = MlKem512::split_ek(&encoded);
        let transposed = matrix_sample_ntt::<U2>(rho, true);
        let t = MlKem512::decode_u12(t);
        let mut polys = key.encryption_polynomials();
        for row in transposed.0.iter().chain([&t]) {
            for poly in &row.0 {
                assert_coefficients(&polys.next().unwrap(), &poly.ntt_inverse());
            }
        }
        assert_eq!(polys.next(), None);
    }

    #[test]
    fn samples_match_batched_noise_and_nonce_order() {
        // ML-KEM-512 uses different widths for y and the errors.
        let dk = DecapsulationKey::<MlKem512>::from_seed(Seed::default());
        let key = dk.encapsulation_key();
        let m = B32::from([42; 32]);
        let (_, coins) = Fips202.g(&[&m, &Fips202.h(&key.to_bytes())]);
        let y = sample_poly_vec_cbd::<U3, U2>(&coins, 0);
        let errors = sample_poly_vec_cbd::<U2, U3>(&coins, 2);
        let mut expected = y.0.iter().chain(&errors.0);
        let mut nonce = 0;
        key.for_each_encryption_sample(&m, |bytes, poly| {
            let mut raw = [0; 192];
            let stream = &mut raw[..if nonce < 2 { 192 } else { 128 }];
            Fips202.prf(&coins, nonce, stream);
            assert_eq!(bytes, stream);
            assert_coefficients(poly, expected.next().unwrap());
            nonce += 1;
        });
        assert_eq!(nonce, 5);
    }
}
