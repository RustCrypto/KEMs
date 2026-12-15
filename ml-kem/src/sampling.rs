//! The parallel samplers build SHAKE states directly, so only the built-in FIPS 202
//! suite can use them. Other suites supply the bytes to the same polynomial samplers.

use crate::{
    B32, Fips202, HashSuite,
    algebra::{self, NttMatrix, NttVector, Vector, sample_ntt, sample_poly_cbd},
    crypto::PrfOutput,
    param::CbdSamplingSize,
};
use array::{Array, ArraySize};
use core::any::TypeId;
use module_lattice::Truncate;

fn is_fips202<S: HashSuite>(_: &S) -> bool {
    TypeId::of::<S>() == TypeId::of::<Fips202>()
}

pub(crate) fn matrix<K: ArraySize>(hashes: &impl HashSuite, rho: &B32) -> NttMatrix<K> {
    if is_fips202(hashes) {
        return algebra::matrix_sample_ntt(rho, false);
    }

    NttMatrix::new(Array::from_fn(|i| {
        NttVector::new(Array::from_fn(|j| {
            let mut xof = hashes.xof(rho, Truncate::truncate(j), Truncate::truncate(i));
            sample_ntt(&mut xof)
        }))
    }))
}

pub(crate) fn noise<Eta: CbdSamplingSize, K: ArraySize>(
    hashes: &impl HashSuite,
    seed: &B32,
    start: u8,
) -> Vector<K> {
    if is_fips202(hashes) {
        return algebra::sample_poly_vec_cbd::<Eta, K>(seed, start);
    }

    Vector::new(Array::from_fn(|i| {
        let offset: u8 = Truncate::truncate(i);
        sample_poly_cbd::<Eta>(&prf::<Eta>(hashes, seed, start + offset))
    }))
}

pub(crate) fn prf<Eta: CbdSamplingSize>(
    hashes: &impl HashSuite,
    seed: &B32,
    nonce: u8,
) -> PrfOutput<Eta> {
    let mut bytes = PrfOutput::<Eta>::default();
    hashes.prf(seed, nonce, &mut bytes);
    bytes
}
