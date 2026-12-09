use crate::Truncate;
use crate::algebra::Field;
use crate::encoding::{ArraySize, Encode, EncodingSize, VectorEncodingSize, pack, unpack};
use array::{Array, typenum::U256};
use core::marker::PhantomData;

/// An integer modulo `2^D`, stored in the coefficient type `F::Int`.
///
/// FIPS 203 uses these integers to represent the output of `Compress_d`.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FixedWidthInt<F: Field, D: EncodingSize> {
    val: F::Int,
    _phantom: PhantomData<D>,
}

impl<F: Field, D: EncodingSize> FixedWidthInt<F, D> {
    /// Keep the low `D` bits of an integer.
    pub fn new(val: F::Int) -> Self {
        let mask = 1u128.unbounded_shl(D::U32).wrapping_sub(1);
        Self {
            val: val & F::Int::truncate(mask),
            _phantom: PhantomData,
        }
    }

    /// Access the underlying integer.
    pub fn value(&self) -> F::Int {
        self.val
    }
}

/// A polynomial whose coefficients are [`FixedWidthInt<F, D>`] values.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FixedWidthPolynomial<F: Field, D: EncodingSize>(pub Array<FixedWidthInt<F, D>, U256>);

impl<F: Field, D: EncodingSize> FixedWidthPolynomial<F, D> {
    /// Create a new polynomial.
    pub const fn new(coeffs: Array<FixedWidthInt<F, D>, U256>) -> Self {
        Self(coeffs)
    }
}

impl<F: Field, D: EncodingSize> Encode<D> for FixedWidthPolynomial<F, D> {
    type EncodedSize = D::EncodedPolynomialSize;

    fn encode(&self) -> Array<u8, Self::EncodedSize> {
        pack::<D, _>(&self.0, |x| x.value().into())
    }

    fn decode(enc: &Array<u8, Self::EncodedSize>) -> Self {
        Self(unpack::<F, D, _>(enc, core::convert::identity))
    }
}

/// A vector of [`FixedWidthPolynomial<F, D>`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FixedWidthVector<F: Field, K: ArraySize, D: EncodingSize>(
    pub Array<FixedWidthPolynomial<F, D>, K>,
);

impl<F: Field, K: ArraySize, D: EncodingSize> FixedWidthVector<F, K, D> {
    /// Create a new vector.
    pub const fn new(polys: Array<FixedWidthPolynomial<F, D>, K>) -> Self {
        Self(polys)
    }
}

impl<F, K, D> Encode<D> for FixedWidthVector<F, K, D>
where
    F: Field,
    K: ArraySize,
    D: VectorEncodingSize<K>,
{
    type EncodedSize = D::EncodedVectorSize;

    fn encode(&self) -> Array<u8, Self::EncodedSize> {
        D::flatten(self.0.iter().map(Encode::encode).collect())
    }

    fn decode(enc: &Array<u8, Self::EncodedSize>) -> Self {
        Self(D::unflatten(enc).map(FixedWidthPolynomial::decode))
    }
}
