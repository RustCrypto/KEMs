use crate::Truncate;
use crate::algebra::Field;
use crate::encoding::{
    ArraySize, Encode, EncodedPolynomial, EncodingSize, VectorEncodingSize, pack, unpack,
};
use array::{
    Array,
    typenum::{B1, IsLessOrEqual, U8, U16, U32, U256},
};
use core::marker::PhantomData;

#[cfg(feature = "ctutils")]
use ctutils::{Choice, CtEq, CtEqSlice};

/// An encoding width whose coefficients fit in `I` and whose packing groups fit in a `u128`.
pub trait FixedWidthSize<I>: EncodingSize {}

impl<D: EncodingSize + IsLessOrEqual<U8, Output = B1>> FixedWidthSize<u8> for D {}
impl<D: EncodingSize + IsLessOrEqual<U16, Output = B1>> FixedWidthSize<u16> for D {}
impl<D: EncodingSize + IsLessOrEqual<U32, Output = B1>> FixedWidthSize<u32> for D where
    D::ByteStep: IsLessOrEqual<U16, Output = B1>
{
}

/// An integer modulo `2^D`, stored in the coefficient type `F::Int`.
///
/// FIPS 203 uses these integers to represent the output of `Compress_d`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FixedWidthInt<F: Field, D: EncodingSize> {
    val: F::Int,
    _phantom: PhantomData<D>,
}

impl<F: Field, D: EncodingSize> FixedWidthInt<F, D> {
    /// Keep the low `D` bits of an integer. The width must fit in `F::Int`.
    pub fn new(val: F::Int) -> Self {
        const {
            assert!(
                D::USIZE <= size_of::<F::Int>() * 8,
                "width exceeds coefficient storage"
            );
        };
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

impl<F: Field, D: EncodingSize> Default for FixedWidthInt<F, D> {
    fn default() -> Self {
        Self::new(F::Int::default())
    }
}

#[cfg(feature = "ctutils")]
impl<F: Field<Int: CtEq>, D: EncodingSize> CtEq for FixedWidthInt<F, D> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.val.ct_eq(&other.val)
    }
}

#[cfg(feature = "ctutils")]
impl<F: Field<Int: CtEq>, D: EncodingSize> CtEqSlice for FixedWidthInt<F, D> {}

/// A polynomial whose coefficients are [`FixedWidthInt<F, D>`] values.
///
/// For secret coefficients, use `CtEq::ct_eq` with the `ctutils` feature.
/// The width must fit the storage integer.
///
/// ```compile_fail
/// use array::typenum::U24;
/// use module_lattice::{Field, FixedWidthPolynomial};
/// fn polynomial<F: Field<Int = u16>>() {
///     let _ = FixedWidthPolynomial::<F, U24>::default();
/// }
/// ```
///
/// Each byte-aligned packing group must also fit in a `u128`.
///
/// ```compile_fail
/// use array::typenum::U17;
/// use module_lattice::{Field, FixedWidthPolynomial};
/// fn polynomial<F: Field<Int = u32>>() {
///     let _ = FixedWidthPolynomial::<F, U17>::default();
/// }
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FixedWidthPolynomial<F: Field, D: FixedWidthSize<F::Int>>(
    pub Array<FixedWidthInt<F, D>, U256>,
);

impl<F: Field, D: FixedWidthSize<F::Int>> FixedWidthPolynomial<F, D> {
    /// Create a new polynomial.
    pub const fn new(coeffs: Array<FixedWidthInt<F, D>, U256>) -> Self {
        Self(coeffs)
    }

    /// Map coefficients to fixed-width integers as they are packed.
    pub fn encode_with<T>(
        coeffs: &Array<T, U256>,
        f: impl Fn(&T) -> FixedWidthInt<F, D>,
    ) -> EncodedPolynomial<D> {
        encode_fixed_width(coeffs, f)
    }

    /// Map each unpacked fixed-width integer directly to its destination coefficient.
    pub fn decode_with<T: Default>(
        enc: &EncodedPolynomial<D>,
        f: impl Fn(FixedWidthInt<F, D>) -> T,
    ) -> Array<T, U256> {
        decode_fixed_width(enc, f)
    }
}

/// Encode a polynomial, mapping each coefficient to its fixed-width value as it is packed.
pub fn encode_fixed_width<F: Field, D: EncodingSize, T>(
    coeffs: &Array<T, U256>,
    f: impl Fn(&T) -> FixedWidthInt<F, D>,
) -> EncodedPolynomial<D> {
    pack::<D, _>(coeffs, |x| f(x).value().into())
}

/// Decode a polynomial, mapping each unpacked fixed-width value directly to its coefficient.
pub fn decode_fixed_width<F: Field, D: EncodingSize, T: Default>(
    enc: &EncodedPolynomial<D>,
    f: impl Fn(FixedWidthInt<F, D>) -> T,
) -> Array<T, U256> {
    unpack::<D, _>(enc, |x| f(FixedWidthInt::new(F::Int::truncate(x))))
}

#[cfg(feature = "ctutils")]
impl<F: Field<Int: CtEq>, D: FixedWidthSize<F::Int>> CtEq for FixedWidthPolynomial<F, D> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

#[cfg(feature = "ctutils")]
impl<F: Field<Int: CtEq>, D: FixedWidthSize<F::Int>> CtEqSlice for FixedWidthPolynomial<F, D> {}

impl<F: Field, D: FixedWidthSize<F::Int>> Encode<D> for FixedWidthPolynomial<F, D> {
    type EncodedSize = D::EncodedPolynomialSize;

    fn encode(&self) -> Array<u8, Self::EncodedSize> {
        Self::encode_with(&self.0, |&x| x)
    }

    fn decode(enc: &Array<u8, Self::EncodedSize>) -> Self {
        Self(Self::decode_with(enc, core::convert::identity))
    }
}

/// A vector of [`FixedWidthPolynomial<F, D>`].
///
/// For secret coefficients, use `CtEq::ct_eq` with the `ctutils` feature.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FixedWidthVector<F: Field, K: ArraySize, D: FixedWidthSize<F::Int>>(
    pub Array<FixedWidthPolynomial<F, D>, K>,
);

impl<F: Field, K: ArraySize, D: FixedWidthSize<F::Int>> FixedWidthVector<F, K, D> {
    /// Create a new vector.
    pub const fn new(polys: Array<FixedWidthPolynomial<F, D>, K>) -> Self {
        Self(polys)
    }
}

#[cfg(feature = "ctutils")]
impl<F: Field<Int: CtEq>, K: ArraySize, D: FixedWidthSize<F::Int>> CtEq
    for FixedWidthVector<F, K, D>
{
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

#[cfg(feature = "ctutils")]
impl<F: Field<Int: CtEq>, K: ArraySize, D: FixedWidthSize<F::Int>> CtEqSlice
    for FixedWidthVector<F, K, D>
{
}

impl<F, K, D> Encode<D> for FixedWidthVector<F, K, D>
where
    F: Field,
    K: ArraySize,
    D: FixedWidthSize<F::Int> + VectorEncodingSize<K>,
{
    type EncodedSize = D::EncodedVectorSize;

    fn encode(&self) -> Array<u8, Self::EncodedSize> {
        D::flatten(self.0.iter().map(Encode::encode).collect())
    }

    fn decode(enc: &Array<u8, Self::EncodedSize>) -> Self {
        Self(D::unflatten(enc).map(FixedWidthPolynomial::decode))
    }
}
