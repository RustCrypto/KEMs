//! Number-theoretic transforms (NTTs) and arithmetic in the transform domain.
//!
//! Applications supply their field, transform schedule, coordinate order, and
//! scaling. The traits here connect those choices to polynomial and vector
//! operations. [`crate::montgomery`] supplies scalar arithmetic and twiddle
//! construction; [`crate::simd`] supplies vector arithmetic for implementations
//! with architecture-specific schedules.
//!
//! In a fully split NTT, each coordinate is an element of the coefficient field.
//! Its multiplication operator must implement the product in the transform's
//! chosen representation. Incomplete transforms such as ML-KEM's require a
//! separate base multiplication for each polynomial factor.
//!
//! # Using a field and its transform
//!
//! [`Polynomial`] and [`NttPolynomial`] accept a coefficient count `D`, which
//! defaults to 256. A custom [`NttField`] implementation supplies the forward
//! and inverse transforms, and [`MultiplyNtt`] supplies compatible transformed products.
//! The generic [`pointwise_mul`] and [`pointwise_mul_accumulate`] helpers
//! also accept arrays of other lengths and caller-defined coefficient types.
//!
//! The same multiplication interface works for any [`NttField`]. Both operands
//! must share their field marker and coefficient count, so incompatible
//! transform representations cannot be mixed.
//!
//! ```
//! use module_lattice::{Polynomial, ntt::{Ntt, NttField, NttInverse}};
//!
//! fn multiply<F: NttField>(a: &Polynomial<F>, b: &Polynomial<F>) -> Polynomial<F> {
//!     (&a.ntt() * &b.ntt()).ntt_inverse()
//! }
//! ```

use crate::{ArraySize, MultiplyNtt, NttPolynomial, NttVector, Polynomial, Vector};
use array::{Array, typenum::U256};
use core::ops::{Add, Mul};

/// A field with a fixed transform for polynomials with `D` coefficients.
///
/// The forward and inverse transforms must be inverses on canonical coefficients.
/// Transforming a product must agree with transforming the operands separately
/// and multiplying with [`MultiplyNtt`]. The field fixes the order and scaling
/// of the coordinates, including when multiple CPU implementations are available.
/// It also fixes the polynomial modulus, such as `X^D + 1`. Separate marker
/// types can represent different transforms over the same coefficient field.
pub trait NttField<D: ArraySize = U256>: MultiplyNtt<D> {
    /// Transform a polynomial into the field's NTT representation.
    #[must_use]
    fn forward(f: &Polynomial<Self, D>) -> NttPolynomial<Self, D>;

    /// Write a transform directly into a vector element when supported.
    fn forward_into(f: &Polynomial<Self, D>, out: &mut NttPolynomial<Self, D>) {
        *out = Self::forward(f);
    }

    /// Recover the canonical coefficients of a polynomial.
    #[must_use]
    fn inverse(f: &NttPolynomial<Self, D>) -> Polynomial<Self, D>;
}

/// Forward NTT of a polynomial or each polynomial in a vector.
pub trait Ntt {
    /// Corresponding type in the transform domain.
    type Output;

    /// Apply the field's forward transform.
    #[must_use]
    fn ntt(&self) -> Self::Output;
}

/// Inverse NTT of a polynomial or each polynomial in a vector.
pub trait NttInverse {
    /// Corresponding type in the coefficient domain.
    type Output;

    /// Apply the field's inverse transform.
    #[must_use]
    fn ntt_inverse(&self) -> Self::Output;
}

impl<F: NttField<D>, D: ArraySize> Ntt for Polynomial<F, D> {
    type Output = NttPolynomial<F, D>;

    #[inline]
    fn ntt(&self) -> Self::Output {
        F::forward(self)
    }
}

impl<F: NttField<D>, K: ArraySize, D: ArraySize> Ntt for Vector<F, K, D> {
    type Output = NttVector<F, K, D>;

    #[inline]
    fn ntt(&self) -> Self::Output {
        let mut out = NttVector::default();
        for (dst, src) in out.0.iter_mut().zip(&self.0) {
            F::forward_into(src, dst);
        }
        out
    }
}

impl<F: NttField<D>, D: ArraySize> NttInverse for NttPolynomial<F, D> {
    type Output = Polynomial<F, D>;

    #[inline]
    fn ntt_inverse(&self) -> Self::Output {
        F::inverse(self)
    }
}

impl<F: NttField<D>, K: ArraySize, D: ArraySize> NttInverse for NttVector<F, K, D> {
    type Output = Vector<F, K, D>;

    #[inline]
    fn ntt_inverse(&self) -> Self::Output {
        Vector::new(Array::from_fn(|i| F::inverse(&self.0[i])))
    }
}

/// Multiply corresponding NTT coordinates, as in FIPS 204, Algorithm 45.
#[inline]
pub fn pointwise_mul<T, const N: usize>(lhs: &[T; N], rhs: &[T; N]) -> [T; N]
where
    T: Copy + Mul<Output = T>,
{
    core::array::from_fn(|i| lhs[i] * rhs[i])
}

/// Add the sum of the pointwise products in `terms` to `acc`.
///
/// Initialize `acc` to zero to compute a dot product. Each term is accumulated
/// directly into the output using the coefficient type's addition and multiplication.
#[inline]
pub fn pointwise_mul_accumulate<'a, T, const N: usize>(
    acc: &mut [T; N],
    terms: impl IntoIterator<Item = (&'a [T; N], &'a [T; N])>,
) where
    T: 'a + Copy + Add<Output = T> + Mul<Output = T>,
{
    for (lhs, rhs) in terms {
        for i in 0..N {
            acc[i] = acc[i] + lhs[i] * rhs[i];
        }
    }
}
