//! Arithmetic for fully split number-theoretic transforms (NTTs).
//!
//! In a fully split NTT, each coordinate is an element of the coefficient field.
//! Its multiplication operator must implement the product in the transform's
//! chosen representation. Incomplete transforms such as ML-KEM's require a
//! separate base multiplication for each polynomial factor.

use core::ops::{Add, Mul};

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
