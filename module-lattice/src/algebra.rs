use super::truncate::Truncate;

use array::{Array, ArraySize, typenum::U256};
use core::fmt::Debug;
use core::ops::{Add, Mul, Neg, Sub};
use num_traits::PrimInt;

#[cfg(feature = "ctutils")]
use ctutils::{Choice, CtEq, CtEqSlice};
#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

/// Finite field with efficient modular reduction for lattice-based cryptography.
///
/// [`Elem`] arithmetic uses canonical inputs in `0..Q`. Its addition and
/// subtraction form intermediates up to `2*Q - 1`, which must fit in [`Self::Int`].
/// Its multiplication forms products up to `(Q - 1)^2`, which must fit in
/// [`Self::Long`]. Both reduction methods return canonical representatives.
pub trait Field: Copy + Default + Debug + PartialEq {
    /// Base integer type, able to represent every value in `0..2*Q`.
    type Int: PrimInt + Default + Debug + From<u8> + Into<u128> + Into<Self::Long> + Truncate<u128>;
    /// Integer type wide enough for products of two canonical coefficients.
    type Long: PrimInt + From<Self::Int>;
    /// Integer type for the intermediate products used by Barrett reduction.
    type LongLong: PrimInt;

    /// Field modulus.
    const Q: Self::Int;
    /// Field modulus as [`Self::Long`].
    const QL: Self::Long;
    /// Field modulus as [`Self::LongLong`].
    const QLL: Self::LongLong;

    /// Bit shift used in Barrett reduction.
    const BARRETT_SHIFT: usize;
    /// Precomputed multiplier for Barrett reduction.
    const BARRETT_MULTIPLIER: Self::LongLong;

    /// Reduce `x` in `0..2*Q` to its canonical representative in `0..Q`.
    ///
    /// This bounded reduction supports the intermediates formed by addition,
    /// subtraction, and negation of canonical [`Elem`] values.
    fn small_reduce(x: Self::Int) -> Self::Int;
    /// Reduce `x` in `0..Q^2` to its canonical representative in `0..Q`.
    ///
    /// This range covers products of canonical coefficients. Implementations
    /// may support a larger range, but callers may only rely on this bound.
    fn barrett_reduce(x: Self::Long) -> Self::Int;
}

/// The `define_field` macro creates a zero-sized struct and an implementation of the [`Field`]
/// trait for that struct. The caller supplies these arguments in order:
///
/// * `$field`: The name of the zero-sized struct to create.
/// * `$int`: An unsigned primitive integer type that can represent `2*q - 1`.
/// * `$long`: An unsigned primitive integer type that can represent products below `q^2`.
/// * `$longlong`: An unsigned primitive integer type for the Barrett intermediates below.
/// * `$q`: The prime number that defines the field. Primality is not checked.
/// * An optional sixth argument supplies the generated struct's documentation string.
///
/// # Arithmetic bounds
///
/// The generated [`Field::small_reduce`] subtracts `q` at most once and requires
/// `0 <= x < 2*q`. The generated [`Field::barrett_reduce`] accepts `0 <= x < q^2`.
/// It uses `s = 2*(floor(log2(q)) + 1)` and `b = floor(2^s/q)` to estimate the
/// quotient with `(x*b) >> s`. Since `x < q^2 < 2^s`, the quotient is at most one
/// too small, so a single final subtraction produces a canonical coefficient.
///
/// `$longlong` must hold both `2^s` and `x*b` throughout that input range.
/// The conversions `$int -> $long -> $longlong` must be lossless, and
/// [`Truncate`] must support conversion from `$longlong` to `$int`. The usual
/// `(u16, u32, u64)` and `(u32, u64, u128)` choices meet these requirements when
/// `2*q - 1` fits in `$int`. Values outside these bounds are unsupported.
#[macro_export]
macro_rules! define_field {
    ($field:ident, $int:ty, $long:ty, $longlong:ty, $q:literal) => {
        $crate::define_field!($field, $int, $long, $longlong, $q, "Finite field");
    };
    ($field:ident, $int:ty, $long:ty, $longlong:ty, $q:literal, $doc:expr) => {
        #[doc = $doc]
        #[derive(Copy, Clone, Default, Debug, Eq, PartialEq)]
        pub struct $field;

        impl $crate::Field for $field {
            type Int = $int;
            type Long = $long;
            type LongLong = $longlong;

            const Q: Self::Int = $q;
            const QL: Self::Long = $q;
            const QLL: Self::LongLong = $q;

            #[allow(clippy::as_conversions)]
            const BARRETT_SHIFT: usize = 2 * (Self::Q.ilog2() + 1) as usize;
            #[allow(clippy::integer_division_remainder_used, reason = "constant")]
            const BARRETT_MULTIPLIER: Self::LongLong = (1 << Self::BARRETT_SHIFT) / Self::QLL;

            // Keep reductions available to generic `Elem` arithmetic in downstream crates.
            #[inline]
            fn small_reduce(x: Self::Int) -> Self::Int {
                use $crate::ctutils::{CtLt, CtSelect};
                x - Self::Q.ct_select(&0, x.ct_lt(&Self::Q))
            }

            #[inline]
            fn barrett_reduce(x: Self::Long) -> Self::Int {
                let x: Self::LongLong = x.into();
                let product = x * Self::BARRETT_MULTIPLIER;
                let quotient = product >> Self::BARRETT_SHIFT;
                let remainder = x - quotient * Self::QLL;
                Self::small_reduce($crate::Truncate::truncate(remainder))
            }
        }
    };
}

/// An [`Elem`] is a member of the specified prime-order field.
///
/// Elements can be added, subtracted, multiplied, and negated, and the overloaded operators will
/// ensure both that the integer values remain in the field, and that the reductions are done
/// efficiently.
///
/// Field operations require canonical coefficients in `0..F::Q`. Neither [`Self::new`] nor the
/// public wrapped integer enforces that range.
///
/// For addition and subtraction, a simple conditional subtraction is used; for multiplication,
/// Barrett reduction.
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq)]
pub struct Elem<F: Field>(pub F::Int);

impl<F: Field> Elem<F> {
    /// Wrap `x` without reducing it.
    ///
    /// Field operations require canonical coefficients in `0..F::Q`. Raw
    /// values may be held as scratch storage, but must be reduced before
    /// use in field arithmetic or coefficient encoding.
    pub const fn new(x: F::Int) -> Self {
        Self(x)
    }
}

#[cfg(feature = "ctutils")]
impl<F: Field> CtEq for Elem<F>
where
    F::Int: CtEq,
{
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

#[cfg(feature = "ctutils")]
impl<F: Field<Int: CtEq>> CtEqSlice for Elem<F> {}

#[cfg(feature = "zeroize")]
impl<F: Field> Zeroize for Elem<F>
where
    F::Int: Zeroize,
{
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<F: Field> Neg for Elem<F> {
    type Output = Elem<F>;

    fn neg(self) -> Elem<F> {
        Elem(F::small_reduce(F::Q - self.0))
    }
}

impl<F: Field> Add<Elem<F>> for Elem<F> {
    type Output = Elem<F>;

    fn add(self, rhs: Elem<F>) -> Elem<F> {
        Elem(F::small_reduce(self.0 + rhs.0))
    }
}

impl<F: Field> Sub<Elem<F>> for Elem<F> {
    type Output = Elem<F>;

    fn sub(self, rhs: Elem<F>) -> Elem<F> {
        Elem(F::small_reduce(self.0 + F::Q - rhs.0))
    }
}

impl<F: Field> Mul<Elem<F>> for Elem<F> {
    type Output = Elem<F>;

    fn mul(self, rhs: Elem<F>) -> Elem<F> {
        let lhs: F::Long = self.0.into();
        let rhs: F::Long = rhs.0.into();
        let prod = lhs * rhs;
        Elem(F::barrett_reduce(prod))
    }
}

/// A polynomial represented by `D` coefficients over a prime-order field.
///
/// `D` defaults to [`U256`] for compatibility with existing callers. Addition,
/// subtraction, negation, and multiplication by a field element operate on
/// coefficients and do not choose a polynomial modulus. A transform supplied by
/// [`crate::ntt::NttField`] defines the quotient ring used for polynomial products.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct Polynomial<F: Field, D: ArraySize = U256>(pub Array<Elem<F>, D>);

impl<F: Field, D: ArraySize> Copy for Polynomial<F, D> where Array<Elem<F>, D>: Copy {}

impl<F: Field, D: ArraySize> Polynomial<F, D> {
    /// Create a new polynomial.
    pub const fn new(x: Array<Elem<F>, D>) -> Self {
        Self(x)
    }
}

#[cfg(feature = "zeroize")]
impl<F: Field, D: ArraySize> Zeroize for Polynomial<F, D>
where
    F::Int: Zeroize,
{
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<F: Field, D: ArraySize> Add<&Polynomial<F, D>> for &Polynomial<F, D> {
    type Output = Polynomial<F, D>;

    fn add(self, rhs: &Polynomial<F, D>) -> Polynomial<F, D> {
        Polynomial(
            self.0
                .iter()
                .zip(rhs.0.iter())
                .map(|(&x, &y)| x + y)
                .collect(),
        )
    }
}

impl<F: Field, D: ArraySize> Sub<&Polynomial<F, D>> for &Polynomial<F, D> {
    type Output = Polynomial<F, D>;

    fn sub(self, rhs: &Polynomial<F, D>) -> Polynomial<F, D> {
        Polynomial(
            self.0
                .iter()
                .zip(rhs.0.iter())
                .map(|(&x, &y)| x - y)
                .collect(),
        )
    }
}

impl<F: Field, D: ArraySize> Mul<&Polynomial<F, D>> for Elem<F> {
    type Output = Polynomial<F, D>;

    fn mul(self, rhs: &Polynomial<F, D>) -> Polynomial<F, D> {
        Polynomial(rhs.0.iter().map(|&x| self * x).collect())
    }
}

impl<F: Field, D: ArraySize> Neg for &Polynomial<F, D> {
    type Output = Polynomial<F, D>;

    fn neg(self) -> Polynomial<F, D> {
        Polynomial(self.0.iter().map(|&x| -x).collect())
    }
}

#[cfg(feature = "ctutils")]
impl<F: Field, D: ArraySize> CtEq for Polynomial<F, D>
where
    F::Int: CtEq,
{
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

#[cfg(feature = "ctutils")]
impl<F: Field<Int: CtEq>, D: ArraySize> CtEqSlice for Polynomial<F, D> {}

/// A vector of `K` polynomials, each with `D` coefficients.
///
/// Vectors can be added, subtracted, negated, and multiplied by field elements.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct Vector<F: Field, K: ArraySize, D: ArraySize = U256>(pub Array<Polynomial<F, D>, K>);

impl<F: Field, K: ArraySize, D: ArraySize> Vector<F, K, D> {
    /// Create a new vector.
    pub const fn new(x: Array<Polynomial<F, D>, K>) -> Self {
        Self(x)
    }
}

#[cfg(feature = "zeroize")]
impl<F: Field, K: ArraySize, D: ArraySize> Zeroize for Vector<F, K, D>
where
    F::Int: Zeroize,
{
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<F: Field, K: ArraySize, D: ArraySize> Add<Vector<F, K, D>> for Vector<F, K, D> {
    type Output = Vector<F, K, D>;
    fn add(self, rhs: Vector<F, K, D>) -> Vector<F, K, D> {
        Add::add(&self, &rhs)
    }
}
impl<F: Field, K: ArraySize, D: ArraySize> Add<&Vector<F, K, D>> for &Vector<F, K, D> {
    type Output = Vector<F, K, D>;

    fn add(self, rhs: &Vector<F, K, D>) -> Vector<F, K, D> {
        Vector(
            self.0
                .iter()
                .zip(rhs.0.iter())
                .map(|(x, y)| x + y)
                .collect(),
        )
    }
}

impl<F: Field, K: ArraySize, D: ArraySize> Sub<&Vector<F, K, D>> for &Vector<F, K, D> {
    type Output = Vector<F, K, D>;

    fn sub(self, rhs: &Vector<F, K, D>) -> Vector<F, K, D> {
        Vector(
            self.0
                .iter()
                .zip(rhs.0.iter())
                .map(|(x, y)| x - y)
                .collect(),
        )
    }
}

impl<F: Field, K: ArraySize, D: ArraySize> Mul<&Vector<F, K, D>> for Elem<F> {
    type Output = Vector<F, K, D>;

    fn mul(self, rhs: &Vector<F, K, D>) -> Vector<F, K, D> {
        Vector(rhs.0.iter().map(|x| self * x).collect())
    }
}

impl<F: Field, K: ArraySize, D: ArraySize> Neg for &Vector<F, K, D> {
    type Output = Vector<F, K, D>;

    fn neg(self) -> Vector<F, K, D> {
        Vector(self.0.iter().map(|x| -x).collect())
    }
}

#[cfg(feature = "ctutils")]
impl<F: Field, K: ArraySize, D: ArraySize> CtEq for Vector<F, K, D>
where
    F::Int: CtEq,
{
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

#[cfg(feature = "ctutils")]
impl<F: Field<Int: CtEq>, K: ArraySize, D: ArraySize> CtEqSlice for Vector<F, K, D> {}

/// A polynomial represented by `D` transform-domain field coordinates.
///
/// NTT polynomials can be added and subtracted, negated, and multiplied by scalars.
/// The field selects the multiplication rule via [`MultiplyNtt`]. Fully split
/// transforms can use [`NttPolynomial::pointwise_mul`].
///
/// For fields implementing [`crate::ntt::NttField`], [`crate::ntt::Ntt`] maps
/// coefficient polynomials into this domain and [`crate::ntt::NttInverse`] maps them back.
#[derive(Clone, Default, Debug, Eq, PartialEq)]
pub struct NttPolynomial<F: Field, D: ArraySize = U256>(pub Array<Elem<F>, D>);

impl<F: Field, D: ArraySize> NttPolynomial<F, D> {
    /// Create a new NTT polynomial.
    pub const fn new(x: Array<Elem<F>, D>) -> Self {
        Self(x)
    }
}

impl<F: FullySplitNtt<D>, D: ArraySize> NttPolynomial<F, D> {
    /// Pointwise product of two polynomials in a fully split NTT.
    ///
    /// Use `p * p` when only [`MultiplyNtt`] is known, so the field selects the product.
    ///
    /// ```compile_fail
    /// use module_lattice::{MultiplyNtt, NttPolynomial};
    /// fn square<F: MultiplyNtt>(p: &NttPolynomial<F>) -> NttPolynomial<F> {
    ///     p.pointwise_mul(p)
    /// }
    /// ```
    #[must_use]
    pub fn pointwise_mul(&self, rhs: &Self) -> Self {
        Self(Array::from_fn(|i| self.0[i] * rhs.0[i]))
    }
}

impl<F: Field, D: ArraySize> Add<&NttPolynomial<F, D>> for &NttPolynomial<F, D> {
    type Output = NttPolynomial<F, D>;

    fn add(self, rhs: &NttPolynomial<F, D>) -> NttPolynomial<F, D> {
        NttPolynomial(
            self.0
                .iter()
                .zip(rhs.0.iter())
                .map(|(&x, &y)| x + y)
                .collect(),
        )
    }
}

impl<F: Field, D: ArraySize> Sub<&NttPolynomial<F, D>> for &NttPolynomial<F, D> {
    type Output = NttPolynomial<F, D>;

    fn sub(self, rhs: &NttPolynomial<F, D>) -> NttPolynomial<F, D> {
        NttPolynomial(
            self.0
                .iter()
                .zip(rhs.0.iter())
                .map(|(&x, &y)| x - y)
                .collect(),
        )
    }
}

impl<F: Field, D: ArraySize> Mul<&NttPolynomial<F, D>> for Elem<F> {
    type Output = NttPolynomial<F, D>;

    fn mul(self, rhs: &NttPolynomial<F, D>) -> NttPolynomial<F, D> {
        NttPolynomial(rhs.0.iter().map(|&x| self * x).collect())
    }
}

impl<F, D: ArraySize> Mul<&NttPolynomial<F, D>> for &NttPolynomial<F, D>
where
    F: Field + MultiplyNtt<D>,
{
    type Output = NttPolynomial<F, D>;

    fn mul(self, rhs: &NttPolynomial<F, D>) -> NttPolynomial<F, D> {
        F::multiply_ntt(self, rhs)
    }
}

/// Perform multiplication in a transform domain with `D` coordinates.
///
/// The implementation fixes the factor order and scaling for this field and
/// degree. Distinct representations over the same modulus can use distinct
/// field marker types, so their transformed polynomials cannot be mixed.
pub trait MultiplyNtt<D: ArraySize = U256>: Field {
    /// Multiply two NTT polynomials.
    fn multiply_ntt(
        lhs: &NttPolynomial<Self, D>,
        rhs: &NttPolynomial<Self, D>,
    ) -> NttPolynomial<Self, D>;
}

/// Marks an NTT representation in which each coordinate corresponds to a linear
/// factor of the polynomial modulus. Multiplying corresponding field elements must agree
/// with [`MultiplyNtt::multiply_ntt`].
///
/// ML-DSA uses this representation. ML-KEM represents each quadratic factor
/// with a pair of coordinates and requires a base multiplication on each pair.
pub trait FullySplitNtt<D: ArraySize = U256>: MultiplyNtt<D> {}

impl<F: Field, D: ArraySize> Neg for &NttPolynomial<F, D> {
    type Output = NttPolynomial<F, D>;

    fn neg(self) -> NttPolynomial<F, D> {
        NttPolynomial(self.0.iter().map(|&x| -x).collect())
    }
}

impl<F: Field, D: ArraySize> From<Array<Elem<F>, D>> for NttPolynomial<F, D> {
    fn from(f: Array<Elem<F>, D>) -> NttPolynomial<F, D> {
        NttPolynomial(f)
    }
}

impl<F: Field, D: ArraySize> From<NttPolynomial<F, D>> for Array<Elem<F>, D> {
    fn from(f_hat: NttPolynomial<F, D>) -> Array<Elem<F>, D> {
        f_hat.0
    }
}

#[cfg(feature = "ctutils")]
impl<F: Field, D: ArraySize> CtEq for NttPolynomial<F, D>
where
    F::Int: CtEq,
{
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

#[cfg(feature = "ctutils")]
impl<F: Field<Int: CtEq>, D: ArraySize> CtEqSlice for NttPolynomial<F, D> {}

#[cfg(feature = "zeroize")]
impl<F: Field, D: ArraySize> Zeroize for NttPolynomial<F, D>
where
    F::Int: Zeroize,
{
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// An [`NttVector`] is a vector of polynomials from `T_q` of length `K`.
///
/// NTT vectors can be added and subtracted.  If multiplication is defined for NTT polynomials, then
/// NTT vectors can be multiplied by NTT polynomials, and "multiplied" with each other to produce a
/// dot product.
#[derive(Clone, Default, Debug, Eq, PartialEq)]
pub struct NttVector<F: Field, K: ArraySize, D: ArraySize = U256>(
    pub Array<NttPolynomial<F, D>, K>,
);

impl<F: Field, K: ArraySize, D: ArraySize> NttVector<F, K, D> {
    /// Create a new NTT vector.
    pub const fn new(x: Array<NttPolynomial<F, D>, K>) -> Self {
        Self(x)
    }
}

impl<F: FullySplitNtt<D>, K: ArraySize, D: ArraySize> NttVector<F, K, D> {
    /// Dot product of two vectors in a fully split NTT.
    ///
    /// Use `v * v` when only [`MultiplyNtt`] is known, so each term uses the field's product.
    ///
    /// ```compile_fail
    /// use module_lattice::{ArraySize, MultiplyNtt, NttPolynomial, NttVector};
    /// fn dot<F: MultiplyNtt, K: ArraySize>(v: &NttVector<F, K>) -> NttPolynomial<F> {
    ///     v.pointwise_dot(v)
    /// }
    /// ```
    pub fn pointwise_dot(&self, rhs: &Self) -> NttPolynomial<F, D> {
        let mut sum = NttPolynomial::default();
        for (lhs, rhs) in self.0.iter().zip(&rhs.0) {
            for ((acc, lhs), rhs) in sum.0.iter_mut().zip(&lhs.0).zip(&rhs.0) {
                *acc = *acc + *lhs * *rhs;
            }
        }
        sum
    }
}

#[cfg(feature = "ctutils")]
impl<F: Field, K: ArraySize, D: ArraySize> CtEq for NttVector<F, K, D>
where
    F::Int: CtEq,
{
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

#[cfg(feature = "ctutils")]
impl<F: Field<Int: CtEq>, K: ArraySize, D: ArraySize> CtEqSlice for NttVector<F, K, D> {}

#[cfg(feature = "zeroize")]
impl<F: Field, K: ArraySize, D: ArraySize> Zeroize for NttVector<F, K, D>
where
    F::Int: Zeroize,
{
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<F: Field, K: ArraySize, D: ArraySize> Add<&NttVector<F, K, D>> for &NttVector<F, K, D> {
    type Output = NttVector<F, K, D>;

    fn add(self, rhs: &NttVector<F, K, D>) -> NttVector<F, K, D> {
        NttVector(
            self.0
                .iter()
                .zip(rhs.0.iter())
                .map(|(x, y)| x + y)
                .collect(),
        )
    }
}

impl<F: Field, K: ArraySize, D: ArraySize> Sub<&NttVector<F, K, D>> for &NttVector<F, K, D> {
    type Output = NttVector<F, K, D>;

    fn sub(self, rhs: &NttVector<F, K, D>) -> NttVector<F, K, D> {
        NttVector(
            self.0
                .iter()
                .zip(rhs.0.iter())
                .map(|(x, y)| x - y)
                .collect(),
        )
    }
}

impl<F: Field, K: ArraySize, D: ArraySize> Mul<&NttVector<F, K, D>> for &NttPolynomial<F, D>
where
    for<'a> &'a NttPolynomial<F, D>: Mul<&'a NttPolynomial<F, D>, Output = NttPolynomial<F, D>>,
{
    type Output = NttVector<F, K, D>;

    fn mul(self, rhs: &NttVector<F, K, D>) -> NttVector<F, K, D> {
        NttVector(rhs.0.iter().map(|x| self * x).collect())
    }
}

impl<F: Field, K: ArraySize, D: ArraySize> Mul<&NttVector<F, K, D>> for &NttVector<F, K, D>
where
    for<'a> &'a NttPolynomial<F, D>: Mul<&'a NttPolynomial<F, D>, Output = NttPolynomial<F, D>>,
{
    type Output = NttPolynomial<F, D>;

    fn mul(self, rhs: &NttVector<F, K, D>) -> NttPolynomial<F, D> {
        self.0
            .iter()
            .zip(rhs.0.iter())
            .map(|(x, y)| x * y)
            .fold(NttPolynomial::default(), |x, y| &x + &y)
    }
}

/// A `K x L` matrix of NTT-domain polynomials.
///
/// Each vector represents a row of the matrix, so that multiplying on the right just requires
/// iteration.
///
/// Multiplication on the right by vectors is the only defined operation, and is only defined when
/// multiplication of NTT polynomials is defined.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct NttMatrix<F: Field, K: ArraySize, L: ArraySize, D: ArraySize = U256>(
    pub Array<NttVector<F, L, D>, K>,
);

impl<F: Field, K: ArraySize, L: ArraySize, D: ArraySize> NttMatrix<F, K, L, D> {
    /// Create a new NTT matrix.
    pub const fn new(x: Array<NttVector<F, L, D>, K>) -> Self {
        Self(x)
    }
}

impl<F: Field, K: ArraySize, L: ArraySize, D: ArraySize> Mul<&NttVector<F, L, D>>
    for &NttMatrix<F, K, L, D>
where
    for<'a> &'a NttPolynomial<F, D>: Mul<&'a NttPolynomial<F, D>, Output = NttPolynomial<F, D>>,
{
    type Output = NttVector<F, K, D>;

    fn mul(self, rhs: &NttVector<F, L, D>) -> NttVector<F, K, D> {
        NttVector(self.0.iter().map(|x| x * rhs).collect())
    }
}

#[cfg(feature = "ctutils")]
impl<F: Field, K: ArraySize, L: ArraySize, D: ArraySize> CtEq for NttMatrix<F, K, L, D>
where
    F::Int: CtEq,
{
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

#[cfg(feature = "ctutils")]
impl<F: Field<Int: CtEq>, K: ArraySize, L: ArraySize, D: ArraySize> CtEqSlice
    for NttMatrix<F, K, L, D>
{
}
