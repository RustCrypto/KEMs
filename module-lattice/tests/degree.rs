//! Exercise the public algebra with non-default polynomial degrees.

use array::{
    Array,
    typenum::{U2, U32, U128},
};
use module_lattice::{
    Elem, FullySplitNtt, MultiplyNtt, NttMatrix, NttPolynomial, NttVector, Polynomial, Vector,
    define_field,
    ntt::{Ntt, NttField, NttInverse},
};

define_field!(TestField, u16, u32, u64, 257);
type Coefficient = Elem<TestField>;

fn power(base: Coefficient, exponent: usize) -> Coefficient {
    (0..exponent).fold(Coefficient::new(1), |acc, _| acc * base)
}

impl MultiplyNtt<U32> for TestField {
    fn multiply_ntt(
        lhs: &NttPolynomial<Self, U32>,
        rhs: &NttPolynomial<Self, U32>,
    ) -> NttPolynomial<Self, U32> {
        lhs.pointwise_mul(rhs)
    }
}

impl FullySplitNtt<U32> for TestField {}

// This deliberately simple transform evaluates at the roots of X^32 + 1.
// In F_257, 81 has order 64, so the 32 roots are 81^(2*i + 1).
// Direct evaluation gives an independent test of the public transform traits;
// it is not a proposed production transform schedule.
impl NttField<U32> for TestField {
    fn forward(f: &Polynomial<Self, U32>) -> NttPolynomial<Self, U32> {
        NttPolynomial(Array::from_fn(|i| {
            let point = power(Coefficient::new(81), 2 * i + 1);
            f.0.iter()
                .rev()
                .fold(Coefficient::new(0), |acc, &x| acc * point + x)
        }))
    }

    fn inverse(f: &NttPolynomial<Self, U32>) -> Polynomial<Self, U32> {
        Polynomial(Array::from_fn(|j| {
            // Orthogonality of the 32 evaluation points isolates coefficient j.
            // Every nonzero point has x^256 = 1, and 32^-1 = -8 = 249 mod 257.
            let sum =
                f.0.iter()
                    .enumerate()
                    .fold(Coefficient::new(0), |acc, (i, &x)| {
                        let point = power(Coefficient::new(81), 2 * i + 1);
                        acc + x * power(point, 256 - j)
                    });
            Coefficient::new(249) * sum
        }))
    }
}

#[test]
fn degree_32_transform_and_product() {
    let a: Polynomial<TestField, U32> = Polynomial(Array::from_fn(|i| {
        Coefficient::new(u16::try_from(7 * i + 1).unwrap())
    }));
    let b: Polynomial<TestField, U32> = Polynomial(Array::from_fn(|i| {
        Coefficient::new(u16::try_from(3 * i + 2).unwrap())
    }));
    assert_eq!(a.ntt().ntt_inverse(), a);

    // Multiplication in the quotient ring folds X^32 to -1. This oracle
    // checks the transform traits and pointwise product against coefficients.
    let mut expected: Polynomial<TestField, U32> = Polynomial::default();
    for i in 0..32 {
        for j in 0..32 {
            let product = a.0[i] * b.0[j];
            if i + j < 32 {
                expected.0[i + j] = expected.0[i + j] + product;
            } else {
                expected.0[i + j - 32] = expected.0[i + j - 32] - product;
            }
        }
    }
    assert_eq!((&a.ntt() * &b.ntt()).ntt_inverse(), expected);

    let vector: Vector<TestField, U2, U32> = Vector([a, b].into());
    let transformed = vector.ntt();
    assert_eq!(transformed.ntt_inverse(), vector);
    assert_eq!(
        transformed.pointwise_dot(&transformed),
        &transformed * &transformed
    );

    let matrix: NttMatrix<TestField, U2, U2, U32> =
        NttMatrix([transformed.clone(), transformed.clone()].into());
    let product: NttVector<TestField, U2, U32> = &matrix * &transformed;
    assert_eq!(product.0[0], transformed.pointwise_dot(&transformed));
    assert_eq!(product.0[1], product.0[0]);
}

#[test]
fn degree_128_storage_and_linear_operations() {
    let a: Polynomial<TestField, U128> = Polynomial(Array::from_fn(|i| {
        Coefficient::new(u16::try_from(i).unwrap())
    }));
    let b = Coefficient::new(2) * &a;
    assert_eq!(&a + &a, b);
    assert_eq!(&b - &a, a);
    assert_eq!(&a + &-&a, Polynomial::default());

    let vector: Vector<TestField, U2, U128> = Vector([a, b].into());
    assert_eq!(&vector - &vector, Vector::default());
}
