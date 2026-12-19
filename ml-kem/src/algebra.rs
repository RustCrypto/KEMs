use crate::{
    B32,
    crypto::{Fips202, HashSuite, PrfOutput, prf_output},
    param::CbdSamplingSize,
};
use array::{Array, ArraySize, typenum::U1};
use module_lattice::{Field, MultiplyNtt, Truncate};
use sha3::digest::XofReader;

mod montgomery;
mod parallel;

pub(crate) use montgomery::{
    PreparedNtt, matrix_multiply, matrix_transpose_multiply, multiply_accumulate, prepare,
};

module_lattice::define_field!(BaseField, u16, u32, u64, 3329);

pub(crate) type Int = <BaseField as Field>::Int;

/// An element of GF(q).
pub(crate) type Elem = module_lattice::Elem<BaseField>;

/// An element of the ring `R_q`, i.e., a polynomial over `Z_q` of degree 255
pub(crate) type Polynomial = module_lattice::Polynomial<BaseField>;

/// A vector of polynomials of length `K`.
pub(crate) type Vector<K> = module_lattice::Vector<BaseField, K>;

/// An element of the ring `T_q` i.e. a tuple of 128 elements of the direct sum components of `T_q`.
pub(crate) type NttPolynomial = module_lattice::NttPolynomial<BaseField>;

/// A vector of K NTT-domain polynomials.
pub(crate) type NttVector<K> = module_lattice::NttVector<BaseField, K>;

/// A K x K matrix of NTT-domain polynomials.  Each vector represents a row of the matrix, so that
/// multiplying on the right just requires iteration.
pub(crate) type NttMatrix<K> = module_lattice::NttMatrix<BaseField, K, K>;

/// SHAKE128 rate in bytes. It is a multiple of 3, so every block holds whole 3-byte groups.
const SHAKE128_BLOCK_SIZE: usize = 168;

/// Algorithm 7: `SampleNTT(B)`
///
/// The XOF output is consumed in whole SHAKE128 blocks: three blocks yield 256 accepted
/// coefficients except with small probability, after which blocks are squeezed one at a time.
/// The XOF input is the public seed `rho`, so the data-dependent loop does not leak secrets.
pub(crate) fn sample_ntt(B: &mut impl XofReader) -> NttPolynomial {
    let mut coeffs = [Elem::new(0); 256];

    let mut bytes = [0u8; 3 * SHAKE128_BLOCK_SIZE];
    B.read(&mut bytes);
    let mut n = rej_uniform(&mut coeffs, 0, &bytes);

    while n < coeffs.len() {
        let mut block = [0u8; SHAKE128_BLOCK_SIZE];
        B.read(&mut block);
        n = rej_uniform(&mut coeffs, n, &block);
    }

    NttPolynomial::new(coeffs.into())
}

/// Parse `bytes` into 12-bit candidates, append those below `q` to `coeffs[n..]`, and return the
/// new number of coefficients (Algorithm 7, steps 3-15).
fn rej_uniform(coeffs: &mut [Elem; 256], mut n: usize, bytes: &[u8]) -> usize {
    for b in bytes.chunks_exact(3) {
        let d1 = Int::from(b[0]) + ((Int::from(b[1]) & 0xf) << 8);
        let d2 = (Int::from(b[1]) >> 4) + (Int::from(b[2]) << 4);

        for d in [d1, d2] {
            let Some(slot) = coeffs.get_mut(n) else {
                return n;
            };
            // A rejected candidate leaves its slot available for the next write.
            *slot = Elem::new(d);
            n += usize::from(d < BaseField::Q);
        }
    }

    n
}

// The parallel samplers build SHAKE states directly. Only the built-in suite can use them.
fn is_fips202<S: HashSuite>(_: &S) -> bool {
    use core::any::TypeId;
    TypeId::of::<S>() == TypeId::of::<Fips202>()
}

pub(crate) fn matrix_sample_ntt<K: ArraySize>(hashes: &impl HashSuite, rho: &B32) -> NttMatrix<K> {
    if is_fips202(hashes) {
        return parallel::matrix_sample_ntt(rho, false);
    }
    NttMatrix::new(Array::from_fn(|i| {
        NttVector::new(Array::from_fn(|j| {
            sample_ntt(&mut hashes.xof(rho, Truncate::truncate(j), Truncate::truncate(i)))
        }))
    }))
}

/// Algorithm 8: `SamplePolyCBD_eta(B)`
///
/// Bits are summed in parallel within a word (SWAR), as in the CRYSTALS-Kyber reference code.
/// Each `eta` bytes hold four coefficients.
///
/// The PRF output is secret, so each coefficient is computed arithmetically: no memory access
/// or branch depends on the sampled bits (in particular, there is no lookup table).
#[allow(clippy::cast_possible_truncation, reason = "x and y are at most eta")]
pub(crate) fn sample_poly_cbd<Eta>(B: &PrfOutput<Eta>) -> Polynomial
where
    Eta: CbdSamplingSize,
{
    let eta = Eta::USIZE;
    let ones: u32 = (0..8).fold(0, |m, k| m | (1 << (k * eta)));
    let field: u32 = (1 << eta) - 1;

    let mut f = [0i16; 256];
    for (bytes, coeffs) in B.chunks_exact(eta).zip(f.chunks_exact_mut(4)) {
        let t = bytes
            .iter()
            .rev()
            .fold(0u32, |t, &b| (t << 8) | u32::from(b));
        let d = (0..eta).fold(0, |d, k| d + ((t >> k) & ones));

        for (j, c) in coeffs.iter_mut().enumerate() {
            let x = (d >> (2 * eta * j)) & field;
            let y = (d >> (2 * eta * j + eta)) & field;
            *c = x as i16 - y as i16;
        }
    }

    Polynomial::new(montgomery::canonicalize(&f))
}

pub(crate) fn sample_poly_vec_cbd<Eta, K>(
    hashes: &impl HashSuite,
    sigma: &B32,
    start_n: u8,
) -> Vector<K>
where
    Eta: CbdSamplingSize,
    K: ArraySize,
{
    if is_fips202(hashes) {
        return parallel::sample_poly_vec_cbd::<Eta, K>(sigma, start_n);
    }
    Vector::new(Array::from_fn(|i| {
        let offset: u8 = Truncate::truncate(i);
        sample_poly_cbd::<Eta>(&prf_output::<Eta>(hashes, sigma, start_n + offset))
    }))
}

/// Algorithm 6: `ByteDecode_12` on the 384 bytes of one polynomial, written to `out`.
///
/// Each value is reduced modulo `q`, as the algorithm requires for `d = 12`. The input can be a
/// secret key, so the reduction is arithmetic. Sixteen coefficients are in flight at a time, which
/// keeps the stack frame small.
#[allow(clippy::cast_possible_wrap, reason = "Q is below 2^15")]
#[allow(clippy::cast_sign_loss, reason = "the value is in [0, q)")]
#[inline(never)]
pub(crate) fn byte_decode_12(bytes: &[u8], out: &mut NttPolynomial) {
    const Q: i16 = BaseField::Q as i16;
    debug_assert_eq!(bytes.len(), 384);

    for (coefficients, bytes) in out.0.chunks_exact_mut(16).zip(bytes.chunks_exact(24)) {
        // A 12-bit value less `q` is in `[-q, q)`.
        let mut f = [0i16; 16];
        for (pair, b) in f.chunks_exact_mut(2).zip(bytes.chunks_exact(3)) {
            pair[0] = (i16::from(b[0]) | (i16::from(b[1] & 0xf) << 8)) - Q;
            pair[1] = (i16::from(b[1] >> 4) | (i16::from(b[2]) << 4)) - Q;
        }
        // The masks are opaque, as in `canonicalize`, so that no select is formed from them.
        let mut masks = f.map(|x| x >> 15);
        core::hint::black_box(&mut masks);
        for ((coefficient, x), mask) in coefficients.iter_mut().zip(f).zip(masks) {
            *coefficient = Elem::new((x + (mask & Q)) as u16);
        }
    }
}

/// The Number Theoretic Transform (NTT) is a variant of the Discrete Fourier Transform (DFT)
/// defined over a finite field that turns costly polynomial multiplications into simple
/// coefficient-wise multiplications modulo a fixed prime.
pub(crate) trait Ntt {
    type Output;
    fn ntt(&self) -> Self::Output;
}

/// Algorithm 9: `NTT`
impl Ntt for Polynomial {
    type Output = NttPolynomial;

    fn ntt(&self) -> NttPolynomial {
        montgomery::ntt(&self.0)
    }
}

impl<K: ArraySize> Ntt for Vector<K> {
    type Output = NttVector<K>;

    fn ntt(&self) -> NttVector<K> {
        NttVector::new(Array::from_fn(|i| self.0[i].ntt()))
    }
}

/// `a + b` in `R_q`.
pub(crate) fn poly_add(a: &Polynomial, b: &Polynomial) -> Polynomial {
    Polynomial::new(montgomery::add(&a.0, &b.0))
}

/// `a - b` in `R_q`.
pub(crate) fn poly_sub(a: &Polynomial, b: &Polynomial) -> Polynomial {
    Polynomial::new(montgomery::sub(&a.0, &b.0))
}

/// `a + b` for vectors over `T_q`.
pub(crate) fn ntt_vector_add<K: ArraySize>(a: &NttVector<K>, b: &NttVector<K>) -> NttVector<K> {
    NttVector::new(Array::from_fn(|i| {
        NttPolynomial::new(montgomery::add(&a.0[i].0, &b.0[i].0))
    }))
}

/// The inverse NTT is the reverse of the Number Theoretic Transform, converting coefficient-wise
/// products back into standard polynomial form while preserving correctness modulo the same prime.
#[allow(clippy::module_name_repetitions)]
pub(crate) trait NttInverse {
    type Output;
    fn ntt_inverse(&self) -> Self::Output;
}

/// Algorithm 10: `NTT^{-1}`
impl NttInverse for NttPolynomial {
    type Output = Polynomial;

    fn ntt_inverse(&self) -> Polynomial {
        Polynomial::new(montgomery::ntt_inverse(&self.0))
    }
}

impl<K: ArraySize> NttInverse for NttVector<K> {
    type Output = Vector<K>;

    fn ntt_inverse(&self) -> Vector<K> {
        Vector::new(Array::from_fn(|i| self.0[i].ntt_inverse()))
    }
}

/// Algorithm 11: `MultiplyNTTs`
impl MultiplyNtt for BaseField {
    fn multiply_ntt(lhs: &NttPolynomial, rhs: &NttPolynomial) -> NttPolynomial {
        let lhs = NttVector::<U1>::new(Array([lhs.clone()]));
        multiply_accumulate(&lhs, &Array([PreparedNtt::new(rhs)]))
    }
}

/// Since the powers of zeta used in the `NTT` and `MultiplyNTTs` are fixed, we use pre-computed
/// tables to avoid the need to compute the exponentiations at runtime.
///
/// * `ZETA_POW_BITREV[i] = zeta^{BitRev_7(i)}`
/// * `GAMMA[i] = zeta^{2 BitRev_7(i) + 1}`
///
/// Note that the const environment here imposes some annoying conditions.  Because operator
/// overloading can't be const, we have to do all the reductions here manually.  Because `for` loops
/// are forbidden in `const` functions, we do them manually with `while` loops.
///
/// The values computed here match those provided in Appendix A of FIPS 203.
/// `ZETA_POW_BITREV` corresponds to the first table, and `GAMMA` to the second table.
#[allow(clippy::integer_division_remainder_used, reason = "constant")]
const ZETA_POW_BITREV: [Elem; 128] = {
    const ZETA: u64 = 17;

    const fn bitrev7(x: usize) -> usize {
        ((x >> 6) % 2)
            | (((x >> 5) % 2) << 1)
            | (((x >> 4) % 2) << 2)
            | (((x >> 3) % 2) << 3)
            | (((x >> 2) % 2) << 4)
            | (((x >> 1) % 2) << 5)
            | ((x % 2) << 6)
    }

    // Compute the powers of zeta
    let mut pow = [Elem::new(0); 128];
    let mut i = 0;
    let mut curr = 1u64;

    while i < 128 {
        pow[i] = Elem::new((curr & 0xFFFF) as u16);
        i += 1;
        curr = (curr * ZETA) % BaseField::QLL;
    }

    // Reorder the powers according to bitrev7
    let mut pow_bitrev = [Elem::new(0); 128];
    let mut i = 0;
    while i < 128 {
        pow_bitrev[i] = pow[bitrev7(i)];
        i += 1;
    }
    pow_bitrev
};

#[allow(clippy::integer_division_remainder_used, reason = "constant")]
const GAMMA: [Elem; 128] = {
    const ZETA: u64 = 17;
    let mut gamma = [Elem::new(0); 128];
    let mut i = 0;
    while i < 128 {
        let zpr = ZETA_POW_BITREV[i].0 as u64;
        let g = (zpr * zpr * ZETA) % BaseField::QLL;
        gamma[i] = Elem::new((g & 0xFFFF) as u16);
        i += 1;
    }
    gamma
};

#[cfg(test)]
mod test {
    use super::{
        Array, B32, BaseField, Elem, Field, Int, Ntt, NttInverse, NttMatrix, NttPolynomial,
        NttVector, Polynomial, U1,
    };
    use crate::crypto::{PRF, XOF};
    use array::{
        ArraySize, Flatten,
        typenum::{U2, U3, U8, U256},
    };

    /// A polynomial with only a scalar component, to make simple test cases
    fn const_ntt(x: Int) -> NttPolynomial {
        let mut p = Polynomial::default();
        p.0[0] = Elem::new(x);
        p.ntt()
    }

    /// Multiplication in `R_q`, modulo X^256 + 1
    fn poly_mul(lhs: &Polynomial, rhs: &Polynomial) -> Polynomial {
        let mut out = Polynomial::default();
        for (i, x) in lhs.0.iter().enumerate() {
            for (j, y) in rhs.0.iter().enumerate() {
                let (sign, index) = if i + j < 256 {
                    (Elem::new(1), i + j)
                } else {
                    (Elem::new(BaseField::Q - 1), i + j - 256)
                };

                out.0[index] = out.0[index] + (sign * *x * *y);
            }
        }
        out
    }

    /// Transpose `NttMatrix`
    fn matrix_transpose<K: ArraySize>(matrix: &NttMatrix<K>) -> NttMatrix<K> {
        NttMatrix::new(Array::from_fn(|i| {
            NttVector::new(Array::from_fn(|j| matrix.0[j].0[i].clone()))
        }))
    }

    #[test]
    fn matrix_transpose_multiply() {
        let rho = B32::from([7; 32]);
        let a: NttMatrix<U3> = super::matrix_sample_ntt(&super::Fips202, &rho);
        let v: NttVector<U3> =
            super::matrix_sample_ntt::<U3>(&super::Fips202, &B32::from([8; 32])).0[0].clone();
        let v = super::prepare(&v);
        assert_eq!(
            super::matrix_transpose_multiply(&a.0, &v),
            super::matrix_multiply(&matrix_transpose(&a).0, &v)
        );
        assert_eq!(
            super::matrix_transpose_multiply(&a.0, &v),
            super::matrix_multiply(&super::parallel::matrix_sample_ntt::<U3>(&rho, true).0, &v)
        );
    }

    /// Algorithm 9 over `Elem`. Test oracle.
    pub(super) fn ntt_reference(p: &Polynomial) -> NttPolynomial {
        let mut f = p.0;
        let mut k = 1;
        let mut len = 128;
        while len >= 2 {
            for start in (0..256).step_by(2 * len) {
                let zeta = super::ZETA_POW_BITREV[k];
                k += 1;
                for j in start..(start + len) {
                    let t = zeta * f[j + len];
                    f[j + len] = f[j] - t;
                    f[j] = f[j] + t;
                }
            }
            len /= 2;
        }
        NttPolynomial::new(f)
    }

    /// Algorithm 10 over `Elem`. Test oracle.
    pub(super) fn ntt_inverse_reference(p: &NttPolynomial) -> Polynomial {
        let mut f = p.0.clone();
        let mut k = 127;
        let mut len = 2;
        while len <= 128 {
            for start in (0..256).step_by(2 * len) {
                let zeta = super::ZETA_POW_BITREV[k];
                k -= 1;
                for j in start..(start + len) {
                    let t = f[j];
                    f[j] = t + f[j + len];
                    f[j + len] = zeta * (f[j + len] - t);
                }
            }
            len *= 2;
        }
        Elem::new(3303) * &Polynomial::new(f)
    }

    /// Algorithms 11 and 12 over `Elem`, summed over a vector. Test oracle.
    pub(super) fn multiply_accumulate_reference<K: ArraySize>(
        a: &NttVector<K>,
        b: &NttVector<K>,
    ) -> NttPolynomial {
        let mut out = NttPolynomial::default();
        for (a, b) in a.0.iter().zip(b.0.iter()) {
            for i in 0..128 {
                let (a0, a1) = (a.0[2 * i], a.0[2 * i + 1]);
                let (b0, b1) = (b.0[2 * i], b.0[2 * i + 1]);
                let gamma = super::GAMMA[i];
                out.0[2 * i] = out.0[2 * i] + a0 * b0 + a1 * b1 * gamma;
                out.0[2 * i + 1] = out.0[2 * i + 1] + a0 * b1 + a1 * b0;
            }
        }
        out
    }

    /// Deterministic pseudo-random polynomial.
    #[allow(
        clippy::cast_possible_truncation,
        clippy::integer_division_remainder_used
    )]
    pub(super) fn pseudo_random_poly(seed: u64) -> Array<Elem, U256> {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        Array::from_fn(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            Elem::new(((x >> 16) % u64::from(BaseField::Q)) as Int)
        })
    }

    #[test]
    #[allow(clippy::integer_division_remainder_used, reason = "test inputs")]
    fn montgomery_kernels_match_reference() {
        const FILLS: [Int; 4] = [0, 1, BaseField::Q - 1, (BaseField::Q - 1) / 2];
        let inputs: [Array<Elem, U256>; 210] = core::array::from_fn(|n| match n {
            0..200 => pseudo_random_poly(n as u64),
            200..204 => Array::from_fn(|_| Elem::new(FILLS[n - 200])),
            _ => Array::from_fn(|i| {
                Elem::new(if (i + n) % 2 == 0 {
                    BaseField::Q - 1
                } else {
                    0
                })
            }),
        });

        for coeffs in &inputs {
            let p = Polynomial::new(*coeffs);
            assert_eq!(p.ntt(), ntt_reference(&p));

            let p_hat = NttPolynomial::new(*coeffs);
            assert_eq!(p_hat.ntt_inverse(), ntt_inverse_reference(&p_hat));
        }

        for pair in inputs.chunks_exact(6) {
            let a: NttVector<U3> = NttVector::new(Array::from_fn(|i| NttPolynomial::new(pair[i])));
            let b: NttVector<U3> =
                NttVector::new(Array::from_fn(|i| NttPolynomial::new(pair[i + 3])));
            assert_eq!(
                super::multiply_accumulate(&a, &super::prepare(&b)),
                multiply_accumulate_reference(&a, &b)
            );
            assert_eq!(&a.0[0] * &b.0[0], {
                let a1: NttVector<U1> = NttVector::new(Array([a.0[0].clone()]));
                let b1: NttVector<U1> = NttVector::new(Array([b.0[0].clone()]));
                multiply_accumulate_reference(&a1, &b1)
            });
        }
    }

    #[test]
    #[allow(clippy::cast_possible_truncation)]
    fn polynomial_ops() {
        let f = Polynomial::new(Array::from_fn(|i| Elem::new(i as Int)));
        let g = Polynomial::new(Array::from_fn(|i| Elem::new(2 * i as Int)));
        let sum = Polynomial::new(Array::from_fn(|i| Elem::new(3 * i as Int)));
        assert_eq!((&f + &g), sum);
        assert_eq!((&sum - &g), f);
        assert_eq!(Elem::new(3) * &f, sum);
    }

    #[test]
    #[allow(clippy::cast_possible_truncation, clippy::similar_names)]
    fn ntt() {
        let f = Polynomial::new(Array::from_fn(|i| Elem::new(i as Int)));
        let g = Polynomial::new(Array::from_fn(|i| Elem::new(2 * i as Int)));
        let f_hat = f.ntt();
        let g_hat = g.ntt();

        // Verify that NTT and NTT^-1 are actually inverses
        let f_unhat = f_hat.ntt_inverse();
        assert_eq!(f, f_unhat);

        // Verify that NTT is a homomorphism with regard to addition
        let fg = &f + &g;
        let f_hat_g_hat = &f_hat + &g_hat;
        let fg_unhat = f_hat_g_hat.ntt_inverse();
        assert_eq!(fg, fg_unhat);

        // Verify that NTT is a homomorphism with regard to multiplication
        let fg = poly_mul(&f, &g);
        let f_hat_g_hat = &f_hat * &g_hat;
        let fg_unhat = f_hat_g_hat.ntt_inverse();
        assert_eq!(fg, fg_unhat);
    }

    #[test]
    fn ntt_vector() {
        // Verify vector addition
        let v1: NttVector<U3> = NttVector::new(Array([const_ntt(1), const_ntt(1), const_ntt(1)]));
        let v2: NttVector<U3> = NttVector::new(Array([const_ntt(2), const_ntt(2), const_ntt(2)]));
        let v3: NttVector<U3> = NttVector::new(Array([const_ntt(3), const_ntt(3), const_ntt(3)]));
        assert_eq!((&v1 + &v2), v3);

        // Verify dot product
        assert_eq!((&v1 * &v2), const_ntt(6));
        assert_eq!((&v1 * &v3), const_ntt(9));
        assert_eq!((&v2 * &v3), const_ntt(18));

        // Verify inequality (catches PartialEq mutation that returns true unconditionally)
        assert_ne!(v1, v2);
        assert_ne!(v1, v3);
        assert_ne!(v2, v3);
    }

    #[test]
    fn ntt_matrix() {
        // Verify matrix multiplication by a vector
        let a: NttMatrix<U3> = NttMatrix::new(Array([
            NttVector::new(Array([const_ntt(1), const_ntt(2), const_ntt(3)])),
            NttVector::new(Array([const_ntt(4), const_ntt(5), const_ntt(6)])),
            NttVector::new(Array([const_ntt(7), const_ntt(8), const_ntt(9)])),
        ]));
        let v_in: NttVector<U3> = NttVector::new(Array([const_ntt(1), const_ntt(2), const_ntt(3)]));
        let v_out: NttVector<U3> =
            NttVector::new(Array([const_ntt(14), const_ntt(32), const_ntt(50)]));
        assert_eq!(&a * &v_in, v_out);

        // Verify transpose
        let aT = NttMatrix::new(Array([
            NttVector::new(Array([const_ntt(1), const_ntt(4), const_ntt(7)])),
            NttVector::new(Array([const_ntt(2), const_ntt(5), const_ntt(8)])),
            NttVector::new(Array([const_ntt(3), const_ntt(6), const_ntt(9)])),
        ]));
        assert_eq!(matrix_transpose(&a), aT);
    }

    // To verify the accuracy of sampling, we use a theorem related to the law of large numbers,
    // which bounds the convergence of the Kullback-Liebler distance between the empirical
    // distribution and the hypothesized distribution.
    //
    // Theorem (Cover & Thomas, 1991, Theorem 12.2.1): Let $X_1, \ldots, X_n$ be i.i.d. $~P(x)$.
    // Then:
    //
    //   Pr{ D(P_{x^n} || P) > \epsilon } \leq 2^{ -n ( \epsilon - |X|^{ log(n+1) / n } ) }
    //
    // So if we test by computing D(P_{x^n} || P) and requiring the value to be below a threshold
    // \epsilon, then an unbiased sampling should pass with overwhelming probability 1 - 2^{-k},
    // for some k based on \epsilon, |X|, and n.
    //
    // If we take k = 256 and n = 256, then we can solve for the required threshold \epsilon:
    //
    //   \epsilon = 1 + |X|^{ 0.03125 }
    //
    // For the cases we're interested in here:
    //
    //   CBD(eta = 2) => |X| = 5   => epsilon ~= 2.0516
    //   CBD(eta = 2) => |X| = 7   => epsilon ~= 2.0627
    //   Uniform byte => |X| = 256 => epsilon ~= 2.1892
    //
    // Taking epsilon = 2.05 makes us conservative enough in all cases, without significantly
    // increasing the probability of false negatives.
    const KL_THRESHOLD: f64 = 2.05;

    // The centered binomial distributions are calculated as:
    //
    //   bin_\eta(k) = (2\eta \choose k + \eta) 2^{-2\eta}
    //
    // for k in $-\eta, \ldots, \eta$.  The cases of interest here are \eta = 2, 3.
    type Distribution = [f64; Q_SIZE];
    const Q_SIZE: usize = BaseField::Q as usize;
    static CBD2: Distribution = {
        let mut dist = [0.0; Q_SIZE];
        dist[Q_SIZE - 2] = 1.0 / 16.0;
        dist[Q_SIZE - 1] = 4.0 / 16.0;
        dist[0] = 6.0 / 16.0;
        dist[1] = 4.0 / 16.0;
        dist[2] = 1.0 / 16.0;
        dist
    };
    static CBD3: Distribution = {
        let mut dist = [0.0; Q_SIZE];
        dist[Q_SIZE - 3] = 1.0 / 64.0;
        dist[Q_SIZE - 2] = 6.0 / 64.0;
        dist[Q_SIZE - 1] = 15.0 / 64.0;
        dist[0] = 20.0 / 64.0;
        dist[1] = 15.0 / 64.0;
        dist[2] = 6.0 / 64.0;
        dist[3] = 1.0 / 64.0;
        dist
    };
    static UNIFORM: Distribution = [1.0 / (BaseField::Q as f64); Q_SIZE];

    fn kl_divergence(p: &Distribution, q: &Distribution) -> f64 {
        p.iter()
            .zip(q.iter())
            .map(|(p, q)| if *p == 0.0 { 0.0 } else { p * (p / q).log2() })
            .sum()
    }

    #[allow(clippy::cast_precision_loss, clippy::large_stack_arrays)]
    fn test_sample(sample: &[Elem], ref_dist: &Distribution) {
        // Verify data and compute the empirical distribution
        let mut sample_dist: Distribution = [0.0; Q_SIZE];
        let bump: f64 = 1.0 / (sample.len() as f64);
        for x in sample {
            assert!(x.0 < BaseField::Q);
            assert!(ref_dist[x.0 as usize] > 0.0);

            sample_dist[x.0 as usize] += bump;
        }

        let d = kl_divergence(&sample_dist, ref_dist);
        assert!(d < KL_THRESHOLD);
    }

    #[test]
    #[allow(clippy::cast_possible_truncation)]
    fn sample_uniform() {
        // We require roughly Q/2 samples to verify the uniform distribution.  This is because for
        // M < N, the uniform distribution over a subset of M elements has KL distance:
        //
        //   M sum(p * log(q / p)) = log(q / p) = log(N / M)
        //
        // Since Q ~= 2^11 and 256 == 2^8, we need 2^3 == 8 runs of 256 to get out of the bad
        // regime and get a meaningful measurement.
        let rho = B32::default();
        let sample: Array<Array<Elem, U256>, U8> = Array::from_fn(|i| {
            let mut xof = XOF(&rho, 0, i as u8);
            super::sample_ntt(&mut xof).into()
        });

        test_sample(&sample.flatten(), &UNIFORM);
    }

    /// Algorithm 7 as written in FIPS 203: read the XOF three bytes at a time. Also returns the
    /// number of XOF bytes consumed.
    #[allow(
        clippy::integer_division_remainder_used,
        reason = "test oracle on public values"
    )]
    fn sample_ntt_reference(xof: &mut impl sha3::digest::XofReader) -> (NttPolynomial, usize) {
        let mut a = Array::<Elem, U256>::default();
        let mut j = 0;
        let mut consumed = 0;
        while j < 256 {
            let mut c = [0u8; 3];
            xof.read(&mut c);
            consumed += 3;
            let d1 = Int::from(c[0]) + 256 * (Int::from(c[1]) % 16);
            let d2 = Int::from(c[1]) / 16 + 16 * Int::from(c[2]);
            if d1 < BaseField::Q {
                a[j] = Elem::new(d1);
                j += 1;
            }
            if d2 < BaseField::Q && j < 256 {
                a[j] = Elem::new(d2);
                j += 1;
            }
        }
        (NttPolynomial::new(a), consumed)
    }

    #[test]
    #[allow(clippy::cast_possible_truncation, reason = "the value is below 256")]
    #[allow(clippy::integer_division_remainder_used, reason = "test inputs")]
    fn byte_decode_12_of_every_value() {
        use module_lattice::{Encode, EncodedPolynomial};

        for offset in 0..4096u16 {
            let values: [u16; 256] = core::array::from_fn(|i| (offset + 17 * i as u16) % 4096);
            let mut encoded = EncodedPolynomial::<array::typenum::U12>::default();
            for (bytes, pair) in encoded.chunks_exact_mut(3).zip(values.chunks_exact(2)) {
                let packed = u32::from(pair[0]) | (u32::from(pair[1]) << 12);
                bytes.copy_from_slice(&packed.to_le_bytes()[..3]);
            }

            let mut decoded = NttPolynomial::default();
            super::byte_decode_12(&encoded, &mut decoded);
            for (coefficient, value) in decoded.0.iter().zip(values) {
                assert_eq!(coefficient.0, value % BaseField::Q);
            }
            let generic: NttPolynomial = Encode::<array::typenum::U12>::decode(&encoded);
            assert_eq!(decoded, generic);
        }
    }

    #[test]
    fn sample_ntt_matches_reference() {
        let mut needed_extra_blocks = 0;
        for seed in 0..2000u16 {
            let mut rho = B32::default();
            rho[..2].copy_from_slice(&seed.to_le_bytes());

            let (expected, consumed) = sample_ntt_reference(&mut XOF(&rho, 1, 2));
            assert_eq!(super::sample_ntt(&mut XOF(&rho, 1, 2)), expected);

            if consumed > 3 * super::SHAKE128_BLOCK_SIZE {
                needed_extra_blocks += 1;
            }
        }

        // Make sure the path that squeezes additional blocks was exercised.
        assert!(needed_extra_blocks > 0);
    }

    #[test]
    fn sample_poly_cbd() {
        // Eta = 2
        let sigma = B32::default();
        let prf_output = PRF::<U2>(&sigma, 0);
        let sample = super::sample_poly_cbd::<U2>(&prf_output).0;
        test_sample(&sample, &CBD2);

        // Eta = 3
        let sigma = B32::default();
        let prf_output = PRF::<U3>(&sigma, 0);
        let sample = super::sample_poly_cbd::<U3>(&prf_output).0;
        test_sample(&sample, &CBD3);
    }

    /// Algorithm 8 as written in FIPS 203. Test oracle.
    #[allow(
        clippy::integer_division_remainder_used,
        reason = "test oracle on public values"
    )]
    fn sample_poly_cbd_reference<Eta: crate::param::CbdSamplingSize>(
        B: &crate::crypto::PrfOutput<Eta>,
    ) -> Polynomial {
        let eta = Eta::USIZE;
        let bit = |i: usize| Int::from((B[i / 8] >> (i % 8)) & 1);
        Polynomial::new(Array::from_fn(|i| {
            let x: Int = (0..eta).map(|j| bit(2 * i * eta + j)).sum();
            let y: Int = (0..eta).map(|j| bit(2 * i * eta + eta + j)).sum();
            Elem::new((x + BaseField::Q - y) % BaseField::Q)
        }))
    }

    /// Every `2 * eta`-bit pattern in every position, plus PRF outputs.
    #[test]
    #[allow(
        clippy::cast_possible_truncation,
        clippy::integer_division_remainder_used,
        reason = "test inputs"
    )]
    fn sample_poly_cbd_matches_definition() {
        fn check<Eta: crate::param::CbdSamplingSize>() {
            let width = 2 * Eta::USIZE;
            for offset in 0..(1 << width) {
                let mut B = crate::crypto::PrfOutput::<Eta>::default();
                for i in 0..256 {
                    let pattern = (i + offset) % (1 << width);
                    for j in 0..width {
                        let pos = i * width + j;
                        B[pos / 8] |= (((pattern >> j) & 1) as u8) << (pos % 8);
                    }
                }
                assert_eq!(
                    super::sample_poly_cbd::<Eta>(&B),
                    sample_poly_cbd_reference::<Eta>(&B)
                );
            }

            for seed in 0..64u8 {
                let B = PRF::<Eta>(&B32::from([seed; 32]), seed);
                assert_eq!(
                    super::sample_poly_cbd::<Eta>(&B),
                    sample_poly_cbd_reference::<Eta>(&B)
                );
            }
        }

        check::<U2>();
        check::<U3>();
    }
}
