//! Link only the ML-DSA arithmetic under review. The entry point is disassembled in CI.
#![no_std]
#![no_main]

use module_lattice::montgomery::{self, MontgomeryField, Params, Zetas};
use module_lattice::{Field, FullySplitNtt, MultiplyNtt, NttPolynomial, Polynomial};

module_lattice::define_field!(DsaField, u32, u64, u128, 8_380_417);

impl MontgomeryField for DsaField {
    type Lane = i32;
    const MONTGOMERY: Params<i32> = Params::<i32>::new(Self::Q);

    fn reduce(a: i32) -> i32 {
        let quotient = (a + (1 << 22)) >> 23;
        a - quotient * Self::MONTGOMERY.q()
    }
}

impl FullySplitNtt for DsaField {}

impl MultiplyNtt for DsaField {
    fn multiply_ntt(lhs: &NttPolynomial<Self>, rhs: &NttPolynomial<Self>) -> NttPolynomial<Self> {
        lhs.pointwise_mul(rhs)
    }
}

type Poly = Polynomial<DsaField>;
type Ntt = NttPolynomial<DsaField>;
const ZETAS: Zetas<i32, 256> = Zetas::<i32, 256>::new(DsaField::MONTGOMERY, 1753);

#[unsafe(no_mangle)]
pub fn cortex_m3_dsa(p: &Poly, lhs: &[Ntt; 4], rhs: &[Ntt; 4]) -> (Ntt, Poly, Ntt) {
    (
        Ntt::new(montgomery::ntt(&p.0, &ZETAS)),
        Poly::new(montgomery::ntt_inverse(&lhs[0].0, &ZETAS)),
        montgomery::pointwise_multiply_accumulate(lhs, rhs),
    )
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
