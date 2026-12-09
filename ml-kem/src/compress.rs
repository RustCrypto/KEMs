use crate::algebra::{BaseField, Elem, Polynomial, Vector};
use module_lattice::{
    ArraySize, EncodingSize, Field, FixedWidthInt, FixedWidthPolynomial, FixedWidthVector,
    Truncate, montgomery::wrapping_mul_u32,
};

// A convenience trait to allow us to associate some constants with a typenum
pub(crate) trait CompressionFactor: EncodingSize {
    const POW2_HALF: u32;
    const DIV_SHIFT: usize;
    const DIV_MUL: u64;
}

impl<T> CompressionFactor for T
where
    T: EncodingSize,
{
    const POW2_HALF: u32 = 1 << (T::USIZE - 1);
    const DIV_SHIFT: usize = 34;
    #[allow(clippy::integer_division_remainder_used, reason = "constant")]
    const DIV_MUL: u64 = (1 << T::DIV_SHIFT) / BaseField::QLL;
}

/// Compress a prime-field representation into its `Z_{2^D}` fixed-width form.
pub(crate) trait Compress<D: CompressionFactor> {
    type Output;
    fn compress(self) -> Self::Output;
}

/// Decompress a `Z_{2^D}` fixed-width representation back into the prime field.
pub(crate) trait Decompress<D: CompressionFactor> {
    type Output;
    fn decompress(self) -> Self::Output;
}

impl<D: CompressionFactor> Compress<D> for Elem {
    type Output = FixedWidthInt<BaseField, D>;

    // FIPS 203 (4.7) defines Compress_d(x) = round((2^d / q) x) mod 2^d for d < 12.
    //
    // Here and in decompression, we leverage the following facts:
    //
    //   round(a / b) = floor((a + b/2) / b)
    //   a / q ~= (a * x) >> s where x / 2^s ~= 1/q
    fn compress(self) -> FixedWidthInt<BaseField, D> {
        const {
            assert!(
                D::USIZE >= 1 && D::USIZE <= 15,
                "unsupported compression width"
            );
        };
        // Preserve the original reciprocal formula ((a * DIV_MUL) >> DIV_SHIFT) & MASK for
        // custom widths too. Here a = (x << d) + (q + 1)/2 and DIV_MUL = floor(2^DIV_SHIFT / q).
        // On Arm Cortex-M3 the reference u64 product compiles to UMULL/UMLAL, whose latency
        // depends on the operand values (Arm 100165). The coefficient x can be secret during
        // decapsulation. The 32x32->32 multiplies below (MUL/MLA) have fixed latency on that core.
        // For d <= 15, a < 2^27. Multiply its three 9-bit limbs from low to high,
        // carrying the high bits of each product into the next. Each limb is at most
        // 511 and each carry is less than m, so each partial sum is below 512*m < 2^32.
        // The two carry shifts account for 18 bits of DIV_SHIFT.
        const Q_HALF: u32 = (BaseField::QL + 1) >> 1;
        let m: u32 = Truncate::truncate(D::DIV_MUL);
        let a = (u32::from(self.0) << D::USIZE) + Q_HALF;
        let mut t = wrapping_mul_u32(a & 0x1ff, m);
        t = (t >> 9) + wrapping_mul_u32((a >> 9) & 0x1ff, m);
        t = (t >> 9) + wrapping_mul_u32(a >> 18, m);
        FixedWidthInt::new(Truncate::truncate(t >> (D::DIV_SHIFT - 18)))
    }
}

impl<D: CompressionFactor> Decompress<D> for FixedWidthInt<BaseField, D> {
    type Output = Elem;

    // FIPS 203 (4.8) defines Decompress_d(x) = round((q / 2^d) x).
    fn decompress(self) -> Elem {
        let x = u32::from(self.value());
        let y = (wrapping_mul_u32(x, BaseField::QL) + D::POW2_HALF) >> D::USIZE;
        Elem::new(Truncate::truncate(y))
    }
}

impl<D: CompressionFactor> Compress<D> for Polynomial {
    type Output = FixedWidthPolynomial<BaseField, D>;

    fn compress(self) -> FixedWidthPolynomial<BaseField, D> {
        FixedWidthPolynomial::new(self.0.map(Compress::<D>::compress))
    }
}

impl<D: CompressionFactor> Decompress<D> for FixedWidthPolynomial<BaseField, D> {
    type Output = Polynomial;

    fn decompress(self) -> Polynomial {
        Polynomial::new(self.0.map(Decompress::<D>::decompress))
    }
}

impl<K: ArraySize, D: CompressionFactor> Compress<D> for Vector<K> {
    type Output = FixedWidthVector<BaseField, K, D>;

    fn compress(self) -> FixedWidthVector<BaseField, K, D> {
        FixedWidthVector::new(self.0.map(Compress::<D>::compress))
    }
}

impl<K: ArraySize, D: CompressionFactor> Decompress<D> for FixedWidthVector<BaseField, K, D> {
    type Output = Vector<K>;

    fn decompress(self) -> Vector<K> {
        Vector::new(self.0.map(Decompress::<D>::decompress))
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation, reason = "tests")]
#[allow(clippy::integer_division_remainder_used, reason = "tests")]
pub(crate) mod tests {
    use super::*;
    use array::typenum::{U1, U2, U3, U4, U5, U6, U7, U8, U9, U10, U11, U12, U13, U14, U15};
    use num_rational::Ratio;

    fn rational_compress<D: CompressionFactor>(input: u16) -> u16 {
        let fraction = Ratio::new(u32::from(input) * (1 << D::USIZE), BaseField::QL);
        (fraction.round().to_integer() as u16) & ((1 << D::USIZE) - 1)
    }

    fn rational_decompress<D: CompressionFactor>(input: u16) -> u16 {
        let fraction = Ratio::new(u32::from(input) * BaseField::QL, 1 << D::USIZE);
        fraction.round().to_integer() as u16
    }

    // Verify against inequality 4.7
    fn compression_decompression_inequality<D: CompressionFactor>() {
        const QI32: i32 = BaseField::Q as i32;
        let error_threshold = i32::from(Ratio::new(BaseField::Q, 1 << D::USIZE).to_integer());

        for x in 0..BaseField::Q {
            let compressed = Compress::<D>::compress(Elem::new(x));
            let decompressed = compressed.decompress();

            let mut error = i32::from(decompressed.0) - i32::from(x) + QI32;
            if error > (QI32 - 1) / 2 {
                error -= QI32;
            }

            assert!(
                error.abs() <= error_threshold,
                "Inequality failed for x = {x}: error = {}, error_threshold = {error_threshold}, D = {:?}",
                error.abs(),
                D::USIZE
            );
        }
    }

    fn decompression_compression_equality<D: CompressionFactor>() {
        for x in 0..(1 << D::USIZE) {
            let decompressed = FixedWidthInt::<BaseField, D>::new(x).decompress();
            let recompressed = Compress::<D>::compress(decompressed);

            assert_eq!(
                recompressed.value(),
                x,
                "failed for x: {}, D: {}",
                x,
                D::USIZE
            );
        }
    }

    fn decompress_KAT<D: CompressionFactor>() {
        for y in 0..(1 << D::USIZE) {
            let x_expected = rational_decompress::<D>(y);
            let x_actual = FixedWidthInt::<BaseField, D>::new(y).decompress();

            assert_eq!(x_expected, x_actual.0);
        }
    }

    fn compress_KAT<D: CompressionFactor>() {
        for x in 0..BaseField::Q {
            let y_expected = rational_compress::<D>(x);
            let y_actual = Compress::<D>::compress(Elem::new(x));

            assert_eq!(
                y_expected,
                y_actual.value(),
                "for x: {}, D: {}",
                x,
                D::USIZE
            );
        }
    }

    // Pin the constant-time refactor: the 32-bit `compress` must stay bit-identical to the
    // original u64 Barrett-style formula for every field element and every width from 1 to 15.
    fn compress_u64_reference<D: CompressionFactor>(x: u16) -> u16 {
        const Q_HALF: u64 = (BaseField::QLL + 1) >> 1;
        let x = u64::from(x);
        let y = (((x << D::USIZE) + Q_HALF) * D::DIV_MUL) >> D::DIV_SHIFT;
        let y: u16 = Truncate::truncate(y);
        y & ((1 << D::USIZE) - 1)
    }

    fn compress_matches_reference<D: CompressionFactor>() {
        for x in 0..BaseField::Q {
            let compressed = Compress::<D>::compress(Elem::new(x));
            assert_eq!(
                compressed.value(),
                compress_u64_reference::<D>(x),
                "u32 compress != u64 reference for x: {}, D: {}",
                x,
                D::USIZE
            );
        }
    }

    fn compress_decompress_properties<D: CompressionFactor>() {
        compression_decompression_inequality::<D>();
        decompression_compression_equality::<D>();
    }

    fn compress_decompress_KATs<D: CompressionFactor>() {
        decompress_KAT::<D>();
        compress_KAT::<D>();
    }

    #[test]
    fn decompress_compress() {
        compress_decompress_properties::<U1>();
        compress_decompress_properties::<U4>();
        compress_decompress_properties::<U5>();
        compress_decompress_properties::<U6>();
        compress_decompress_properties::<U10>();
        compress_decompress_properties::<U11>();
        // preservation under decompression first only holds for d < 12
        compression_decompression_inequality::<U12>();

        compress_decompress_KATs::<U1>();
        compress_decompress_KATs::<U4>();
        compress_decompress_KATs::<U5>();
        compress_decompress_KATs::<U6>();
        compress_decompress_KATs::<U10>();
        compress_decompress_KATs::<U11>();
        compress_decompress_KATs::<U12>();
    }

    #[test]
    fn compress_constant_time_matches_reference() {
        compress_matches_reference::<U1>();
        compress_matches_reference::<U2>();
        compress_matches_reference::<U3>();
        compress_matches_reference::<U4>();
        compress_matches_reference::<U5>();
        compress_matches_reference::<U6>();
        compress_matches_reference::<U7>();
        compress_matches_reference::<U8>();
        compress_matches_reference::<U9>();
        compress_matches_reference::<U10>();
        compress_matches_reference::<U11>();
        compress_matches_reference::<U12>();
        compress_matches_reference::<U13>();
        compress_matches_reference::<U14>();
        compress_matches_reference::<U15>();
    }
}
