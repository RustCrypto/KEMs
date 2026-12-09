//! GF(2^8) arithmetic with irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11B).
//!
//! Generator (alpha) = 3.

/// Powers of alpha: `gf_exp[i] = alpha^i`. Extended to 258 entries to avoid
/// bounds checking in multiplication.
pub(crate) static GF_EXP: [u16; 258] = [
    1, 3, 5, 15, 17, 51, 85, 255, 26, 46, 114, 150, 161, 248, 19, 53, 95, 225, 56, 72, 216, 115,
    149, 164, 247, 2, 6, 10, 30, 34, 102, 170, 229, 52, 92, 228, 55, 89, 235, 38, 106, 190, 217,
    112, 144, 171, 230, 49, 83, 245, 4, 12, 20, 60, 68, 204, 79, 209, 104, 184, 211, 110, 178, 205,
    76, 212, 103, 169, 224, 59, 77, 215, 98, 166, 241, 8, 24, 40, 120, 136, 131, 158, 185, 208,
    107, 189, 220, 127, 129, 152, 179, 206, 73, 219, 118, 154, 181, 196, 87, 249, 16, 48, 80, 240,
    11, 29, 39, 105, 187, 214, 97, 163, 254, 25, 43, 125, 135, 146, 173, 236, 47, 113, 147, 174,
    233, 32, 96, 160, 251, 22, 58, 78, 210, 109, 183, 194, 93, 231, 50, 86, 250, 21, 63, 65, 195,
    94, 226, 61, 71, 201, 64, 192, 91, 237, 44, 116, 156, 191, 218, 117, 159, 186, 213, 100, 172,
    239, 42, 126, 130, 157, 188, 223, 122, 142, 137, 128, 155, 182, 193, 88, 232, 35, 101, 175,
    234, 37, 111, 177, 200, 67, 197, 84, 252, 31, 33, 99, 165, 244, 7, 9, 27, 45, 119, 153, 176,
    203, 70, 202, 69, 207, 74, 222, 121, 139, 134, 145, 168, 227, 62, 66, 198, 81, 243, 14, 18, 54,
    90, 238, 41, 123, 141, 140, 143, 138, 133, 148, 167, 242, 13, 23, 57, 75, 221, 124, 132, 151,
    162, 253, 28, 36, 108, 180, 199, 82, 246, 1, 3, 5,
];

/// Logarithm table: `gf_log[v] = i` where `alpha^i = v`. `gf_log[0] = 0` by convention.
pub(crate) static GF_LOG: [u16; 256] = [
    0, 0, 25, 1, 50, 2, 26, 198, 75, 199, 27, 104, 51, 238, 223, 3, 100, 4, 224, 14, 52, 141, 129,
    239, 76, 113, 8, 200, 248, 105, 28, 193, 125, 194, 29, 181, 249, 185, 39, 106, 77, 228, 166,
    114, 154, 201, 9, 120, 101, 47, 138, 5, 33, 15, 225, 36, 18, 240, 130, 69, 53, 147, 218, 142,
    150, 143, 219, 189, 54, 208, 206, 148, 19, 92, 210, 241, 64, 70, 131, 56, 102, 221, 253, 48,
    191, 6, 139, 98, 179, 37, 226, 152, 34, 136, 145, 16, 126, 110, 72, 195, 163, 182, 30, 66, 58,
    107, 40, 84, 250, 133, 61, 186, 43, 121, 10, 21, 155, 159, 94, 202, 78, 212, 172, 229, 243,
    115, 167, 87, 175, 88, 168, 80, 244, 234, 214, 116, 79, 174, 233, 213, 231, 230, 173, 232, 44,
    215, 117, 122, 235, 22, 11, 245, 89, 203, 95, 176, 156, 169, 81, 160, 127, 12, 246, 111, 23,
    196, 73, 236, 216, 67, 31, 45, 164, 118, 123, 183, 204, 187, 62, 90, 251, 96, 177, 134, 59, 82,
    161, 108, 170, 85, 41, 157, 151, 178, 135, 144, 97, 190, 220, 252, 188, 149, 207, 205, 55, 63,
    91, 209, 83, 57, 132, 60, 65, 162, 109, 71, 20, 42, 158, 93, 86, 242, 211, 171, 68, 17, 146,
    217, 35, 32, 46, 137, 180, 124, 184, 38, 119, 153, 227, 165, 103, 74, 237, 222, 197, 49, 254,
    24, 13, 99, 140, 128, 192, 247, 112, 7,
];

/// Expand a field element bit to a mask, including when multiplication is inlined.
#[inline]
fn bit_mask(value: u16) -> u16 {
    ctutils::Choice::from_u16_lsb(value).to_u16_mask()
}

/// Constant-time GF(2^8) multiplication.
///
/// Uses bitwise carry-less multiplication with modular reduction by 0x11B.
#[inline]
pub(crate) fn gf_mul(a: u16, b: u16) -> u16 {
    let mut a = a;
    let mut r = a & bit_mask(b);
    for i in 1..8 {
        a = (a << 1) ^ (bit_mask(a >> 7) & 0x11B);
        r ^= a & bit_mask(b >> i);
    }
    r
}

/// GF(2^8) squaring: returns a^2.
#[inline]
pub(crate) fn gf_square(a: u16) -> u16 {
    gf_mul(a, a)
}

/// GF(2^8) multiplicative inverse via the addition chain 1,2,3,4,7,11,15,30,60,120,127,254.
///
/// Returns 0 if a = 0.
#[inline]
pub(crate) fn gf_inverse(a: u16) -> u16 {
    let inv = gf_square(a); // a^2
    let tmp1 = gf_mul(inv, a); // a^3
    let inv = gf_square(inv); // a^4
    let tmp2 = gf_mul(inv, tmp1); // a^7
    let tmp1 = gf_mul(inv, tmp2); // a^11
    let mut inv = gf_mul(tmp1, inv); // a^15
    inv = gf_square(inv); // a^30
    inv = gf_square(inv); // a^60
    inv = gf_square(inv); // a^120
    inv = gf_mul(inv, tmp2); // a^127
    inv = gf_square(inv); // a^254
    inv
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_list_powers_of_alpha() {
        let mut seen = [false; 256];
        for i in 0..255 {
            let v = GF_EXP[i];
            assert!(v != 0 && !seen[v as usize], "alpha is not primitive");
            seen[v as usize] = true;
            assert_eq!(GF_LOG[v as usize] as usize, i);
            assert_eq!(GF_EXP[i + 1], gf_mul(v, 3));
        }
        assert_eq!(GF_EXP[255..], [1, 3, 5]);
    }

    #[test]
    fn mul_matches_tables() {
        for a in 0..256u16 {
            for b in 0..256u16 {
                let expected = if a == 0 || b == 0 {
                    0
                } else {
                    GF_EXP[(GF_LOG[a as usize] as usize + GF_LOG[b as usize] as usize) % 255]
                };
                assert_eq!(gf_mul(a, b), expected, "{a} * {b}");
            }
        }
    }

    #[test]
    fn inverse() {
        assert_eq!(gf_inverse(0), 0);
        for a in 1..256u16 {
            assert_eq!(gf_mul(a, gf_inverse(a)), 1, "inverse of {a}");
        }
    }
}
