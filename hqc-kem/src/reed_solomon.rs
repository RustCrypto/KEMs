/// Reed-Solomon encoding and decoding over GF(2^8).
///
/// Systematic RS(n1, k) with error correction capability delta = (n1-k)/2.
/// Generator polynomial roots: alpha^1, ..., alpha^(2*delta).
use crate::fft;
use crate::gf256::{GF_EXP, gf_inverse, gf_mul};
use crate::params::{HqcParameters, MAX_DELTA};

/// Encode message into RS codeword (systematic).
///
/// Message bytes are placed at positions [n1-k..n1-1] (high end).
/// Parity bytes at positions [0..n1-k-1] (low end).
pub(crate) fn reed_solomon_encode(cdw: &mut [u8], msg: &[u8], p: &HqcParameters) {
    // Clear output
    cdw[..p.n1].fill(0);

    for i in 0..p.k {
        let gate_value = msg[p.k - 1 - i] ^ cdw[p.n1 - p.k - 1];

        // Shift register: shift right by 1 and XOR with gate_value * g[k]
        for k_idx in (1..p.n1 - p.k).rev() {
            cdw[k_idx] =
                cdw[k_idx - 1] ^ (gf_mul(gate_value as u16, p.rs_poly[k_idx] as u16) as u8);
        }
        cdw[0] = gf_mul(gate_value as u16, p.rs_poly[0] as u16) as u8;
    }

    // Copy message to high positions
    cdw[p.n1 - p.k..p.n1].copy_from_slice(&msg[..p.k]);
}

/// Compute an error locator from four GF(256) syndromes.
#[cfg(hqc_checkct)]
pub fn rs_error_locator(syndromes: &[u16; 4]) -> [u16; 3] {
    let p = HqcParameters {
        delta: 2,
        ..crate::params::HQC_128
    };
    let mut sigma = [0; 3];
    compute_elp(&mut sigma, syndromes, &p);
    sigma
}

/// Compute 2*delta syndromes.
#[allow(clippy::needless_range_loop)] // indices used in arithmetic matching FIPS spec
fn compute_syndromes(syndromes: &mut [u16], cdw: &[u8], p: &HqcParameters) {
    for i in 0..(2 * p.delta) {
        syndromes[i] = 0;
        for j in 1..p.n1 {
            // alpha^((i+1)*j)
            let pow = ((i + 1) * j) % 255;
            syndromes[i] ^= gf_mul(cdw[j] as u16, GF_EXP[pow]);
        }
        syndromes[i] ^= cdw[0] as u16;
    }
}

/// Berlekamp algorithm: compute error locator polynomial sigma.
///
/// Constant-time implementation using mask-based updates.
fn compute_elp(sigma: &mut [u16], syndromes: &[u16], p: &HqcParameters) {
    let max_delta = p.delta;
    let mut deg_sigma: u16 = 0;
    let mut deg_sigma_p: u16 = 0;
    let mut sigma_copy = [0u16; MAX_DELTA + 1];
    let mut x_sigma_p = [0u16; MAX_DELTA + 1];
    x_sigma_p[1] = 1;
    let mut pp: u16 = 0u16.wrapping_sub(1); // -1 in u16
    let mut d_p: u16 = 1;
    let mut d: u16 = syndromes[0];

    sigma[0] = 1;

    for mu in 0..(2 * max_delta) {
        // Save sigma
        let deg_sigma_copy_val = deg_sigma;
        sigma_copy[..max_delta].copy_from_slice(&sigma[..max_delta]);

        let dd = gf_mul(d, gf_inverse(d_p));

        for i in 1..=(mu + 1).min(max_delta) {
            sigma[i] ^= gf_mul(dd, x_sigma_p[i]);
        }

        let deg_x = (mu as u16).wrapping_sub(pp);
        let deg_x_sigma_p = deg_x.wrapping_add(deg_sigma_p);

        // 1 if d != 0
        let d_nonzero = 0u16.wrapping_sub(d) >> 15;
        // 1 if deg_x_sigma_p > deg_sigma
        let deg_grows = deg_sigma.wrapping_sub(deg_x_sigma_p) >> 15;
        // Build the mask through `Choice` so the compiler cannot turn the
        // selects below back into a branch on secret data.
        let mask12 = ctutils::Choice::from_u16_lsb(d_nonzero & deg_grows).to_u16_mask();

        deg_sigma ^= mask12 & (deg_x_sigma_p ^ deg_sigma);

        if mu == 2 * max_delta - 1 {
            break;
        }

        pp ^= mask12 & ((mu as u16) ^ pp);
        d_p ^= mask12 & (d ^ d_p);

        for i in (1..=max_delta).rev() {
            x_sigma_p[i] = (mask12 & sigma_copy[i - 1]) ^ (!mask12 & x_sigma_p[i - 1]);
        }
        x_sigma_p[0] = 0;

        deg_sigma_p ^= mask12 & (deg_sigma_copy_val ^ deg_sigma_p);

        d = syndromes[mu + 1];
        for i in 1..=(mu + 1).min(max_delta) {
            d ^= gf_mul(sigma[i], syndromes[mu + 1 - i]);
        }
    }
}

/// Error evaluator polynomial z(x) of degree at most delta, as in
/// RS.Decode.CorrectErrors of the HQC v5.1 specification:
/// `z[0] = 1` and `z[i + 1] = S[i] + sigma[i + 1] + sum_{j < i} sigma[j + 1] S[i - 1 - j]`.
fn compute_z_poly(z: &mut [u16], sigma: &[u16], syndromes: &[u16], delta: usize) {
    z[0] = 1;
    for i in 0..delta {
        let mut zi = syndromes[i] ^ sigma[i + 1];
        for j in 0..i {
            zi ^= gf_mul(sigma[j + 1], syndromes[i - 1 - j]);
        }
        z[i + 1] = zi;
    }
}

/// Evaluate a polynomial of degree `delta` at `x` (Horner's rule).
fn evaluate_poly(poly: &[u16], delta: usize, x: u16) -> u16 {
    let mut acc = 0;
    for &coef in poly[..=delta].iter().rev() {
        acc = gf_mul(acc, x) ^ coef;
    }
    acc
}

/// Decode RS codeword, correcting up to delta errors.
///
/// Follows RS.Decode of the HQC v5.1 specification: the error value at each
/// message position pos is z(beta) / sigma_odd(beta) with beta = alpha^-pos,
/// applied where sigma(beta) = 0 and the denominator is nonzero. Beyond the
/// correction capacity this gives the same output as the reference decoder.
pub(crate) fn reed_solomon_decode(msg: &mut [u8], cdw: &[u8], p: &HqcParameters) {
    let mut syndromes = [0u16; 2 * MAX_DELTA];
    let mut sigma = [0u16; 1 << 5]; // 2^MAX_FFT
    let mut error = [0u8; 256]; // 2^PARAM_M
    let mut z = [0u16; MAX_DELTA + 1];
    let mut sigma_odd = [0u16; MAX_DELTA + 1];

    compute_syndromes(&mut syndromes, cdw, p);
    compute_elp(&mut sigma, &syndromes, p);

    // Error positions: error[pos] = 1 where sigma(alpha^-pos) = 0
    let mut w = [0u16; 256];
    fft::fft(&mut w, &sigma, p.delta + 1, p.fft);
    fft::fft_retrieve_error_poly(&mut error, &w);

    compute_z_poly(&mut z, &sigma, &syndromes, p.delta);
    for i in (1..=p.delta).step_by(2) {
        sigma_odd[i] = sigma[i];
    }

    // Message bytes sit at positions [n1 - k, n1)
    for (i, byte) in msg[..p.k].iter_mut().enumerate() {
        let pos = p.n1 - p.k + i;
        let beta = GF_EXP[255 - pos];
        let numerator = evaluate_poly(&z, p.delta, beta);
        let denominator = evaluate_poly(&sigma_odd, p.delta, beta);
        // gf_inverse(0) = 0, so a zero denominator leaves the byte unchanged.
        let value = gf_mul(numerator, gf_inverse(denominator)) as u8;
        *byte = cdw[pos] ^ (value & 0u8.wrapping_sub(error[pos]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{HQC_128, HQC_192, HQC_256, MAX_N1};

    /// Parse whitespace-separated hex bytes into `out` and return how many there were.
    fn parse_hex(s: &str, out: &mut [u8]) -> usize {
        let mut n = 0;
        for byte in s.split_whitespace() {
            out[n] = u8::from_str_radix(byte, 16).expect("hex byte");
            n += 1;
        }
        n
    }

    /// Check the codec against the Reed-Solomon vectors of the HQC v5.1.0
    /// reference implementation (`kats/rs/hqc-*/rs.tv`).
    fn check_vectors(content: &str, p: &HqcParameters) {
        let mut samples = 0;
        let mut decodable = 0;
        let mut beyond = 0;

        for block in content.split("\n---\n") {
            if !block.contains("message = ") {
                continue;
            }
            let field = |name: &str| {
                block
                    .lines()
                    .find_map(|line| line.strip_prefix(name)?.strip_prefix(" = "))
                    .expect("field present in every sample")
            };

            let mut message = [0u8; MAX_N1];
            let mut codeword = [0u8; MAX_N1];
            let mut corrupted = [0u8; MAX_N1];
            let mut syndromes = [0u8; 2 * MAX_DELTA];
            let mut sigma = [0u8; MAX_DELTA + 1];
            let mut decoded = [0u8; MAX_N1];
            assert_eq!(parse_hex(field("message"), &mut message), p.k);
            assert_eq!(parse_hex(field("codeword"), &mut codeword), p.n1);
            assert_eq!(parse_hex(field("corrupted"), &mut corrupted), p.n1);
            assert_eq!(parse_hex(field("syndromes"), &mut syndromes), 2 * p.delta);
            let sigma_len = parse_hex(field("sigma"), &mut sigma);
            assert_eq!(parse_hex(field("decoded"), &mut decoded), p.k);

            let mut cdw = [0u8; MAX_N1];
            reed_solomon_encode(&mut cdw, &message[..p.k], p);
            assert_eq!(cdw[..p.n1], codeword[..p.n1], "encode, sample {samples}");

            let mut synd = [0u16; 2 * MAX_DELTA];
            compute_syndromes(&mut synd, &corrupted, p);
            for (i, &s) in syndromes[..2 * p.delta].iter().enumerate() {
                assert_eq!(synd[i], u16::from(s), "syndrome {i}, sample {samples}");
            }

            let mut elp = [0u16; 1 << 5];
            compute_elp(&mut elp, &synd, p);
            for (i, &s) in sigma[..sigma_len].iter().enumerate() {
                assert_eq!(elp[i], u16::from(s), "sigma {i}, sample {samples}");
            }

            // The decoder must match the reference on every sample, including
            // those beyond the correction capacity.
            let mut msg = [0u8; MAX_N1];
            reed_solomon_decode(&mut msg, &corrupted, p);
            assert_eq!(msg[..p.k], decoded[..p.k], "decode, sample {samples}");

            // Within the capacity, decoding recovers the message.
            let errors = (0..p.n1).filter(|&i| codeword[i] != corrupted[i]).count();
            if errors <= p.delta {
                assert_eq!(msg[..p.k], message[..p.k], "correct, sample {samples}");
                decodable += 1;
            } else {
                beyond += 1;
            }

            samples += 1;
        }
        assert_eq!(samples, 800);
        assert!(decodable >= 600);
        // The equal-output check above must also cover undecodable words.
        assert!(beyond > 0, "no sample beyond the correction capacity");
    }

    /// The FFT root search must agree with direct evaluation of sigma at
    /// alpha^-pos for any polynomial of degree at most delta, including the
    /// degenerate ones Berlekamp returns beyond the correction capacity.
    #[test]
    fn fft_roots_match_direct_evaluation() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u16 & 0xff
        };

        for p in [&HQC_128, &HQC_192, &HQC_256] {
            for trial in 0..64 {
                let mut sigma = [0u16; 1 << 5];
                if trial % 2 == 0 {
                    // Random coefficients, with some forced to zero.
                    for c in sigma[..=p.delta].iter_mut() {
                        *c = if next() < 64 { 0 } else { next() };
                    }
                } else {
                    // Product of (1 + beta x) over up to delta factors drawn
                    // from a few values, so roots repeat.
                    sigma[0] = 1;
                    let pool = [next() | 1, next() | 1, next() | 1];
                    for d in 0..1 + usize::from(next()) % p.delta {
                        let beta = pool[usize::from(next()) % pool.len()];
                        for i in (1..=d + 1).rev() {
                            sigma[i] ^= gf_mul(sigma[i - 1], beta);
                        }
                    }
                }

                let mut w = [0u16; 256];
                let mut error = [0u8; 256];
                fft::fft(&mut w, &sigma, p.delta + 1, p.fft);
                fft::fft_retrieve_error_poly(&mut error, &w);

                // error[0] merges the roots 0 and 1, and no message position is 0.
                for pos in 1..255 {
                    let root = evaluate_poly(&sigma, p.delta, GF_EXP[255 - pos]) == 0;
                    assert_eq!(error[pos], u8::from(root), "pos {pos}, trial {trial}");
                }
            }
        }
    }

    #[test]
    fn rs_vectors_hqc_1() {
        check_vectors(include_str!("../kat/rs-hqc-1.tv"), &HQC_128);
    }

    #[test]
    fn rs_vectors_hqc_3() {
        check_vectors(include_str!("../kat/rs-hqc-3.tv"), &HQC_192);
    }

    #[test]
    fn rs_vectors_hqc_5() {
        check_vectors(include_str!("../kat/rs-hqc-5.tv"), &HQC_256);
    }
}
