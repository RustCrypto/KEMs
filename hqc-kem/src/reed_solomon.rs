/// Reed-Solomon encoding and decoding over GF(2^8).
///
/// Systematic RS(n1, k) with error correction capability delta = (n1-k)/2.
/// Generator polynomial roots: alpha^1, ..., alpha^(2*delta).
use crate::fft;
use crate::gf256::{GF_EXP, gf_inverse, gf_mul};
use crate::params::{HqcParameters, MAX_DELTA, MAX_N1};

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
    let _ = compute_elp(&mut sigma, syndromes, &p);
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
/// Returns degree of sigma.
fn compute_elp(sigma: &mut [u16], syndromes: &[u16], p: &HqcParameters) -> u16 {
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

    deg_sigma
}

/// Compute z polynomial for error value computation.
fn compute_z_poly(z: &mut [u16], sigma: &[u16], degree: u16, syndromes: &[u16], delta: usize) {
    z[0] = 1;

    for i in 1..=delta {
        let mask = ctutils::Choice::from_u16_le(i as u16, degree).to_u16_mask();
        z[i] = mask & sigma[i];
    }

    z[1] ^= syndromes[0];

    for i in 2..=delta {
        let mask = ctutils::Choice::from_u16_le(i as u16, degree).to_u16_mask();
        z[i] ^= mask & syndromes[i - 1];
        for j in 1..i {
            z[i] ^= mask & gf_mul(sigma[j], syndromes[i - j - 1]);
        }
    }
}

/// Compute error values using Forney's algorithm.
#[allow(clippy::needless_range_loop)] // constant-time mask operations indexed across multiple arrays
fn compute_error_values(error_values: &mut [u16], z: &[u16], error: &[u8; 256], p: &HqcParameters) {
    let mut beta_j = [0u16; MAX_DELTA];
    let mut e_j = [0u16; MAX_DELTA];

    // Compute beta values (error locator field elements)
    let mut delta_counter: u16 = 0;
    for i in 0..p.n1 {
        // `Choice` keeps LLVM from skipping the inner loop when `error[i]` is
        // zero, which would make decoding time depend on the error count.
        let found_mask = ctutils::Choice::from_u8_nz(error[i]).to_u16_mask();
        let mut local_found: u16 = 0;

        for j in 0..p.delta {
            let eq_mask2 = ctutils::Choice::from_u16_eq(j as u16, delta_counter).to_u16_mask();

            beta_j[j] ^= found_mask & eq_mask2 & GF_EXP[i];
            local_found = local_found.wrapping_add(found_mask & eq_mask2 & 1);
        }
        delta_counter = delta_counter.wrapping_add(local_found);
    }
    let delta_real_value = delta_counter;

    // Compute error values
    for i in 0..p.delta {
        let mut tmp1: u16 = 1;
        let mut tmp2: u16 = 1;
        let inverse = gf_inverse(beta_j[i]);
        let mut inverse_power_j: u16 = 1;

        for j in 1..=p.delta {
            inverse_power_j = gf_mul(inverse_power_j, inverse);
            tmp1 ^= gf_mul(inverse_power_j, z[j]);
        }

        for k in 1..p.delta {
            let idx = (i + k) % p.delta;
            tmp2 = gf_mul(tmp2, 1 ^ gf_mul(inverse, beta_j[idx]));
        }

        let mask1 = ctutils::Choice::from_u16_lt(i as u16, delta_real_value).to_u16_mask();
        e_j[i] = mask1 & gf_mul(tmp1, gf_inverse(tmp2));
    }

    // Place error values at correct positions
    delta_counter = 0;
    for i in 0..p.n1 {
        error_values[i] = 0;
        let found_mask = ctutils::Choice::from_u8_nz(error[i]).to_u16_mask();
        let mut local_found: u16 = 0;

        for j in 0..p.delta {
            let eq_mask = ctutils::Choice::from_u16_eq(j as u16, delta_counter).to_u16_mask();

            error_values[i] ^= found_mask & eq_mask & e_j[j];
            local_found = local_found.wrapping_add(found_mask & eq_mask & 1);
        }
        delta_counter = delta_counter.wrapping_add(local_found);
    }
}

/// Decode RS codeword, correcting up to delta errors.
///
/// Modifies `cdw` in place, then extracts message from positions [2*delta..n1-1].
pub(crate) fn reed_solomon_decode(msg: &mut [u8], cdw: &mut [u8], p: &HqcParameters) {
    let mut syndromes = [0u16; 2 * MAX_DELTA];
    let mut sigma = [0u16; 1 << 5]; // 2^MAX_FFT
    let mut error = [0u8; 256]; // 2^PARAM_M
    let mut z = [0u16; MAX_N1];
    let mut error_values = [0u16; MAX_N1];

    // Compute syndromes
    compute_syndromes(&mut syndromes, cdw, p);

    // Compute error locator polynomial
    let deg = compute_elp(&mut sigma, &syndromes, p);

    // Find roots via FFT
    let mut w = [0u16; 256];
    fft::fft(&mut w, &sigma, p.delta + 1, p.fft);
    fft::fft_retrieve_error_poly(&mut error, &w);

    // Compute z polynomial
    compute_z_poly(&mut z, &sigma, deg, &syndromes, p.delta);

    // Compute error values
    compute_error_values(&mut error_values, &z, &error, p);

    // Correct errors
    for i in 0..p.n1 {
        cdw[i] ^= error_values[i] as u8;
    }

    // Extract message (positions after parity bytes)
    let parity_len = 2 * p.delta;
    msg[..p.k].copy_from_slice(&cdw[parity_len..parity_len + p.k]);
}

#[cfg(test)]
mod tests {
    use super::{reed_solomon_decode, reed_solomon_encode};
    use crate::params::{HQC_128, HQC_192, HQC_256, HqcParameters, MAX_N1};

    fn next(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    /// Encode a message, corrupt `t` distinct symbols, and check that decoding
    /// recovers the message for every `t` up to the correction capability.
    fn roundtrip_with_errors(p: &HqcParameters) {
        let mut state = 0x2545_f491_4f6c_dd1d;
        for t in 0..=p.delta {
            for _ in 0..20 {
                let mut msg = [0u8; MAX_N1];
                for b in &mut msg[..p.k] {
                    *b = next(&mut state) as u8;
                }
                let mut cdw = [0u8; MAX_N1];
                reed_solomon_encode(&mut cdw, &msg, p);

                let mut hit = [false; MAX_N1];
                let mut placed = 0;
                while placed < t {
                    let pos = next(&mut state) as usize % p.n1;
                    let err = (next(&mut state) % 255) as u8 + 1;
                    if !hit[pos] {
                        hit[pos] = true;
                        cdw[pos] ^= err;
                        placed += 1;
                    }
                }

                let mut out = [0u8; MAX_N1];
                reed_solomon_decode(&mut out, &mut cdw, p);
                assert_eq!(out[..p.k], msg[..p.k], "t = {t}");
            }
        }
    }

    #[test]
    fn corrects_up_to_delta_errors() {
        roundtrip_with_errors(&HQC_128);
        roundtrip_with_errors(&HQC_192);
        roundtrip_with_errors(&HQC_256);
    }
}
