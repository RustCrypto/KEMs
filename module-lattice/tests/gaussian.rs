//! Byte-consumption and dispatch checks for the public Gaussian sampler.

#![cfg(feature = "gaussian")]

use core::fmt::Debug;
use module_lattice::gaussian::Sampler;

fn check_batches<T: Copy + Default + Eq + Debug>(
    value: T,
    bytes_per_batch: usize,
    mut sample: impl FnMut(&mut [T], &mut dyn FnMut(&mut [u8])),
) {
    // Zero test bytes select base magnitude nine, offset zero, and positive
    // signs. Every proposal passes, so each complete batch supplies eight
    // coefficients and every coefficient is exactly 9*k.
    for len in [0usize, 1, 8, 9, 16, 17] {
        let mut out = [T::default(); 17];
        let mut calls = 0;
        sample(&mut out[..len], &mut |bytes| {
            assert_eq!(bytes.len(), bytes_per_batch);
            calls += 1;
            bytes.fill(0);
        });
        assert_eq!(out[..len], [value; 17][..len]);
        assert_eq!(calls, len.div_ceil(8));
    }

    // Unused proposals are discarded when a call completes, even if the
    // next call uses the same filler and only needs one coefficient.
    let mut calls = 0;
    let mut fill = |bytes: &mut [u8]| {
        assert_eq!(bytes.len(), bytes_per_batch);
        calls += 1;
        bytes.fill(0);
    };
    let mut out = [T::default(); 1];
    sample(&mut out, &mut fill);
    sample(&mut out, &mut fill);
    assert_eq!(calls, 2);
}

#[test]
fn public_samplers_keep_batch_boundaries() {
    let Some(sampler) = Sampler::new() else {
        return;
    };
    check_batches(63i16, 256, |out, fill| sampler.sample_s1(out, fill));
    check_batches(2_772i16, 256, |out, fill| sampler.sample_s2(out, fill));
    check_batches(2_329_308i64, 320, |out, fill| {
        sampler.sample_phieta(out, fill);
    });
    check_batches(11_048_868i64, 320, |out, fill| {
        sampler.sample_phieta_m(out, fill);
    });
}

#[test]
fn response_coins_consume_whole_blocks() {
    let Some(sampler) = Sampler::new() else {
        return;
    };
    for byte in [0, 0xff] {
        let mut calls = 0;
        let mut fill = |bytes: &mut [u8]| {
            assert_eq!(bytes.len(), 64);
            calls += 1;
            bytes.fill(byte);
        };
        let expected = u64::from(byte != 0);
        assert_eq!(sampler.rej_phieta(0, &mut fill) >> 63, expected);
        assert_eq!(sampler.rej_phieta_m(0, &mut fill) >> 63, expected);
        assert_eq!(calls, 2);
    }
}

#[test]
fn construction_matches_target_support() {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    assert_eq!(
        Sampler::new().is_some(),
        std::is_x86_feature_detected!("avx2")
            && std::is_x86_feature_detected!("fma")
            && std::is_x86_feature_detected!("sse4.1")
    );
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    assert!(Sampler::new().is_some());
    #[cfg(not(any(
        target_arch = "x86",
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    )))]
    assert!(Sampler::new().is_none());
}
