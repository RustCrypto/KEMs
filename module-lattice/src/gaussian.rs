//! Discrete Gaussian sampling with the four fixed distributions used by `LaV`.
//!
//! [`Sampler`] checks the required CPU features once, then samples from a
//! caller-supplied byte stream. It uses AVX2 and FMA on x86, or scalar arithmetic
//! with hardware floor and fused multiply-add on `AArch64`. Both preserve the
//! [reference sampler]'s byte consumption and floating-point rounding.
//!
//! For scale `k`, the ideal distribution has weights `2^(-(z/k)^2)` for signed
//! integers `z`. Matching this exponent to `exp(-z^2/(2*sigma^2))` gives the
//! continuous Gaussian scale parameter `sigma = k / sqrt(2 ln 2)`. The implementation
//! truncates the base distribution and uses finite-precision Bernoulli tests,
//! so it implements the reference distribution rather than an exact unbounded
//! Gaussian. Only the four reference scales are exposed.
//!
//! # Randomness and timing
//!
//! Each `fill` callback must fill its entire slice with fresh, uniformly random
//! bytes from a cryptographically secure source. Sampling requests 256 bytes
//! per batch for `s1` and `s2`, or 320 bytes for `phieta` and `phieta_m`. Response
//! rejection requests exactly 64 bytes. A sampling call discards unused
//! proposals from its final batch; an empty output consumes no bytes.
//!
//! Sampling is variable-time: rejected proposals and exhausted uniform draws
//! cause retries. The callback must continue supplying fresh bytes on retries.
//! This module does not select or seed a pseudorandom generator.
//!
//! # Example
//!
//! Supply a callback backed by the application's random-byte source:
//!
//! ```
//! use module_lattice::gaussian::Sampler;
//!
//! fn mask(fill: impl FnMut(&mut [u8])) -> Option<[i64; 32]> {
//!     let sampler = Sampler::new()?;
//!     let mut coefficients = [0; 32];
//!     sampler.sample_phieta(&mut coefficients, fill);
//!     Some(coefficients)
//! }
//! ```
//!
//! [reference sampler]: https://gitlab.com/raykzhao/lav/-/blob/6d8a10c51cbedddbc315409a2308d48d874519cd/prg/gaussian_avx.c

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
cpufeatures::new!(sampler_features, "avx2", "fma", "sse4.1");

#[cfg(any(
    target_arch = "x86",
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_feature = "neon")
))]
mod sampling;

#[derive(Clone, Copy, Debug)]
enum Backend {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    Avx2,
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    Aarch64,
}

/// A sampler whose required CPU features have been checked.
///
/// Construct once with [`Self::new`] and reuse it across sampling calls. The
/// four sampling methods differ only in their fixed distribution and output
/// coefficient width. They accept a byte-filling callback as described in the
/// [module documentation](self).
#[derive(Clone, Copy, Debug)]
pub struct Sampler {
    backend: Backend,
}

// Every entry point has the same CPU precondition. Keep the unsafe call next
// to the checked backend variant; unsupported targets have no variants.
macro_rules! sample_method {
    ($(#[$doc:meta])* $name:ident, $coefficient:ty) => {
        $(#[$doc])*
        #[inline]
        #[allow(unused_variables, unused_mut, reason = "unsupported targets have no backend")]
        pub fn $name(&self, out: &mut [$coefficient], mut fill: impl FnMut(&mut [u8])) {
            match self.backend {
                #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                Backend::Avx2 => {
                    #[allow(unsafe_code)]
                    // SAFETY: the private variant can only be constructed after
                    // checking AVX2, FMA, and SSE4.1 in `Sampler::new`.
                    unsafe { sampling::$name(out, &mut fill) };
                }
                #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
                Backend::Aarch64 => sampling::$name(out, &mut fill),
            }
        }
    };
}

macro_rules! rejection_method {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[inline]
        #[allow(unused_variables, unused_mut, reason = "unsupported targets have no backend")]
        pub fn $name(&self, x: i64, mut fill: impl FnMut(&mut [u8])) -> u64 {
            match self.backend {
                #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                Backend::Avx2 => {
                    #[allow(unsafe_code)]
                    // SAFETY: the private variant can only be constructed after
                    // checking SSE4.1 in `Sampler::new`.
                    unsafe { sampling::$name(x, &mut fill) }
                }
                #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
                Backend::Aarch64 => sampling::$name(x, &mut fill),
            }
        }
    };
}

impl Sampler {
    /// Check whether this CPU supports the reference sampler.
    ///
    /// On x86 and x86-64, this requires AVX2, FMA, and SSE4.1. `AArch64` targets
    /// with NEON enabled use their hardware floating-point operations. Returns
    /// `None` on unsupported CPUs or targets, without consuming random bytes.
    #[must_use]
    pub fn new() -> Option<Self> {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            sampler_features::get().then_some(Self {
                backend: Backend::Avx2,
            })
        }
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        {
            Some(Self {
                backend: Backend::Aarch64,
            })
        }
        #[cfg(not(any(
            target_arch = "x86",
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_feature = "neon")
        )))]
        {
            None
        }
    }

    sample_method!(
        /// Sample LANES commitment randomness with scale `k = 7`.
        sample_s1,
        i16
    );
    sample_method!(
        /// Sample the LANES opening mask with scale `k = 308`.
        sample_s2,
        i16
    );
    sample_method!(
        /// Sample the LANES+ secret-vector mask with scale `k = 258_812`.
        sample_phieta,
        i64
    );
    sample_method!(
        /// Sample the centered-rounding-error mask with scale `k = 1_227_652`.
        sample_phieta_m,
        i64
    );
    rejection_method!(
        /// Draw the LANES+ response rejection coin for scale `k = 258_812`.
        ///
        /// Here `x = ||c||^2 - 2<z,c>`, where `c` shifts the response `z`.
        /// The high bit of the returned mask signals rejection. The remaining
        /// bits retain the reference representation and have no API meaning.
        /// This consumes one complete 64-byte block from `fill`.
        ///
        /// # Panics
        ///
        /// The reference coin requires `floor(x/k^2 - log2(mu))` in `-12..52`,
        /// with `log2(mu) = (1 + 1/(2*12^2))/ln(2)`. Out-of-range inputs can
        /// panic and are not supported.
        rej_phieta
    );
    rejection_method!(
        /// Draw the rounding-error response coin for scale `k = 1_227_652`.
        ///
        /// The input, mask representation, and 64-byte consumption follow
        /// [`Self::rej_phieta`], using this method's scale.
        ///
        /// # Panics
        ///
        /// As with [`Self::rej_phieta`], the reference exponent must lie in
        /// `-12..52`; out-of-range inputs can panic and are not supported.
        rej_phieta_m
    );
}

#[cfg(all(
    module_lattice_checkct,
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    )
))]
#[doc(hidden)]
pub use sampling::checkct;
