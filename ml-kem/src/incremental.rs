//! Incremental (split) encapsulation, as used by Signal's [ML-KEM Braid].
//!
//! An ML-KEM encapsulation key `ek = ByteEncode12(t_hat) || rho` is split into two parts:
//!
//! - the [`Header`]: `rho || H(ek)` (64 bytes), and
//! - the [`KeyVector`]: `ByteEncode12(t_hat)`.
//!
//! The header layout matches libcrux's `pk1` and the key vector its `pk2`.
//!
//! `H(ek)` is the FIPS 203 hash of the whole key, `SHA3-256(ByteEncode12(t_hat) || rho)`, which
//! is what libcrux computes. The ML-KEM Braid document writes the hash input with the two parts
//! in the other order.
//!
//! Encapsulation is split to match, so the sender can start before it has the whole key:
//!
//! 1. With only the header, [`Header::encaps1_with_rng`] produces the first ciphertext part `c1`
//!    (the encoded `u` vector), the shared key, and a secret [`EncapsulationState`].
//! 2. Once the key vector has arrived, [`EncapsulationKey::encaps2`] consumes that state and
//!    produces the second ciphertext part `c2` (the encoded `v` polynomial).
//! 3. The receiver runs [`DecapsulationKey::decapsulate_incremental`] on `c1` and `c2`.
//!
//! `c1 || c2` is exactly the [FIPS 203] ciphertext that one-shot encapsulation produces for the
//! same randomness, and decapsulation is the standard `ML-KEM.Decaps`. This split API itself is
//! not part of FIPS 203.
//!
//! The caller is responsible for authenticating the header, and must keep the
//! [`EncapsulationState`] secret and use it only once. To bind the two steps together,
//! [`EncapsulationKey::from_header_and_vector`] rejects a key vector whose encapsulation key does
//! not hash to the header's `H(ek)`, and [`EncapsulationKey::encaps2`] rejects a state unless
//! this key matches the whole header (both `rho` and `H(ek)`) the state was created from.
//!
#![cfg_attr(feature = "getrandom", doc = "```")]
#![cfg_attr(not(feature = "getrandom"), doc = "```ignore")]
//! // NOTE: requires the `getrandom` feature is enabled
//!
//! use ml_kem::{
//!     EncapsulationKey, MlKem768,
//!     incremental::Header,
//!     kem::Kem,
//! };
//!
//! // The receiver generates a keypair and serializes its two public parts.
//! let (dk, ek) = MlKem768::generate_keypair();
//! let header_bytes = ek.header().to_bytes();
//! let key_vector = ek.key_vector();
//!
//! // Step 1: with only the header, the sender produces `c1` and the shared key.
//! let header = Header::<MlKem768>::from_bytes(&header_bytes);
//! let (c1, state, k_send) = header.encaps1();
//!
//! // Step 2: once the key vector arrives, the sender produces `c2`.
//! let ek = EncapsulationKey::from_header_and_vector(&header, &key_vector).unwrap();
//! let c2 = ek.encaps2(state).unwrap();
//!
//! // Step 3: the receiver decapsulates `c1 || c2`.
//! let k_recv = dk.decapsulate_incremental(&c1, &c2);
//! assert_eq!(k_send, k_recv);
//! ```
//!
//! [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
//! [ML-KEM Braid]: https://signal.org/docs/specifications/mlkembraid/
//! [`Header`]: crate::incremental::Header
//! [`KeyVector`]: crate::incremental::KeyVector
//! [`Header::encaps1_with_rng`]: crate::incremental::Header::encaps1_with_rng
//! [`EncapsulationState`]: crate::incremental::EncapsulationState
//! [`EncapsulationKey::encaps2`]: crate::EncapsulationKey::encaps2
//! [`EncapsulationKey::from_header_and_vector`]: crate::EncapsulationKey::from_header_and_vector
//! [`DecapsulationKey::decapsulate_incremental`]: crate::DecapsulationKey::decapsulate_incremental

use crate::{
    B32, DecapsulationKey, EncapsulationKey, SharedKey,
    algebra::{NttVector, Polynomial, matrix_sample_ntt, prepare},
    crypto::G,
    param::{EncodedUSize, EncodedVSize, KemParams, PkeParams},
    pke::{encrypt_c1, encrypt_c2, sample_e2, sample_r_hat},
};
use array::{
    Array,
    sizes::{U32, U64},
};
use core::{fmt, marker::PhantomData};
use kem::{Decapsulate, Generate, InvalidKey, Kem};
use rand_core::CryptoRng;

#[cfg(feature = "getrandom")]
use kem::common::getrandom::{SysRng, rand_core::UnwrapErr};

#[cfg(feature = "zeroize")]
use zeroize::{Zeroize, ZeroizeOnDrop};

/// First part of an ML-KEM ciphertext: the encoded `u` vector.
pub type Ciphertext1<P> = Array<u8, EncodedUSize<P>>;

/// Second part of an ML-KEM ciphertext: the encoded `v` polynomial.
pub type Ciphertext2<P> = Array<u8, EncodedVSize<P>>;

/// Encoded key vector: `ByteEncode12(t_hat)`, the first part of the encapsulation key.
pub type KeyVector<P> = Array<u8, <P as PkeParams>::NttVectorSize>;

/// Encoded [`Header`]: `rho || H(ek)`.
pub type EncodedHeader = Array<u8, U64>;

/// The header of an ML-KEM encapsulation key: the matrix seed `rho` and the key hash `H(ek)`.
///
/// This is all that [`Header::encaps1_with_rng`] needs. The header is not checked against any key
/// until [`EncapsulationKey::from_header_and_vector`] or [`EncapsulationKey::encaps2`] is called,
/// so the caller must authenticate it.
#[derive(Clone, Debug)]
pub struct Header<P: KemParams> {
    rho: B32,
    h: B32,
    _params: PhantomData<P>,
}

impl<P: KemParams> Eq for Header<P> {}

impl<P: KemParams> PartialEq for Header<P> {
    fn eq(&self, other: &Self) -> bool {
        // Handwritten to avoid derive putting `Eq` bounds on `KemParams`
        self.rho == other.rho && self.h == other.h
    }
}

impl<P: KemParams> Header<P> {
    /// Parse a header from its encoded form `rho || H(ek)`. This never fails.
    #[must_use]
    pub fn from_bytes(bytes: &EncodedHeader) -> Self {
        let (rho, h) = bytes.clone().split::<U32>();
        Self {
            rho,
            h,
            _params: PhantomData,
        }
    }

    /// Encode this header as `rho || H(ek)`.
    #[must_use]
    pub fn to_bytes(&self) -> EncodedHeader {
        self.rho.clone().concat(self.h.clone())
    }

    /// First encapsulation step with the given randomness `m`. This is useful for testing against
    /// known vectors.
    ///
    /// Returns `c1`, the state to pass to [`EncapsulationKey::encaps2`], and the shared key.
    ///
    /// # Warning
    /// Do NOT use this function unless you know what you're doing. If you fail to use all uniform
    /// random bytes even once, you can have catastrophic security failure.
    #[cfg_attr(not(feature = "hazmat"), doc(hidden))]
    #[must_use]
    pub fn encaps1_deterministic(
        &self,
        m: &B32,
    ) -> (Ciphertext1<P>, EncapsulationState<P>, SharedKey) {
        let (K, r) = G(&[m, &self.h]);
        let A_hat = matrix_sample_ntt::<P::K>(&self.rho, false);
        let r_hat = sample_r_hat::<P>(&r);
        let c1 = encrypt_c1::<P>(&A_hat, &prepare(&r_hat), &r);
        let e2 = sample_e2::<P>(&r);
        let state = EncapsulationState {
            r_hat,
            e2,
            m: m.clone(),
            rho: self.rho.clone(),
            h: self.h.clone(),
        };
        (c1, state, K)
    }

    /// First encapsulation step, drawing randomness from `rng`.
    ///
    /// Returns `c1`, the state to pass to [`EncapsulationKey::encaps2`], and the shared key.
    pub fn encaps1_with_rng<R: CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
    ) -> (Ciphertext1<P>, EncapsulationState<P>, SharedKey) {
        let m = B32::generate_from_rng(rng);
        self.encaps1_deterministic(&m)
    }

    /// First encapsulation step, drawing randomness from the operating system.
    ///
    /// Returns `c1`, the state to pass to [`EncapsulationKey::encaps2`], and the shared key.
    #[cfg(feature = "getrandom")]
    #[must_use]
    pub fn encaps1(&self) -> (Ciphertext1<P>, EncapsulationState<P>, SharedKey) {
        self.encaps1_with_rng(&mut UnwrapErr(SysRng))
    }
}

/// Secret state carried from [`Header::encaps1_with_rng`] to [`EncapsulationKey::encaps2`].
///
/// It holds the sender's randomness and must be kept secret and used only once.
/// [`EncapsulationKey::encaps2`] consumes it. It has no serialized form.
pub struct EncapsulationState<P: KemParams> {
    r_hat: NttVector<P::K>,
    e2: Polynomial,
    m: B32,
    rho: B32,
    h: B32,
}

impl<P: KemParams> fmt::Debug for EncapsulationState<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncapsulationState").finish_non_exhaustive()
    }
}

#[cfg(feature = "zeroize")]
impl<P: KemParams> Drop for EncapsulationState<P> {
    fn drop(&mut self) {
        self.r_hat.zeroize();
        self.e2.zeroize();
        self.m.zeroize();
    }
}

#[cfg(feature = "zeroize")]
impl<P: KemParams> ZeroizeOnDrop for EncapsulationState<P> {}

impl<P> EncapsulationKey<P>
where
    P: Kem<SharedKeySize = U32> + KemParams,
{
    /// Return the [`Header`] of this encapsulation key: `rho` and `H(ek)`.
    #[must_use]
    pub fn header(&self) -> Header<P> {
        Header {
            rho: self.ek_pke().rho().clone(),
            h: self.h(),
            _params: PhantomData,
        }
    }

    /// Return the encoded key vector `ByteEncode12(t_hat)` of this encapsulation key.
    #[must_use]
    pub fn key_vector(&self) -> KeyVector<P> {
        P::encode_u12(self.ek_pke().t_hat())
    }

    /// Rebuild an encapsulation key from a header and a key vector.
    ///
    /// The key `vector || rho` is checked as in [`EncapsulationKey::new`], and its hash must match
    /// the header's `H(ek)`.
    ///
    /// # Errors
    /// Returns [`InvalidKey`] if the key fails validation or does not match the header.
    pub fn from_header_and_vector(
        header: &Header<P>,
        vector: &KeyVector<P>,
    ) -> Result<Self, InvalidKey> {
        let ek = Self::new(&P::concat_ek(vector.clone(), header.rho.clone()))?;
        if ek.h() != header.h {
            return Err(InvalidKey);
        }
        Ok(ek)
    }

    /// Second encapsulation step: produce `c2` from the state returned by
    /// [`Header::encaps1_with_rng`].
    ///
    /// The state is consumed, so it cannot be used twice. A key built with
    /// [`EncapsulationKey::from_header_and_vector`] from the same header always matches.
    ///
    /// # Errors
    /// Returns [`InvalidKey`] if this key does not match the header (both `rho` and `H(ek)`) the
    /// state was created from.
    pub fn encaps2(&self, state: EncapsulationState<P>) -> Result<Ciphertext2<P>, InvalidKey> {
        if state.h != self.h() || state.rho != *self.ek_pke().rho() {
            return Err(InvalidKey);
        }
        Ok(encrypt_c2::<P>(
            self.ek_pke().t_hat(),
            &prepare(&state.r_hat),
            &state.e2,
            &state.m,
        ))
    }
}

impl<P> DecapsulationKey<P>
where
    P: Kem<EncapsulationKey = EncapsulationKey<P>, SharedKeySize = U32> + KemParams,
{
    /// Decapsulate a ciphertext that was supplied in two parts, `c1` and `c2`.
    ///
    /// This is standard ML-KEM decapsulation of `c1 || c2`.
    #[must_use]
    pub fn decapsulate_incremental(&self, c1: &Ciphertext1<P>, c2: &Ciphertext2<P>) -> SharedKey {
        self.decapsulate(&P::concat_ct(c1.clone(), c2.clone()))
    }
}
