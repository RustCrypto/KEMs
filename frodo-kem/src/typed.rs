//! Implementations of the traits from the [`kem`] crate.

use crate::hazmat::{self, Params};
use hybrid_array::{Array, ArraySize, AssocArraySize};
use kem::{
    Ciphertext, Decapsulate, Decapsulator, Generate, InvalidKey, Key, KeyExport, KeyInit,
    KeySizeUser, SharedKey, TryKeyInit,
};
use rand_core::{CryptoRng, TryCryptoRng};
#[cfg(feature = "zeroize")]
use zeroize::{Zeroize, ZeroizeOnDrop};

fn array_from_slice<U: ArraySize>(bytes: &[u8]) -> Array<u8, U> {
    let mut array = Array::default();
    array.copy_from_slice(bytes);
    array
}

/// A typed FrodoKEM encapsulation (public) key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncapsulationKey<K: KemSizes>(hazmat::EncryptionKey<K>);

/// A typed FrodoKEM decapsulation (secret) key.
///
/// [`KeyInit`] and [`KeyExport`] use the random bytes consumed by
/// `Frodo.KeyGen`, in order `s || seedSE || z`. Keep this seed secret.
/// Use [`crate::dynamic::DecryptionKey`] for expanded private keys.
pub struct DecapsulationKey<K: KemSizes> {
    seed: Key<Self>,
    key: hazmat::DecryptionKey<K>,
    encapsulation_key: EncapsulationKey<K>,
}

#[cfg(feature = "zeroize")]
impl<K: KemSizes> Drop for DecapsulationKey<K> {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

#[cfg(feature = "zeroize")]
impl<K: KemSizes> ZeroizeOnDrop for DecapsulationKey<K> {}

impl<K: KemSizes> core::fmt::Debug for DecapsulationKey<K> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DecapsulationKey")
            .field("algorithm", &core::any::type_name::<K>())
            .finish_non_exhaustive()
    }
}

/// Compile-time sizes used by the [`kem`] trait implementations.
#[doc(hidden)]
pub trait KemSizes:
    hazmat::Kem + Copy + Clone + core::fmt::Debug + Eq + Ord + Send + Sync + 'static
{
    /// Encapsulation key size.
    type EncapsulationKeySize: ArraySize;
    /// Number of random bytes consumed by key generation.
    type KeySeedSize: ArraySize;
}

impl<K: KemSizes> KeySizeUser for EncapsulationKey<K> {
    type KeySize = K::EncapsulationKeySize;
}

impl<K: KemSizes> TryKeyInit for EncapsulationKey<K> {
    fn new(key: &Key<Self>) -> Result<Self, InvalidKey> {
        hazmat::EncryptionKey::from_slice(key)
            .map(Self)
            .map_err(|_| InvalidKey)
    }
}

impl<K: KemSizes> KeyExport for EncapsulationKey<K> {
    fn to_bytes(&self) -> Key<Self> {
        array_from_slice(self.0.as_ref())
    }
}

impl<K: KemSizes> KeySizeUser for DecapsulationKey<K> {
    type KeySize = K::KeySeedSize;
}

impl<K: KemSizes> DecapsulationKey<K> {
    fn expand(seed: Key<Self>) -> Self {
        // The low-level generator clears its input. Expand a copy so the
        // original seed remains available for export.
        let mut randomness = seed.clone();
        let (ek, key) = K::default().generate_keypair_from_seed(&mut randomness);
        Self {
            seed,
            key,
            encapsulation_key: EncapsulationKey(ek),
        }
    }
}

impl<K: KemSizes> KeyInit for DecapsulationKey<K> {
    fn new(seed: &Key<Self>) -> Self {
        Self::expand(seed.clone())
    }
}

impl<K: KemSizes> KeyExport for DecapsulationKey<K> {
    fn to_bytes(&self) -> Key<Self> {
        self.seed.clone()
    }
}

impl<K: KemSizes> Generate for DecapsulationKey<K> {
    fn try_generate_from_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        let mut seed = Key::<Self>::default();
        rng.try_fill_bytes(&mut seed)?;
        Ok(Self::expand(seed))
    }
}

impl<K> Decapsulator for DecapsulationKey<K>
where
    K: KemSizes + kem::Kem<EncapsulationKey = EncapsulationKey<K>>,
{
    type Kem = K;

    fn encapsulation_key(&self) -> &EncapsulationKey<K> {
        &self.encapsulation_key
    }
}

impl<K> Decapsulate for DecapsulationKey<K>
where
    K: KemSizes + kem::Kem<EncapsulationKey = EncapsulationKey<K>>,
{
    fn decapsulate(&self, ct: &Ciphertext<K>) -> SharedKey<K> {
        let ct = hazmat::CiphertextRef::from_validated_slice(ct);
        let shared_key = K::default().decapsulate(&self.key, ct);
        array_from_slice(shared_key.as_ref())
    }
}

impl<K> kem::Encapsulate for EncapsulationKey<K>
where
    K: KemSizes + kem::Kem,
{
    type Kem = K;

    fn encapsulate_with_rng<R>(&self, rng: &mut R) -> (Ciphertext<K>, SharedKey<K>)
    where
        R: CryptoRng + ?Sized,
    {
        let (ct, shared_key) = K::default().encapsulate_with_rng(&self.0, rng);
        (
            array_from_slice(ct.as_ref()),
            array_from_slice(shared_key.as_ref()),
        )
    }
}

// Convert the byte lengths from Params to the array sizes used by kem.
type Size<const N: usize> = <[u8; N] as AssocArraySize>::Size;

macro_rules! impl_kem {
    ($feature:literal, $kem:ident) => {
        #[cfg(feature = $feature)]
        pub use hazmat::$kem;

        #[cfg(feature = $feature)]
        impl KemSizes for $kem {
            type EncapsulationKeySize = Size<{ Self::PUBLIC_KEY_LENGTH }>;
            type KeySeedSize = Size<{ Self::KEY_SEED_SIZE }>;
        }

        #[cfg(feature = $feature)]
        impl kem::Kem for $kem {
            type DecapsulationKey = DecapsulationKey<Self>;
            type EncapsulationKey = EncapsulationKey<Self>;
            type SharedKeySize = Size<{ Self::SHARED_SECRET_LENGTH }>;
            type CiphertextSize = Size<{ Self::CIPHERTEXT_LENGTH }>;
        }
    };
}

impl_kem!("frodo640aes", FrodoKem640Aes);
impl_kem!("frodo640shake", FrodoKem640Shake);
impl_kem!("frodo976aes", FrodoKem976Aes);
impl_kem!("frodo976shake", FrodoKem976Shake);
impl_kem!("frodo1344aes", FrodoKem1344Aes);
impl_kem!("frodo1344shake", FrodoKem1344Shake);
impl_kem!("efrodo640aes", EphemeralFrodoKem640Aes);
impl_kem!("efrodo640shake", EphemeralFrodoKem640Shake);
impl_kem!("efrodo976aes", EphemeralFrodoKem976Aes);
impl_kem!("efrodo976shake", EphemeralFrodoKem976Shake);
impl_kem!("efrodo1344aes", EphemeralFrodoKem1344Aes);
impl_kem!("efrodo1344shake", EphemeralFrodoKem1344Shake);

#[cfg(all(test, feature = "frodo640shake"))]
mod tests {
    use super::*;
    use kem::{Encapsulate, Kem, KeyExport, TryKeyInit};
    use rand_core::SeedableRng;

    #[test]
    fn kem_traits_round_trip() {
        type K = FrodoKem640Shake;

        let mut rng = chacha20::ChaCha8Rng::from_seed([42; 32]);
        let (dk, ek) = K::generate_keypair_from_rng(&mut rng);
        let algorithm = core::any::type_name::<K>();
        assert_eq!(
            format!("{dk:?}"),
            format!("DecapsulationKey {{ algorithm: {algorithm:?}, .. }}")
        );
        assert!(DecapsulationKey::<K>::new_from_slice(dk.key.as_ref()).is_err());
        let dk = DecapsulationKey::<K>::new(&dk.to_bytes());
        let ek = EncapsulationKey::<K>::new(&ek.to_bytes()).expect("encapsulation key imports");
        let (ct, sent) = ek.encapsulate_with_rng(&mut rng);
        let received = dk.decapsulate(&ct);

        assert_eq!(sent, received);
    }

    #[cfg(feature = "efrodo640shake")]
    #[test]
    fn ephemeral_kem_traits_round_trip() {
        type K = EphemeralFrodoKem640Shake;

        let mut rng = chacha20::ChaCha8Rng::from_seed([24; 32]);
        let (dk, ek) = K::generate_keypair_from_rng(&mut rng);
        let (ct, sent) = ek.encapsulate_with_rng(&mut rng);
        let received = dk.decapsulate(&ct);

        assert_eq!(sent, received);
    }
}
