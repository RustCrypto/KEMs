//! Decapsulation keys are zeroized on drop when the `zeroize` feature is on.

#![cfg(all(feature = "zeroize", any(feature = "x25519", feature = "p256")))]

use zeroize::ZeroizeOnDrop;

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

#[cfg(feature = "x25519")]
#[test]
fn x25519_decapsulation_key() {
    assert_zeroize_on_drop::<dhkem::X25519DecapsulationKey>();
}

#[cfg(feature = "p256")]
#[test]
fn nist_p256_decapsulation_key() {
    assert_zeroize_on_drop::<dhkem::NistP256DecapsulationKey>();
}
