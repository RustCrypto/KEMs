//! Checks that the `zeroize` feature covers the secret types and the SHAKE states.

#![cfg(feature = "zeroize")]

use frodo_kem::dynamic::{DecryptionKey, SharedSecret};
use frodo_kem::{DecapsulationKey, FrodoKem640Shake};
use shake::{Shake128, Shake256};
use zeroize::ZeroizeOnDrop;

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

#[test]
fn secrets_are_zeroize_on_drop() {
    assert_zeroize_on_drop::<DecapsulationKey<FrodoKem640Shake>>();
    assert_zeroize_on_drop::<DecryptionKey>();
    assert_zeroize_on_drop::<SharedSecret>();
    assert_zeroize_on_drop::<Shake128>();
    assert_zeroize_on_drop::<Shake256>();
}
