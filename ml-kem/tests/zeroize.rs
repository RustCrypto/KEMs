//! Checks that the `zeroize` feature reaches the hash functions which process secrets.

#![cfg(feature = "zeroize")]

use sha3::{Sha3_256, Sha3_512};
use shake::Shake256;
use zeroize::ZeroizeOnDrop;

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

#[test]
fn hash_states_are_zeroize_on_drop() {
    assert_zeroize_on_drop::<Sha3_256>();
    assert_zeroize_on_drop::<Sha3_512>();
    assert_zeroize_on_drop::<Shake256>();
}
