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

/// Searches the stack for the Keccak states which sample the noise vectors.
///
/// Ignored by default, because the compiler decides which parts of the stack are reused:
/// `cargo test --release --features zeroize --test zeroize -- --ignored --nocapture`
mod noise_states {
    #![allow(unsafe_code, reason = "reads the stack below the current frame")]

    use core::hint::black_box;
    use keccak::Keccak;
    use ml_kem::{
        B32, Seed,
        kem::{Decapsulate, KeyExport, KeyInit},
    };
    use sha3::{Digest, Sha3_256, Sha3_512};

    type State = [u64; 25];

    /// More stack than any operation uses, in words.
    const DEPTH: usize = 32 * 1024;

    /// The SHAKE256 states of `PRF(seed, n)` after its first and second blocks, where `seed` is
    /// the second half of `hash`.
    fn noise_states(hash: Sha3_512) -> Vec<State> {
        let mut states = Vec::new();
        for n in 0..9 {
            let mut block = [0u8; 200];
            block[..32].copy_from_slice(&hash.clone().finalize()[32..]);
            block[32] = n;
            block[33] = 0x1f;
            block[135] = 0x80;

            let mut state = State::default();
            for (word, bytes) in state.iter_mut().zip(block.as_chunks().0) {
                *word = u64::from_le_bytes(*bytes);
            }
            for _ in 0..2 {
                Keccak::new().with_f1600(|f1600| f1600(&mut state));
                states.push(state);
            }
        }
        states
    }

    /// Clears the stack below the caller, which also maps its pages.
    #[inline(never)]
    fn clear_stack() {
        black_box(&mut [0u64; DEPTH]);
    }

    /// Keeps the locals of `operation` below the frame of the caller.
    #[inline(never)]
    fn call<T>(operation: impl FnOnce() -> T) {
        black_box(operation());
    }

    /// Copies the stack below the caller, from its last word to its first.
    #[inline(never)]
    fn copy_stack(copy: &mut [u64]) {
        let local = 0;
        let top = black_box(&raw const local);
        for (i, word) in copy.iter_mut().enumerate() {
            // SAFETY: `clear_stack` mapped these pages, and any bit pattern is a `u64`.
            *word = unsafe { top.wrapping_sub(i).read_volatile() };
        }
    }

    /// Counts the copies of `states` which `operation` leaves on the stack.
    fn copies_after<T>(states: &[State], operation: impl FnOnce() -> T) -> usize {
        let mut stack = vec![0; DEPTH - 1024];
        clear_stack();
        call(operation);
        copy_stack(&mut stack);

        stack.reverse();
        let is_a_state = |words: &&[u64]| states.iter().any(|state| words == state);
        stack.windows(25).filter(is_a_state).count()
    }

    macro_rules! noise_states_test {
        ($module:ident, $k:literal) => {
            #[test]
            #[ignore = "depends on the stack layout chosen by the compiler"]
            fn $module() {
                use ml_kem::$module::DecapsulationKey;

                let seed = Seed::from([7; 64]);
                let m = B32::from([9; 32]);
                let dk = DecapsulationKey::new(&seed);
                let ek = dk.encapsulation_key();
                let (ct, _) = ek.encapsulate_deterministic(&m);

                // `G(d || k)` in K-PKE.KeyGen, `G(m || H(ek))` in ML-KEM.Encaps_internal
                let sigma = Sha3_512::new().chain_update(&seed[..32]).chain_update([$k]);
                let r = Sha3_512::new().chain_update(m);
                let r = r.chain_update(Sha3_256::digest(ek.to_bytes()));
                let (sigma, r) = (noise_states(sigma), noise_states(r));

                // Controls: a state left on purpose, and a key which has other states
                let planted = copies_after(&sigma, || *black_box(&mut sigma[0].clone()));
                let unrelated = copies_after(&sigma, || DecapsulationKey::new(&[8; 64].into()));

                let keygen = copies_after(&sigma, || DecapsulationKey::new(&seed));
                let encaps = copies_after(&r, || ek.encapsulate_deterministic(&m));
                let decaps = copies_after(&r, || dk.decapsulate(&ct));

                println!(
                    "{}: planted {planted}, unrelated {unrelated}, \
                     keygen {keygen}, encaps {encaps}, decaps {decaps}",
                    stringify!($module)
                );
                assert!(planted > 0);
                assert_eq!([unrelated, keygen, encaps, decaps], [0; 4]);
            }
        };
    }

    noise_states_test!(ml_kem_512, 2);
    noise_states_test!(ml_kem_768, 3);
    noise_states_test!(ml_kem_1024, 4);
}
