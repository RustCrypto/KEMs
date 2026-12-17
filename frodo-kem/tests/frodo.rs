//! Official known-answer tests for the dynamic and typed `FrodoKEM` APIs.

use frodo_kem::{Decapsulate, Encapsulate, FromSeed, Kem, KeyExport, KeyInit, Seed};
use rand_core::Rng;

mod rng;
mod rsp_reader;

use rng::AesCtrDrbg;
use rsp_reader::RspReader;

fn check_vectors<K: Kem<DecapsulationKey: Decapsulate + KeyInit + KeyExport>>(path: &str) {
    let rsp_reader = RspReader::new(path);
    let mut rng = AesCtrDrbg::default();
    let mut count = 0;

    for rsp_data in rsp_reader {
        count += 1;

        // Exercise the public kem traits on the first vector from each
        // parameter set. Reseed below to replay the same randomness through
        // the dynamic API for all 100 vectors.
        if count == 1 {
            rng.reseed(&rsp_data.seed);
            // The vector seeds the DRBG. Its first output is the key seed.
            let mut seed_rng = rng;
            let mut seed = Seed::<K>::default();
            seed_rng.fill_bytes(&mut seed);

            let (dk, ek) = K::generate_keypair_from_rng(&mut rng);
            assert_eq!(dk.to_bytes(), seed);
            assert_eq!(ek.to_bytes().as_slice(), rsp_data.pk.as_ref());
            let (ct, ss) = ek.encapsulate_with_rng(&mut rng);
            assert_eq!(ct.as_slice(), rsp_data.ct.as_ref());
            assert_eq!(ss.as_slice(), rsp_data.ss.as_ref());
            assert_eq!(dk.decapsulate(&ct), ss);

            let (restored_dk, restored_ek) = K::from_seed(&seed);
            assert_eq!(restored_dk.to_bytes(), seed);
            assert_eq!(restored_ek, ek);
            assert_eq!(restored_dk.decapsulate(&ct), ss);
        }

        rng.reseed(&rsp_data.seed);
        let (sk, pk) = rsp_data.scheme.generate_keypair_from_rng(&mut rng);
        assert_eq!(pk, rsp_data.pk);
        assert_eq!(sk, rsp_data.sk);

        let (ct, ess) = rsp_data
            .scheme
            .encapsulate_with_rng(&pk, &mut rng)
            .expect("generated key must support encapsulation");
        assert_eq!(ct, rsp_data.ct);
        assert_eq!(ess, rsp_data.ss);

        let dss = rsp_data
            .scheme
            .decapsulate(&sk, &ct)
            .expect("generated key and ciphertext must have matching parameters");
        assert_eq!(dss, rsp_data.ss);
    }

    assert_eq!(count, 100, "official KAT file must contain all 100 cases");
}

mod test_vector {
    macro_rules! vector {
        ($name:ident, $feature:literal, $algorithm:ident, $file:literal) => {
            #[cfg(feature = $feature)]
            #[test]
            fn $name() {
                super::check_vectors::<frodo_kem::$algorithm>(concat!("tests/", $file));
            }
        };
    }

    vector!(
        aes640,
        "frodo640aes",
        FrodoKem640Aes,
        "frodoKAT/PQCkemKAT_19888.rsp"
    );
    vector!(
        aes976,
        "frodo976aes",
        FrodoKem976Aes,
        "frodoKAT/PQCkemKAT_31296.rsp"
    );
    vector!(
        aes1344,
        "frodo1344aes",
        FrodoKem1344Aes,
        "frodoKAT/PQCkemKAT_43088.rsp"
    );
    vector!(
        shake640,
        "frodo640shake",
        FrodoKem640Shake,
        "frodoKAT/PQCkemKAT_19888_shake.rsp"
    );
    vector!(
        shake976,
        "frodo976shake",
        FrodoKem976Shake,
        "frodoKAT/PQCkemKAT_31296_shake.rsp"
    );
    vector!(
        shake1344,
        "frodo1344shake",
        FrodoKem1344Shake,
        "frodoKAT/PQCkemKAT_43088_shake.rsp"
    );
    vector!(
        ephemeral_aes640,
        "efrodo640aes",
        EphemeralFrodoKem640Aes,
        "efrodoKAT/PQCkemKAT_19888.rsp"
    );
    vector!(
        ephemeral_aes976,
        "efrodo976aes",
        EphemeralFrodoKem976Aes,
        "efrodoKAT/PQCkemKAT_31296.rsp"
    );
    vector!(
        ephemeral_aes1344,
        "efrodo1344aes",
        EphemeralFrodoKem1344Aes,
        "efrodoKAT/PQCkemKAT_43088.rsp"
    );
    vector!(
        ephemeral_shake640,
        "efrodo640shake",
        EphemeralFrodoKem640Shake,
        "efrodoKAT/PQCkemKAT_19888_shake.rsp"
    );
    vector!(
        ephemeral_shake976,
        "efrodo976shake",
        EphemeralFrodoKem976Shake,
        "efrodoKAT/PQCkemKAT_31296_shake.rsp"
    );
    vector!(
        ephemeral_shake1344,
        "efrodo1344shake",
        EphemeralFrodoKem1344Shake,
        "efrodoKAT/PQCkemKAT_43088_shake.rsp"
    );
}
