//! Post-quantum receipts, checked with OpenSSL as a second implementation.
#![cfg(feature = "experimental-pq")]

use base64::{engine::general_purpose::STANDARD, Engine as _};
use openssl::pkey::PKey;
use openssl::sign::{Signer, Verifier};
use signmedia::experiments::pq::*;

/// DER wrappers for ML-DSA-65 keys (RFC 9881), object ID 2.16.840.1.101.3.4.3.18.
const PUBLIC_PREFIX: &str = "308207b2300b0609608648016503040312038207a100";
const SEED_PREFIX: &str = "3034020100300b06096086480165030403120422 8020";

fn der(prefix: &str, data: &[u8]) -> Vec<u8> {
    [hex::decode(prefix.replace(' ', "")).unwrap(), data.to_vec()].concat()
}

#[test]
fn openssl_agrees_on_keys_and_signatures() {
    let seed = [0x42; 32];
    let signer = PqSigner::from_seed(&seed);
    let store = b"manifest store";
    let receipt = signer.sign(store).unwrap();
    receipt.verify(store, &signer.public_key()).unwrap();

    let private = PKey::private_key_from_der(&der(SEED_PREFIX, &seed)).unwrap();
    let public = der(PUBLIC_PREFIX, &signer.public_key());
    assert_eq!(private.public_key_to_der().unwrap(), public);

    let key = PKey::public_key_from_der(&public).unwrap();
    let signature = STANDARD.decode(&receipt.signature).unwrap();
    let mut verifier = Verifier::new_without_digest(&key).unwrap();
    assert!(verifier.verify_oneshot(&signature, &receipt.message()).unwrap());

    // And the other way round.
    let mut foreign = receipt.clone();
    let mut openssl_signer = Signer::new_without_digest(&private).unwrap();
    let signature = openssl_signer.sign_oneshot_to_vec(&receipt.message()).unwrap();
    foreign.signature = STANDARD.encode(&signature);
    foreign.verify(store, &signer.public_key()).unwrap();
}

#[test]
fn every_change_is_rejected() {
    let signer = PqSigner::from_seed(&[1; 32]);
    let store = b"manifest store";
    let key = signer.public_key();
    let receipt = signer.sign(store).unwrap();
    assert!(receipt.verify(b"another store", &key).is_err());
    let stranger = PqSigner::generate().unwrap();
    assert!(receipt.verify(store, &stranger.public_key()).is_err());
    let changes: [fn(&mut PqReceipt); 8] = [
        |r| r.profile = "io.github.dozer404.signmedia.pq-receipt.v2".into(),
        |r| r.algorithm = "ML-DSA-44".into(),
        |r| r.key_id = "00".repeat(32),
        |r| r.public_key.truncate(100),
        |r| r.manifest_store_sha256 = "00".repeat(32),
        |r| r.signature.truncate(100),
        |r| r.signature = "not base64!".into(),
        |r| r.signature.replace_range(0..4, "AAAA"),
    ];
    for (index, change) in changes.into_iter().enumerate() {
        let mut changed = receipt.clone();
        change(&mut changed);
        assert!(changed.verify(store, &key).is_err(), "change {index}");
    }
}
