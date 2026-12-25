//! Size and speed of post-quantum receipts, next to an ordinary ECDSA P-256 signature.
//!
//!     cargo run --release --features experimental-pq --example pq_benchmark

use openssl::hash::MessageDigest;
use openssl::sign::{Signer, Verifier};
use signmedia::experiments::pq::PqSigner;
use signmedia::trust::credentials::new_ec_key;
use std::time::Instant;

const ROUNDS: u32 = 300;

fn measure(name: &str, mut action: impl FnMut()) {
    let start = Instant::now();
    (0..ROUNDS).for_each(|_| action());
    let each = start.elapsed().as_secs_f64() * 1e6 / f64::from(ROUNDS);
    println!("{name}: {each:.0} microseconds");
}

fn main() {
    // About as large as the manifest store of a clip.
    let store = vec![7u8; 50_000];
    let signer = PqSigner::from_seed(&[1; 32]);
    let key = signer.public_key();
    let receipt = signer.sign(&store).unwrap();
    let json = serde_json::to_vec_pretty(&receipt).unwrap();
    println!("ML-DSA-65 public key: {} bytes", key.len());
    println!("ML-DSA-65 signature: {} bytes", receipt.signature.len() / 4 * 3);
    println!("Receipt file: {} bytes", json.len());
    measure("ML-DSA-65 receipt, sign", || {
        signer.sign(&store).unwrap();
    });
    measure("ML-DSA-65 receipt, verify", || receipt.verify(&store, &key).unwrap());

    let classical = new_ec_key().unwrap();
    let sign = || {
        let mut signer = Signer::new(MessageDigest::sha256(), &classical).unwrap();
        signer.sign_oneshot_to_vec(&store).unwrap()
    };
    let signature = sign();
    println!("ECDSA P-256 signature: {} bytes", signature.len());
    measure("ECDSA P-256, sign", || {
        sign();
    });
    measure("ECDSA P-256, verify", || {
        let mut verifier = Verifier::new(MessageDigest::sha256(), &classical).unwrap();
        assert!(verifier.verify_oneshot(&signature, &store).unwrap());
    });
}
