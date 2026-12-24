//! Post-quantum receipts: an additional ML-DSA-65 (FIPS 204) signature over a C2PA
//! manifest store, for long-term archives.
//!
//! This is a SignMedia experiment. C2PA does not define it, and no C2PA tool knows it.
//! See `docs/experiments/pq-archival.md`.

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Seed, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const PROFILE: &str = "io.github.dozer404.signmedia.pq-receipt.v1";
pub const ALGORITHM: &str = "ML-DSA-65";
/// Name for a receipt in an archive. `archive-verify` mentions it, but cannot check it.
pub const FILE_NAME: &str = "pq-receipt.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqReceipt {
    pub profile: String,
    pub algorithm: String,
    /// SHA-256 of the public key.
    pub key_id: String,
    pub public_key: String,
    pub manifest_store_sha256: String,
    pub signature: String,
}

/// An ML-DSA-65 key, made from 32 random bytes that must stay secret.
pub struct PqSigner {
    key: ml_dsa::SigningKey<MlDsa65>,
}

impl PqSigner {
    pub fn generate() -> Result<Self> {
        let mut seed = [0; 32];
        openssl::rand::rand_bytes(&mut seed)?;
        Ok(Self::from_seed(&seed))
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            key: ml_dsa::SigningKey::from_seed(&Seed::from(*seed)),
        }
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.key.expanded_key().verifying_key().encode().to_vec()
    }

    pub fn sign(&self, manifest_store: &[u8]) -> Result<PqReceipt> {
        let public_key = self.public_key();
        let mut receipt = PqReceipt {
            profile: PROFILE.into(),
            algorithm: ALGORITHM.into(),
            key_id: hex::encode(Sha256::digest(&public_key)),
            public_key: STANDARD.encode(&public_key),
            manifest_store_sha256: hex::encode(Sha256::digest(manifest_store)),
            signature: String::new(),
        };
        let signature = self
            .key
            .expanded_key()
            .sign_deterministic(&receipt.message(), &[])
            .ok()
            .context("ML-DSA signing failed")?;
        receipt.signature = STANDARD.encode(signature.encode());
        Ok(receipt)
    }
}

impl PqReceipt {
    /// The signed text. It names the profile, algorithm and key, so that a signature
    /// cannot be reused with any of them changed.
    pub fn message(&self) -> Vec<u8> {
        format!(
            "{}\nalgorithm: {}\nkey: {}\nmanifest-store-sha256: {}\n",
            self.profile, self.algorithm, self.key_id, self.manifest_store_sha256
        )
        .into_bytes()
    }

    /// Checks the receipt for a manifest store. `trusted_key` must come from the
    /// verifier, since the key inside the receipt proves nothing by itself.
    ///
    /// This does not replace verification of the C2PA signature. The experimental
    /// profile needs both.
    pub fn verify(&self, manifest_store: &[u8], trusted_key: &[u8]) -> Result<()> {
        ensure!(
            self.profile == PROFILE && self.algorithm == ALGORITHM,
            "Unsupported receipt: {} with {}",
            self.profile,
            self.algorithm
        );
        let public_key = STANDARD.decode(&self.public_key).context("Malformed public key")?;
        ensure!(public_key == trusted_key, "The receipt was signed with another key");
        ensure!(
            self.key_id == hex::encode(Sha256::digest(&public_key)),
            "The key ID does not belong to the key"
        );
        ensure!(
            self.manifest_store_sha256 == hex::encode(Sha256::digest(manifest_store)),
            "The receipt is for another manifest store"
        );
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(public_key.as_slice())
            .ok()
            .context("The public key has the wrong size")?;
        let signature = STANDARD.decode(&self.signature).context("Malformed signature")?;
        let signature = EncodedSignature::<MlDsa65>::try_from(signature.as_slice())
            .ok()
            .and_then(|encoded| Signature::<MlDsa65>::decode(&encoded))
            .context("Malformed signature")?;
        ensure!(
            VerifyingKey::<MlDsa65>::decode(&encoded).verify_with_context(
                &self.message(),
                &[],
                &signature
            ),
            "The post-quantum signature is not valid"
        );
        Ok(())
    }
}
