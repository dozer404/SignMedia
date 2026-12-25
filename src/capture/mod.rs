//! Experimental capture attestation: a device's signed statement about the media bytes
//! it was given.
//!
//! A statement shows that a certain key signed certain content. It cannot show that the
//! content came from a sensor, because whatever calls the device could have replaced it
//! before. See `docs/experiments/capture-attestation.md`.

#[cfg(feature = "pkcs11")]
pub mod pkcs11;

use crate::lineage::ChunkLineage;
use crate::trust::credentials::{common_name, verify_chain};
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use openssl::hash::MessageDigest;
use openssl::pkey::{Id, PKey, Private};
use openssl::sign::{Signer, Verifier};
use openssl::x509::X509;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::Path;

pub const LABEL: &str = "io.github.dozer404.signmedia.capture-attestation";
const DOMAIN: &[u8] = b"SignMedia-Capture-v1\0";
const MAX_STATEMENT: usize = 64 * 1024;

/// What a device key is good for. The verifier's trust configuration decides this for
/// each device root. A statement cannot claim a level for itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AssuranceLevel {
    /// The key is a file. Anyone who copies it can sign.
    SoftwareKey,
    /// The key cannot leave its hardware, but any program may ask for a signature.
    HardwareKey,
    /// The issuer vouches that only its own capture software can use the key.
    AttestedPipeline,
    /// The issuer vouches for the path from the sensor on.
    SensorOrigin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Backend {
    Software,
    Pkcs11,
    Tpm2,
    AndroidKeystore,
    SecureEnclave,
    ExternalCamera,
}

impl Backend {
    /// Whether this build can create attestations with the backend.
    pub fn check_available(self) -> Result<()> {
        match self {
            Self::Software => Ok(()),
            Self::Pkcs11 if cfg!(feature = "pkcs11") => Ok(()),
            Self::Pkcs11 => bail!("PKCS#11 needs a build with `--features pkcs11`"),
            other => bail!("The {other:?} capture backend is not implemented"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Algorithm {
    #[serde(rename = "ecdsa-p256-sha256")]
    EcdsaP256Sha256,
    #[serde(rename = "ed25519")]
    Ed25519,
}

/// What the device signs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Statement {
    pub version: u32,
    /// Random value from the verifier, or see [`challenge_from_timestamp`].
    pub challenge: String,
    pub content: ContentCommitment,
    pub backend: Backend,
    pub algorithm: Algorithm,
}

/// Identifies media in a way that survives adding Content Credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentCommitment {
    /// `media-packets` for MP4, or `file-without-credentials` for images.
    pub kind: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attestation {
    /// Exact signed JSON of the [`Statement`], in Base64.
    pub statement: String,
    pub signature: String,
    /// Device certificate and intermediates (PEM), device first.
    pub certificates: String,
}

/// Something that holds a device key.
pub trait CaptureAttestor {
    fn backend(&self) -> Backend;
    fn algorithm(&self) -> Algorithm;
    fn certificates_pem(&self) -> &str;
    /// Signs `message`. ECDSA signatures are DER-encoded.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>>;
}

/// A key held in memory. This is the baseline to compare hardware with.
pub struct SoftwareKeyAttestor {
    key: PKey<Private>,
    certificates: String,
}

impl SoftwareKeyAttestor {
    pub fn new(key: PKey<Private>, certificates_pem: String) -> Result<Self> {
        let leaf = X509::from_pem(certificates_pem.as_bytes())?;
        ensure!(
            leaf.public_key()?.public_eq(&key),
            "The device certificate belongs to another key"
        );
        Ok(Self {
            key,
            certificates: certificates_pem,
        })
    }
}

impl CaptureAttestor for SoftwareKeyAttestor {
    fn backend(&self) -> Backend {
        Backend::Software
    }

    fn algorithm(&self) -> Algorithm {
        if self.key.id() == Id::ED25519 {
            Algorithm::Ed25519
        } else {
            Algorithm::EcdsaP256Sha256
        }
    }

    fn certificates_pem(&self) -> &str {
        &self.certificates
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let mut signer = match self.algorithm() {
            Algorithm::Ed25519 => Signer::new_without_digest(&self.key)?,
            Algorithm::EcdsaP256Sha256 => Signer::new(MessageDigest::sha256(), &self.key)?,
        };
        Ok(signer.sign_oneshot_to_vec(message)?)
    }
}

impl ContentCommitment {
    /// Commits to a media file. Signing the file with C2PA does not change the result.
    pub fn of_file(path: &Path) -> Result<Self> {
        let format = crate::c2pa_backend::supported_format(path)?;
        if format == "video/mp4" {
            let (tracks, _) = crate::media::read_tracks(path)?;
            return Self::of_packets(&ChunkLineage::for_media(&tracks));
        }
        let extension = path.extension().and_then(|ext| ext.to_str()).unwrap_or("bin");
        let copy = tempfile::Builder::new().suffix(&format!(".{extension}")).tempfile()?;
        std::fs::copy(path, copy.path())?;
        if let Err(error) = c2pa::jumbf_io::remove_jumbf_from_file(copy.path()) {
            ensure!(matches!(error, c2pa::Error::JumbfNotFound), "{error}");
        }
        let mut hasher = Sha256::new();
        std::io::copy(&mut std::fs::File::open(copy.path())?, &mut hasher)?;
        Ok(Self {
            kind: "file-without-credentials".into(),
            sha256: hex::encode(hasher.finalize()),
        })
    }

    pub fn of_packets(lineage: &ChunkLineage) -> Result<Self> {
        Ok(Self {
            kind: "media-packets".into(),
            sha256: hex::encode(Sha256::digest(serde_json::to_vec(&lineage.tracks)?)),
        })
    }
}

fn message(statement: &[u8]) -> Vec<u8> {
    [DOMAIN, statement].concat()
}

/// Has a device sign a commitment together with a challenge of 32 bytes.
pub fn attest(
    attestor: &dyn CaptureAttestor,
    challenge: &[u8; 32],
    content: ContentCommitment,
) -> Result<Attestation> {
    let statement = serde_json::to_vec(&Statement {
        version: 1,
        challenge: hex::encode(challenge),
        content,
        backend: attestor.backend(),
        algorithm: attestor.algorithm(),
    })?;
    Ok(Attestation {
        signature: STANDARD.encode(attestor.sign(&message(&statement))?),
        statement: STANDARD.encode(&statement),
        certificates: attestor.certificates_pem().into(),
    })
}

/// A device root and what its certificates stand for.
#[derive(Debug, Clone)]
pub struct DeviceAnchor {
    pub pem: String,
    pub assurance: AssuranceLevel,
}

/// A statement that verified, and how much it is worth.
#[derive(Debug, Clone, Serialize)]
pub struct VerifiedCapture {
    pub statement: Statement,
    pub device_name: String,
    /// `sha256:` and the fingerprint of the device certificate, for status records.
    pub device_id: String,
    pub assurance: AssuranceLevel,
}

/// Checks an attestation for `content` against the verifier's device roots.
///
/// This cannot tell whether the statement is new. Online verifiers must also call
/// [`Challenges::consume`]. Device revocation is up to the caller, since it depends on
/// the status policy.
pub fn verify(
    attestation: &Attestation,
    content: &ContentCommitment,
    anchors: &[DeviceAnchor],
) -> Result<VerifiedCapture> {
    ensure!(
        attestation.statement.len() <= MAX_STATEMENT
            && attestation.certificates.len() <= MAX_STATEMENT,
        "The attestation is too large"
    );
    let bytes = STANDARD.decode(&attestation.statement).context("Malformed statement")?;
    let statement: Statement = serde_json::from_slice(&bytes).context("Malformed statement")?;
    ensure!(statement.version == 1, "Unsupported attestation version");

    let chain = X509::stack_from_pem(attestation.certificates.as_bytes())?;
    let leaf = chain.first().context("The attestation has no device certificate")?;
    let key = leaf.public_key()?;
    let signature = STANDARD.decode(&attestation.signature).context("Malformed signature")?;
    let mut verifier = match (statement.algorithm, key.id()) {
        (Algorithm::Ed25519, Id::ED25519) => Verifier::new_without_digest(&key)?,
        (Algorithm::EcdsaP256Sha256, Id::EC) => Verifier::new(MessageDigest::sha256(), &key)?,
        _ => bail!("The stated algorithm does not fit the device certificate"),
    };
    let is_valid = verifier
        .verify_oneshot(&signature, &message(&bytes))
        .unwrap_or(false);
    ensure!(is_valid, "The device signature is not valid");
    ensure!(statement.content == *content, "The attestation is about different content");
    let assurance = anchors
        .iter()
        .find(|anchor| verify_chain(&chain, &anchor.pem).is_ok())
        .map(|anchor| anchor.assurance)
        .context("The device certificate does not lead to a configured device anchor")?;
    Ok(VerifiedCapture {
        statement,
        device_name: common_name(leaf),
        device_id: format!("sha256:{}", hex::encode(leaf.digest(MessageDigest::sha256())?)),
        assurance,
    })
}

/// Challenges that an online verifier handed out. Each works once.
#[derive(Debug, Default)]
pub struct Challenges {
    open: HashSet<String>,
}

impl Challenges {
    pub fn issue(&mut self) -> Result<[u8; 32]> {
        let mut challenge = [0; 32];
        openssl::rand::rand_bytes(&mut challenge)?;
        self.open.insert(hex::encode(challenge));
        Ok(challenge)
    }

    pub fn consume(&mut self, statement: &Statement) -> Result<()> {
        ensure!(
            self.open.remove(&statement.challenge),
            "The challenge is unknown or was already used"
        );
        Ok(())
    }
}

/// Derives a challenge from a timestamp token that was made before the capture.
///
/// Nobody can know the token before its time, so the statement cannot be older. See
/// `docs/capture-bounds.md` for what this does and does not show.
pub fn challenge_from_timestamp(token: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"SignMedia-Capture-Not-Before-v1\0");
    hasher.update(token);
    hasher.finalize().into()
}

/// Checks that a statement was made after the given timestamp token.
pub fn check_not_before(statement: &Statement, token: &[u8]) -> Result<()> {
    ensure!(
        statement.challenge == hex::encode(challenge_from_timestamp(token)),
        "The attestation is not linked to this timestamp"
    );
    Ok(())
}
