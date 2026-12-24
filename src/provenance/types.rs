//! Format-independent provenance types and the validation report shared by the CLI,
//! the library and the WASM build.

use crate::lineage::InclusionReport;
use crate::provenance::claims::ClaimReport;
use crate::trust::status::StatusReport;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Raised whenever a field of [`ValidationReport`] changes meaning.
pub const REPORT_VERSION: u32 = 1;

/// Whether the signed statements are intact and signed by the keys they name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IntegrityStatus {
    Verified,
    Invalid,
    Absent,
}

/// Whether the media itself was compared with the signed statements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BindingStatus {
    Verified,
    Invalid,
    /// Only the statements were looked at, so nothing is known about any media.
    NotChecked,
    /// The bytes differ, as after re-encoding, so an exact comparison is impossible.
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustStatus {
    /// The signer is in the trust configuration that was supplied.
    Trusted,
    /// A trust configuration was supplied and the signer is not in it.
    Untrusted,
    /// No trust configuration covers this signer type.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TimestampStatus {
    /// Valid token from a TSA in the trust configuration.
    Trusted,
    /// Cryptographically valid token from a TSA that is not trusted.
    Untrusted,
    Invalid,
    Absent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LineageStatus {
    Complete,
    /// Valid as far as it goes, but a source has no credentials to follow.
    Incomplete,
    Broken,
    Absent,
}

/// The one-word result, which also decides the CLI's exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    Valid,
    Invalid,
    /// Intact, but the trust, notary, timestamp or status policy is not met.
    PolicyFailed,
    /// There are no credentials to check.
    Absent,
    Unsupported,
}

impl Outcome {
    pub fn exit_code(self) -> u8 {
        match self {
            Self::Valid => 0,
            Self::Invalid => 2,
            Self::PolicyFailed => 3,
            Self::Absent => 4,
            Self::Unsupported => 5,
        }
    }
}

/// Three different times that must not be mistaken for one another.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Times {
    /// Stated by the signer's own clock.
    pub claimed: Option<DateTime<Utc>>,
    /// From a trusted timestamp: the signed statements existed by this time.
    pub trusted: Option<DateTime<Utc>>,
    /// When this report was made.
    pub observed: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credential {
    /// Public key, or `sha256:` and the certificate's fingerprint.
    pub key_id: String,
    /// Name in the certificate. It is only as good as the certificate's issuer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub role: String,
    pub trust: TrustStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSummary {
    pub label: String,
    pub title: Option<String>,
    pub signer: Option<String>,
    pub time: Option<String>,
    pub actions: Vec<String>,
    pub sources: Vec<String>,
    pub assertions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValidationReport {
    pub report_version: u32,
    pub outcome: Outcome,
    /// `c2pa-asset`, `smed-container`, `smed-manifest` or `smed-extracted-media`.
    pub scope: String,
    pub profile: Option<String>,
    /// Which policy was applied, for example `legacy-v0`.
    pub policy: String,
    /// Name and fingerprint of the trust configuration, so a result can be repeated.
    pub trust_snapshot: Option<String>,
    pub content_integrity: IntegrityStatus,
    pub media_binding: BindingStatus,
    pub signer_trust: TrustStatus,
    pub timestamp_status: TimestampStatus,
    pub lineage_status: LineageStatus,
    /// Whether the exact packets are proven to come from the sources.
    pub inclusion: Option<InclusionReport>,
    pub times: Times,
    /// C2PA manifests, newest first.
    pub manifests: Vec<ManifestSummary>,
    pub credentials: Vec<Credential>,
    pub claims: Vec<ClaimReport>,
    pub status: Vec<StatusReport>,
    /// Evidence that is present but that this version cannot evaluate.
    pub unsupported: Vec<String>,
    pub details: Vec<String>,
}

impl ValidationReport {
    pub fn new(scope: &str) -> Self {
        Self {
            report_version: REPORT_VERSION,
            outcome: Outcome::Absent,
            scope: scope.to_string(),
            profile: None,
            policy: "signatures-only".into(),
            trust_snapshot: None,
            content_integrity: IntegrityStatus::Absent,
            media_binding: BindingStatus::NotChecked,
            signer_trust: TrustStatus::Unknown,
            timestamp_status: TimestampStatus::Absent,
            lineage_status: LineageStatus::Absent,
            inclusion: None,
            times: Times::default(),
            manifests: Vec::new(),
            credentials: Vec::new(),
            claims: Vec::new(),
            status: Vec::new(),
            unsupported: Vec::new(),
            details: Vec::new(),
        }
    }

    /// Removes human names, for reports that leave the organization.
    pub fn redact(&mut self) {
        self.claims.iter_mut().for_each(ClaimReport::redact);
        self.credentials.iter_mut().for_each(|credential| credential.name = None);
        self.manifests.iter_mut().for_each(|manifest| manifest.signer = None);
    }
}

/// A work or clip, whatever format it came from.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Asset {
    pub id: String,
    pub title: Option<String>,
    pub stated_time: DateTime<Utc>,
    pub claims: Vec<ClaimReport>,
    pub assertions: Vec<Assertion>,
    pub ingredients: Vec<Ingredient>,
    pub actions: Vec<Action>,
    pub bindings: Vec<ContentBinding>,
    /// The exact bytes the signatures cover, as serialized by the signer.
    #[serde(with = "hex_bytes")]
    pub signed_content: Vec<u8>,
}

/// A named piece of signed data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Assertion {
    pub label: String,
    pub value: serde_json::Value,
}

/// A source this asset was made from.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ingredient {
    pub id: String,
    /// `parent` for the immediate source, `ancestor` for earlier ones.
    pub relationship: String,
    pub content_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Action {
    pub action: String,
    pub track_ranges: Vec<(u32, u64, u64)>,
}

/// Ties one track to its bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContentBinding {
    pub track_id: u32,
    pub algorithm: String,
    pub root: String,
    pub leaf_count: u64,
    pub timebase: Option<(u32, u32)>,
}

mod hex_bytes {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        hex::decode(String::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}
