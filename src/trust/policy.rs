//! What a verifier has decided to trust. Nothing found inside a file is ever trusted
//! just because it is there.

#[cfg(not(target_arch = "wasm32"))]
use crate::capture::{AssuranceLevel, DeviceAnchor};
use crate::crypto;
use crate::trust::status::{
    evaluate, EvidenceStatus, SignedStatusRecord, StatusDomain, StatusIssuer, StatusPolicy,
    StatusReport,
};
use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Where the anchors come from. Reports show this so that a private test root is
/// never taken for ecosystem trust.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustScope {
    #[default]
    Private,
    C2paTrustList,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceAnchorFile {
    pub file: PathBuf,
    pub assurance: AssuranceLevel,
}

/// A trust configuration file (JSON). Paths are relative to the file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TrustConfig {
    pub name: String,
    pub scope: TrustScope,

    /// PEM files with root certificates. Each list is good for one purpose only.
    pub signer_anchors: Vec<PathBuf>,
    pub tsa_anchors: Vec<PathBuf>,
    /// For CAWG identities of people and organizations.
    pub identity_anchors: Vec<PathBuf>,
    /// For capture attestations, each with what the issuer's devices are known to do.
    #[cfg(not(target_arch = "wasm32"))]
    pub device_anchors: Vec<DeviceAnchorFile>,
    pub require_timestamp: bool,
    /// Lets verification ask certificate authorities for the current status (OCSP).
    pub allow_network: bool,

    /// Ed25519 keys (hex) that may sign legacy `.smed` files. Empty accepts any key and
    /// reports the signer as unknown.
    pub legacy_signer_keys: Vec<String>,
    /// The co-signer (TTP) that legacy `.smed` files must have.
    pub legacy_ttp_key: Option<String>,

    pub status_issuers: Vec<StatusIssuer>,
    /// Files with signed status records, as written by `signmedia status-record`.
    pub status_records: Vec<PathBuf>,
    pub status_policy: StatusPolicy,
    /// Treat records older than this as stale, even without an expiry of their own.
    pub status_max_age_days: Option<u32>,

    #[serde(skip)]
    pub loaded: LoadedEvidence,
}

/// Contents of the files that a [`TrustConfig`] names.
#[derive(Debug, Clone, Default)]
pub struct LoadedEvidence {
    pub c2pa_signer_pem: String,
    pub tsa_pem: String,
    pub identity_pem: String,
    #[cfg(not(target_arch = "wasm32"))]
    pub devices: Vec<DeviceAnchor>,
    pub records: Vec<SignedStatusRecord>,
    /// Status files that could not be read. Their subjects are not assumed good.
    pub unavailable: Vec<String>,
}

impl TrustConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read trust configuration {:?}", path))?;
        let mut config: Self = serde_json::from_str(&text)
            .with_context(|| format!("Invalid trust configuration {:?}", path))?;
        config.load_files(path.parent().unwrap_or(Path::new(".")))?;
        Ok(config)
    }

    pub fn load_files(&mut self, base: &Path) -> Result<()> {
        let read_all = |paths: &[PathBuf]| -> Result<String> {
            let mut pem = String::new();
            for path in paths {
                let path = base.join(path);
                pem += &std::fs::read_to_string(&path)
                    .with_context(|| format!("Failed to read anchor file {:?}", path))?;
                pem.push('\n');
            }
            Ok(pem)
        };
        self.loaded.c2pa_signer_pem = read_all(&self.signer_anchors)?;
        self.loaded.tsa_pem = read_all(&self.tsa_anchors)?;
        self.loaded.identity_pem = read_all(&self.identity_anchors)?;
        #[cfg(not(target_arch = "wasm32"))]
        for anchor in &self.device_anchors {
            self.loaded.devices.push(DeviceAnchor {
                pem: read_all(std::slice::from_ref(&anchor.file))?,
                assurance: anchor.assurance,
            });
        }
        for path in &self.status_records {
            let parsed = std::fs::read(base.join(path))
                .map_err(anyhow::Error::from)
                .and_then(|bytes| Ok(serde_json::from_slice::<Vec<SignedStatusRecord>>(&bytes)?));
            match parsed {
                Ok(records) => self.loaded.records.extend(records),
                Err(error) => self
                    .loaded
                    .unavailable
                    .push(format!("{}: {:#}", path.display(), error)),
            }
        }
        Ok(())
    }

    /// Uses the TTP key from the environment for legacy files, unless one is set.
    pub fn with_default_ttp(mut self) -> Self {
        self.legacy_ttp_key.get_or_insert_with(crypto::get_ttp_public_key);
        self
    }

    /// Short description of what is required, for reports.
    pub fn policy_name(&self) -> String {
        let mut parts = vec![match self.status_policy {
            StatusPolicy::Permissive => "status-permissive",
            StatusPolicy::Strict => "status-strict",
        }];
        if !self.signer_anchors.is_empty() || !self.loaded.c2pa_signer_pem.is_empty() {
            parts.push(match self.scope {
                TrustScope::Private => "private-anchors",
                TrustScope::C2paTrustList => "c2pa-trust-list",
            });
        }
        if self.require_timestamp {
            parts.push("timestamp-required");
        }
        parts.join("+")
    }

    /// Name plus a hash of the settings, anchors and records in use.
    pub fn snapshot_id(&self) -> String {
        let loaded = &self.loaded;
        #[cfg(not(target_arch = "wasm32"))]
        let devices: Vec<&str> = loaded.devices.iter().map(|device| device.pem.as_str()).collect();
        #[cfg(target_arch = "wasm32")]
        let devices: Vec<&str> = Vec::new();
        let state = serde_json::json!([
            self,
            loaded.c2pa_signer_pem,
            loaded.tsa_pem,
            loaded.identity_pem,
            devices,
            loaded.records,
            loaded.unavailable
        ]);
        let name = if self.name.is_empty() { "default" } else { &self.name };
        format!("{}@{}", name, hex::encode(crypto::hash_data(state.to_string().as_bytes())))
    }

    /// Looks up the status of each subject and applies [`Self::status_policy`].
    ///
    /// Returns what was found and the reasons to refuse the file, if any.
    pub fn check_status(
        &self,
        mut subjects: Vec<(StatusDomain, String)>,
        signed_by: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> (Vec<StatusReport>, Vec<String>) {
        let mut failures = Vec::new();
        subjects.sort();
        subjects.dedup();
        let is_configured = !self.status_records.is_empty() || !self.loaded.records.is_empty();
        if !is_configured && self.status_policy == StatusPolicy::Permissive {
            return (Vec::new(), failures);
        }
        let max_age = self.status_max_age_days.map(|days| Duration::days(days.into()));
        let mut reports = Vec::new();
        for (domain, subject) in subjects {
            let mut report = match evaluate(
                domain,
                &subject,
                &self.loaded.records,
                &self.status_issuers,
                signed_by,
                now,
                max_age,
            ) {
                Ok(report) => report,
                Err(error) => {
                    failures.push(format!("Status record for {} rejected: {:#}", subject, error));
                    continue;
                }
            };
            if report.status == EvidenceStatus::Unknown && !self.loaded.unavailable.is_empty() {
                report.status = EvidenceStatus::Unavailable;
                report.detail = self.loaded.unavailable.join("; ");
            }
            // Requiring a "good" record for every work would make strict mode unusable,
            // so only keys and devices need one. Signer certificates have OCSP instead.
            let has_ocsp = domain == StatusDomain::SignerKey && subject.starts_with("sha256:");
            let needs_good = domain != StatusDomain::Asset && !has_ocsp;
            if !self.status_policy.accepts(report.status, needs_good) {
                failures.push(format!(
                    "Status of {} is {:?}, which the {:?} policy does not accept",
                    subject, report.status, self.status_policy
                ));
            }
            reports.push(report);
        }
        (reports, failures)
    }
}
