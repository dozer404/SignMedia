//! Signed status records for things that certificates do not cover: SignMedia signing
//! keys, capture devices and individual works. See `docs/revocation-policy.md`.

use crate::crypto;
use anyhow::{anyhow, ensure, Context, Result};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceStatus {
    /// An authorized issuer said so, and recently enough.
    Good,
    Revoked,
    /// Revoked now, but a trusted timestamp shows the signature is older.
    RevokedAfterSigning,
    /// No authorized issuer has said anything.
    Unknown,
    /// The last good statement is too old.
    Stale,
    /// The status source could not be read.
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StatusDomain {
    /// A certificate, as reported by its own issuer through OCSP. SignMedia records
    /// cannot speak about these.
    Certificate,
    /// A signing key or `sha256:` certificate fingerprint, by local decision.
    SignerKey,
    Device,
    /// A C2PA manifest label, or a `.smed` work ID, clip ID or content hash.
    Asset,
}

/// Who may issue records, and about what.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusIssuer {
    pub key: String,
    pub domains: Vec<StatusDomain>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StatusPolicy {
    /// Refuse only what is known to be revoked. Other states are reported.
    #[default]
    Permissive,
    /// Also refuse keys whose status is unknown, stale or unavailable.
    Strict,
}

impl StatusPolicy {
    pub fn accepts(self, status: EvidenceStatus, needs_good: bool) -> bool {
        match status {
            EvidenceStatus::Good | EvidenceStatus::RevokedAfterSigning => true,
            EvidenceStatus::Revoked => false,
            EvidenceStatus::Unknown | EvidenceStatus::Stale | EvidenceStatus::Unavailable => {
                self == Self::Permissive || !needs_good
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusRecord {
    pub version: u32,
    pub domain: StatusDomain,
    /// The exact key, device ID, work ID or content hash this is about.
    pub subject: String,
    pub revoked: bool,
    pub reason: String,
    /// For a revocation: from when signatures are no longer good. For a compromised
    /// key this is the time of the compromise, not of its discovery.
    pub effective_at: DateTime<Utc>,
    pub issued_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_update: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedStatusRecord {
    pub record: StatusRecord,
    pub issuer_key: String,
    pub signature: String,
}

impl SignedStatusRecord {
    fn input(record: &StatusRecord) -> Result<Vec<u8>> {
        let mut input = b"SignMedia-Status-v1\0".to_vec();
        input.extend(serde_json::to_vec(record)?);
        Ok(input)
    }

    pub fn sign(record: StatusRecord, issuer: &SigningKey) -> Result<Self> {
        let signature = crypto::sign(&Self::input(&record)?, issuer);
        Ok(Self {
            record,
            issuer_key: hex::encode(issuer.verifying_key().to_bytes()),
            signature: hex::encode(signature.to_bytes()),
        })
    }

    /// Checks the signature, and that the issuer may speak about this subject.
    pub fn verify(&self, issuers: &[StatusIssuer]) -> Result<()> {
        ensure!(self.record.version == 1, "Unsupported record version");
        ensure!(
            issuers.iter().any(|issuer| {
                issuer.key.eq_ignore_ascii_case(&self.issuer_key)
                    && issuer.domains.contains(&self.record.domain)
            }),
            "{} is not authorized to issue {:?} records",
            self.issuer_key,
            self.record.domain
        );
        let key = crypto::decode_hash(&self.issuer_key).context("Malformed issuer key")?;
        let key = VerifyingKey::from_bytes(&key)?;
        let signature: [u8; 64] = hex::decode(&self.signature)?
            .try_into()
            .map_err(|_| anyhow!("Invalid signature size"))?;
        ensure!(
            crypto::verify_signature(
                &Self::input(&self.record)?,
                &Signature::from_bytes(&signature),
                &key
            ),
            "The record's signature is not valid"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    pub domain: StatusDomain,
    pub subject: String,
    pub status: EvidenceStatus,
    pub detail: String,
    /// When the record behind this result was issued.
    pub issued_at: Option<DateTime<Utc>>,
    pub issuer_key: Option<String>,
    pub observed_at: DateTime<Utc>,
}

/// Works out the status of one subject.
///
/// `signed_by` must come from a trusted timestamp. The signer's own clock cannot show
/// that a signature is older than a compromise. A record about this subject that is
/// forged or from an unauthorized issuer is an error, not a missing record.
pub fn evaluate(
    domain: StatusDomain,
    subject: &str,
    records: &[SignedStatusRecord],
    issuers: &[StatusIssuer],
    signed_by: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    max_age: Option<Duration>,
) -> Result<StatusReport> {
    let mut known = Vec::new();
    for signed in records {
        let record = &signed.record;
        if record.domain == domain && record.subject.eq_ignore_ascii_case(subject) {
            signed.verify(issuers)?;
            if record.issued_at <= now {
                known.push(signed);
            }
        }
    }
    let report = |status, detail: String, source: Option<&SignedStatusRecord>| StatusReport {
        domain,
        subject: subject.to_string(),
        status,
        detail,
        issued_at: source.map(|signed| signed.record.issued_at),
        issuer_key: source.map(|signed| signed.issuer_key.clone()),
        observed_at: now,
    };
    // A later "good" record cannot undo a revocation. The earliest one counts.
    if let Some(signed) = known
        .iter()
        .filter(|signed| signed.record.revoked)
        .min_by_key(|signed| signed.record.effective_at)
    {
        let record = &signed.record;
        let detail = format!("{} (from {})", record.reason, record.effective_at.to_rfc3339());
        let is_older = signed_by.is_some_and(|time| time < record.effective_at);
        let status = if is_older {
            EvidenceStatus::RevokedAfterSigning
        } else {
            EvidenceStatus::Revoked
        };
        return Ok(report(status, detail, Some(signed)));
    }
    let Some(latest) = known.iter().max_by_key(|signed| signed.record.issued_at) else {
        return Ok(report(EvidenceStatus::Unknown, "No status record".into(), None));
    };
    let record = &latest.record;
    let is_stale = record.next_update.is_some_and(|next| next < now)
        || max_age.is_some_and(|age| now - record.issued_at > age);
    let status = if is_stale {
        EvidenceStatus::Stale
    } else {
        EvidenceStatus::Good
    };
    Ok(report(status, record.reason.clone(), Some(latest)))
}
