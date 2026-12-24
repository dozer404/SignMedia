//! Reports on legacy `.smed` manifests and files. The CLI, the library and the WASM
//! build all use this. `c2pa_backend::verify` fills the same report for C2PA files.

use crate::container::SmedReader;
use crate::models::{ManifestContent, SignedManifest};
use crate::provenance::adapters::manifest_id;
use crate::provenance::claims::smed_claims;
use crate::provenance::integrity::{
    ancestor_chain, hash_manifest_content, verify_container, verify_manifest,
    verify_manifest_signatures, TrackLayout,
};
use crate::provenance::types::{
    BindingStatus, Credential, IntegrityStatus, LineageStatus, Outcome, TrustStatus,
    ValidationReport,
};
use crate::trust::policy::TrustConfig;
use crate::trust::status::StatusDomain;
use chrono::{DateTime, Utc};
use std::io::{Read, Seek};

/// Validates a manifest on its own, without the media or any trust configuration.
///
/// A valid signature shows who signed, not that they are trustworthy, so
/// `signer_trust` is never `Trusted` here, and `media_binding` is `NotChecked`.
pub fn validate_signed_manifest(manifest: &SignedManifest) -> ValidationReport {
    let mut report = ValidationReport::new("smed-manifest");
    check_manifest(manifest, &mut report);
    report
}

/// Validates a manifest and applies a trust configuration, without the media.
pub fn validate_manifest_with(
    manifest: &SignedManifest,
    trust: &TrustConfig,
    now: DateTime<Utc>,
) -> ValidationReport {
    let mut report = ValidationReport::new("smed-manifest");
    check_manifest(manifest, &mut report);
    apply_policy(manifest, trust, now, &mut report);
    report
}

/// Validates a whole `.smed` file: statements, lineage and every byte of media.
pub fn validate_container<R: Read + Seek>(
    reader: &mut SmedReader<R>,
    trust: &TrustConfig,
    now: DateTime<Utc>,
) -> (ValidationReport, Option<Vec<TrackLayout>>) {
    let manifest = reader.manifest.clone();
    let mut report = ValidationReport::new("smed-container");
    check_manifest(&manifest, &mut report);
    let mut layouts = None;
    if report.outcome == Outcome::Valid {
        match verify_container(reader, None) {
            Ok(verified) => {
                report.media_binding = BindingStatus::Verified;
                layouts = Some(verified);
            }
            Err(error) => {
                report.media_binding = BindingStatus::Invalid;
                report.outcome = Outcome::Invalid;
                report.details.push(format!("{:#}", error));
            }
        }
    }
    for (section, length) in &reader.unknown_sections {
        report
            .unsupported
            .push(format!("Unsigned section type {} ({} bytes)", section, length));
    }
    apply_policy(&manifest, trust, now, &mut report);
    (report, layouts)
}

fn check_manifest(manifest: &SignedManifest, report: &mut ValidationReport) {
    report.times.claimed = Some(match &manifest.content {
        ManifestContent::Original(owd) => owd.created_at,
        ManifestContent::Derivative(dwd) => dwd.created_at,
    });
    report.profile = Some("smed-legacy".into());
    if manifest.signatures.is_empty() {
        report.details.push("No signatures present".to_string());
        return;
    }
    if let Err(error) = verify_manifest_signatures(manifest, None) {
        report.outcome = Outcome::Invalid;
        report.content_integrity = IntegrityStatus::Invalid;
        report.details.push(format!("{:#}", error));
        return;
    }
    // Lineage problems are reported apart from the signer's own signature.
    let checked = verify_manifest(manifest, None);
    let is_clip = matches!(manifest.content, ManifestContent::Derivative(_));
    match (&checked, is_clip) {
        (Ok(()), _) => {
            report.content_integrity = IntegrityStatus::Verified;
            report.lineage_status = LineageStatus::Complete;
            report.outcome = Outcome::Valid;
            report.claims = smed_claims(manifest);
        }
        (Err(_), true) => {
            report.content_integrity = IntegrityStatus::Verified;
            report.lineage_status = LineageStatus::Broken;
            report.outcome = Outcome::Invalid;
        }
        (Err(_), false) => {
            report.content_integrity = IntegrityStatus::Invalid;
            report.outcome = Outcome::Invalid;
        }
    }
    if let Err(error) = checked {
        report.details.push(format!("{:#}", error));
    }
}

fn apply_policy(
    manifest: &SignedManifest,
    trust: &TrustConfig,
    now: DateTime<Utc>,
    report: &mut ValidationReport,
) {
    report.times.observed = Some(now);
    report.trust_snapshot = Some(trust.snapshot_id());
    if report.outcome != Outcome::Valid {
        return;
    }
    let mut failures = Vec::new();

    report.policy = "legacy-v0".into();
    let mut manifests = vec![manifest];
    if let ManifestContent::Derivative(dwd) = &manifest.content {
        manifests.extend(ancestor_chain(dwd).unwrap_or_default());
    }
    for manifest in &manifests {
        let has_ttp = trust.legacy_ttp_key.as_ref().is_none_or(|key| {
            manifest
                .signatures
                .iter()
                .any(|entry| entry.public_key.eq_ignore_ascii_case(key))
        });
        if !has_ttp {
            failures.push(format!(
                "{} lacks the Trusted Third Party (TTP) signature that legacy files need",
                manifest_id(&manifest.content)
            ));
        }
    }

    if trust.require_timestamp {
        failures.push("A trusted timestamp is required, and .smed files cannot have one".into());
    }

    let is_ttp = |key: &str| {
        trust.legacy_ttp_key.as_ref().is_some_and(|ttp| ttp.eq_ignore_ascii_case(key))
    };
    let mut signer_trust = Vec::new();
    for entry in &manifest.signatures {
        let status = if is_ttp(&entry.public_key) {
            TrustStatus::Trusted
        } else {
            let known = &trust.legacy_signer_keys;
            let status = if known.is_empty() {
                TrustStatus::Unknown
            } else if known.iter().any(|key| key.eq_ignore_ascii_case(&entry.public_key)) {
                TrustStatus::Trusted
            } else {
                TrustStatus::Untrusted
            };
            signer_trust.push(status);
            status
        };
        report.credentials.push(Credential {
            key_id: entry.public_key.clone(),
            name: None,
            role: if is_ttp(&entry.public_key) { "ttp" } else { "signer" }.into(),
            trust: status,
        });
    }
    report.signer_trust = if signer_trust.contains(&TrustStatus::Untrusted) {
        failures.push("The signer is not in the trust configuration".into());
        TrustStatus::Untrusted
    } else if !signer_trust.is_empty() && signer_trust.iter().all(|s| *s == TrustStatus::Trusted) {
        TrustStatus::Trusted
    } else {
        TrustStatus::Unknown
    };

    let mut subjects = Vec::new();
    for manifest in &manifests {
        let id = manifest_id(&manifest.content);
        subjects.push((StatusDomain::Asset, id));
        if let Ok(hash) = hash_manifest_content(&manifest.content) {
            subjects.push((StatusDomain::Asset, hex::encode(hash)));
        }
        for entry in &manifest.signatures {
            subjects.push((StatusDomain::SignerKey, entry.public_key.to_ascii_lowercase()));
        }
    }
    if let ManifestContent::Derivative(dwd) = &manifest.content {
        subjects.push((StatusDomain::Asset, dwd.original_owd.work_id.to_string()));
        for author in &dwd.original_owd.authors {
            subjects.push((StatusDomain::SignerKey, author.author_id.to_ascii_lowercase()));
        }
    }
    let (statuses, status_failures) = trust.check_status(subjects, report.times.trusted, now);
    report.status = statuses;
    failures.extend(status_failures);

    if !failures.is_empty() {
        if report.outcome == Outcome::Valid {
            report.outcome = Outcome::PolicyFailed;
        }
        report.details.extend(failures);
    }
}
