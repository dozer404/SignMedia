use crate::models::{ManifestContent, SignedManifest};
use crate::provenance::integrity::{verify_lineage, verify_manifest_signatures};
use crate::provenance::types::{
    IntegrityStatus, LineageStatus, TimestampStatus, TrustStatus, ValidationReport,
};

/// Validates a manifest on its own, without the media or any trust configuration.
///
/// A valid signature shows who signed, not that they are trustworthy, so
/// `signer_trust` is never `Trusted` here. `content_integrity` covers the manifest
/// only: checking the media needs [`crate::provenance::verify_container`].
pub fn validate_signed_manifest(manifest: &SignedManifest) -> ValidationReport {
    let mut report = ValidationReport::default();

    if manifest.signatures.is_empty() {
        report.details.push("No signatures present".to_string());
        return report;
    }

    report.timestamp_status = TimestampStatus::Absent;
    if let Err(error) = verify_manifest_signatures(manifest, None) {
        report.content_integrity = IntegrityStatus::Invalid;
        report.signer_trust = TrustStatus::Untrusted;
        report.lineage_status = LineageStatus::Broken;
        report.details.push(format!("{:#}", error));
        return report;
    }

    report.content_integrity = IntegrityStatus::Verified;
    report.signer_trust = TrustStatus::Unknown;
    report.lineage_status = match &manifest.content {
        ManifestContent::Original(_) => LineageStatus::Complete,
        ManifestContent::Derivative(dwd) => match verify_lineage(dwd, None) {
            Ok(()) => LineageStatus::Complete,
            Err(error) => {
                report.details.push(format!("{:#}", error));
                LineageStatus::Broken
            }
        },
    };
    report
}
