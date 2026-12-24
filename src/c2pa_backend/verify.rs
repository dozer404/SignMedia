//! Reads Content Credentials and reports on them in the shared report format.

use crate::capture::{self, Attestation, ContentCommitment};
use crate::c2pa_backend::sign::SMED_EVIDENCE_LABEL;
use crate::c2pa_backend::{metadata, supported_format};
use crate::lineage::{self, ChunkLineage, Inclusion};
use crate::media;
use crate::models::SignedManifest;
use crate::provenance::claims::{smed_claims, ActorRef, Assurance, ClaimKind, ClaimReport};
use crate::provenance::integrity::{verify_extracted_streams, verify_manifest};
use crate::provenance::types::{
    BindingStatus, Credential, IntegrityStatus, LineageStatus, ManifestSummary, Outcome,
    TimestampStatus, TrustStatus, ValidationReport,
};
use crate::trust::credentials::{may_sign_media, verify_chain};
use crate::trust::policy::TrustConfig;
use crate::trust::status::{EvidenceStatus, StatusDomain, StatusReport};
use anyhow::{bail, Context as _, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use c2pa::validation_status as code;
use c2pa::{Context, Manifest, Reader, ValidationState};
use chrono::{DateTime, Utc};
use openssl::hash::MessageDigest;
use openssl::x509::X509;
use serde_json::{json, Value};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;

const MAX_CHAIN: usize = 64;

fn context(trust: &TrustConfig) -> Result<Context> {
    let mut anchors = Vec::new();
    for (pem, kind) in [
        (&trust.loaded.c2pa_signer_pem, "manifest"),
        (&trust.loaded.tsa_pem, "tsa"),
        (&trust.loaded.identity_pem, "cawg"),
    ] {
        if !pem.trim().is_empty() {
            anchors.push(json!({
                "trust_anchors": pem,
                "trust_uri": format!("signmedia:{}:{kind}", trust.name),
                "trust_kind": kind
            }));
        }
    }
    let mut settings = json!({
        "trust": { "anchors": anchors },
        "verify": {
            "remote_manifest_fetch": false,
            "ocsp_fetch": trust.allow_network
        }
    });
    if !trust.allow_network {
        settings["core"] = json!({ "allowed_network_hosts": [] });
    }
    Ok(Context::new().with_settings(settings.to_string().as_str())?)
}

fn open(path: &Path, trust: &TrustConfig) -> Result<Result<Reader, c2pa::Error>> {
    let format = supported_format(path)?;
    let file = File::open(path).with_context(|| format!("Failed to open {:?}", path))?;
    Ok(Reader::from_context(context(trust)?).with_stream(format, BufReader::new(file)))
}

/// Reads the credentials of a file, or `None` if it has none.
pub fn read_manifest_store(path: &Path, trust: &TrustConfig) -> Result<Option<Reader>> {
    match open(path, trust)? {
        Ok(reader) if reader.active_manifest().is_some() => Ok(Some(reader)),
        Ok(_) => bail!("The credentials of {:?} are damaged", path),
        Err(c2pa::Error::JumbfNotFound) => Ok(None),
        Err(error) => Err(error).with_context(|| format!("Cannot read credentials of {:?}", path)),
    }
}

/// The active manifest, its parent, the parent's parent, and so on.
fn manifest_chain(reader: &Reader) -> Vec<&Manifest> {
    let mut chain: Vec<&Manifest> = Vec::new();
    let mut next = reader.active_manifest();
    while let Some(manifest) = next {
        // The SDK rejects cycles. This limit only bounds the work.
        if chain.len() == MAX_CHAIN {
            break;
        }
        chain.push(manifest);
        next = manifest
            .parent()
            .and_then(|parent| parent.active_manifest())
            .and_then(|label| reader.get_manifest(label));
    }
    chain
}

/// Label and packet index of each manifest in the chain, newest first.
pub(crate) fn lineage_chain(reader: &Reader) -> Vec<(String, Option<ChunkLineage>)> {
    manifest_chain(reader)
        .into_iter()
        .map(|manifest| {
            (
                manifest.label().unwrap_or_default().to_string(),
                manifest.find_assertion(lineage::LABEL).ok(),
            )
        })
        .collect()
}

/// Checks a JPEG, PNG or MP4 file: credentials, trust, status and packet proofs.
///
/// Problems with the file end up in the report. An error means that the check itself
/// could not be done.
pub fn verify_file(path: &Path, trust: &TrustConfig, now: DateTime<Utc>) -> Result<ValidationReport> {
    let mut report = ValidationReport::new("c2pa-asset");
    report.times.observed = Some(now);
    report.trust_snapshot = Some(trust.snapshot_id());
    report.policy = trust.policy_name();
    if let Err(error) = supported_format(path) {
        report.outcome = Outcome::Unsupported;
        report.unsupported.push(error.to_string());
        return Ok(report);
    }
    let reader = match open(path, trust)? {
        Ok(reader) => reader,
        Err(c2pa::Error::JumbfNotFound) => {
            report.details.push("The file has no Content Credentials".into());
            return Ok(report);
        }
        Err(c2pa::Error::UnsupportedType) => {
            report.outcome = Outcome::Unsupported;
            report.unsupported.push("The C2PA SDK does not support this format".into());
            return Ok(report);
        }
        Err(error) => {
            report.outcome = Outcome::Invalid;
            report.content_integrity = IntegrityStatus::Invalid;
            report.details.push(format!("Unreadable credentials: {error}"));
            return Ok(report);
        }
    };
    let Some(active) = reader.active_manifest() else {
        // There are credentials, and the SDK could not make sense of them.
        report.outcome = Outcome::Invalid;
        report.content_integrity = IntegrityStatus::Invalid;
        report.details.push("The file's credentials are damaged".into());
        return Ok(report);
    };
    report.profile = Some(format!("c2pa-claim-v{}", active.claim_version().unwrap_or(1)));

    let mut failures = Vec::new();
    check_codes(&reader, trust, now, &mut report, &mut failures);
    if report.timestamp_status == TimestampStatus::Trusted {
        report.times.trusted = active
            .time()
            .and_then(|time| DateTime::parse_from_rfc3339(&time).ok())
            .map(|time| time.with_timezone(&Utc));
    } else if trust.require_timestamp {
        failures.push("A trusted timestamp is required".into());
    }

    describe_chain(&reader, trust, &mut report, &mut failures);
    check_lineage(&reader, path, &mut report);
    report.claims = claims(active, &reader);
    check_smed_evidence(active, path, trust, &mut report);
    let device = check_capture(active, path, trust, &mut report);
    for assertion in active.assertions() {
        let label = assertion.label();
        let is_known = label.starts_with("c2pa.")
            || label.starts_with("cawg.")
            || crate::KNOWN_ASSERTIONS.contains(&base_label(label));
        if !is_known {
            report.unsupported.push(format!("Assertion {label} is signed but not understood"));
        }
    }

    let mut subjects = Vec::new();
    for manifest in &report.manifests {
        subjects.push((StatusDomain::Asset, manifest.label.clone()));
    }
    for credential in &report.credentials {
        subjects.push((StatusDomain::SignerKey, credential.key_id.clone()));
    }
    subjects.extend(device.map(|id| (StatusDomain::Device, id)));
    let (statuses, status_failures) = trust.check_status(subjects, report.times.trusted, now);
    let is_device_refused = statuses.iter().any(|status| {
        status.domain == StatusDomain::Device && status.status == EvidenceStatus::Revoked
    });
    if is_device_refused {
        for claim in &mut report.claims {
            if claim.assurance == Assurance::DeviceAttested {
                claim.assurance = Assurance::Unsupported;
                claim.detail = Some("the device was revoked".into());
            }
        }
    }
    report.status.extend(statuses);
    failures.extend(status_failures);

    if report.outcome == Outcome::Valid && !failures.is_empty() {
        report.outcome = Outcome::PolicyFailed;
    }
    report.details.extend(failures);
    Ok(report)
}

/// Drops the instance number from labels such as `org.example.thing__1`.
fn base_label(label: &str) -> &str {
    label.split_once("__").map_or(label, |(base, _)| base)
}

fn check_codes(
    reader: &Reader,
    trust: &TrustConfig,
    now: DateTime<Utc>,
    report: &mut ValidationReport,
    failures: &mut Vec<String>,
) {
    let empty = c2pa::validation_results::StatusCodes::default();
    let results = reader.validation_results();
    let codes = results.and_then(|results| results.active_manifest()).unwrap_or(&empty);
    let succeeded = |wanted: &str| codes.success().iter().any(|status| status.code() == wanted);

    report.outcome = Outcome::Valid;
    report.content_integrity = IntegrityStatus::Verified;
    report.media_binding = BindingStatus::Verified;
    let mut is_only_credential = true;
    for status in codes.failure() {
        let text = match status.explanation() {
            Some(explanation) => format!("{}: {}", status.code(), explanation),
            None => status.code().to_string(),
        };
        match status.code() {
            // Reported as `signer_trust` below.
            code::SIGNING_CREDENTIAL_UNTRUSTED => continue,
            // Reported with the claim that the identity is about.
            code::CAWG_X509_CREDENTIAL_UNTRUSTED => continue,
            code::ASSERTION_DATAHASH_MISMATCH
            | code::ASSERTION_BMFFHASH_MISMATCH
            | code::ASSERTION_BOXHASH_MISMATCH => report.media_binding = BindingStatus::Invalid,
            // The signature is intact, but the certificate was not good for it. The SDK
            // counts some of these as valid, so they need a policy failure of their own.
            code::SIGNING_CREDENTIAL_REVOKED
            | code::SIGNING_CREDENTIAL_EXPIRED
            | code::CLAIM_SIGNATURE_OUTSIDE_VALIDITY => {
                failures.push(text);
                continue;
            }
            // Reported as a status.
            code::SIGNING_CREDENTIAL_OCSP_UNKNOWN => continue,
            other if other.starts_with("cawg.") => {}
            _ => report.content_integrity = IntegrityStatus::Invalid,
        }
        is_only_credential = false;
        report.details.push(text);
    }
    for delta in results.and_then(|results| results.ingredient_deltas()).into_iter().flatten() {
        for status in delta.validation_deltas().failure() {
            if status.code() != code::SIGNING_CREDENTIAL_UNTRUSTED {
                is_only_credential = false;
                report.lineage_status = LineageStatus::Broken;
                report.details.push(format!("In a source: {}", status.code()));
            }
        }
    }
    let is_explained = is_only_credential && !failures.is_empty();
    if !is_only_credential
        || (reader.validation_state() == ValidationState::Invalid && !is_explained)
    {
        report.outcome = Outcome::Invalid;
    }

    let has_anchors = !trust.loaded.c2pa_signer_pem.trim().is_empty();
    report.signer_trust = match (succeeded(code::SIGNING_CREDENTIAL_TRUSTED), has_anchors) {
        (true, _) => TrustStatus::Trusted,
        (false, true) => TrustStatus::Untrusted,
        (false, false) => TrustStatus::Unknown,
    };
    if report.signer_trust == TrustStatus::Untrusted {
        failures.push("The signer's certificate does not lead to a configured anchor".into());
    }

    let informed = |wanted: &[&str]| {
        codes
            .informational()
            .iter()
            .chain(codes.failure())
            .any(|status| wanted.contains(&status.code()))
    };
    report.timestamp_status = if succeeded(code::TIMESTAMP_TRUSTED) {
        TimestampStatus::Trusted
    } else if informed(&[
        code::TIMESTAMP_MISMATCH,
        code::TIMESTAMP_MALFORMED,
        code::TIMESTAMP_OUTSIDE_VALIDITY,
    ]) {
        TimestampStatus::Invalid
    } else if succeeded(code::TIMESTAMP_VALIDATED) || informed(&[code::TIMESTAMP_UNTRUSTED]) {
        TimestampStatus::Untrusted
    } else {
        TimestampStatus::Absent
    };

    let (status, detail) = if informed(&[code::SIGNING_CREDENTIAL_REVOKED]) {
        (EvidenceStatus::Revoked, "The certificate authority revoked the certificate")
    } else if succeeded(code::SIGNING_CREDENTIAL_NOT_REVOKED) {
        (EvidenceStatus::Good, "An OCSP response says the certificate was not revoked")
    } else if informed(&[code::SIGNING_CREDENTIAL_OCSP_INACCESSIBLE]) {
        (EvidenceStatus::Unavailable, "The OCSP responder could not be reached")
    } else {
        (EvidenceStatus::Unknown, "The file has no usable OCSP response")
    };
    report.status.push(StatusReport {
        domain: StatusDomain::Certificate,
        subject: "active signer".into(),
        status,
        detail: detail.into(),
        issued_at: None,
        issuer_key: None,
        observed_at: now,
    });
    if !trust.status_policy.accepts(status, true) && status != EvidenceStatus::Revoked {
        failures.push(format!("{detail}, which the strict status policy does not accept"));
    }
}

fn describe_chain(
    reader: &Reader,
    trust: &TrustConfig,
    report: &mut ValidationReport,
    failures: &mut Vec<String>,
) {
    let chain = manifest_chain(reader);
    for (depth, manifest) in chain.iter().enumerate() {
        let info = manifest.signature_info();
        let certificates = info
            .and_then(|info| X509::stack_from_pem(info.cert_chain().as_bytes()).ok())
            .unwrap_or_default();
        let key_id = certificates
            .first()
            .and_then(|leaf| leaf.digest(MessageDigest::sha256()).ok())
            .map(|digest| format!("sha256:{}", hex::encode(digest)))
            .unwrap_or_default();
        if depth == 0 && !certificates.first().is_some_and(|leaf| may_sign_media(leaf)) {
            report.signer_trust = TrustStatus::Untrusted;
            failures.push("The signer's certificate is not meant for signing media".into());
        }
        let trust_status = if depth == 0 {
            report.signer_trust
        } else if trust.loaded.c2pa_signer_pem.trim().is_empty() {
            TrustStatus::Unknown
        } else if verify_chain(&certificates, &trust.loaded.c2pa_signer_pem).is_ok() {
            TrustStatus::Trusted
        } else {
            TrustStatus::Untrusted
        };
        let signer = info.and_then(|info| info.common_name.clone().or(info.issuer.clone()));
        report.credentials.push(Credential {
            key_id,
            name: signer.clone(),
            role: if depth == 0 { "signer" } else { "source signer" }.into(),
            trust: trust_status,
        });
        let actions = manifest
            .find_assertion::<Value>("c2pa.actions")
            .ok()
            .and_then(|value| value["actions"].as_array().cloned())
            .unwrap_or_default();
        report.manifests.push(ManifestSummary {
            label: manifest.label().unwrap_or_default().into(),
            title: manifest.title().map(str::to_string),
            signer,
            time: manifest.time(),
            actions: actions
                .iter()
                .filter_map(|action| action["action"].as_str().map(str::to_string))
                .collect(),
            sources: manifest
                .ingredients()
                .iter()
                .map(|ingredient| ingredient.title().unwrap_or("untitled").to_string())
                .collect(),
            assertions: manifest
                .assertions()
                .iter()
                .map(|assertion| assertion.label().to_string())
                .collect(),
        });
    }
    if report.lineage_status == LineageStatus::Broken {
        return;
    }
    // The oldest manifest says whether the history starts there or was not recorded.
    let oldest_parent = chain.last().and_then(|manifest| manifest.parent());
    report.lineage_status = match oldest_parent {
        None if chain.len() > 1 => LineageStatus::Complete,
        None => LineageStatus::Absent,
        Some(parent) => {
            report.details.push(format!(
                "The history starts from {:?}, which had no Content Credentials",
                parent.title().unwrap_or("an unnamed file")
            ));
            LineageStatus::Incomplete
        }
    };
    for manifest in &chain {
        let had_problems = manifest.parent().and_then(|parent| parent.validation_results()).is_some_and(
            |results| results.validation_state() == ValidationState::Invalid,
        );
        if had_problems {
            report.lineage_status = LineageStatus::Broken;
            report.details.push("A source was already invalid when it was used".into());
        }
    }
}

fn check_lineage(reader: &Reader, path: &Path, report: &mut ValidationReport) {
    if report.outcome != Outcome::Valid || supported_format(path).ok() != Some("video/mp4") {
        return;
    }
    let chain = lineage_chain(reader);
    let Some((_, own)) = chain.first() else {
        return;
    };
    let Some(own) = own else {
        let is_present = report.manifests[0].assertions.iter().any(|a| a == lineage::LABEL);
        if is_present {
            report.outcome = Outcome::Invalid;
            report.details.push("The chunk lineage assertion is malformed".into());
        }
        return;
    };
    if report.lineage_status == LineageStatus::Broken {
        report.details.push("Packet proofs were not checked, because a source is invalid".into());
        return;
    }
    let tracks = match media::read_tracks(path) {
        Ok((tracks, _)) => tracks,
        Err(error) => {
            report.unsupported.push(format!("Packet proofs not checked: {error:#}"));
            return;
        }
    };
    let inclusion = lineage::verify(own, &tracks, &chain[1..]);
    match inclusion.result {
        Inclusion::Invalid => {
            report.outcome = Outcome::Invalid;
            report.details.push(format!("Packet proof: {}", inclusion.detail));
        }
        Inclusion::Unsupported => report.unsupported.push(inclusion.detail.clone()),
        _ => {}
    }
    report.inclusion = Some(inclusion);
}

fn claims(active: &Manifest, reader: &Reader) -> Vec<ClaimReport> {
    let mut claims = active
        .find_assertion::<Value>(metadata::LABEL)
        .map(|data| metadata::claims_in(&data))
        .unwrap_or_default();
    let is_trusted = reader
        .validation_results()
        .and_then(|results| results.active_manifest())
        .is_some_and(|codes| {
            codes
                .success()
                .iter()
                .any(|status| status.code() == code::CAWG_X509_CREDENTIAL_TRUSTED)
        });
    let failed = reader
        .validation_results()
        .and_then(|results| results.active_manifest())
        .is_some_and(|codes| {
            codes.failure().iter().any(|status| {
                status.code().starts_with("cawg.")
                    && status.code() != code::CAWG_X509_CREDENTIAL_UNTRUSTED
            })
        });
    for assertion in active.assertions() {
        if !assertion.label().starts_with("cawg.identity") {
            continue;
        }
        let Ok(value) = assertion.value() else {
            continue;
        };
        let roles = value["signer_payload"]["role"].as_array().cloned().unwrap_or_default();
        for role in roles.iter().filter_map(Value::as_str) {
            claims.push(ClaimReport {
                kind: match role {
                    "cawg.publisher" => ClaimKind::Publication,
                    "cawg.editor" => ClaimKind::Edit,
                    _ => ClaimKind::Authorship,
                },
                actor: ActorRef {
                    key_id: value["signature_info"]["cert_serial_number"].as_str().map(Into::into),
                    display_name: value["signature_info"]["common_name"]
                        .as_str()
                        .or(value["signature_info"]["issuer"].as_str())
                        .map(Into::into),
                    role: role.trim_start_matches("cawg.").into(),
                },
                assurance: match (failed, is_trusted) {
                    (true, _) => Assurance::Unsupported,
                    (false, true) => Assurance::TrustedCredential,
                    (false, false) => Assurance::KeySigned,
                },
                detail: Some("CAWG identity".into()),
            });
        }
    }
    claims
}

/// Checks a device's statement about this file and returns the device's ID.
fn check_capture(
    active: &Manifest,
    path: &Path,
    trust: &TrustConfig,
    report: &mut ValidationReport,
) -> Option<String> {
    let label = capture::LABEL;
    if !active.assertions().iter().any(|assertion| base_label(assertion.label()) == label) {
        return None;
    }
    let result = active
        .find_assertion::<Attestation>(label)
        .map_err(anyhow::Error::from)
        .and_then(|attestation| {
            let content = ContentCommitment::of_file(path)?;
            capture::verify(&attestation, &content, &trust.loaded.devices)
        });
    let (assurance, name, detail, id) = match result {
        Ok(capture) => {
            let level = serde_json::to_value(capture.assurance).unwrap_or_default();
            let detail = format!(
                "{}, freshness not checked",
                level.as_str().unwrap_or("unknown level")
            );
            let id = Some(capture.device_id);
            (Assurance::DeviceAttested, Some(capture.device_name), detail, id)
        }
        Err(error) => (Assurance::Unsupported, None, format!("attestation: {error:#}"), None),
    };
    report.claims.push(ClaimReport {
        kind: ClaimKind::Capture,
        actor: ActorRef {
            key_id: id.clone(),
            display_name: name,
            role: "device".into(),
        },
        assurance,
        detail: Some(detail),
    });
    id
}

/// Checks the original manifest inside a file that was converted from `.smed`.
fn check_smed_evidence(
    active: &Manifest,
    path: &Path,
    trust: &TrustConfig,
    report: &mut ValidationReport,
) {
    let Ok(evidence) = active.find_assertion::<Value>(SMED_EVIDENCE_LABEL) else {
        return;
    };
    let mut check = || -> Result<()> {
        let bytes = STANDARD.decode(evidence["manifest_b64"].as_str().context("No manifest")?)?;
        let manifest: SignedManifest = serde_json::from_slice(&bytes)?;
        verify_manifest(&manifest, trust.legacy_ttp_key.as_deref())?;
        let demuxed = crate::codec::demux_extracted_file(path)?;
        let is_same = verify_extracted_streams(&manifest, &demuxed.streams);
        report.claims.extend(smed_claims(&manifest));
        report.details.push(match is_same {
            Ok(()) => "The original .smed signatures are valid and cover this audio and video".into(),
            Err(error) => format!(
                "The original .smed signatures are valid, but could not be matched to this copy \
                 ({error:#})"
            ),
        });
        Ok(())
    };
    if let Err(error) = check() {
        report.outcome = Outcome::Invalid;
        report.details.push(format!("The embedded .smed evidence is not valid: {error:#}"));
    }
}
