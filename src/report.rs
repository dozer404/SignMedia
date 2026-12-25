//! Plain-language output of `verify` and `archive-verify`.

use signmedia::archive::ArchiveReport;
use signmedia::lineage::Inclusion;
use signmedia::provenance::claims::{Assurance, ClaimKind, ClaimReport};
use signmedia::provenance::types::*;
use std::path::Path;

fn headline(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Valid => "VALID",
        Outcome::Invalid => "INVALID: do not rely on this file",
        Outcome::PolicyFailed => "INTACT, BUT NOT ACCEPTED by the trust configuration",
        Outcome::Absent => "NO CREDENTIALS: nothing is known about this file",
        Outcome::Unsupported => "UNSUPPORTED: this file cannot be checked",
    }
}

fn line(label: &str, text: &str) {
    println!("  {label:<11}{text}");
}

pub fn print(path: &Path, report: &ValidationReport) {
    println!("{}: {}", path.display(), headline(report.outcome));
    if !matches!(report.outcome, Outcome::Absent | Outcome::Unsupported) {
        print_checks(report);
    }
    for claim in &report.claims {
        line("Statement", &claim_text(claim));
    }
    for status in &report.status {
        line("Status", &format!("{:?}: {:?}. {}", status.domain, status.status, status.detail));
    }
    for detail in report.details.iter().chain(&report.unsupported) {
        line("Note", detail);
    }
}

fn print_checks(report: &ValidationReport) {
    let trust = match report.signer_trust {
        TrustStatus::Trusted => "trusted",
        TrustStatus::Untrusted => "NOT trusted",
        TrustStatus::Unknown => "not checked, no trust configuration for this signer",
    };
    for credential in report.credentials.iter().filter(|c| c.role == "signer") {
        let name = credential.name.as_deref().unwrap_or(&credential.key_id);
        line("Signed by", &format!("{name} ({trust})"));
    }
    line(
        "Media",
        match report.media_binding {
            BindingStatus::Verified => "unchanged since signing",
            BindingStatus::Invalid => "CHANGED since signing",
            BindingStatus::NotChecked => "not checked",
            BindingStatus::Unavailable => "cannot be compared exactly",
        },
    );
    let time = match (report.timestamp_status, report.times.trusted) {
        (TimestampStatus::Trusted, Some(time)) => format!("signed before {time} (trusted)"),
        (TimestampStatus::Trusted | TimestampStatus::Untrusted, _) => {
            "timestamp from a server that is not in the trust configuration".into()
        }
        (TimestampStatus::Invalid, _) => "INVALID timestamp".into(),
        (TimestampStatus::Absent, _) => match report.times.claimed {
            Some(time) => format!("{time} by the signer's own clock"),
            None => "no trusted timestamp".into(),
        },
    };
    line("Time", &time);
    for (depth, manifest) in report.manifests.iter().enumerate() {
        let title = manifest.title.as_deref().unwrap_or("untitled");
        let signer = manifest.signer.as_deref().unwrap_or("name withheld");
        let made = manifest.actions.join(", ");
        let arrow = "  ".repeat(depth);
        line("History", &format!("{arrow}{title}, signed by {signer} [{made}]"));
    }
    if report.lineage_status == LineageStatus::Broken {
        line("History", "BROKEN: a source does not verify");
    }
    if let Some(inclusion) = &report.inclusion {
        if inclusion.result != Inclusion::NotApplicable {
            line("Packets", &inclusion.detail);
        }
    }
}

fn claim_text(claim: &ClaimReport) -> String {
    let what = match claim.kind {
        ClaimKind::Capture if claim.assurance == Assurance::DeviceAttested => "signed on device",
        ClaimKind::Capture => "recorded by",
        ClaimKind::Authorship => "made by",
        ClaimKind::Edit => "edited by",
        ClaimKind::Publication => "published by",
        ClaimKind::DisplayName => "a signer is called",
    };
    let who = claim
        .actor
        .display_name
        .as_deref()
        .or(claim.actor.key_id.as_deref())
        .unwrap_or("an unnamed person");
    let worth = match claim.assurance {
        Assurance::TrustedCredential => "signed with their own trusted credential",
        Assurance::KeySigned => "signed with their own key, name not verified",
        Assurance::DeviceAttested => "attested by a trusted device",
        Assurance::SignerDeclared => "according to the signer",
        Assurance::Unsupported => "no evidence for this",
        Assurance::UnsignedDisplay => "unsigned label, anyone could have written it",
    };
    match &claim.detail {
        Some(detail) => format!("{what} {who} ({detail}): {worth}"),
        None => format!("{what} {who}: {worth}"),
    }
}

pub fn print_archive(path: &Path, report: &ArchiveReport) {
    println!("{}: {}", path.display(), headline(report.outcome));
    line("Format", &report.format);
    line("Files", &format!("{} match the inventory", report.verified_files));
    line(
        "Signature",
        match (report.signature, report.signer.as_deref()) {
            (IntegrityStatus::Absent, _) => {
                "none. Changes that were made together with the inventory cannot be noticed".into()
            }
            (IntegrityStatus::Invalid, _) => "INVALID".into(),
            (IntegrityStatus::Verified, signer) => {
                format!("{} ({:?})", signer.unwrap_or("unnamed"), report.signer_trust)
            }
        }
        .as_str(),
    );
    for detail in &report.details {
        line("Note", detail);
    }
}
