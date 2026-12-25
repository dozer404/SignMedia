//! Statements about people, and how much each is worth.

mod common;

use chrono::{Duration, Utc};
use common::Bench;
use signmedia::c2pa_backend::{sign_file, verify_file, Declared, Origin};
use signmedia::crypto::{compute_authorship_fingerprint, compute_authorship_fingerprint_v2};
use signmedia::models::AuthorMetadata;
use signmedia::provenance::claims::{Assurance, ClaimKind};
use signmedia::provenance::types::*;
use signmedia::trust::credentials::{DevCa, LeafUse};

fn everyone() -> Declared {
    Declared {
        author: Some("Ana Author".into()),
        editor: Some("Ed Editor".into()),
        publisher: Some("Pub Lisher".into()),
        captured_by: Some("Cam Operator".into()),
        captured_at: Some("2026-05-01T12:00:00Z".into()),
        device: Some("Camera X".into()),
    }
}

fn find(report: &ValidationReport, kind: ClaimKind) -> Vec<(String, Assurance)> {
    let claims = report.claims.iter().filter(|claim| claim.kind == kind);
    claims
        .map(|claim| (claim.actor.display_name.clone().unwrap_or_default(), claim.assurance))
        .collect()
}

#[test]
fn four_roles_stay_apart_and_a_trusted_signer_does_not_make_them_true() {
    let bench = Bench::new();
    let output = bench.path("out.jpg");
    let mut options = bench.options();
    options.declared = everyone();
    sign_file(&bench.image("in.jpg"), &output, Origin::Import, options).unwrap();
    let mut report = verify_file(&output, &bench.trust(), Utc::now()).unwrap();
    assert_eq!(report.outcome, Outcome::Valid, "{report:#?}");
    assert_eq!(report.signer_trust, TrustStatus::Trusted);
    let declared = Assurance::SignerDeclared;
    assert_eq!(find(&report, ClaimKind::Authorship), [("Ana Author".into(), declared)]);
    assert_eq!(find(&report, ClaimKind::Edit), [("Ed Editor".into(), declared)]);
    assert_eq!(find(&report, ClaimKind::Publication), [("Pub Lisher".into(), declared)]);
    let capture = find(&report, ClaimKind::Capture);
    assert_eq!(capture, [("Cam Operator".into(), Assurance::Unsupported)]);
    // The stated capture time is a detail of the claim, not a time of the file.
    assert_eq!(report.times.claimed, None);

    report.redact();
    let text = serde_json::to_string(&report).unwrap();
    for name in ["Ana Author", "Ed Editor", "Pub Lisher", "Cam Operator", "Test Newsroom"] {
        assert!(!text.contains(name), "{name} is still in the report");
    }
}

#[test]
fn changing_a_signed_name_is_detected() {
    let bench = Bench::new();
    let output = bench.path("out.jpg");
    let mut options = bench.options();
    options.declared = everyone();
    sign_file(&bench.image("in.jpg"), &output, Origin::Import, options).unwrap();
    let mut bytes = std::fs::read(&output).unwrap();
    let at = bytes.windows(10).position(|w| w == b"Ana Author").unwrap();
    bytes[at] = b'I';
    std::fs::write(&output, bytes).unwrap();
    let report = verify_file(&output, &bench.trust(), Utc::now()).unwrap();
    assert_eq!(report.outcome, Outcome::Invalid);
    assert_eq!(report.content_integrity, IntegrityStatus::Invalid);
}

#[test]
fn a_person_can_sign_for_themselves() {
    let bench = Bench::new();
    let people = DevCa::generate("People Root").unwrap();
    let ana = people.credential("Ana", LeafUse::C2paSigner, Duration::days(3)).unwrap();
    let output = bench.path("out.jpg");
    let mut options = bench.options();
    options.declared.author = Some("Ana Author".into());
    options.identity = Some((&ana, vec!["cawg.creator".into()]));
    sign_file(&bench.image("in.jpg"), &output, Origin::Import, options).unwrap();

    let mut trust = bench.trust();
    let report = verify_file(&output, &trust, Utc::now()).unwrap();
    assert_eq!(report.outcome, Outcome::Valid, "{report:#?}");
    let author = |assurance| ("Ana Author".to_string(), assurance);
    assert_eq!(find(&report, ClaimKind::Authorship)[0], author(Assurance::SignerDeclared));
    assert_eq!(find(&report, ClaimKind::Authorship)[1].1, Assurance::KeySigned, "{report:#?}");

    trust.loaded.identity_pem = people.cert_pem().unwrap();
    let report = verify_file(&output, &trust, Utc::now()).unwrap();
    let claims = find(&report, ClaimKind::Authorship);
    assert_eq!(claims[1].1, Assurance::TrustedCredential, "{report:#?}");
    assert_eq!(claims[1].0, "Ana");
}

#[test]
fn an_identity_needs_something_to_vouch_for() {
    let bench = Bench::new();
    let mut options = bench.options();
    options.identity = Some((&bench.signer, vec!["cawg.creator".into()]));
    let result =
        sign_file(&bench.image("in.jpg"), &bench.path("out.jpg"), Origin::Import, options);
    assert!(result.is_err());
}

fn author(id: &str, name: &str, role: &str) -> Vec<AuthorMetadata> {
    vec![AuthorMetadata {
        author_id: id.into(),
        name: name.into(),
        role: role.into(),
    }]
}

#[test]
fn second_fingerprint_version_has_field_boundaries() {
    let (a, b) = (author("a", "bc", "author"), author("ab", "c", "author"));
    // The legacy fingerprint joins the fields, so these collide.
    assert_eq!(compute_authorship_fingerprint(&a), compute_authorship_fingerprint(&b));
    assert_ne!(compute_authorship_fingerprint_v2(&a), compute_authorship_fingerprint_v2(&b));
    let (a, b) = (author("k", "a\x1fb", "c"), author("k", "a", "b\x1fc"));
    assert_ne!(compute_authorship_fingerprint_v2(&a), compute_authorship_fingerprint_v2(&b));
}
