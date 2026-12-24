//! Certificate status (OCSP) and SignMedia status records.

mod common;

use chrono::{DateTime, Duration, Utc};
use common::{ocsp_response, Bench, Tsa, TsaMode};
use signmedia::c2pa_backend::{sign_file, verify_file, Origin, TimestampOptions};
use signmedia::crypto::generate_keypair;
use signmedia::provenance::types::*;
use signmedia::trust::credentials::LeafUse;
use signmedia::trust::policy::TrustConfig;
use signmedia::trust::status::*;
use std::path::PathBuf;

fn sign(bench: &Bench, ocsp: Option<Vec<u8>>, tsa: Option<&Tsa>) -> PathBuf {
    let output = bench.path("out.jpg");
    let mut options = bench.options();
    options.ocsp_responses.extend(ocsp);
    options.timestamp = tsa.map(|tsa| TimestampOptions {
        url: tsa.url.clone(),
        is_required: true,
        timeout_ms: 5000,
        attempts: 1,
    });
    sign_file(&bench.image("in.jpg"), &output, Origin::Import, options).unwrap();
    output
}

fn certificate_status(report: &ValidationReport) -> EvidenceStatus {
    let mut found = report.status.iter().filter(|s| s.domain == StatusDomain::Certificate);
    found.next().unwrap().status
}

fn strict(bench: &Bench) -> TrustConfig {
    TrustConfig {
        status_policy: StatusPolicy::Strict,
        ..bench.trust()
    }
}

#[test]
fn missing_ocsp_is_unknown_and_only_strict_policy_refuses_it() {
    let bench = Bench::new();
    let output = sign(&bench, None, None);
    let report = verify_file(&output, &bench.trust(), Utc::now()).unwrap();
    assert_eq!(certificate_status(&report), EvidenceStatus::Unknown);
    assert_eq!(report.outcome, Outcome::Valid);
    let report = verify_file(&output, &strict(&bench), Utc::now()).unwrap();
    assert_eq!(report.outcome, Outcome::PolicyFailed, "{report:#?}");
    assert_eq!(report.content_integrity, IntegrityStatus::Verified);
}

#[test]
fn stapled_good_response_satisfies_the_strict_policy() {
    let bench = Bench::new();
    let output = sign(&bench, Some(ocsp_response(&bench, None, true)), None);
    let report = verify_file(&output, &strict(&bench), Utc::now()).unwrap();
    assert_eq!(certificate_status(&report), EvidenceStatus::Good, "{report:#?}");
    assert_eq!(report.outcome, Outcome::Valid);
}

#[test]
fn forged_or_unknown_responses_do_not_count_as_good() {
    let bench = Bench::new();
    // Another authority vouches for the serial number.
    let mut other = Bench::new();
    other.signer.chain_pem = bench.signer.chain_pem.clone();
    for response in [
        ocsp_response(&other, None, true),
        ocsp_response(&bench, None, false),
        b"garbage".to_vec(),
    ] {
        let output = sign(&bench, Some(response), None);
        let report = verify_file(&output, &strict(&bench), Utc::now()).unwrap();
        assert_ne!(certificate_status(&report), EvidenceStatus::Good, "{report:#?}");
        assert_eq!(report.outcome, Outcome::PolicyFailed, "{report:#?}");
    }
}

#[test]
fn revoked_certificate_is_refused_without_calling_the_content_changed() {
    let bench = Bench::new();
    let past = (Utc::now() - Duration::days(2)).format("%y%m%d%H%M%SZ").to_string();
    let output = sign(&bench, Some(ocsp_response(&bench, Some(&past), true)), None);
    let report = verify_file(&output, &bench.trust(), Utc::now()).unwrap();
    assert_eq!(report.outcome, Outcome::PolicyFailed, "{report:#?}");
    assert_eq!(certificate_status(&report), EvidenceStatus::Revoked);
    assert_eq!(report.content_integrity, IntegrityStatus::Verified);
    assert_eq!(report.media_binding, BindingStatus::Verified);

    // Without the authority's certificate, nobody knows if the response is genuine.
    let report = verify_file(&output, &Default::default(), Utc::now()).unwrap();
    assert_eq!(certificate_status(&report), EvidenceStatus::Unknown);
}

#[test]
fn trusted_time_keeps_signatures_of_expired_certificates_valid() {
    let mut bench = Bench::new();
    bench.signer =
        bench.ca.credential("Short", LeafUse::C2paSigner, Duration::seconds(6)).unwrap();
    let tsa = Tsa::start(TsaMode::Correct);
    let with_time = sign(&bench, None, Some(&tsa));
    let kept = bench.path("with-time.jpg");
    std::fs::rename(with_time, &kept).unwrap();
    let without_time = sign(&bench, None, None);
    std::thread::sleep(std::time::Duration::from_secs(7));

    let mut trust = bench.trust();
    trust.loaded.tsa_pem = tsa.root_pem.clone();
    let report = verify_file(&kept, &trust, Utc::now()).unwrap();
    assert_eq!(report.outcome, Outcome::Valid, "{report:#?}");
    let report = verify_file(&without_time, &trust, Utc::now()).unwrap();
    assert_eq!(report.outcome, Outcome::PolicyFailed, "{report:#?}");
    assert_eq!(report.content_integrity, IntegrityStatus::Verified, "{report:#?}");

    // Signing with an expired certificate is refused.
    let error = sign_file(&bench.path("in.jpg"), &without_time, Origin::Import, bench.options());
    assert!(error.is_err());
}

fn record(subject: &str, revoked: bool, effective_at: DateTime<Utc>) -> StatusRecord {
    StatusRecord {
        version: 1,
        domain: StatusDomain::SignerKey,
        subject: subject.into(),
        revoked,
        reason: "test".into(),
        effective_at,
        issued_at: Utc::now() - Duration::hours(1),
        next_update: Some(Utc::now() + Duration::days(1)),
    }
}

#[test]
fn key_compromise_counts_from_its_time_if_a_trusted_time_is_older() {
    let bench = Bench::new();
    let tsa = Tsa::start(TsaMode::Correct);
    let output = sign(&bench, None, Some(&tsa));
    let mut trust = bench.trust();
    let key = verify_file(&output, &trust, Utc::now()).unwrap().credentials[0].key_id.clone();
    let issuer = generate_keypair();
    trust.status_issuers.push(StatusIssuer {
        key: hex::encode(issuer.verifying_key().to_bytes()),
        domains: vec![StatusDomain::SignerKey],
    });
    let status = |trust: &TrustConfig| {
        let report = verify_file(&output, trust, Utc::now()).unwrap();
        let status = report.status.iter().find(|s| s.domain == StatusDomain::SignerKey);
        assert_eq!(report.content_integrity, IntegrityStatus::Verified);
        (status.unwrap().status, report.outcome)
    };

    // Compromised after signing, but nothing trusted shows when that was.
    let later = record(&key, true, Utc::now() + Duration::minutes(30));
    trust.loaded.records = vec![SignedStatusRecord::sign(later, &issuer).unwrap()];
    assert_eq!(status(&trust), (EvidenceStatus::Revoked, Outcome::PolicyFailed));
    trust.loaded.tsa_pem = tsa.root_pem.clone();
    assert_eq!(status(&trust), (EvidenceStatus::RevokedAfterSigning, Outcome::Valid));

    // Compromised before signing.
    let earlier = record(&key, true, Utc::now() - Duration::days(1));
    trust.loaded.records = vec![SignedStatusRecord::sign(earlier, &issuer).unwrap()];
    assert_eq!(status(&trust), (EvidenceStatus::Revoked, Outcome::PolicyFailed));
}

#[test]
fn status_records_report_every_state() {
    let now = Utc::now();
    let issuer = generate_keypair();
    let issuers = [StatusIssuer {
        key: hex::encode(issuer.verifying_key().to_bytes()),
        domains: vec![StatusDomain::SignerKey],
    }];
    let check = |records: &[SignedStatusRecord], max_age| {
        evaluate(StatusDomain::SignerKey, "key", records, &issuers, None, now, max_age)
    };
    let good = SignedStatusRecord::sign(record("key", false, now), &issuer).unwrap();
    let report = check(std::slice::from_ref(&good), None).unwrap();
    assert_eq!((report.status, report.observed_at), (EvidenceStatus::Good, now));
    assert_eq!(check(&[], None).unwrap().status, EvidenceStatus::Unknown);
    let old = check(std::slice::from_ref(&good), Some(Duration::minutes(5))).unwrap();
    assert_eq!(old.status, EvidenceStatus::Stale);

    // A newer "good" record does not undo a revocation.
    let revoked = SignedStatusRecord::sign(record("key", true, now), &issuer).unwrap();
    let report = check(&[revoked, good.clone()], None).unwrap();
    assert_eq!(report.status, EvidenceStatus::Revoked);

    let mut forged = good.clone();
    forged.record.reason = "changed".into();
    assert!(check(&[forged], None).is_err());
    let stranger = SignedStatusRecord::sign(record("key", false, now), &generate_keypair());
    assert!(check(&[stranger.unwrap()], None).is_err());
    let mut other_domain = record("key", true, now);
    other_domain.domain = StatusDomain::Device;
    let wrong = SignedStatusRecord::sign(other_domain, &issuer).unwrap();
    assert!(wrong.verify(&issuers).is_err());
}

#[test]
fn unreadable_status_source_is_unavailable_not_good() {
    let bench = Bench::new();
    let output = sign(&bench, Some(ocsp_response(&bench, None, true)), None);
    let mut trust = strict(&bench);
    trust.status_records.push("missing.json".into());
    trust.load_files(bench.dir.path()).unwrap();
    trust.loaded.c2pa_signer_pem = bench.ca.cert_pem().unwrap();
    let report = verify_file(&output, &trust, Utc::now()).unwrap();
    let status = report.status.iter().find(|s| s.domain == StatusDomain::SignerKey).unwrap();
    assert_eq!(status.status, EvidenceStatus::Unavailable);
    assert!(status.detail.contains("missing.json"));
}
