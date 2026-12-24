//! Trusted time from a local RFC 3161 server.

mod common;

use chrono::Utc;
use common::{Bench, Tsa, TsaMode};
use signmedia::c2pa_backend::{sign_file, verify_file, Origin, TimestampOptions};
use signmedia::provenance::types::*;
use std::path::PathBuf;

fn sign(bench: &Bench, tsa: &str, is_required: bool) -> anyhow::Result<(PathBuf, Vec<String>)> {
    let input = bench.image("in.jpg");
    let output = bench.path("out.jpg");
    let mut options = bench.options();
    options.timestamp = Some(TimestampOptions {
        url: tsa.into(),
        is_required,
        timeout_ms: 1000,
        attempts: 1,
    });
    let notes = sign_file(&input, &output, Origin::Import, options)?;
    Ok((output, notes))
}

#[test]
fn trusted_time_needs_the_tsa_root_not_the_signer_root() {
    let bench = Bench::new();
    let tsa = Tsa::start(TsaMode::Correct);
    let (output, notes) = sign(&bench, &tsa.url, true).unwrap();
    assert!(notes.is_empty(), "{notes:?}");

    let mut trust = bench.trust();
    trust.loaded.tsa_pem = tsa.root_pem.clone();
    trust.require_timestamp = true;
    let report = verify_file(&output, &trust, Utc::now()).unwrap();
    assert_eq!(report.outcome, Outcome::Valid, "{report:#?}");
    assert_eq!(report.timestamp_status, TimestampStatus::Trusted);
    let age = Utc::now() - report.times.trusted.unwrap();
    assert!((0..60).contains(&age.num_seconds()));
    assert!(report.times.claimed.is_none());

    // The signer's root must not vouch for time, nor the TSA's root for signers.
    let mut trust = bench.trust();
    trust.require_timestamp = true;
    let report = verify_file(&output, &trust, Utc::now()).unwrap();
    assert_eq!(report.outcome, Outcome::PolicyFailed, "{report:#?}");
    assert_eq!(report.timestamp_status, TimestampStatus::Untrusted);
    assert!(report.times.trusted.is_none());

    let mut trust = bench.trust();
    trust.loaded.tsa_pem = std::mem::replace(&mut trust.loaded.c2pa_signer_pem, tsa.root_pem);
    let report = verify_file(&output, &trust, Utc::now()).unwrap();
    assert_eq!(report.outcome, Outcome::PolicyFailed);
    assert_eq!(report.signer_trust, TrustStatus::Untrusted);
}

#[test]
fn required_time_fails_closed_and_optional_time_is_visibly_absent() {
    let mut urls = vec!["http://127.0.0.1:9/closed-port".to_string()];
    for mode in [
        TsaMode::WrongImprint,
        TsaMode::WrongNonce,
        TsaMode::Garbage,
        TsaMode::Silent,
    ] {
        urls.push(Tsa::start(mode).url);
    }
    for (index, url) in urls.iter().enumerate() {
        let bench = Bench::new();
        assert!(sign(&bench, url, true).is_err(), "case {index}");
        assert!(!bench.path("out.jpg").exists());

        let (output, notes) = sign(&bench, url, false).unwrap();
        assert!(notes[0].contains("No trusted time"), "case {index}: {notes:?}");
        let report = verify_file(&output, &bench.trust(), Utc::now()).unwrap();
        assert_eq!(report.outcome, Outcome::Valid);
        assert_eq!(report.timestamp_status, TimestampStatus::Absent);
        assert!(report.times.trusted.is_none());

        let mut trust = bench.trust();
        trust.require_timestamp = true;
        let report = verify_file(&output, &trust, Utc::now()).unwrap();
        assert_eq!(report.outcome, Outcome::PolicyFailed);
    }
}
