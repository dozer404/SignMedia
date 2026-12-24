//! Who is trusted, and for what.

mod common;

use chrono::{Duration, Utc};
use common::Bench;
use signmedia::c2pa_backend::{sign_file, verify_file, Origin};
use signmedia::provenance::types::*;
use signmedia::trust::credentials::{Credential, DevCa, LeafUse};
use signmedia::trust::policy::{TrustConfig, TrustScope};

#[test]
fn key_must_belong_to_the_certificate() {
    let bench = Bench::new();
    let other = Bench::new();
    let mixed =
        Credential::from_pem(bench.signer.chain_pem.clone(), other.signer.key_pem.clone());
    assert!(format!("{:#}", mixed.err().unwrap()).contains("does not belong"));
}

#[test]
fn chain_must_be_in_order_and_unbroken() {
    let bench = Bench::new();
    let stranger = DevCa::generate("Stranger").unwrap();
    let root = bench.ca.cert_pem().unwrap().into_bytes();
    let leaf = bench.signer.chain_pem.clone();
    let key = bench.signer.key_pem.clone();
    let good = [leaf.clone(), root].concat();
    assert!(Credential::from_pem(good, key.clone()).is_ok());
    let bad = [leaf, stranger.cert_pem().unwrap().into_bytes()].concat();
    assert!(Credential::from_pem(bad, key).is_err());
}

#[test]
fn certificates_for_other_purposes_cannot_sign_media() {
    let mut bench = Bench::new();
    let input = bench.image("in.jpg");
    for usage in [LeafUse::TimestampAuthority, LeafUse::OcspResponder] {
        bench.signer = bench.ca.credential("Wrong use", usage, Duration::days(1)).unwrap();
        let result = sign_file(&input, &bench.path("out.jpg"), Origin::Import, bench.options());
        assert!(result.is_err(), "{usage:?}");
    }
}

#[test]
fn configuration_file_decides_trust_and_is_named_in_the_report() {
    let bench = Bench::new();
    let output = bench.path("out.png");
    sign_file(&bench.image("in.png"), &output, Origin::Import, bench.options()).unwrap();
    std::fs::write(bench.path("root.pem"), bench.ca.cert_pem().unwrap()).unwrap();
    let config = bench.path("trust.json");
    std::fs::write(&config, r#"{"name": "newsroom", "signer_anchors": ["root.pem"]}"#).unwrap();
    let trust = TrustConfig::load(&config).unwrap();
    assert_eq!(trust.scope, TrustScope::Private);
    let report = verify_file(&output, &trust, Utc::now()).unwrap();
    assert_eq!(report.signer_trust, TrustStatus::Trusted);
    assert!(report.policy.contains("private-anchors"));
    assert!(report.trust_snapshot.unwrap().starts_with("newsroom@"));

    // A typo must not silently weaken the policy.
    std::fs::write(&config, r#"{"signer_anchor": ["root.pem"]}"#).unwrap();
    assert!(TrustConfig::load(&config).is_err());
    std::fs::write(&config, r#"{"signer_anchors": ["missing.pem"]}"#).unwrap();
    assert!(TrustConfig::load(&config).is_err());
}

#[test]
fn a_root_inside_the_file_is_not_trusted_for_being_there() {
    let mut bench = Bench::new();
    let chain =
        [bench.signer.chain_pem.clone(), bench.ca.cert_pem().unwrap().into_bytes()].concat();
    bench.signer = Credential::from_pem(chain, bench.signer.key_pem.clone()).unwrap();
    let output = bench.path("out.jpg");
    sign_file(&bench.image("in.jpg"), &output, Origin::Import, bench.options()).unwrap();
    let report = verify_file(&output, &Default::default(), Utc::now()).unwrap();
    assert_eq!(report.signer_trust, TrustStatus::Unknown);
    let report = verify_file(&output, &Bench::new().trust(), Utc::now()).unwrap();
    assert_eq!(report.signer_trust, TrustStatus::Untrusted);
}
