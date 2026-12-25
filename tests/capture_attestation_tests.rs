//! Statements by capture devices.

mod common;

use chrono::{Duration, Utc};
use common::Bench;
use signmedia::c2pa_backend::{sign_file, verify_file, Origin};
use signmedia::capture::*;
use signmedia::crypto::generate_keypair;
use signmedia::provenance::claims::{Assurance, ClaimKind};
use signmedia::provenance::types::*;
use signmedia::trust::credentials::{new_ec_key, DevCa, LeafUse};
use signmedia::trust::status::*;
use std::path::PathBuf;

fn device(ca: &DevCa) -> SoftwareKeyAttestor {
    let key = new_ec_key().unwrap();
    let cert = ca.issue("Camera 1", &key, LeafUse::Device, Duration::days(3)).unwrap();
    SoftwareKeyAttestor::new(key, String::from_utf8(cert.to_pem().unwrap()).unwrap()).unwrap()
}

fn anchors(ca: &DevCa) -> Vec<DeviceAnchor> {
    vec![DeviceAnchor {
        pem: ca.cert_pem().unwrap(),
        assurance: AssuranceLevel::SoftwareKey,
    }]
}

fn commitment(byte: u8) -> ContentCommitment {
    ContentCommitment {
        kind: "media-packets".into(),
        sha256: hex::encode([byte; 32]),
    }
}

#[test]
fn statement_is_bound_to_content_device_and_challenge() {
    let ca = DevCa::generate("Device Root").unwrap();
    let mut challenges = Challenges::default();
    let challenge = challenges.issue().unwrap();
    let attestation = attest(&device(&ca), &challenge, commitment(1)).unwrap();
    let capture = verify(&attestation, &commitment(1), &anchors(&ca)).unwrap();
    assert_eq!(capture.assurance, AssuranceLevel::SoftwareKey);
    assert_eq!(capture.device_name, "Camera 1");
    challenges.consume(&capture.statement).unwrap();
    // The same statement cannot be used again.
    assert!(challenges.consume(&capture.statement).is_err());

    assert!(verify(&attestation, &commitment(2), &anchors(&ca)).is_err());
    let stranger = DevCa::generate("Stranger").unwrap();
    assert!(verify(&attestation, &commitment(1), &anchors(&stranger)).is_err());
    assert!(verify(&attestation, &commitment(1), &[]).is_err());
    let mut other_device = attestation.clone();
    other_device.certificates = device(&ca).certificates_pem().into();
    assert!(verify(&other_device, &commitment(1), &anchors(&ca)).is_err());
    let mut other_statement = attestation.clone();
    let second = attest(&device(&ca), &challenge, commitment(1)).unwrap();
    other_statement.signature = second.signature;
    assert!(verify(&other_statement, &commitment(1), &anchors(&ca)).is_err());
}

#[test]
fn certificate_must_match_the_key() {
    let ca = DevCa::generate("Device Root").unwrap();
    let certificate = device(&ca).certificates_pem().to_string();
    assert!(SoftwareKeyAttestor::new(new_ec_key().unwrap(), certificate).is_err());
}

#[test]
fn missing_backends_say_so() {
    Backend::Software.check_available().unwrap();
    for backend in [
        Backend::Tpm2,
        Backend::AndroidKeystore,
        Backend::SecureEnclave,
        Backend::ExternalCamera,
    ] {
        assert!(backend.check_available().unwrap_err().to_string().contains("not implemented"));
    }
    assert_eq!(Backend::Pkcs11.check_available().is_ok(), cfg!(feature = "pkcs11"));
}

#[test]
fn statement_can_be_linked_to_an_earlier_timestamp() {
    let ca = DevCa::generate("Device Root").unwrap();
    let token = b"timestamp token made before the capture";
    let challenge = challenge_from_timestamp(token);
    let attestation = attest(&device(&ca), &challenge, commitment(1)).unwrap();
    let capture = verify(&attestation, &commitment(1), &anchors(&ca)).unwrap();
    check_not_before(&capture.statement, token).unwrap();
    // A token that has nothing to do with the capture proves nothing about it.
    assert!(check_not_before(&capture.statement, b"another valid token").is_err());
}

fn sign_attested(bench: &Bench, ca: &DevCa, input: PathBuf, output: &str) -> PathBuf {
    let content = ContentCommitment::of_file(&input).unwrap();
    let attestation = attest(&device(ca), &[7; 32], content).unwrap();
    let mut options = bench.options();
    options.assertions.push((LABEL.into(), serde_json::to_value(attestation).unwrap()));
    let output = bench.path(output);
    sign_file(&input, &output, Origin::Import, options).unwrap();
    output
}

#[test]
fn attestation_survives_signing_and_is_reported_apart_from_the_signer() {
    let bench = Bench::new();
    let ca = DevCa::generate("Device Root").unwrap();
    for (input, name) in [
        (bench.image("a.jpg"), "out.jpg"),
        (bench.image("a.png"), "out.png"),
        (bench.video("a.mp4"), "out.mp4"),
    ] {
        let output = sign_attested(&bench, &ca, input, name);
        let claim = |trust: &_| {
            let report = verify_file(&output, trust, Utc::now()).unwrap();
            let claim = report.claims.iter().find(|c| c.kind == ClaimKind::Capture).unwrap();
            (report.outcome, claim.assurance, claim.detail.clone().unwrap())
        };
        // A trusted signer does not make the device trusted.
        let mut trust = bench.trust();
        let (outcome, assurance, _) = claim(&trust);
        assert_eq!((outcome, assurance), (Outcome::Valid, Assurance::Unsupported));
        trust.loaded.devices = anchors(&ca);
        let (_, assurance, detail) = claim(&trust);
        assert_eq!(assurance, Assurance::DeviceAttested, "{name}: {detail}");
        assert!(detail.contains("software-key"), "{detail}");
    }
}

#[test]
fn attestation_for_other_media_or_from_a_revoked_device_is_unsupported() {
    let bench = Bench::new();
    let ca = DevCa::generate("Device Root").unwrap();
    let mut trust = bench.trust();
    trust.loaded.devices = anchors(&ca);

    let attestation = attest(&device(&ca), &[7; 32], commitment(1)).unwrap();
    let mut options = bench.options();
    options.assertions.push((LABEL.into(), serde_json::to_value(attestation).unwrap()));
    let output = bench.path("other.jpg");
    sign_file(&bench.image("a.jpg"), &output, Origin::Import, options).unwrap();
    let report = verify_file(&output, &trust, Utc::now()).unwrap();
    assert_eq!(report.claims[0].assurance, Assurance::Unsupported);

    let output = sign_attested(&bench, &ca, bench.image("b.jpg"), "b-out.jpg");
    let report = verify_file(&output, &trust, Utc::now()).unwrap();
    let device_id = report.claims[0].actor.key_id.clone().unwrap();
    let issuer = generate_keypair();
    trust.status_issuers.push(StatusIssuer {
        key: hex::encode(issuer.verifying_key().to_bytes()),
        domains: vec![StatusDomain::Device],
    });
    let record = StatusRecord {
        version: 1,
        domain: StatusDomain::Device,
        subject: device_id,
        revoked: true,
        reason: "stolen".into(),
        effective_at: Utc::now() - Duration::days(1),
        issued_at: Utc::now() - Duration::days(1),
        next_update: None,
    };
    trust.loaded.records.push(SignedStatusRecord::sign(record, &issuer).unwrap());
    let report = verify_file(&output, &trust, Utc::now()).unwrap();
    assert_eq!(report.claims[0].assurance, Assurance::Unsupported);
    assert_eq!(report.outcome, Outcome::PolicyFailed);
    assert_eq!(report.content_integrity, IntegrityStatus::Verified);
}

/// Runs against SoftHSM. `.github/workflows/ci.yml` installs it.
#[cfg(feature = "pkcs11")]
#[test]
fn key_in_a_pkcs11_token_attests_and_cannot_be_exported() {
    use signmedia::capture::pkcs11::{public_key, Pkcs11Attestor};
    use std::process::Command;
    let module = std::env::var("PKCS11_MODULE")
        .unwrap_or_else(|_| "/usr/lib/softhsm/libsofthsm2.so".into());
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("softhsm2.conf");
    std::fs::write(&config, format!("directories.tokendir = {}\n", dir.path().display())).unwrap();
    std::env::set_var("SOFTHSM2_CONF", &config);
    let run = |program: &str, args: &[&str]| {
        let output = Command::new(program).args(args).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    };
    run("softhsm2-util", &["--init-token", "--free", "--label", "camera", "--pin", "1234",
                           "--so-pin", "5678"]);
    run("pkcs11-tool", &["--module", &module, "--token-label", "camera", "--login", "--pin",
                         "1234", "--keypairgen", "--key-type", "EC:prime256v1", "--label",
                         "capture", "--id", "01", "--usage-sign"]);
    let module = PathBuf::from(module);

    let ca = DevCa::generate("Device Root").unwrap();
    let key = public_key(&module, "camera", "1234", "capture").unwrap();
    let cert = ca.issue("Token", &key, LeafUse::Device, Duration::days(3)).unwrap();
    let cert = String::from_utf8(cert.to_pem().unwrap()).unwrap();
    let open = |cert: &str| {
        Pkcs11Attestor::open(&module, "camera", "1234", "capture", cert.to_string())
    };
    let wrong = device(&ca);
    assert!(open(wrong.certificates_pem()).is_err(), "certificate of another key");
    let attestor = open(&cert).unwrap();
    let attestation = attest(&attestor, &[7; 32], commitment(1)).unwrap();
    let anchors = [DeviceAnchor {
        pem: ca.cert_pem().unwrap(),
        assurance: AssuranceLevel::HardwareKey,
    }];
    let capture = verify(&attestation, &commitment(1), &anchors).unwrap();
    assert_eq!(capture.statement.backend, Backend::Pkcs11);
    assert_eq!(capture.assurance, AssuranceLevel::HardwareKey);
    assert!(verify(&attestation, &commitment(2), &anchors).is_err());
}
