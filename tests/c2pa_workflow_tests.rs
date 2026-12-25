//! Sign, clip, clip again and verify, through the library.

mod common;

use chrono::Utc;
use common::{ffmpeg, flip_byte, Bench};
use signmedia::c2pa_backend::{clip_file, sign_file, verify_file, Origin};
use signmedia::lineage::{Inclusion, RequestedRange};
use signmedia::provenance::types::*;

fn range(start: u64, end: u64) -> RequestedRange {
    RequestedRange {
        start_us: start * 1_000_000,
        end_us: end * 1_000_000,
    }
}

#[test]
fn clip_of_a_clip_is_proven_back_to_the_original() {
    let bench = Bench::new();
    let input = bench.video("input.mp4");
    let [signed, clip, second] = ["signed.mp4", "clip.mp4", "second.mp4"].map(|n| bench.path(n));
    let notes = sign_file(&input, &signed, Origin::Import, bench.options()).unwrap();
    assert!(notes.is_empty(), "{notes:?}");

    let (cut, notes) = clip_file(&signed, &clip, range(1, 5), bench.options()).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!((cut.start, cut.end), (1.0, 5.0));
    clip_file(&clip, &second, range(1, 3), bench.options()).unwrap();

    // The sources are not needed for verification.
    std::fs::remove_file(&signed).unwrap();
    std::fs::remove_file(&clip).unwrap();
    let report = verify_file(&second, &bench.trust(), Utc::now()).unwrap();
    assert_eq!(report.outcome, Outcome::Valid, "{report:#?}");
    assert_eq!(report.signer_trust, TrustStatus::Trusted);
    assert_eq!(report.media_binding, BindingStatus::Verified);
    // The very first file had no credentials, and the report must say so.
    assert_eq!(report.lineage_status, LineageStatus::Incomplete);
    assert_eq!(report.manifests.len(), 3);
    assert_eq!(report.manifests[0].actions, ["c2pa.opened", "c2pa.edited"]);
    assert_eq!(report.manifests[2].actions, ["c2pa.opened"]);
    let inclusion = report.inclusion.unwrap();
    assert_eq!(inclusion.result, Inclusion::Proven);
    assert_eq!(inclusion.proven_sources.len(), 2);
}

#[test]
fn changed_media_is_invalid_and_cannot_be_clipped() {
    let bench = Bench::new();
    let input = bench.video("input.mp4");
    let signed = bench.path("signed.mp4");
    sign_file(&input, &signed, Origin::Import, bench.options()).unwrap();
    flip_byte(&signed, 0.8);
    let report = verify_file(&signed, &bench.trust(), Utc::now()).unwrap();
    assert_eq!(report.outcome, Outcome::Invalid);
    assert_eq!(report.media_binding, BindingStatus::Invalid);
    assert_eq!(report.content_integrity, IntegrityStatus::Verified);

    let clip = bench.path("clip.mp4");
    assert!(clip_file(&signed, &clip, range(1, 2), bench.options()).is_err());
    assert!(!clip.exists());
}

#[test]
fn reencoded_version_names_its_parent_without_claiming_exact_packets() {
    let bench = Bench::new();
    let input = bench.video("input.mp4");
    let [signed, small, out] = ["signed.mp4", "small.mp4", "out.mp4"].map(|n| bench.path(n));
    sign_file(&input, &signed, Origin::Import, bench.options()).unwrap();
    ffmpeg(&["-i", signed.to_str().unwrap(), "-vf", "scale=80:60", small.to_str().unwrap()]);
    let notes = sign_file(&small, &out, Origin::DerivedFrom(&signed), bench.options()).unwrap();
    assert_eq!(notes.len(), 1);
    let report = verify_file(&out, &bench.trust(), Utc::now()).unwrap();
    assert_eq!(report.outcome, Outcome::Valid, "{report:#?}");
    assert_eq!(report.manifests.len(), 2, "{report:#?}");
    assert_eq!(report.inclusion.unwrap().result, Inclusion::Unavailable);
}

#[test]
fn unsigned_media_is_absent_not_invalid() {
    let bench = Bench::new();
    for path in [bench.video("plain.mp4"), bench.image("plain.jpg"), bench.image("plain.png")] {
        let report = verify_file(&path, &Default::default(), Utc::now()).unwrap();
        assert_eq!(report.outcome, Outcome::Absent, "{path:?} {report:#?}");
        assert_eq!(report.content_integrity, IntegrityStatus::Absent);
    }
}

#[test]
fn images_sign_and_verify() {
    let bench = Bench::new();
    for name in ["a.jpg", "a.png"] {
        let input = bench.image(name);
        let output = bench.path(&format!("signed-{name}"));
        sign_file(&input, &output, Origin::Import, bench.options()).unwrap();
        let report = verify_file(&output, &bench.trust(), Utc::now()).unwrap();
        assert_eq!(report.outcome, Outcome::Valid, "{report:#?}");
        assert!(report.inclusion.is_none());
        flip_byte(&output, 0.95);
        let report = verify_file(&output, &bench.trust(), Utc::now()).unwrap();
        assert_eq!(report.outcome, Outcome::Invalid);
    }
}

#[test]
fn other_containers_become_mp4() {
    let bench = Bench::new();
    let input = bench.video("input.mkv");
    let output = bench.path("signed.mp4");
    sign_file(&input, &output, Origin::Import, bench.options()).unwrap();
    let report = verify_file(&output, &bench.trust(), Utc::now()).unwrap();
    assert_eq!(report.outcome, Outcome::Valid, "{report:#?}");
    assert_eq!(report.manifests[0].actions, ["c2pa.opened", "c2pa.repackaged"]);
    assert_eq!(report.manifests[0].sources, ["input.mkv"]);
}

#[test]
fn signer_outside_the_anchors_fails_policy_but_not_integrity() {
    let bench = Bench::new();
    let input = bench.image("a.jpg");
    let output = bench.path("signed.jpg");
    sign_file(&input, &output, Origin::Import, bench.options()).unwrap();
    let report = verify_file(&output, &Bench::new().trust(), Utc::now()).unwrap();
    assert_eq!(report.outcome, Outcome::PolicyFailed, "{report:#?}");
    assert_eq!(report.signer_trust, TrustStatus::Untrusted);
    assert_eq!(report.content_integrity, IntegrityStatus::Verified);

    let report = verify_file(&output, &Default::default(), Utc::now()).unwrap();
    assert_eq!(report.outcome, Outcome::Valid);
    assert_eq!(report.signer_trust, TrustStatus::Unknown);
}
