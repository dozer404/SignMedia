//! Damaged files, made the same way in every run. `tests/conformance/run.py` compares
//! SignMedia with other validators, and this looks for input that it misjudges.

mod common;

use chrono::{DateTime, Utc};
use common::{ffmpeg, Bench};
use rand::{rngs::StdRng, Rng, SeedableRng};
use signmedia::c2pa_backend::{clip_file, sign_file, verify_file, Origin};
use signmedia::container::SmedReader;
use signmedia::lineage::RequestedRange;
use signmedia::media::read_tracks;
use signmedia::provenance::types::Outcome;
use signmedia::provenance::validate_container;
use std::io::Cursor;
use std::path::Path;

const DAMAGED_COPIES: usize = 120;

/// Changes a byte, cuts the file, repeats a part or overwrites a length with a huge one.
fn damage(good: &[u8], random: &mut StdRng) -> Vec<u8> {
    let mut bytes = good.to_vec();
    let at = random.gen_range(0..bytes.len());
    match random.gen_range(0..6) {
        0..=2 => bytes[at] ^= 1 << random.gen_range(0..8),
        3 => bytes.truncate(at),
        4 => {
            let end = (at + random.gen_range(1..300)).min(bytes.len());
            let part = bytes[at..end].to_vec();
            bytes.splice(at..at, part);
        }
        _ => bytes.iter_mut().skip(at).take(4).for_each(|byte| *byte = 0xff),
    }
    bytes
}

fn same_media(a: &Path, b: &Path) -> bool {
    if a.extension().is_some_and(|extension| extension == "mp4") {
        let packets = |path: &Path| read_tracks(path).map(|(tracks, _)| format!("{tracks:?}"));
        return packets(a).unwrap() == packets(b).unwrap();
    }
    let intact = image::open(a).unwrap().into_rgb8();
    // The checksum of the PNG chunk with the credentials is not signed. Damage there
    // keeps some programs from opening the picture, but shows nobody another picture.
    image::open(b).map_or(true, |picture| picture.into_rgb8() == intact)
}

#[test]
fn damaged_c2pa_files_never_pass_with_other_content() {
    let bench = Bench::new();
    let [jpg, png, full, mp4] = ["s.jpg", "s.png", "full.mp4", "clip.mp4"].map(|n| bench.path(n));
    sign_file(&bench.image("a.jpg"), &jpg, Origin::Import, bench.options()).unwrap();
    sign_file(&bench.image("a.png"), &png, Origin::Import, bench.options()).unwrap();
    let raw = bench.path("raw.mp4");
    ffmpeg(&["-f", "lavfi", "-i", "testsrc2=size=64x48:rate=10", "-f", "lavfi", "-i", "sine",
             "-t", "3", "-g", "10", "-c:a", "aac", "-b:a", "24k", raw.to_str().unwrap()]);
    sign_file(&raw, &full, Origin::Import, bench.options()).unwrap();
    let range = RequestedRange { start_us: 0, end_us: 2_000_000 };
    clip_file(&full, &mp4, range, bench.options()).unwrap();

    let now: DateTime<Utc> = Utc::now();
    std::thread::scope(|scope| {
        for good in [&jpg, &png, &mp4] {
            let bench = &bench;
            scope.spawn(move || {
                let trust = bench.trust();
                let wanted = verify_file(good, &trust, now).unwrap();
                assert_eq!(wanted.outcome, Outcome::Valid);
                let bytes = std::fs::read(good).unwrap();
                let bad = good.with_file_name(format!("bad-{}", good.file_name().unwrap().to_str().unwrap()));
                let mut random = StdRng::seed_from_u64(1);
                let mut rejected = 0;
                for round in 0..DAMAGED_COPIES {
                    std::fs::write(&bad, damage(&bytes, &mut random)).unwrap();
                    // Errors are fine too. Only a wrong "valid" or a panic is not.
                    match verify_file(&bad, &trust, now) {
                        Ok(report) if report.outcome == Outcome::Valid => {
                            // C2PA leaves out padding and the file type box.
                            assert_eq!(report, wanted, "{good:?} round {round}");
                            assert!(same_media(good, &bad), "{good:?} round {round}");
                        }
                        _ => rejected += 1,
                    }
                }
                assert!(rejected > DAMAGED_COPIES / 2, "{good:?} {rejected}");
            });
        }
    });
}

#[test]
fn damaged_smed_files_never_pass_with_other_content() {
    for name in ["original-v1", "clip-v2", "nested-v2", "unknown-sections-v2"] {
        let good = std::fs::read(format!("tests/fixtures/legacy/{name}.smed")).unwrap();
        let trust = signmedia::trust::policy::TrustConfig {
            legacy_ttp_key: Some(include_str!("fixtures/legacy/ttp.pub").trim().into()),
            ..Default::default()
        };
        let content = |bytes: &[u8]| {
            let mut reader = SmedReader::new(Cursor::new(bytes)).ok()?;
            let report = validate_container(&mut reader, &trust, Utc::now()).0;
            let manifest = serde_json::to_string(&reader.manifest.content).unwrap();
            (report.outcome == Outcome::Valid).then_some(manifest)
        };
        let wanted = content(&good);
        assert!(wanted.is_some());
        let mut random = StdRng::seed_from_u64(2);
        for round in 0..DAMAGED_COPIES {
            let found = content(&damage(&good, &mut random));
            assert!(found.is_none() || found == wanted, "{name} round {round}");
        }
    }
}
