//! Sources in C2PA files: many kinds of media, remuxed copies and tampered parents.

mod common;

use chrono::Utc;
use common::{ffmpeg, Bench};
use signmedia::c2pa_backend::{clip_file, read_manifest_store, sign_file, verify_file, Origin};
use signmedia::lineage::{Inclusion, RequestedRange};
use signmedia::provenance::types::*;
use std::path::Path;
use std::process::Command;

fn range(start_ms: u64, end_ms: u64) -> RequestedRange {
    RequestedRange {
        start_us: start_ms * 1000,
        end_us: end_ms * 1000,
    }
}

/// Hash of every decoded frame of one stream.
fn decoded(path: &Path, stream: &str) -> Vec<String> {
    let output = Command::new("ffmpeg")
        .args(["-v", "error", "-i", path.to_str().unwrap(), "-map", stream])
        .args(["-fps_mode", "passthrough", "-f", "framemd5", "-"])
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let lines = text.lines().filter(|line| !line.starts_with('#'));
    lines.map(|line| line.rsplit(',').next().unwrap().trim().to_string()).collect()
}

/// (name, encoder arguments, first and last video frame of a clip from 2 s to 4 s)
const MEDIA: &[(&str, &str, (usize, usize))] = &[
    ("ntsc", "-r 30000/1001 -c:v libx264 -g 30 -sc_threshold 0 -bf 3", (30, 120)),
    ("open-gop", "-r 25 -c:v libx264 -g 25 -sc_threshold 0 -bf 2 -flags -cgop", (50, 100)),
    ("hevc", "-r 24 -c:v libx265 -x265-params keyint=24:min-keyint=24:scenecut=0:log-level=none \
              -tag:v hvc1", (48, 96)),
    ("one-keyframe", "-r 10 -c:v libx264 -g 999 -sc_threshold 0", (0, 60)),
    ("av1", "-r 10 -c:v libaom-av1 -cpu-used 8 -g 10 -crf 60", (20, 40)),
];

#[test]
fn clips_of_many_codecs_show_the_right_frames_and_are_proven() {
    std::thread::scope(|scope| {
        for (name, encoder, (first, last)) in MEDIA {
            scope.spawn(move || {
                let bench = Bench::new();
                let [input, signed, clip] =
                    ["in.mp4", "signed.mp4", "clip.mp4"].map(|n| bench.path(n));
                let mut args = "-f lavfi -i testsrc2=size=96x64:rate=50 -f lavfi -i sine \
                                -t 6 -pix_fmt yuv420p -c:a aac"
                    .split_whitespace()
                    .chain(encoder.split_whitespace())
                    .collect::<Vec<_>>();
                args.push(input.to_str().unwrap());
                ffmpeg(&args);
                sign_file(&input, &signed, Origin::Import, bench.options()).unwrap();
                clip_file(&signed, &clip, range(2000, 4000), bench.options()).unwrap();
                let frames = decoded(&input, "0:v");
                assert_eq!(decoded(&clip, "0:v"), frames[*first..*last], "{name}");
                let report = verify_file(&clip, &bench.trust(), Utc::now()).unwrap();
                assert_eq!(report.outcome, Outcome::Valid, "{name} {report:#?}");
                assert_eq!(report.inclusion.unwrap().result, Inclusion::Proven, "{name}");
            });
        }
    });
}

#[test]
fn several_audio_tracks_and_sound_alone_can_be_clipped() {
    let bench = Bench::new();
    let [two, sound] = ["two.mp4", "sound.mp4"].map(|n| bench.path(n));
    ffmpeg(&["-f", "lavfi", "-i", "testsrc2=size=96x64:rate=25", "-f", "lavfi", "-i",
             "sine=frequency=300:sample_rate=48000", "-f", "lavfi", "-i",
             "sine=frequency=900:sample_rate=44100", "-map", "0", "-map", "1", "-map", "2",
             "-t", "6", "-g", "25", "-c:a", "aac", two.to_str().unwrap()]);
    ffmpeg(&["-f", "lavfi", "-i", "sine", "-t", "6", "-c:a", "aac", sound.to_str().unwrap()]);
    for (input, tracks) in [(two, 3), (sound, 1)] {
        let [signed, clip, second] = ["s.mp4", "c.mp4", "c2.mp4"].map(|n| bench.path(n));
        sign_file(&input, &signed, Origin::Import, bench.options()).unwrap();
        clip_file(&signed, &clip, range(1000, 5000), bench.options()).unwrap();
        clip_file(&clip, &second, range(1000, 2000), bench.options()).unwrap();
        let report = verify_file(&second, &bench.trust(), Utc::now()).unwrap();
        assert_eq!(report.outcome, Outcome::Valid, "{report:#?}");
        let inclusion = report.inclusion.unwrap();
        assert_eq!(inclusion.result, Inclusion::Proven, "{inclusion:?}");
        assert_eq!(inclusion.proven_sources.len(), 2);
        let store = read_manifest_store(&second, &Default::default()).unwrap().unwrap();
        let data: serde_json::Value = store
            .active_manifest()
            .unwrap()
            .find_assertion(signmedia::lineage::LABEL)
            .unwrap();
        assert_eq!(data["tracks"].as_array().unwrap().len(), tracks);
    }
}

#[test]
fn remuxed_copy_is_unsigned_until_it_names_its_parent() {
    let bench = Bench::new();
    let [signed, remuxed, out] = ["s.mp4", "r.mp4", "o.mp4"].map(|n| bench.path(n));
    sign_file(&bench.video("in.mp4"), &signed, Origin::Import, bench.options()).unwrap();
    ffmpeg(&["-i", signed.to_str().unwrap(), "-c", "copy", remuxed.to_str().unwrap()]);
    let report = verify_file(&remuxed, &bench.trust(), Utc::now()).unwrap();
    assert_ne!(report.outcome, Outcome::Valid);
    sign_file(&remuxed, &out, Origin::DerivedFrom(&signed), bench.options()).unwrap();
    let report = verify_file(&out, &bench.trust(), Utc::now()).unwrap();
    assert_eq!(report.outcome, Outcome::Valid, "{report:#?}");
    // The packets are still the same, only the container is new.
    assert_eq!(report.inclusion.unwrap().result, Inclusion::Proven);
}

#[test]
fn tampering_with_the_parent_inside_a_clip_is_detected() {
    let bench = Bench::new();
    let [signed, clip] = ["s.mp4", "c.mp4"].map(|n| bench.path(n));
    let mut options = bench.options();
    options.declared.author = Some("Original Author".into());
    sign_file(&bench.video("in.mp4"), &signed, Origin::Import, options).unwrap();
    clip_file(&signed, &clip, range(1000, 3000), bench.options()).unwrap();
    let good = std::fs::read(&clip).unwrap();
    // The second one makes the data unreadable. That must not look like "no credentials".
    for (text, offset) in [("Original Author", 0), ("first_packet", 12)] {
        let mut bytes = good.clone();
        let at = bytes.windows(text.len()).rposition(|w| w == text.as_bytes()).unwrap();
        bytes[at + offset] ^= 1;
        std::fs::write(&clip, bytes).unwrap();
        let report = verify_file(&clip, &bench.trust(), Utc::now()).unwrap();
        assert_eq!(report.outcome, Outcome::Invalid, "{text} {report:#?}");
    }
}

#[test]
fn a_changed_parent_stays_visibly_broken() {
    let bench = Bench::new();
    let [signed, out] = ["s.jpg", "o.jpg"].map(|n| bench.path(n));
    sign_file(&bench.image("in.jpg"), &signed, Origin::Import, bench.options()).unwrap();
    common::flip_byte(&signed, 0.95);
    let copy = bench.image("edited.jpg");
    sign_file(&copy, &out, Origin::DerivedFrom(&signed), bench.options()).unwrap();
    let report = verify_file(&out, &bench.trust(), Utc::now()).unwrap();
    assert_eq!(report.lineage_status, LineageStatus::Broken, "{report:#?}");
}

#[test]
fn an_untrusted_parent_is_not_promoted_by_a_trusted_editor() {
    let (stranger, editor) = (Bench::new(), Bench::new());
    let [signed, clip] = ["s.mp4", "c.mp4"].map(|n| editor.path(n));
    sign_file(&editor.video("in.mp4"), &signed, Origin::Import, stranger.options()).unwrap();
    clip_file(&signed, &clip, range(1000, 3000), editor.options()).unwrap();
    let report = verify_file(&clip, &editor.trust(), Utc::now()).unwrap();
    assert_eq!(report.signer_trust, TrustStatus::Trusted);
    assert_eq!(report.credentials[0].trust, TrustStatus::Trusted);
    assert_eq!(report.credentials[1].trust, TrustStatus::Untrusted, "{report:#?}");
}
