//! Fingerprints of decoded pictures. `examples/fingerprint_evaluation.rs` measures the
//! error rates, these tests only fix the behavior.

mod common;

use common::{ffmpeg, Bench};
use signmedia::c2pa_backend::{sign_file, verify_file, Origin};
use signmedia::fingerprint::{self, calculate_fingerprint_distance, Fingerprint, LABEL};
use signmedia::provenance::types::*;
use std::path::{Path, PathBuf};

fn convert(bench: &Bench, input: &Path, name: &str, args: &[&str]) -> PathBuf {
    let output = bench.path(name);
    let mut all = vec!["-i", input.to_str().unwrap()];
    all.extend(args);
    all.push(output.to_str().unwrap());
    ffmpeg(&all);
    output
}

fn distance(a: &Fingerprint, b: &Fingerprint) -> f64 {
    a.compare(b).unwrap().distance
}

#[test]
fn recompressed_and_resized_pictures_stay_similar() {
    let bench = Bench::new();
    let original = bench.image("a.png");
    let first = fingerprint::of_file(&original).unwrap();
    assert_eq!(first, fingerprint::of_file(&original).unwrap());
    for (name, args) in [
        ("low.jpg", vec!["-q:v", "20"]),
        ("small.jpg", vec!["-vf", "scale=160:120"]),
        ("wide.png", vec!["-vf", "scale=640:300"]),
    ] {
        let copy = fingerprint::of_file(&convert(&bench, &original, name, &args)).unwrap();
        assert!(first.compare(&copy).unwrap().is_similar, "{name}: {}", distance(&first, &copy));
    }
    let other = bench.path("other.png");
    ffmpeg(&["-f", "lavfi", "-i", "mandelbrot=size=320x240", "-frames:v", "1",
             other.to_str().unwrap()]);
    let other = fingerprint::of_file(&other).unwrap();
    assert!(!first.compare(&other).unwrap().is_similar);
}

#[test]
fn orientation_tag_is_applied() {
    let bench = Bench::new();
    let upright = convert(&bench, &bench.image("a.png"), "up.jpg", &["-q:v", "2"]);
    // Turned left, with a tag that tells viewers to turn it right again.
    let turned = convert(&bench, &upright, "turned.jpg", &["-vf", "transpose=2", "-q:v", "2"]);
    let mut bytes = std::fs::read(&turned).unwrap();
    let plain = fingerprint::of_file(&turned).unwrap();
    let exif = b"\xff\xe1\x00\x22Exif\0\0MM\0*\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0\x06\0\0\0\0\0\0";
    assert_eq!(exif.len(), 0x22 + 2);
    bytes.splice(2..2, exif.iter().copied());
    std::fs::write(&turned, &bytes).unwrap();
    let upright = fingerprint::of_file(&upright).unwrap();
    assert!(!upright.compare(&plain).unwrap().is_similar);
    assert!(distance(&upright, &fingerprint::of_file(&turned).unwrap()) < 10.0);

    // A damaged tag is ignored.
    for position in 0..exif.len() {
        let mut damaged = bytes.clone();
        damaged[2 + position] = 0xff;
        std::fs::write(&turned, damaged).unwrap();
        let _ = fingerprint::of_file(&turned);
    }
}

#[test]
fn video_is_sampled_once_per_second_and_finds_clips() {
    let bench = Bench::new();
    let video = bench.path("v.mp4");
    ffmpeg(&["-f", "lavfi", "-i", "mandelbrot=size=160x120:rate=25", "-f", "lavfi", "-i",
             "sine", "-f", "lavfi", "-i", "testsrc=size=64x64", "-map", "0", "-map", "1",
             "-map", "2", "-t", "8", video.to_str().unwrap()]);
    let whole = fingerprint::of_file(&video).unwrap();
    assert_eq!(whole.frames.len(), 8);
    assert_eq!(whole.frames[3].time_ms, 3000);
    // Only the first video track counts.
    let single = convert(&bench, &video, "single.mp4", &["-map", "0:v:0", "-c", "copy"]);
    assert_eq!(whole, fingerprint::of_file(&single).unwrap());

    let clip = convert(&bench, &video, "clip.mp4", &["-ss", "3", "-t", "3", "-crf", "35"]);
    let similarity = whole.compare(&fingerprint::of_file(&clip).unwrap()).unwrap();
    assert!(similarity.is_similar, "{similarity:?}");
    // Dropping frames makes the frame rate variable.
    let variable = convert(
        &bench, &video, "vfr.mp4",
        &["-vf", "select='mod(n,3)+lt(n,50)'", "-fps_mode", "vfr"],
    );
    assert!(whole.compare(&fingerprint::of_file(&variable).unwrap()).unwrap().is_similar);
}

#[test]
fn unusable_input_is_an_error_not_a_fingerprint() {
    let bench = Bench::new();
    let write = |name: &str, bytes: &[u8]| {
        std::fs::write(bench.path(name), bytes).unwrap();
        bench.path(name)
    };
    let sound = bench.path("sound.wav");
    ffmpeg(&["-f", "lavfi", "-i", "sine=duration=1", sound.to_str().unwrap()]);
    let blank = bench.path("blank.png");
    ffmpeg(&["-f", "lavfi", "-i", "color=gray:size=64x64", "-frames:v", "1",
             blank.to_str().unwrap()]);
    let picture = std::fs::read(bench.image("a.png")).unwrap();
    for path in [
        sound,
        blank,
        write("empty.jpg", b""),
        write("noise.jpg", &[7; 5000]),
        write("cut.png", &picture[..picture.len() / 2]),
        write("noise.mp4", &[7; 5000]),
    ] {
        assert!(fingerprint::of_file(&path).is_err(), "{path:?}");
    }
}

#[test]
fn old_encoded_byte_hashes_are_not_compared_with_new_ones() {
    let bench = Bench::new();
    let path = bench.image("a.png");
    let new = fingerprint::of_file(&path).unwrap();
    let mut old = new.clone();
    old.algorithm = "smed-encoded-bytes".into();
    assert!(new.compare(&old).is_err());
    assert_eq!(calculate_fingerprint_distance("not base64", "AAAA"), None);
}

#[test]
fn a_similar_copy_never_becomes_valid() {
    let bench = Bench::new();
    let input = bench.image("a.png");
    let signed = bench.path("signed.png");
    let mut options = bench.options();
    let data = serde_json::to_value(fingerprint::of_file(&input).unwrap()).unwrap();
    options.assertions.push((LABEL.into(), data));
    sign_file(&input, &signed, Origin::Import, options).unwrap();
    let report = verify_file(&signed, &bench.trust(), chrono::Utc::now()).unwrap();
    assert_eq!(report.outcome, Outcome::Valid);
    assert!(report.unsupported.is_empty(), "{:?}", report.unsupported);

    let copy = convert(&bench, &signed, "copy.jpg", &["-q:v", "3"]);
    let same = fingerprint::of_file(&signed).unwrap();
    assert!(same.compare(&fingerprint::of_file(&copy).unwrap()).unwrap().is_similar);
    let report = verify_file(&copy, &bench.trust(), chrono::Utc::now()).unwrap();
    assert_eq!(report.outcome, Outcome::Absent);
}
