//! The frozen `.smed` samples in `tests/fixtures/legacy`, and damaged versions of them.

use chrono::Utc;
use serde_json::Value;
use signmedia::container::SmedReader;
use signmedia::models::SignedManifest;
use signmedia::provenance::adapters::manifest_to_asset;
use signmedia::provenance::types::*;
use signmedia::provenance::{hash_manifest_content, validate_container, validate_signed_manifest};
use signmedia::trust::policy::TrustConfig;
use signmedia::wasm;
use std::io::Cursor;

const SAMPLES: [&str; 6] =
    ["original-v1", "clip-v1", "original-v2", "clip-v2", "nested-v2", "unknown-sections-v2"];

fn read(name: &str) -> Vec<u8> {
    std::fs::read(format!("tests/fixtures/legacy/{name}.smed")).unwrap()
}

fn expected() -> Value {
    serde_json::from_str(include_str!("fixtures/legacy/expected.json")).unwrap()
}

fn trust() -> TrustConfig {
    TrustConfig {
        legacy_ttp_key: Some(expected()["ttp_key"].as_str().unwrap().into()),
        ..Default::default()
    }
}

fn check(bytes: &[u8]) -> anyhow::Result<(ValidationReport, SignedManifest)> {
    let mut reader = SmedReader::new(Cursor::new(bytes))?;
    let report = validate_container(&mut reader, &trust(), Utc::now()).0;
    Ok((report, reader.manifest))
}

#[test]
fn samples_verify_and_match_the_independent_reader() {
    for name in SAMPLES {
        let expected = &expected()["files"][name];
        let (report, manifest) = check(&read(name)).unwrap();
        assert_eq!(report.outcome, Outcome::Valid, "{name}: {report:#?}");
        assert_eq!(report.media_binding, BindingStatus::Verified);
        assert_eq!(report.lineage_status, LineageStatus::Complete);
        let input = hash_manifest_content(&manifest.content).unwrap();
        assert_eq!(hex::encode(input), expected["signature_input"], "{name}");

        let reader = SmedReader::new(Cursor::new(read(name))).unwrap();
        assert_eq!(reader.version, expected["version"].as_u64().unwrap() as u32);
        let Some(index) = expected["index"].as_array() else {
            assert!(reader.chunk_index.is_empty());
            continue;
        };
        assert_eq!(reader.chunk_index.values().map(Vec::len).sum::<usize>(), index.len());
        for row in index {
            let track = row["track_id"].as_u64().unwrap() as u32;
            let entries = &reader.chunk_index[&track];
            let entry = entries.iter().find(|e| e.chunk_index == row["chunk_index"]).unwrap();
            assert_eq!(serde_json::to_value(entry.pts).unwrap(), row["pts"]);
            assert_eq!((entry.offset, entry.size), (
                row["offset"].as_u64().unwrap(),
                row["size"].as_u64().unwrap(),
            ));
        }
    }
}

#[test]
fn unknown_sections_are_reported_as_unsigned() {
    let (report, _) = check(&read("unknown-sections-v2")).unwrap();
    assert_eq!(report.unsupported.len(), 2, "{:?}", report.unsupported);
    assert!(report.unsupported[0].contains("900"));
}

#[test]
fn legacy_policy_needs_the_ttp_key() {
    let mut reader = SmedReader::new(Cursor::new(read("clip-v2"))).unwrap();
    let mut trust = trust();
    trust.legacy_ttp_key = Some("00".repeat(32));
    let (report, _) = validate_container(&mut reader, &trust, Utc::now());
    assert_eq!(report.outcome, Outcome::PolicyFailed);
    assert_eq!(report.content_integrity, IntegrityStatus::Verified);
    assert!(report.details.iter().any(|detail| detail.contains("TTP")));
}

#[test]
fn adapter_keeps_the_exact_signed_bytes() {
    for name in SAMPLES {
        let (_, manifest) = check(&read(name)).unwrap();
        let asset = manifest_to_asset(&manifest).unwrap();
        let input = blake3::hash(&asset.signed_content).to_hex().to_string();
        assert_eq!(input, expected()["files"][name]["signature_input"], "{name}");
        assert_eq!(asset.ingredients.is_empty(), name.starts_with("original") || name.starts_with("unknown"));
        assert_eq!(asset.bindings.len(), 2);
    }
}

#[test]
fn wasm_and_native_reports_agree() {
    let (_, good) = check(&read("nested-v2")).unwrap();
    let mut bad_signature = good.clone();
    bad_signature.signatures[0].signature.replace_range(0..2, "00");
    let mut other_key = good.clone();
    other_key.signatures[0].public_key = other_key.signatures[1].public_key.clone();
    let mut unsigned = good.clone();
    unsigned.signatures.clear();
    let mut malformed = good.clone();
    malformed.signatures[0].signature = "zz".into();
    for (manifest, outcome) in [
        (good, Outcome::Valid),
        (bad_signature, Outcome::Invalid),
        (other_key, Outcome::Invalid),
        (unsigned, Outcome::Absent),
        (malformed, Outcome::Invalid),
    ] {
        let native = validate_signed_manifest(&manifest);
        assert_eq!(native.outcome, outcome, "{native:#?}");
        // The manifest alone says nothing about any media.
        assert_eq!(native.media_binding, BindingStatus::NotChecked);
        let json = serde_json::to_string(&manifest).unwrap();
        let web = wasm::validation_report(&json).unwrap();
        assert_eq!(serde_json::from_str::<ValidationReport>(&web).unwrap(), native);
        assert_eq!(wasm::verify_original_signature(&json), outcome == Outcome::Valid);
    }
    assert!(wasm::validation_report("not a manifest").is_none());
}

/// A small generator, so that every run tries the same damage.
fn random(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn damaged_files_never_verify_as_something_else() {
    let mut state = 0x5eed;
    for name in ["original-v1", "nested-v2"] {
        let good = read(name);
        let (_, original) = check(&good).unwrap();
        let expected = hash_manifest_content(&original.content).unwrap();
        for round in 0..400 {
            let mut bytes = good.clone();
            let at = random(&mut state) as usize % bytes.len();
            match round % 4 {
                0 => bytes[at] ^= 1 << (random(&mut state) % 8),
                1 => bytes.truncate(at),
                2 => drop(bytes.splice(at..at, [0xff; 9])),
                // The headers and tables are small, so aim at them, too.
                _ => {
                    let at = at % 64;
                    let value = random(&mut state).to_le_bytes();
                    bytes[at..at + 8].copy_from_slice(&value);
                }
            }
            let Ok((report, manifest)) = check(&bytes) else { continue };
            if report.outcome == Outcome::Valid {
                // Only unsigned text, such as a display name, may differ.
                assert_eq!(hash_manifest_content(&manifest.content).unwrap(), expected);
                assert_eq!(bytes.len(), good.len(), "{name} round {round}");
            }
        }
    }
}

fn section(kind: u32, payload: &[u8]) -> Vec<u8> {
    [&kind.to_le_bytes()[..], &(payload.len() as u64).to_le_bytes(), payload].concat()
}

/// The payload of each section of a v2 file.
fn sections(bytes: &[u8]) -> Vec<(u32, Vec<u8>)> {
    let mut rest = &bytes[8..];
    let mut sections = Vec::new();
    while !rest.is_empty() {
        let kind = u32::from_le_bytes(rest[..4].try_into().unwrap());
        let length = u64::from_le_bytes(rest[4..12].try_into().unwrap()) as usize;
        sections.push((kind, rest[12..12 + length].to_vec()));
        rest = &rest[12 + length..];
    }
    sections
}

fn join(sections: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut bytes = b"SMED\x02\0\0\0".to_vec();
    for (kind, payload) in sections {
        bytes.extend(section(*kind, payload));
    }
    bytes
}

#[test]
fn malformed_structures_are_refused() {
    let good = read("original-v2");
    let parts = sections(&good);
    assert_eq!(join(&parts), good);
    let is_valid = |parts: &[(u32, Vec<u8>)]| {
        check(&join(parts)).is_ok_and(|(report, _)| report.outcome == Outcome::Valid)
    };
    type Change = fn(&mut Vec<(u32, Vec<u8>)>);
    let changes: Vec<(&str, Change)> = vec![
        ("no manifest", |p| drop(p.remove(0))),
        ("two manifests", |p| p.push(p[0].clone())),
        ("two indexes", |p| p.push(p[2].clone())),
        ("no media", |p| drop(p.pop())),
        ("extra media", |p| p[3].1.push(0)),
        ("track count too high", |p| p[1].1[0] += 1),
        ("track count too low", |p| p[1].1[0] -= 1),
        ("track listed twice", |p| p[1].1[4..8].copy_from_slice(&1u32.to_le_bytes())),
        ("huge codec name", |p| p[1].1[8..12].copy_from_slice(&u32::MAX.to_le_bytes())),
        ("trailing table bytes", |p| p[1].1.push(0)),
        ("index count too high", |p| p[2].1[0] += 1),
        ("huge index count", |p| p[2].1[..8].copy_from_slice(&u64::MAX.to_le_bytes())),
        ("index of unknown track", |p| p[2].1[8] = 9),
        ("chunk listed twice", |p| {
            let row = p[2].1[8..44].to_vec();
            p[2].1[44..80].copy_from_slice(&row);
        }),
        ("changed timestamp", |p| p[2].1[20] ^= 1),
        ("huge offset", |p| p[2].1[28..36].copy_from_slice(&u64::MAX.to_le_bytes())),
        ("huge size", |p| p[2].1[36..44].copy_from_slice(&u64::MAX.to_le_bytes())),
    ];
    for (name, change) in changes {
        let mut changed = parts.clone();
        change(&mut changed);
        assert!(!is_valid(&changed), "{name}");
    }
    let mut future = good.clone();
    future[4] = 3;
    let error = check(&future).unwrap_err().to_string();
    assert!(error.contains("Unsupported"), "{error}");
}
