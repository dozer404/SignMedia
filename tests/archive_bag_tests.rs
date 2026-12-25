//! BagIt archives: packing, checking, unpacking and every way to break one.

mod common;

use chrono::Utc;
use common::Bench;
use signmedia::archive::{pack, unpack, verify, Contents};
use signmedia::c2pa_backend::{sign_file, verify_file, Origin};
use signmedia::provenance::types::*;
use signmedia::trust::policy::TrustConfig;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Archive {
    bench: Bench,
    media: PathBuf,
    path: PathBuf,
}

/// An archive with signed media, a legacy file, trust settings and a signature.
fn archive() -> Archive {
    let bench = Bench::new();
    let media = bench.path("photo 100%.jpg");
    sign_file(&bench.image("in.jpg"), &media, Origin::Import, bench.options()).unwrap();
    std::fs::write(bench.path("root.pem"), bench.ca.cert_pem().unwrap()).unwrap();
    std::fs::write(bench.path("trust.json"), r#"{"signer_anchors": ["root.pem"]}"#).unwrap();
    let path = bench.path("archive.tar");
    let attachments =
        [bench.path("in.jpg"), "tests/fixtures/legacy/clip-v2.smed".into()];
    let contents = Contents {
        media: &media,
        attachments: &attachments,
        trust: Some(&bench.path("trust.json")),
    };
    pack(&contents, Some(&bench.signer), &path).unwrap();
    // Never replaces an archive.
    assert!(pack(&contents, None, &path).is_err());
    Archive { bench, media, path }
}

type Entry = (String, Vec<u8>);

fn entries(path: &Path) -> Vec<Entry> {
    let mut tar = tar::Archive::new(std::fs::File::open(path).unwrap());
    tar.entries()
        .unwrap()
        .map(|entry| {
            let mut entry = entry.unwrap();
            let name = entry.path().unwrap().to_str().unwrap().to_string();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();
            (name, data)
        })
        .collect()
}

fn write(path: &Path, entries: &[Entry]) {
    let mut tar = tar::Builder::new(std::fs::File::create(path).unwrap());
    for (name, data) in entries {
        let mut header = tar::Header::new_ustar();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        // Written directly, since the library refuses unsafe names.
        header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        header.set_cksum();
        tar.append(&header, data.as_slice()).unwrap();
    }
    tar.finish().unwrap();
}

#[test]
fn round_trip_returns_identical_files() {
    let a = archive();
    let trust = a.bench.trust();
    let report = verify(&a.path, &trust).unwrap();
    assert_eq!(report.outcome, Outcome::Valid, "{report:?}");
    assert_eq!(report.signature, IntegrityStatus::Verified);
    assert_eq!(report.signer.as_deref(), Some("Test Newsroom"));

    let out = a.bench.path("out");
    unpack(&a.path, &out).unwrap();
    let same = |inside: &str, original: &Path| {
        assert_eq!(std::fs::read(out.join(inside)).unwrap(), std::fs::read(original).unwrap());
    };
    same("data/media/photo 100%.jpg", &a.media);
    same("data/attachments/in.jpg", &a.bench.path("in.jpg"));
    same("data/attachments/clip-v2.smed", Path::new("tests/fixtures/legacy/clip-v2.smed"));
    let store = std::fs::read(out.join("data/c2pa/manifest-store.c2pa")).unwrap();
    let bytes = std::fs::read(&a.media).unwrap();
    assert_eq!(store, c2pa::jumbf_io::load_jumbf_from_memory("image/jpeg", &bytes).unwrap());

    // The archive brings what is needed to repeat the check later.
    let trust = TrustConfig::load(&out.join("data/trust/trust.json")).unwrap();
    let media = out.join("data/media/photo 100%.jpg");
    let report = verify_file(&media, &trust, Utc::now()).unwrap();
    assert_eq!((report.outcome, report.signer_trust), (Outcome::Valid, TrustStatus::Trusted));
    assert!(unpack(&a.path, &out).is_err(), "must not write into an existing directory");
}

#[test]
fn common_tools_can_check_an_archive() {
    let a = archive();
    let dir = a.bench.path("plain");
    std::fs::create_dir(&dir).unwrap();
    let run = |program: &str, args: &[&str], dir: &Path| {
        let output = Command::new(program).args(args).current_dir(dir).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    };
    run("tar", &["-xf", a.path.to_str().unwrap()], &dir);
    let bag = dir.join("archive");
    run("sha256sum", &["-c", "tagmanifest-sha256.txt"], &bag);
    let root = a.bench.path("root.pem");
    run(
        "openssl",
        &["cms", "-verify", "-binary", "-inform", "DER", "-in", "tagmanifest-sha256.txt.p7s",
          "-content", "tagmanifest-sha256.txt", "-CAfile", root.to_str().unwrap(),
          "-purpose", "any", "-out", "/dev/null"],
        &bag,
    );
}

#[test]
fn damage_is_named_and_nothing_is_unpacked() {
    let a = archive();
    let good = entries(&a.path);
    let find = |name: &str| good.iter().position(|(n, _)| n.ends_with(name)).unwrap();
    let media = find("photo 100%.jpg");
    let index = find("signmedia.json");
    let manifest = find("/manifest-sha256.txt");
    let tag_manifest = find("tagmanifest-sha256.txt");
    let signature = find(".p7s");
    type Change<'a> = Box<dyn Fn(&mut Vec<Entry>) + 'a>;
    let changes: Vec<(&str, Change)> = vec![
        ("was changed", Box::new(|e| e[media].1[100] ^= 1)),
        ("was changed", Box::new(|e| e[index].1[5] ^= 1)),
        ("was changed", Box::new(|e| e[manifest].1[5] ^= 1)),
        ("is missing", Box::new(|e| drop(e.remove(media)))),
        ("has no", Box::new(|e| drop(e.remove(tag_manifest)))),
        ("appears twice", Box::new(|e| e.push(e[media].clone()))),
        ("not in the inventory", Box::new(|e| {
            e.push(("archive/data/extra.txt".into(), b"extra".to_vec()));
        })),
        ("was changed", Box::new(|e| {
            let other = e[index].1.clone();
            e[media].1 = other;
        })),
        ("does not match its inventory", Box::new(|e| {
            // A valid signature over something else.
            let foreign = entries(&archive().path);
            e[signature].1 = foreign[signature].1.clone();
        })),
        ("Unsafe", Box::new(|e| e.push(("archive/../../evil".into(), vec![1])))),
        ("Unsafe", Box::new(|e| e.push(("/etc/evil".into(), vec![1])))),
        ("path separator", Box::new(|e| e.push(("archive/..\\evil".into(), vec![1])))),
        ("more than one bag", Box::new(|e| e.push(("other/file".into(), vec![1])))),
    ];
    for (position, (message, change)) in changes.iter().enumerate() {
        let mut changed = good.clone();
        change(&mut changed);
        let path = a.bench.path("bad.tar");
        write(&path, &changed);
        let report = verify(&path, &a.bench.trust()).unwrap();
        assert_eq!(report.outcome, Outcome::Invalid, "{position} {message}");
        assert!(report.details.join(" ").contains(message), "{position} {:?}", report.details);
        let out = a.bench.path("bad-out");
        assert!(unpack(&path, &out).is_err(), "{position} {message}");
        assert!(!out.exists());
    }
    assert!(!a.bench.path("evil").exists());
}

#[test]
fn order_does_not_matter_and_unknown_tag_files_are_kept() {
    let a = archive();
    let mut changed = entries(&a.path);
    changed.reverse();
    changed.push(("archive/future-evidence.bin".into(), b"new".to_vec()));
    let path = a.bench.path("future.tar");
    write(&path, &changed);
    let report = verify(&path, &a.bench.trust()).unwrap();
    assert_eq!(report.outcome, Outcome::Valid, "{report:?}");
    assert!(report.details[0].contains("future-evidence.bin"));
    let out = a.bench.path("out");
    unpack(&path, &out).unwrap();
    assert_eq!(std::fs::read(out.join("future-evidence.bin")).unwrap(), b"new");
}

#[test]
fn cut_files_and_links_are_refused() {
    let a = archive();
    let bytes = std::fs::read(&a.path).unwrap();
    for length in (0..bytes.len() - 1024).step_by(bytes.len() / 60) {
        let path = a.bench.path("cut.tar");
        std::fs::write(&path, &bytes[..length]).unwrap();
        let report = verify(&path, &Default::default()).unwrap();
        assert_eq!(report.outcome, Outcome::Invalid, "cut at {length}");
    }

    let path = a.bench.path("link.tar");
    let mut tar = tar::Builder::new(std::fs::File::create(&path).unwrap());
    let mut header = tar::Header::new_ustar();
    header.set_entry_type(tar::EntryType::Symlink);
    header.set_size(0);
    tar.append_link(&mut header, "archive/data", "/tmp").unwrap();
    tar.finish().unwrap();
    drop(tar);
    let report = verify(&path, &Default::default()).unwrap();
    assert!(report.details[0].contains("not a regular file"), "{report:?}");
}

#[test]
fn signature_is_judged_by_the_trust_configuration() {
    let a = archive();
    let report = verify(&a.path, &Bench::new().trust()).unwrap();
    assert_eq!(report.outcome, Outcome::PolicyFailed);
    assert_eq!(report.signature, IntegrityStatus::Verified);

    let path = a.bench.path("unsigned.tar");
    let contents = Contents { media: &a.media, attachments: &[], trust: None };
    pack(&contents, None, &path).unwrap();
    assert_eq!(verify(&path, &Default::default()).unwrap().outcome, Outcome::Valid);
    // Somebody could have removed the signature.
    let report = verify(&path, &a.bench.trust()).unwrap();
    assert_eq!(report.outcome, Outcome::PolicyFailed);
}

#[test]
fn media_without_valid_credentials_is_not_archived() {
    let bench = Bench::new();
    let media = bench.image("plain.jpg");
    let path = bench.path("a.tar");
    let contents = Contents { media: &media, attachments: &[], trust: None };
    assert!(pack(&contents, None, &path).is_err());
    assert!(!path.exists());
}

/// Packs and checks 300 MB with an address space limit far below that.
#[test]
#[cfg(target_os = "linux")]
fn large_files_are_streamed() {
    let a = archive();
    let big = a.bench.path("big.bin");
    std::fs::File::create(&big).unwrap().set_len(300 << 20).unwrap();
    let run = |args: &str| {
        let program = env!("CARGO_BIN_EXE_signmedia");
        let output = Command::new("sh")
            .arg("-c")
            .arg(format!("ulimit -v 250000; exec {program} {args}"))
            .current_dir(a.bench.dir.path())
            .output()
            .unwrap();
        assert!(output.status.success(), "{args}: {}", String::from_utf8_lossy(&output.stderr));
    };
    run("archive-pack --media 'photo 100%.jpg' --attach big.bin --output big.tar");
    run("archive-verify --input big.tar");
    run("archive-unpack --input big.tar --output-dir big");
    assert_eq!(a.bench.path("big/data/attachments/big.bin").metadata().unwrap().len(), 300 << 20);
}
