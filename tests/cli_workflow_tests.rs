//! The whole C2PA workflow with the real program, as a user would run it.

mod common;

use common::{flip_byte, Bench, Tsa, TsaMode};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Cli {
    bench: Bench,
}

impl Cli {
    /// A directory with `keys/` made by `dev-credentials`.
    fn new() -> Self {
        let cli = Self { bench: Bench::new() };
        cli.ok("dev-credentials --output-dir keys --name Newsroom");
        cli
    }

    fn path(&self, name: &str) -> PathBuf {
        self.bench.path(name)
    }

    fn run(&self, args: &str) -> Output {
        Command::new(env!("CARGO_BIN_EXE_signmedia"))
            .args(args.split_whitespace())
            .current_dir(self.bench.dir.path())
            .env_remove("SMED_TTP_PRIVATE_KEY")
            .env_remove("SMED_TTP_PRIVATE_KEY_FILE")
            .env("SMED_TTP_PUBLIC_KEY", include_str!("fixtures/legacy/ttp.pub").trim())
            .output()
            .unwrap()
    }

    fn ok(&self, args: &str) -> String {
        let output = self.run(args);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args}: {error}");
        String::from_utf8(output.stdout).unwrap() + &error
    }

    fn fails(&self, args: &str) -> String {
        let output = self.run(args);
        assert_eq!(output.status.code(), Some(1), "{args} should have failed");
        String::from_utf8(output.stderr).unwrap()
    }

    /// Exit code and JSON report.
    fn verify(&self, args: &str) -> (i32, Value) {
        let output = self.run(&format!("verify --json {args}"));
        let report = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
        (output.status.code().unwrap(), report)
    }
}

const KEYS: &str = "--cert keys/signer.pem --key keys/signer.key";
const TRUST: &str = "--trust keys/trust.json";

#[test]
fn sign_clip_clip_again_verify_archive() {
    let cli = Cli::new();
    cli.bench.video("raw.mp4");
    cli.ok(&format!("sign --input raw.mp4 --output full.mp4 --title Interview --author Ana {KEYS}"));
    let text = cli.ok(&format!(
        "clip --input full.mp4 --output clip.mp4 --start-time 1.4 --end-time 4.6 --editor Ed {KEYS}"
    ));
    assert!(text.contains("1.000s to 5.000s"), "{text}");
    cli.ok(&format!(
        "clip --input clip.mp4 --output short.mp4 --start-time 1 --end-time 2 {KEYS}"
    ));

    let (code, report) = cli.verify(&format!("--input short.mp4 {TRUST}"));
    assert_eq!(code, 0, "{report:#}");
    assert_eq!(report["outcome"], "valid");
    assert_eq!(report["signer_trust"], "trusted");
    assert_eq!(report["inclusion"]["result"], "proven");
    assert_eq!(report["inclusion"]["proven_sources"].as_array().unwrap().len(), 2);
    let text = cli.ok(&format!("verify --input clip.mp4 {TRUST}"));
    for wanted in ["VALID", "Newsroom (trusted)", "Interview", "edited by Ed", "Every packet"] {
        assert!(text.contains(wanted), "{wanted} is not in: {text}");
    }

    // The clip shows the frames of the original.
    let frames = |name: &str| -> Vec<String> {
        let output = Command::new("ffmpeg")
            .args(["-v", "error", "-i", name, "-map", "0:v", "-f", "framemd5", "-"])
            .current_dir(cli.bench.dir.path())
            .output()
            .unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        let lines = text.lines().filter(|line| !line.starts_with('#'));
        lines.map(|line| line.rsplit(',').next().unwrap().trim().to_string()).collect()
    };
    assert_eq!(frames("short.mp4"), frames("raw.mp4")[60..90]);

    cli.ok(&format!(
        "archive-pack --media short.mp4 --attach full.mp4 {TRUST} {KEYS} --output keep.tar"
    ));
    cli.ok(&format!("archive-verify --input keep.tar {TRUST}"));
    cli.ok("archive-unpack --input keep.tar --output-dir kept");
    let (code, _) =
        cli.verify("--input kept/data/media/short.mp4 --trust kept/data/trust/trust.json");
    assert_eq!(code, 0);
    assert_eq!(
        std::fs::read(cli.path("full.mp4")).unwrap(),
        std::fs::read(cli.path("kept/data/attachments/full.mp4")).unwrap()
    );
}

#[test]
fn old_smed_files_convert_and_can_then_be_clipped() {
    let cli = Cli::new();
    for sample in ["original-v1", "original-v2", "nested-v2"] {
        let source = format!("tests/fixtures/legacy/{sample}.smed");
        std::fs::copy(source, cli.path("old.smed")).unwrap();
        assert_eq!(cli.verify("--input old.smed").0, 0);
        cli.ok(&format!("convert --input old.smed --output {sample}.mp4 {KEYS}"));
        let (code, report) = cli.verify(&format!("--input {sample}.mp4 {TRUST}"));
        assert_eq!(code, 0, "{report:#}");
        assert_eq!(report["manifests"][0]["actions"][1], "c2pa.repackaged");
        let details = report["details"].to_string();
        assert!(details.contains("valid and cover this audio and video"), "{details}");
        // The legacy author is still only a name next to a key.
        let claims = report["claims"].as_array().unwrap();
        let author = claims.iter().find(|c| c["actor"]["display_name"] == "Ada Author").unwrap();
        assert_eq!(author["assurance"], "key-signed");
    }
    cli.ok(&format!(
        "clip --input original-v2.mp4 --output clip.mp4 --start-time 1 --end-time 3 {KEYS}"
    ));
    let (code, report) = cli.verify(&format!("--input clip.mp4 {TRUST}"));
    assert_eq!((code, &report["inclusion"]["result"]), (0, &"proven".into()));

    // Files of another TTP are not converted.
    let output = Command::new(env!("CARGO_BIN_EXE_signmedia"))
        .args(format!("convert --input old.smed --output x.mp4 {KEYS}").split_whitespace())
        .current_dir(cli.bench.dir.path())
        .env("SMED_TTP_PUBLIC_KEY", "00".repeat(32))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!cli.path("x.mp4").exists());
}

#[test]
fn exit_codes_tell_the_results_apart() {
    let cli = Cli::new();
    cli.bench.image("raw.jpg");
    cli.ok(&format!("sign --input raw.jpg --output ok.jpg {KEYS}"));
    std::fs::copy(cli.path("ok.jpg"), cli.path("bad.jpg")).unwrap();
    flip_byte(&cli.path("bad.jpg"), 0.95);
    std::fs::write(cli.path("notes.txt"), "text").unwrap();
    std::fs::write(cli.path("other.json"), r#"{"signer_anchors": ["other.pem"]}"#).unwrap();
    std::fs::write(cli.path("other.pem"), cli.bench.ca.cert_pem().unwrap()).unwrap();
    for (args, code, outcome) in [
        ("--input ok.jpg", 0, "valid"),
        ("--input bad.jpg", 2, "invalid"),
        ("--input ok.jpg --trust other.json", 3, "policy-failed"),
        ("--input raw.jpg", 4, "absent"),
        ("--input notes.txt", 5, "unsupported"),
    ] {
        let (found, report) = cli.verify(args);
        assert_eq!((found, &report["outcome"]), (code, &outcome.into()), "{args}");
    }
    assert_eq!(cli.verify("--input missing.jpg").0, 1);
    assert!(cli.run("inspect --input raw.jpg").status.code() == Some(4));
    let store: Value = serde_json::from_slice(&cli.run("inspect --input ok.jpg").stdout).unwrap();
    assert!(store["manifests"].is_object());
}

#[test]
fn time_and_status_options() {
    let cli = Cli::new();
    let tsa = Tsa::start(TsaMode::Correct);
    cli.bench.image("raw.jpg");
    std::fs::write(cli.path("tsa.pem"), &tsa.root_pem).unwrap();
    let url = &tsa.url;
    cli.ok(&format!("sign --input raw.jpg --output ok.jpg --tsa-url {url} --tsa-required {KEYS}"));
    let error = cli.fails(&format!(
        "sign --input raw.jpg --output no.jpg --tsa-url http://127.0.0.1:9 --tsa-required {KEYS}"
    ));
    assert!(error.contains("signing failed"), "{error}");
    assert!(!cli.path("no.jpg").exists());
    let text = cli.ok(&format!(
        "sign --input raw.jpg --output no.jpg --tsa-url http://127.0.0.1:9 {KEYS}"
    ));
    assert!(text.contains("No trusted time"), "{text}");

    let write_trust = |extra: &str| {
        let text = format!(
            r#"{{"signer_anchors": ["keys/root.pem"], "tsa_anchors": ["tsa.pem"],
                "require_timestamp": true {extra}}}"#
        );
        std::fs::write(cli.path("trust.json"), text).unwrap();
    };
    write_trust("");
    let (code, report) = cli.verify("--input ok.jpg --trust trust.json");
    assert_eq!((code, &report["timestamp_status"]), (0, &"trusted".into()));
    assert_eq!(cli.verify("--input no.jpg --trust trust.json").0, 3);

    let key = report["credentials"][0]["key_id"].as_str().unwrap();
    cli.ok("gen-key --private issuer.priv --public issuer.pub");
    let issuer = std::fs::read_to_string(cli.path("issuer.pub")).unwrap();
    cli.ok(&format!(
        "status-record --domain signer-key --subject {key} --status revoked --reason stolen \
         --effective-at 2020-01-01T00:00:00Z --key issuer.priv --output status.json"
    ));
    write_trust(&format!(
        r#", "status_records": ["status.json"],
           "status_issuers": [{{"key": "{issuer}", "domains": ["signer-key"]}}]"#
    ));
    let (code, report) = cli.verify("--input ok.jpg --trust trust.json");
    assert_eq!(code, 3, "{report:#}");
    assert_eq!(report["content_integrity"], "verified");
}

#[test]
fn unsafe_or_confusing_requests_are_refused_clearly() {
    let cli = Cli::new();
    let video = cli.bench.video("raw.mp4");
    let before = std::fs::read(&video).unwrap();
    for (args, message) in [
        (format!("sign --input raw.mp4 --output ./raw.mp4 {KEYS}"), "overwrite"),
        ("sign --input raw.mp4 --output out.mp4 --key keys/signer.key".into(), "--cert"),
        (format!("sign --input raw.mp4 --output out.jpg {KEYS}"), "different formats"),
        (format!("clip --input raw.mp4 --output c.mp4 --start-time 0 --end-time 1 {KEYS}"),
         "Sign it first"),
        (format!("convert --input raw.mp4 --output c.mp4 {KEYS}"), "not a .smed"),
        ("dev-credentials --output-dir keys".into(), "not empty"),
        (format!("sign --input raw.mp4 --output out.mp4 --new-creation guess {KEYS}"),
         "digital source type"),
    ] {
        let error = cli.fails(&args);
        assert!(error.contains(message), "{args}: {error}");
    }
    assert_eq!(std::fs::read(&video).unwrap(), before);
    assert!(!cli.path("out.mp4").exists() && !cli.path("c.mp4").exists());

    // An existing output survives a failed attempt.
    cli.ok(&format!("sign --input raw.mp4 --output full.mp4 {KEYS}"));
    let full = std::fs::read(cli.path("full.mp4")).unwrap();
    cli.fails(&format!(
        "sign --input raw.mp4 --output full.mp4 --tsa-url http://127.0.0.1:9 --tsa-required {KEYS}"
    ));
    assert_eq!(std::fs::read(cli.path("full.mp4")).unwrap(), full);
    let error = cli.fails(&format!(
        "clip --input full.mp4 --output c.mp4 --start-time 60 --end-time 70 {KEYS}"
    ));
    assert!(error.contains("the file ends"), "{error}");
}

#[test]
fn creation_is_only_stated_when_asked_for() {
    let cli = Cli::new();
    cli.bench.image("raw.png");
    let actions = |name: &str| {
        let (_, report) = cli.verify(&format!("--input {name}"));
        report["manifests"][0]["actions"].clone()
    };
    cli.ok(&format!("sign --input raw.png --output import.png {KEYS}"));
    assert_eq!(actions("import.png"), serde_json::json!(["c2pa.opened"]));
    cli.ok(&format!(
        "sign --input raw.png --output new.png --new-creation digitalCreation {KEYS}"
    ));
    assert_eq!(actions("new.png"), serde_json::json!(["c2pa.created"]));
    cli.ok(&format!("c2pa-sign --input raw.png --output old-name.png {KEYS}"));
    cli.ok("c2pa-verify --input old-name.png");
}

#[cfg(unix)]
#[test]
fn private_keys_are_private_and_results_are_readable() {
    use std::os::unix::fs::PermissionsExt;
    let cli = Cli::new();
    cli.bench.image("raw.png");
    cli.ok(&format!("sign --input raw.png --output out.png {KEYS}"));
    let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&cli.path("keys/signer.key")), 0o600);
    assert_eq!(mode(&cli.path("out.png")), 0o644);
}
