//! Runs the real binary on real media. Needs ffmpeg, which the CLI needs too.

use signmedia::crypto;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::TempDir;

struct Workspace {
    dir: TempDir,
    ttp_private: String,
    ttp_public: String,
}

impl Workspace {
    fn new() -> Self {
        let ttp = crypto::generate_keypair();
        let workspace = Self {
            dir: tempfile::tempdir().unwrap(),
            ttp_private: hex::encode(ttp.to_bytes()),
            ttp_public: hex::encode(ttp.verifying_key().to_bytes()),
        };
        workspace.ok(&["gen-key", "--private", "a.priv"]);
        workspace
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.dir.path().join(name)
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_signmedia"))
            .args(args)
            .current_dir(self.dir.path())
            .env("SMED_TTP_PRIVATE_KEY", &self.ttp_private)
            .env("SMED_TTP_PUBLIC_KEY", &self.ttp_public)
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args:?} failed: {stderr}");
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    fn err(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(!output.status.success(), "{args:?} should have failed");
        String::from_utf8_lossy(&output.stderr).into_owned()
    }

    fn sign(&self, input: &str, output: &str) {
        self.ok(&["sign", "--inputs", input, "--key", "a.priv", "--output", output]);
    }

    fn ffmpeg(&self, args: &str) {
        let output = Command::new("ffmpeg")
            .args(["-v", "error", "-nostdin", "-y"])
            .args(args.split_whitespace())
            .current_dir(self.dir.path())
            .output()
            .expect("these tests need ffmpeg");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "ffmpeg {args}: {stderr}");
    }

    /// 6 seconds of 160x120 H.264 at 30 fps with AAC and one keyframe per second.
    fn video(&self, name: &str, source: &str, x264: &str) {
        self.ffmpeg(&format!(
            "-f lavfi -i {source}=s=160x120:r=30:d=6 -f lavfi -i sine=r=48000:d=6 \
             -c:v libx264 -preset veryfast -g 30 -x264-params {x264} -pix_fmt yuv420p \
             -c:a aac {name}"
        ));
    }

    /// Hash of every decoded video frame, in display order.
    fn frames(&self, name: &str) -> Vec<String> {
        let output = Command::new("ffmpeg")
            .args(["-v", "error", "-i", name, "-map", "0:v"])
            .args(["-fps_mode", "passthrough", "-f", "framemd5", "-"])
            .current_dir(self.dir.path())
            .output()
            .unwrap();
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| line.rsplit(',').next().unwrap().trim().to_string())
            .collect()
    }
}

fn len(path: &Path) -> u64 {
    std::fs::metadata(path).unwrap().len()
}

#[test]
fn clip_contains_the_requested_frames() {
    // Several slices per picture used to throw the clip position off.
    for x264 in ["bframes=2", "slices=4:bframes=0"] {
        let w = Workspace::new();
        w.video("in.mp4", "testsrc", x264);
        w.sign("in.mp4", "in.smed");
        w.ok(&[
            "clip", "--input", "in.smed", "--key", "a.priv", "--output", "clip.smed",
            "--start-time", "2", "--end-time", "4",
        ]);
        let source = w.frames("in.mp4");
        for output in ["clip.mp4", "clip.mkv"] {
            w.ok(&["extract", "--input", "clip.smed", "--output", output]);
            assert_eq!(w.frames(output), source[60..120], "{output} with {x264}");
            w.ok(&["verify-metadata", "--input", output]);
        }
    }
}

#[test]
fn copied_metadata_does_not_verify() {
    let w = Workspace::new();
    w.video("real.mp4", "testsrc", "bframes=2");
    w.video("fake.mp4", "testsrc2", "bframes=2");
    w.sign("real.mp4", "real.smed");
    w.ok(&["extract", "--input", "real.smed", "--output", "tagged.mp4"]);
    w.ok(&["verify-metadata", "--input", "tagged.mp4"]);

    w.ffmpeg(
        "-i fake.mp4 -i tagged.mp4 -map 0 -map_metadata 1 -c copy \
         -movflags use_metadata_tags forged.mp4",
    );
    let error = w.err(&["verify-metadata", "--input", "forged.mp4"]);
    assert!(error.contains("could not be matched"), "{error}");
}

#[test]
fn tampered_container_is_refused_everywhere() {
    let w = Workspace::new();
    w.video("in.mp4", "testsrc", "bframes=2");
    w.sign("in.mp4", "in.smed");
    let mut bytes = std::fs::read(w.path("in.smed")).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(w.path("bad.smed"), bytes).unwrap();

    w.err(&["verify-smed", "--input", "bad.smed"]);
    w.err(&["extract", "--input", "bad.smed", "--output", "bad.mp4"]);
    w.err(&[
        "clip", "--input", "bad.smed", "--key", "a.priv", "--output", "c.smed",
        "--start-time", "0", "--end-time", "2",
    ]);
    assert!(!w.path("c.smed").exists());

    // The escape hatch must not hand out provenance tags.
    w.ok(&[
        "extract", "--input", "bad.smed", "--output", "bad.mp4", "--allow-unverified",
    ]);
    w.err(&["verify-metadata", "--input", "bad.mp4"]);
}

#[test]
fn containers_with_unsupported_codecs_are_signed_whole() {
    let w = Workspace::new();
    w.ffmpeg(
        "-f lavfi -i testsrc=s=64x64:r=10:d=1 -f lavfi -i sine=r=48000:d=1 \
         -c:v mpeg4 -c:a aac in.mkv",
    );
    w.sign("in.mkv", "in.smed");
    w.ok(&["extract", "--input", "in.smed", "--output", "out.mkv"]);
    assert_eq!(
        std::fs::read(w.path("in.mkv")).unwrap(),
        std::fs::read(w.path("out.mkv")).unwrap()
    );
}

#[test]
fn every_input_is_kept_on_extraction() {
    let w = Workspace::new();
    w.video("a.mp4", "testsrc", "bframes=2");
    w.video("b.mp4", "testsrc2", "bframes=2");
    w.ok(&[
        "sign", "--inputs", "a.mp4", "b.mp4", "--key", "a.priv", "--output", "two.smed",
    ]);
    w.ok(&["extract", "--input", "two.smed", "--output", "two.mp4"]);
    // Fails if any of the four signed tracks is missing.
    w.ok(&["verify-metadata", "--input", "two.mp4"]);
}

#[test]
fn repeated_clipping_does_not_blow_up_the_manifest() {
    let w = Workspace::new();
    w.video("in.mp4", "testsrc", "bframes=2");
    w.sign("in.mp4", "0.smed");
    let mut sizes = vec![len(&w.path("0.smed"))];
    for generation in 1..=8 {
        let (input, output) = (
            format!("{}.smed", generation - 1),
            format!("{generation}.smed"),
        );
        w.ok(&[
            "clip", "--input", &input, "--key", "a.priv", "--output", &output,
            "--start-time", "2", "--end-time", "4",
        ]);
        sizes.push(len(&w.path(&output)));
    }
    let growth: Vec<i64> = sizes.windows(2).map(|s| s[1] as i64 - s[0] as i64).collect();
    assert!(growth[7] < growth[2] * 2, "growth per generation: {growth:?}");
}

#[test]
fn mismatched_ttp_key_is_caught_before_signing() {
    let mut w = Workspace::new();
    std::fs::write(w.path("in.bin"), b"some data").unwrap();
    w.ttp_private = "00".repeat(32);
    let error = w.err(&[
        "sign", "--inputs", "in.bin", "--key", "a.priv", "--output", "out.smed",
    ]);
    assert!(error.contains("does not match"), "{error}");
    assert!(!w.path("out.smed").exists());
}

#[test]
fn gen_key_protects_existing_keys() {
    let w = Workspace::new();
    let before = std::fs::read(w.path("a.priv")).unwrap();
    w.err(&["gen-key", "--private", "a.priv"]);
    assert_eq!(std::fs::read(w.path("a.priv")).unwrap(), before);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(w.path("a.priv")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    w.ok(&["gen-key", "--private", "a.priv", "--force"]);
    assert_ne!(std::fs::read(w.path("a.priv")).unwrap(), before);
}

#[test]
fn output_never_overwrites_the_input() {
    let w = Workspace::new();
    std::fs::write(w.path("in.bin"), b"some data").unwrap();
    w.err(&["sign", "--inputs", "in.bin", "--key", "a.priv", "--output", "./in.bin"]);
    assert_eq!(std::fs::read(w.path("in.bin")).unwrap(), b"some data");
}
