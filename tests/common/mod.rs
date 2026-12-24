//! Shared test material: generated media and throwaway credentials.
#![allow(dead_code)]

use chrono::Duration;
use signmedia::c2pa_backend::SignOptions;
use signmedia::trust::credentials::{Credential, DevCa, LeafUse};
use signmedia::trust::policy::TrustConfig;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

/// Working directory, a private certificate authority and a signer.
pub struct Bench {
    pub dir: TempDir,
    pub ca: DevCa,
    pub signer: Credential,
}

impl Bench {
    pub fn new() -> Self {
        let ca = DevCa::generate("Test Root").unwrap();
        let signer = ca.credential("Test Newsroom", LeafUse::C2paSigner, Duration::days(30)).unwrap();
        Self {
            dir: TempDir::new().unwrap(),
            ca,
            signer,
        }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn options(&self) -> SignOptions<'_> {
        SignOptions::new(&self.signer)
    }

    /// Trusts this bench's own certificate authority as a signer.
    pub fn trust(&self) -> TrustConfig {
        let mut trust = TrustConfig {
            name: "test".into(),
            ..Default::default()
        };
        trust.loaded.c2pa_signer_pem = self.ca.cert_pem().unwrap();
        trust
    }

    /// Six seconds of video with B-frames and a keyframe every second, plus audio.
    pub fn video(&self, name: &str) -> PathBuf {
        let path = self.path(name);
        ffmpeg(&[
            "-f", "lavfi", "-i", "testsrc2=size=160x120:rate=30:duration=6",
            "-f", "lavfi", "-i", "sine=frequency=440:duration=6",
            "-c:v", "libx264", "-g", "30", "-keyint_min", "30", "-sc_threshold", "0",
            "-bf", "2", "-pix_fmt", "yuv420p", "-c:a", "aac",
            path.to_str().unwrap(),
        ]);
        path
    }

    pub fn image(&self, name: &str) -> PathBuf {
        let path = self.path(name);
        ffmpeg(&[
            "-f", "lavfi", "-i", "testsrc2=size=320x240", "-frames:v", "1", "-update", "1",
            path.to_str().unwrap(),
        ]);
        path
    }
}

pub fn ffmpeg(args: &[&str]) {
    let output = Command::new("ffmpeg")
        .args(["-v", "error", "-nostdin", "-y"])
        .args(args)
        .output()
        .expect("ffmpeg is needed for the tests");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}

/// Changes one byte in the middle of a file's media data.
pub fn flip_byte(path: &Path, fraction: f64) {
    let mut bytes = std::fs::read(path).unwrap();
    let position = (bytes.len() as f64 * fraction) as usize;
    bytes[position] ^= 1;
    std::fs::write(path, bytes).unwrap();
}

fn openssl(dir: &Path, args: &[&str]) {
    let output = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("openssl is needed for the tests");
    assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
}

/// How a test timestamp server misbehaves.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TsaMode {
    Correct,
    /// Answers with a token for other data.
    WrongImprint,
    /// Leaves out the nonce it was asked to repeat.
    WrongNonce,
    Garbage,
    /// Accepts the connection and never answers.
    Silent,
}

/// A local RFC 3161 server, built on `openssl ts`. It stops with the test process.
pub struct Tsa {
    pub url: String,
    pub root_pem: String,
}

impl Tsa {
    pub fn start(mode: TsaMode) -> Self {
        let ca = DevCa::generate("Test TSA Root").unwrap();
        let credential = ca.credential("Test TSA", LeafUse::TimestampAuthority, Duration::days(30)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/tsa", listener.local_addr().unwrap());
        let root_pem = ca.cert_pem().unwrap();
        let root = root_pem.clone();
        std::thread::spawn(move || {
            let dir = TempDir::new().unwrap();
            let write = |name: &str, data: &[u8]| {
                std::fs::write(dir.path().join(name), data).unwrap();
            };
            write("tsa.pem", &credential.chain_pem);
            write("tsa.key", &credential.key_pem);
            write("root.pem", root.as_bytes());
            write(
                "tsa.cnf",
                b"[tsa]\ndefault_tsa = conf\n[conf]\nserial = serial\n\
                  signer_digest = sha256\ndefault_policy = 1.2.3.4.1\n\
                  digests = sha256, sha384, sha512\naccuracy = secs:1\n\
                  ess_cert_id_chain = no\ness_cert_id_alg = sha256\n",
            );
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                if mode == TsaMode::Silent {
                    std::thread::sleep(std::time::Duration::from_secs(60));
                    continue;
                }
                let request = read_http_body(&mut stream);
                write("request.tsq", &request);
                // The hash that was asked for, as it appears in the request.
                let text = Command::new("openssl")
                    .args(["ts", "-query", "-in", "request.tsq", "-text"])
                    .current_dir(dir.path())
                    .output()
                    .unwrap();
                let digest = imprint(&String::from_utf8_lossy(&text.stdout));
                if mode == TsaMode::WrongImprint {
                    let digest = hex::decode(&digest).unwrap();
                    let at = request.windows(digest.len()).position(|w| w == digest).unwrap();
                    let mut changed = request.clone();
                    changed[at] ^= 1;
                    write("request.tsq", &changed);
                }
                if mode == TsaMode::WrongNonce {
                    openssl(
                        dir.path(),
                        &["ts", "-query", "-digest", &digest, "-sha256", "-cert", "-out",
                          "request.tsq"],
                    );
                }
                let body = if mode == TsaMode::Garbage {
                    b"this is not a timestamp".to_vec()
                } else {
                    openssl(
                        dir.path(),
                        &["ts", "-reply", "-config", "tsa.cnf", "-section", "conf",
                          "-queryfile", "request.tsq", "-signer", "tsa.pem", "-inkey",
                          "tsa.key", "-chain", "root.pem", "-out", "reply.tsr"],
                    );
                    std::fs::read(dir.path().join("reply.tsr")).unwrap()
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/timestamp-reply\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).and_then(|()| stream.write_all(&body));
            }
        });
        Self { url, root_pem }
    }
}

/// Collects the hash from the hex dump that `openssl ts -query -text` prints.
fn imprint(text: &str) -> String {
    text.lines()
        .filter_map(|line| line.trim().split_once(" - "))
        .flat_map(|(_, bytes)| bytes.get(..48).unwrap_or(bytes).chars())
        .filter(char::is_ascii_hexdigit)
        .collect()
}

fn read_http_body(stream: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        let count = stream.read(&mut buffer).unwrap_or(0);
        data.extend_from_slice(&buffer[..count]);
        let end = data.windows(4).position(|w| w == b"\r\n\r\n");
        if let Some(end) = end {
            let head = String::from_utf8_lossy(&data[..end]).to_lowercase();
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .map_or(0, |value| value.trim().parse().unwrap());
            if data.len() >= end + 4 + length {
                return data[end + 4..].to_vec();
            }
        }
        if count == 0 {
            return data;
        }
    }
}

/// Makes an OCSP response for the bench's signer. `state` is a line of the CA database:
/// `V` for valid, or `R` with the time of the revocation.
pub fn ocsp_response(bench: &Bench, revoked_at: Option<&str>, is_known: bool) -> Vec<u8> {
    let dir = TempDir::new().unwrap();
    let path = dir.path();
    let responder = bench.ca.credential("Test OCSP", LeafUse::OcspResponder, Duration::days(30)).unwrap();
    let write = |name: &str, data: &[u8]| std::fs::write(path.join(name), data).unwrap();
    write("ca.pem", bench.ca.cert_pem().unwrap().as_bytes());
    write("leaf.pem", &bench.signer.chain_pem);
    write("ocsp.pem", &responder.chain_pem);
    write("ocsp.key", &responder.key_pem);
    let leaf = openssl::x509::X509::from_pem(&bench.signer.chain_pem).unwrap();
    let serial = leaf.serial_number().to_bn().unwrap().to_hex_str().unwrap().to_string();
    let line = match (is_known, revoked_at) {
        (false, _) => String::new(),
        (true, None) => format!("V\t491231235959Z\t\t{serial}\tunknown\t/CN=x\n"),
        (true, Some(time)) => {
            format!("R\t491231235959Z\t{time},keyCompromise\t{serial}\tunknown\t/CN=x\n")
        }
    };
    write("index.txt", line.as_bytes());
    openssl(path, &["ocsp", "-issuer", "ca.pem", "-cert", "leaf.pem", "-no_nonce",
                    "-reqout", "request.der"]);
    openssl(path, &["ocsp", "-index", "index.txt", "-CA", "ca.pem", "-rsigner", "ocsp.pem",
                    "-rkey", "ocsp.key", "-reqin", "request.der", "-respout", "response.der",
                    "-ndays", "7"]);
    std::fs::read(path.join("response.der")).unwrap()
}
