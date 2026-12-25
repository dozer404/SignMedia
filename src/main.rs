mod report;
mod smed_cli;

use anyhow::{bail, ensure, Context, Result};
use chrono::{DateTime, Duration, Utc};
use clap::{Args, Parser, Subcommand, ValueEnum};
use signmedia::archive;
use signmedia::c2pa_backend::{
    self, clip_file, convert_smed, sign_file, Declared, Origin, SignOptions, TimestampOptions,
};
use signmedia::container::SmedReader;
use signmedia::crypto;
use signmedia::fingerprint::{self, Fingerprint};
use signmedia::lineage::RequestedRange;
use signmedia::provenance::{validate_container, Outcome, ValidationReport};
use signmedia::trust::credentials::{Credential, DevCa, LeafUse};
use signmedia::trust::policy::TrustConfig;
use signmedia::trust::status::{SignedStatusRecord, StatusDomain, StatusRecord};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "signmedia", version)]
#[command(about = "Sign, clip and verify media with C2PA Content Credentials")]
#[command(after_help = "Exit codes of `verify`: 0 valid, 1 could not check, 2 invalid, \
    3 intact but not trusted enough, 4 no credentials, 5 unsupported format")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

/// Who signs, and what they state. Used for C2PA output.
#[derive(Args, Default)]
struct C2paArgs {
    /// Certificate chain of the signer (PEM, signer first)
    #[arg(long)]
    cert: Option<PathBuf>,
    /// Get a trusted timestamp from this RFC 3161 server
    #[arg(long, value_name = "URL")]
    tsa_url: Option<String>,
    /// Fail if the timestamp server does not answer, instead of signing without a time
    #[arg(long, requires = "tsa_url")]
    tsa_required: bool,
    /// How long to wait for the timestamp server
    #[arg(long, default_value_t = 10, value_name = "SECONDS")]
    tsa_timeout: u64,
    /// OCSP response (DER) for the signer's certificate, to store in the file
    #[arg(long, value_name = "FILE")]
    ocsp_response: Vec<PathBuf>,
    /// Who made the work
    #[arg(long, alias = "author-name")]
    author: Option<String>,
    /// Who edited it
    #[arg(long, alias = "clipper-name")]
    editor: Option<String>,
    /// Who publishes it
    #[arg(long)]
    publisher: Option<String>,
    /// Who recorded it. This is reported as unsupported by evidence
    #[arg(long)]
    captured_by: Option<String>,
    /// When it was recorded, such as 2026-05-01T12:00:00Z
    #[arg(long)]
    captured_at: Option<String>,
    /// Which device recorded it
    #[arg(long)]
    device: Option<String>,
    /// Certificate of the person making the statements (CAWG identity)
    #[arg(long, requires = "identity_key")]
    identity_cert: Option<PathBuf>,
    #[arg(long, requires = "identity_cert")]
    identity_key: Option<PathBuf>,
    /// What that person did
    #[arg(long, default_value = "creator", value_parser = ["creator", "contributor", "editor",
        "producer", "publisher", "sponsor", "translator"])]
    identity_role: Vec<String>,
    /// Store a perceptual fingerprint, to help find copies without credentials
    #[arg(long)]
    fingerprint: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum SubjectArg {
    /// Signing key, or `sha256:` and the fingerprint of a certificate
    SignerKey,
    Device,
    /// C2PA manifest label, or a .smed work ID
    Asset,
}

#[derive(Clone, Copy, ValueEnum)]
enum StatusArg {
    Good,
    Revoked,
}

#[derive(Subcommand)]
enum Commands {
    /// Create a test certificate authority, a signing certificate and a trust file
    DevCredentials {
        /// Directory to create
        #[arg(short, long)]
        output_dir: PathBuf,
        /// Name in the signing certificate
        #[arg(long, default_value = "SignMedia test signer")]
        name: String,
        /// Days until the signing certificate expires
        #[arg(long, default_value_t = 365, value_parser = clap::value_parser!(u32).range(1..=3650))]
        days: u32,
    },
    /// Sign a video or image. The output is a normal, playable file
    Sign {
        /// Media file (several only for .smed output)
        #[arg(short, long, visible_alias = "input", required = true, num_args = 1..)]
        inputs: Vec<PathBuf>,
        /// Private key: PEM for C2PA, or a gen-key file for .smed
        #[arg(short, long)]
        key: PathBuf,
        /// .mp4, .jpg or .png file to write (.smed for the legacy format)
        #[arg(short, long)]
        output: PathBuf,
        #[arg(short, long)]
        title: Option<String>,
        /// The signed file that the input was made from with other software
        #[arg(long, conflicts_with = "new_creation")]
        parent: Option<PathBuf>,
        /// State that the input is a new work and not an import. The value is an IPTC
        /// digital source type, such as digitalCapture
        #[arg(long, value_name = "SOURCE_TYPE")]
        new_creation: Option<String>,
        #[command(flatten)]
        c2pa: C2paArgs,
        /// Legacy .smed only: original or derivative
        #[arg(long, default_value = "original", hide = true)]
        author_role: String,
        /// Legacy .smed only: maximum chunk size in bytes
        #[arg(short, long, default_value_t = 1048576, hide = true)]
        chunk_size: u64,
    },
    /// Cut a clip out of a signed MP4 without re-encoding, and sign it
    Clip {
        /// Signed .mp4 file (or a legacy .smed file)
        #[arg(short, long)]
        input: PathBuf,
        /// Private key of the person clipping
        #[arg(short, long)]
        key: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        /// Start in seconds. The clip starts at the keyframe at or before it
        #[arg(long)]
        start_time: Option<f64>,
        /// End in seconds
        #[arg(long)]
        end_time: Option<f64>,
        #[arg(short, long)]
        title: Option<String>,
        #[command(flatten)]
        c2pa: C2paArgs,
        /// Legacy .smed only: start chunk index
        #[arg(long, hide = true)]
        start: Option<u64>,
        /// Legacy .smed only: end chunk index (exclusive)
        #[arg(long, hide = true)]
        end: Option<u64>,
        /// Legacy .smed only: track to count chunks in
        #[arg(long, default_value_t = 0, hide = true)]
        track: u32,
    },
    /// Check a signed file and explain what is and is not proven
    #[command(alias = "c2pa-verify")]
    Verify {
        /// .mp4, .jpg, .png or .smed file
        #[arg(short, long)]
        input: PathBuf,
        /// Trust configuration (JSON). Without one, signers are reported as unknown
        #[arg(long)]
        trust: Option<PathBuf>,
        /// Print the full report as JSON
        #[arg(long)]
        json: bool,
        /// Leave out people's names
        #[arg(long)]
        redact: bool,
        /// Ask certificate authorities whether certificates were revoked
        #[arg(long)]
        allow_network: bool,
    },
    /// Print the C2PA manifests of a file as JSON
    Inspect {
        #[arg(short, long)]
        input: PathBuf,
    },
    /// Turn a legacy .smed file into a normal media file with C2PA credentials
    Convert {
        /// .smed file
        #[arg(short, long)]
        input: PathBuf,
        /// Private key (PEM) of the person converting
        #[arg(short, long)]
        key: PathBuf,
        /// .mp4, .jpg or .png file to write
        #[arg(short, long)]
        output: PathBuf,
        #[arg(short, long)]
        title: Option<String>,
        #[command(flatten)]
        c2pa: C2paArgs,
    },
    /// Calculate a perceptual fingerprint, or compare two files
    Fingerprint {
        #[arg(short, long)]
        input: PathBuf,
        /// Second file. Prints how similar the two look
        #[arg(long)]
        compare: Option<PathBuf>,
    },
    /// Create a signed statement that a key, device or work is good or revoked
    StatusRecord {
        #[arg(long, value_enum)]
        domain: SubjectArg,
        /// What the statement is about, as shown by `verify --json`
        #[arg(long)]
        subject: String,
        #[arg(long, value_enum)]
        status: StatusArg,
        #[arg(long)]
        reason: Option<String>,
        /// From when a revocation counts, such as 2026-05-01T12:00:00Z. For a stolen key,
        /// this is when it was stolen. The default is now
        #[arg(long)]
        effective_at: Option<DateTime<Utc>>,
        /// Days until the statement expires
        #[arg(long, default_value_t = 30)]
        valid_days: u32,
        /// Private key of the issuer, made by gen-key
        #[arg(short, long)]
        key: PathBuf,
        /// File to add the statement to
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Pack media, credentials and evidence into a BagIt archive (.tar)
    ArchivePack {
        /// Signed media file
        #[arg(short = 'm', long)]
        media: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        /// More files to keep, such as the unedited source or a .smed file
        #[arg(long)]
        attach: Vec<PathBuf>,
        /// Trust configuration to keep, with the certificates and records it names
        #[arg(long)]
        trust: Option<PathBuf>,
        /// Certificate chain (PEM) to sign the inventory with
        #[arg(long, requires = "key")]
        cert: Option<PathBuf>,
        #[arg(long, requires = "cert")]
        key: Option<PathBuf>,
    },
    /// Check an archive and unpack it into a new directory
    ArchiveUnpack {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output_dir: PathBuf,
    },
    /// Check every file in an archive against its inventory
    ArchiveVerify {
        #[arg(short, long)]
        input: PathBuf,
        /// Trust configuration, for the archive's signature
        #[arg(long)]
        trust: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Create an Ed25519 key, for status records and legacy .smed files
    GenKey {
        /// Path to save the private key (binary)
        #[arg(short = 'o', long = "private", default_value = "key.priv")]
        private: PathBuf,
        /// Path to save the public key (hex-encoded)
        #[arg(short = 'p', long = "public")]
        public: Option<PathBuf>,
        /// Replace the private key file if it already exists
        #[arg(long)]
        force: bool,
    },
    /// Legacy: extract a playable file from a .smed file
    Extract {
        #[arg(short, long)]
        input: PathBuf,
        /// Output container file (.mp4 or .mkv)
        #[arg(short, long)]
        output: PathBuf,
        /// Extract even if verification fails. The output carries no SignMedia metadata.
        #[arg(long)]
        allow_unverified: bool,
    },
    /// Legacy: show details of a .smed file and verify it
    #[command(name = "verify-smed", alias = "VERIFY-SMED")]
    VerifySmed {
        #[arg(short, long)]
        input: PathBuf,
    },
    /// Legacy: verify a file made by `extract`
    VerifyMetadata {
        #[arg(short, long)]
        input: PathBuf,
    },
    /// Old name of `sign` for C2PA
    #[command(hide = true)]
    C2paSign {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(short, long)]
        title: Option<String>,
        #[arg(short, long)]
        author: Option<String>,
        #[arg(long)]
        cert: PathBuf,
        #[arg(long)]
        key: PathBuf,
    },
}

fn main() -> ExitCode {
    dotenvy::dotenv().ok();
    match run(Cli::parse().command) {
        Ok(outcome) => ExitCode::from(outcome.exit_code()),
        Err(error) => {
            eprintln!("Error: {error:?}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: Commands) -> Result<Outcome> {
    match command {
        Commands::DevCredentials { output_dir, name, days } => {
            dev_credentials(&output_dir, &name, days)?;
        }
        Commands::Sign {
            inputs,
            key,
            output,
            title,
            parent,
            new_creation,
            c2pa,
            author_role,
            chunk_size,
        } => {
            if is_smed_name(&output) {
                warn_legacy();
                smed_cli::sign_command(
                    inputs,
                    key,
                    output,
                    title.unwrap_or_else(|| "Untitled".into()),
                    c2pa.author.unwrap_or_else(|| "Default Author".into()),
                    author_role,
                    chunk_size,
                )?;
                return Ok(Outcome::Valid);
            }
            let [input] = inputs.as_slice() else {
                bail!("Sign one file at a time (only .smed files hold several)");
            };
            let origin = match (&parent, new_creation) {
                (Some(parent), _) => Origin::DerivedFrom(parent),
                (None, Some(kind)) => Origin::Created(source_type(&kind)?),
                (None, None) => Origin::Import,
            };
            sign_c2pa(input, &output, origin, title, c2pa, &key)?;
        }
        Commands::C2paSign { input, output, title, author, cert, key } => {
            let args = C2paArgs {
                cert: Some(cert),
                author,
                ..Default::default()
            };
            sign_c2pa(&input, &output, Origin::Import, title, args, &key)?;
        }
        Commands::Clip {
            input,
            key,
            output,
            start_time,
            end_time,
            title,
            c2pa,
            start,
            end,
            track,
        } => {
            if is_smed(&input)? {
                ensure!(
                    is_smed_name(&output),
                    "Clips of .smed files are .smed files. Use `convert` first to get a C2PA file"
                );
                warn_legacy();
                smed_cli::clip_command(
                    input, key, c2pa.editor, output, start, end, start_time, end_time, track,
                )?;
                return Ok(Outcome::Valid);
            }
            smed_cli::ensure_not_input(&input, &output)?;
            let (Some(from), Some(to)) = (start_time, end_time) else {
                bail!("Give --start-time and --end-time in seconds");
            };
            ensure!(from >= 0.0 && to > from && to < 1e9, "The end must be after the start");
            let range = RequestedRange {
                start_us: (from * 1e6).round() as u64,
                end_us: (to * 1e6).round() as u64,
            };
            let credentials = Credentials::load(&c2pa, &key)?;
            let options = credentials.options(c2pa, title, None)?;
            let (cut, notes) = clip_file(&input, &output, range, options)?;
            print_notes(notes);
            println!("Clip from {:.3}s to {:.3}s written to {:?}", cut.start, cut.end, output);
        }
        Commands::Verify { input, trust, json, redact, allow_network } => {
            let mut trust = load_trust(trust.as_deref())?;
            trust.allow_network |= allow_network;
            let mut report = verify_any(&input, &trust)?;
            if redact {
                report.redact();
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                report::print(&input, &report);
            }
            return Ok(report.outcome);
        }
        Commands::Inspect { input } => {
            let Some(store) = c2pa_backend::read_manifest_store(&input, &Default::default())?
            else {
                println!("{:?} has no Content Credentials", input);
                return Ok(Outcome::Absent);
            };
            println!("{}", store.json());
            eprintln!("This shows what the file says. Use `verify` to find out if it is true.");
        }
        Commands::Convert { input, key, output, title, c2pa } => {
            smed_cli::ensure_not_input(&input, &output)?;
            c2pa_backend::supported_format(&output)?;
            ensure!(is_smed(&input)?, "{:?} is not a .smed file", input);
            let credentials = Credentials::load(&c2pa, &key)?;
            let manifest = smed_cli::open_smed_reader(&input)?.manifest;
            let temp = tempfile::tempdir()?;
            let media = temp.path().join("media").with_extension(
                output.extension().context("The output needs a file extension")?,
            );
            smed_cli::extract_command(input, media.clone(), false)?;
            let options = credentials.options(c2pa, title, Some(&media))?;
            print_notes(convert_smed(&manifest, &media, &output, options)?);
            println!("Converted to {:?}, with the original signatures inside", output);
        }
        Commands::Fingerprint { input, compare } => {
            let first = fingerprint::of_file(&input)?;
            match compare {
                None => println!("{}", serde_json::to_string_pretty(&first)?),
                Some(other) => {
                    let second = fingerprint::of_file(&other)?;
                    let similarity = first.compare(&second)?;
                    println!("{}", serde_json::to_string_pretty(&similarity)?);
                    eprintln!("Similar looks are a hint. They do not prove a common origin.");
                }
            }
        }
        Commands::StatusRecord {
            domain,
            subject,
            status,
            reason,
            effective_at,
            valid_days,
            key,
            output,
        } => {
            let now = Utc::now();
            let record = StatusRecord {
                domain: match domain {
                    SubjectArg::SignerKey => StatusDomain::SignerKey,
                    SubjectArg::Device => StatusDomain::Device,
                    SubjectArg::Asset => StatusDomain::Asset,
                },
                subject,
                version: 1,
                revoked: matches!(status, StatusArg::Revoked),
                effective_at: effective_at.unwrap_or(now),
                issued_at: now,
                next_update: Some(now + Duration::days(valid_days.into())),
                reason: reason.unwrap_or_default(),
            };
            let signed = SignedStatusRecord::sign(record, &smed_cli::read_signing_key(&key)?)?;
            let mut records: Vec<SignedStatusRecord> = match fs::read(&output) {
                Ok(bytes) => serde_json::from_slice(&bytes)
                    .with_context(|| format!("{:?} is not a status record file", output))?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                Err(error) => return Err(error.into()),
            };
            records.push(signed);
            fs::write(&output, serde_json::to_vec_pretty(&records)?)?;
            println!("{:?} now holds {} status record(s)", output, records.len());
        }
        Commands::ArchivePack { media, output, attach, trust, cert, key } => {
            let credential = match (cert, key) {
                (Some(cert), Some(key)) => Some(Credential::from_files(&cert, &key)?),
                _ => None,
            };
            archive::pack(
                &archive::Contents {
                    media: &media,
                    attachments: &attach,
                    trust: trust.as_deref(),
                },
                credential.as_ref(),
                &output,
            )?;
            println!("Archive written to {:?}", output);
        }
        Commands::ArchiveUnpack { input, output_dir } => {
            archive::unpack(&input, &output_dir)?;
            println!("Unpacked into {:?}", output_dir);
        }
        Commands::ArchiveVerify { input, trust, json } => {
            let report = archive::verify(&input, &load_trust(trust.as_deref())?)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                report::print_archive(&input, &report);
            }
            return Ok(report.outcome);
        }
        Commands::GenKey { private, public, force } => {
            let signing_key = crypto::generate_keypair();
            let public_hex = hex::encode(signing_key.verifying_key().to_bytes());
            smed_cli::write_private_key(&private, &signing_key.to_bytes(), force)?;
            println!("Private key saved to {:?}", private);
            if let Some(path) = public {
                fs::write(&path, &public_hex)
                    .with_context(|| format!("Failed to write public key to {:?}", path))?;
                println!("Public key saved to {:?}", path);
            }
            println!("Public key (hex): {}", public_hex);
        }
        Commands::Extract { input, output, allow_unverified } => {
            smed_cli::extract_command(input, output, allow_unverified)?;
        }
        Commands::VerifySmed { input } => smed_cli::verify_smed_command(input)?,
        Commands::VerifyMetadata { input } => smed_cli::verify_metadata_command(input)?,
    }
    Ok(Outcome::Valid)
}

fn source_type(name: &str) -> Result<c2pa::DigitalSourceType> {
    let kind: c2pa::DigitalSourceType = serde_json::from_value(name.into())?;
    // The SDK keeps names that it does not know, and expands the others.
    let is_known = serde_json::to_value(&kind)?.as_str().is_some_and(|uri| {
        uri.starts_with("http://cv.iptc.org/newscodes/digitalsourcetype/")
            || uri.starts_with("http://c2pa.org/digitalsourcetype/")
    });
    ensure!(is_known, "Unknown digital source type {name:?}");
    Ok(kind)
}

fn is_smed_name(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("smed"))
}

fn is_smed(path: &Path) -> Result<bool> {
    let mut magic = Vec::new();
    fs::File::open(path)
        .with_context(|| format!("Failed to open {:?}", path))?
        .take(4)
        .read_to_end(&mut magic)?;
    Ok(magic == b"SMED")
}

fn warn_legacy() {
    eprintln!(
        "Note: .smed is a legacy format that only SignMedia reads. Use an .mp4 output for \
         standard C2PA Content Credentials."
    );
}

fn print_notes(notes: Vec<String>) {
    for note in notes {
        eprintln!("Note: {note}");
    }
}

fn load_trust(path: Option<&Path>) -> Result<TrustConfig> {
    let trust = match path {
        Some(path) => TrustConfig::load(path)?,
        None => TrustConfig::default(),
    };
    Ok(trust.with_default_ttp())
}

fn verify_any(input: &Path, trust: &TrustConfig) -> Result<ValidationReport> {
    if !is_smed(input)? {
        return c2pa_backend::verify_file(input, trust, Utc::now());
    }
    match SmedReader::new(fs::File::open(input)?) {
        Ok(mut reader) => Ok(validate_container(&mut reader, trust, Utc::now()).0),
        Err(error) => {
            let mut report = ValidationReport::new("smed-container");
            report.outcome = if format!("{error:#}").contains("Unsupported") {
                Outcome::Unsupported
            } else {
                Outcome::Invalid
            };
            report.details.push(format!("{error:#}"));
            Ok(report)
        }
    }
}

/// Loaded keys, kept apart from [`SignOptions`] because that borrows them.
struct Credentials {
    signer: Credential,
    identity: Option<Credential>,
}

impl Credentials {
    fn load(args: &C2paArgs, key: &Path) -> Result<Self> {
        let cert = args.cert.as_ref().context(
            "C2PA signing needs --cert with the signer's certificate. For a trial, create one \
             with `signmedia dev-credentials`",
        )?;
        let identity = match (&args.identity_cert, &args.identity_key) {
            (Some(cert), Some(key)) => Some(Credential::from_files(cert, key)?),
            _ => None,
        };
        Ok(Self {
            signer: Credential::from_files(cert, key)?,
            identity,
        })
    }

    fn options(
        &self,
        args: C2paArgs,
        title: Option<String>,
        media: Option<&Path>,
    ) -> Result<SignOptions<'_>> {
        let mut options = SignOptions::new(&self.signer);
        options.title = title;
        options.declared = Declared {
            author: args.author,
            editor: args.editor,
            publisher: args.publisher,
            captured_by: args.captured_by,
            captured_at: args.captured_at,
            device: args.device,
        };
        options.timestamp = args.tsa_url.map(|url| TimestampOptions {
            url,
            is_required: args.tsa_required,
            timeout_ms: args.tsa_timeout * 1000,
            attempts: 2,
        });
        options.identity = self.identity.as_ref().map(|identity| {
            let roles = args.identity_role.iter().map(|role| format!("cawg.{role}"));
            (identity, roles.collect())
        });
        for path in args.ocsp_response {
            options.ocsp_responses.push(
                fs::read(&path).with_context(|| format!("Failed to read {:?}", path))?,
            );
        }
        if args.fingerprint {
            let media = media.context("--fingerprint works with `sign` and `convert`")?;
            let data: Fingerprint = fingerprint::of_file(media)?;
            options.assertions.push((fingerprint::LABEL.into(), serde_json::to_value(data)?));
        }
        Ok(options)
    }
}

fn sign_c2pa(
    input: &Path,
    output: &Path,
    origin: Origin,
    title: Option<String>,
    args: C2paArgs,
    key: &Path,
) -> Result<()> {
    smed_cli::ensure_not_input(input, output)?;
    ensure!(
        !is_smed(input)?,
        "{:?} is a .smed file. Use `convert` to get a C2PA file with the same content",
        input
    );
    let credentials = Credentials::load(&args, key)?;
    let options = credentials.options(args, title, Some(input))?;
    print_notes(sign_file(input, output, origin, options)?);
    println!("Signed and written to {:?}", output);
    Ok(())
}

fn dev_credentials(dir: &Path, name: &str, days: u32) -> Result<()> {
    fs::create_dir_all(dir)?;
    ensure!(
        fs::read_dir(dir)?.next().is_none(),
        "{:?} is not empty. Choose a new directory, so that no key gets lost",
        dir
    );
    let ca = DevCa::generate("SignMedia test root")?;
    let signer = ca.credential(name, LeafUse::C2paSigner, Duration::days(days.into()))?;
    fs::write(dir.join("root.pem"), ca.cert_pem()?)?;
    fs::write(dir.join("signer.pem"), &signer.chain_pem)?;
    smed_cli::write_private_key(&dir.join("signer.key"), &signer.key_pem, false)?;
    let mut trust = fs::File::create(dir.join("trust.json"))?;
    trust.write_all(
        serde_json::to_string_pretty(&serde_json::json!({
            "name": "local test",
            "signer_anchors": ["root.pem"]
        }))?
        .as_bytes(),
    )?;
    println!("Created signer.pem, signer.key, root.pem and trust.json in {:?}", dir);
    println!(
        "These are for testing. Only people who use this trust.json will see you as trusted. \
         The root's own key was not saved."
    );
    Ok(())
}
