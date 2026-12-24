use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose, Engine as _};
use chrono::Utc;
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use signmedia::codec;
use signmedia::container::{ChunkTableEntry, SmedReader, SmedWriter, TrackTableEntry};
use signmedia::crypto::{self, MerkleTree};
use signmedia::models::{
    ManifestContent, OriginalWorkDescriptor, SignedManifest, TrackChunkIndexEntry, TrackMetadata,
};
use signmedia::provenance::{
    ancestor_chain, hash_manifest_content, resolve_layout, verify_container,
    verify_extracted_streams, verify_manifest, TrackLayout,
};
use signmedia::timecode;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufReader, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "smtool")]
#[command(about = "SignMedia CLI tool", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new Ed25519 keypair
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
    /// Sign one or more media files and create a .smed container
    Sign {
        /// Input media files
        #[arg(short, long, required = true, num_args = 1..)]
        inputs: Vec<PathBuf>,
        /// Private key file
        #[arg(short, long)]
        key: PathBuf,
        /// Output .smed file
        #[arg(short, long)]
        output: PathBuf,
        /// Title of the work
        #[arg(short, long, default_value = "Untitled")]
        title: String,
        /// Display name for the original author
        #[arg(long, default_value = "Default Author")]
        author_name: String,
        /// Role for the author: original or derivative
        #[arg(long, default_value = "original")]
        author_role: String,
        /// Maximum chunk size in bytes (used as a cap for packet-based chunking)
        #[arg(short, long, default_value_t = 1048576)] // 1MB
        chunk_size: u64,
    },
    /// Create a clip from a .smed file
    Clip {
        /// Input .smed file
        #[arg(short, long)]
        input: PathBuf,
        /// Private key file (for the clipper)
        #[arg(short, long)]
        key: PathBuf,
        /// Display name for the clipper
        #[arg(long)]
        clipper_name: Option<String>,
        /// Output .smed file
        #[arg(short, long)]
        output: PathBuf,
        /// Start chunk index (use --start-time for seconds)
        #[arg(long)]
        start: Option<u64>,
        /// End chunk index (exclusive)
        #[arg(long)]
        end: Option<u64>,
        /// Start time in seconds
        #[arg(long)]
        start_time: Option<f64>,
        /// End time in seconds
        #[arg(long)]
        end_time: Option<f64>,
        /// Track ID to clip (defaults to 0)
        #[arg(long, default_value_t = 0)]
        track: u32,
    },
    /// Extract tracks from a .smed file into a container (MP4/MKV/WEBM)
    Extract {
        /// Input .smed file
        #[arg(short, long)]
        input: PathBuf,
        /// Output container file (.mp4 or .mkv)
        #[arg(short, long)]
        output: PathBuf,
        /// Extract even if verification fails. The output carries no SignMedia metadata.
        #[arg(long)]
        allow_unverified: bool,
    },
    /// Show information and verify cryptographic integrity of a .smed file
    #[command(name = "verify-smed", alias = "VERIFY-SMED")]
    VerifySmed {
        /// Input .smed file
        #[arg(short, long)]
        input: PathBuf,
    },
    /// Verify that an extracted media file is the signed content it claims to be
    VerifyMetadata {
        /// Input media file (.mp4 or .mkv)
        #[arg(short, long)]
        input: PathBuf,
    },
    /// Sign a file and embed C2PA Content Credentials
    C2paSign {
        /// Input media file (JPEG/PNG/MP4)
        #[arg(short, long)]
        input: PathBuf,
        /// Output file
        #[arg(short, long)]
        output: PathBuf,
        /// Title
        #[arg(short, long, default_value = "Untitled")]
        title: String,
        /// Author name
        #[arg(short, long, default_value = "Default Author")]
        author: String,
        /// Optional path to signing certificate (PEM)
        #[arg(long)]
        cert: Option<PathBuf>,
        /// Optional path to private key (PEM)
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Verify C2PA Content Credentials in a file
    C2paVerify {
        /// Input file
        #[arg(short, long)]
        input: PathBuf,
    },
    /// Inspect C2PA manifest store and metadata
    Inspect {
        /// Input file
        #[arg(short, long)]
        input: PathBuf,
    },
    /// Pack playable media and C2PA manifest store into an archival package (.smed)
    ArchivePack {
        /// Input playable media file
        #[arg(short = 'm', long = "media")]
        media: PathBuf,
        /// Input C2PA manifest store file (or JSON)
        #[arg(short = 'f', long = "manifest")]
        manifest: PathBuf,
        /// Output .smed archival package file
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
    },
    /// Unpack an archival package (.smed)
    ArchiveUnpack {
        /// Input .smed archival package file
        #[arg(short, long)]
        input: PathBuf,
        /// Output directory for extracted assets
        #[arg(short, long)]
        output_dir: PathBuf,
    },
    /// Verify inventory integrity of an archival package (.smed)
    ArchiveVerify {
        /// Input .smed archival package file
        #[arg(short, long)]
        input: PathBuf,
    },
}

fn main() -> Result<()> {
    dotenvy::dotenv().ok();
    let cli = Cli::parse();

    match cli.command {
        Commands::GenKey {
            private,
            public,
            force,
        } => {
            let signing_key = crypto::generate_keypair();
            let pub_key_hex = hex::encode(signing_key.verifying_key().to_bytes());

            write_private_key(&private, &signing_key, force)?;
            println!("Private key saved to {:?}", private);

            if let Some(pub_path) = public {
                fs::write(&pub_path, &pub_key_hex)
                    .with_context(|| format!("Failed to write public key to {:?}", pub_path))?;
                println!("Public key saved to {:?}", pub_path);
            }

            println!("Public key (hex): {}", pub_key_hex);
        }
        Commands::Sign {
            inputs,
            key,
            output,
            title,
            author_name,
            author_role,
            chunk_size,
        } => {
            sign_command(
                inputs,
                key,
                output,
                title,
                author_name,
                author_role,
                chunk_size,
            )?;
        }
        Commands::Clip {
            input,
            key,
            clipper_name,
            output,
            start,
            end,
            start_time,
            end_time,
            track,
        } => {
            clip_command(
                input,
                key,
                clipper_name,
                output,
                start,
                end,
                start_time,
                end_time,
                track,
            )?;
        }
        Commands::Extract {
            input,
            output,
            allow_unverified,
        } => {
            extract_command(input, output, allow_unverified)?;
        }
        Commands::VerifySmed { input } => {
            verify_smed_command(input)?;
        }
        Commands::VerifyMetadata { input } => {
            verify_metadata_command(input)?;
        }
        Commands::C2paSign {
            input,
            output,
            title,
            author,
            cert,
            key,
        } => {
            signmedia::c2pa_backend::c2pa_sign_file(
                &input,
                &output,
                &title,
                &author,
                cert.as_deref(),
                key.as_deref(),
            )?;
            println!("C2PA Content Credentials signed and embedded into {:?}", output);
        }
        Commands::C2paVerify { input } => {
            let json_report = signmedia::c2pa_backend::c2pa_verify_file(&input)?;
            println!("{}", json_report);
            eprintln!(
                "Note: the signature and content binding are valid, but the signer's certificate \
                 was not checked against a trust list."
            );
        }
        Commands::Inspect { input } => {
            let summary = signmedia::c2pa_backend::inspect_file(&input)?;
            println!("{}", summary);
        }
        Commands::ArchivePack {
            media,
            manifest,
            output,
        } => {
            let media_bytes = fs::read(&media)?;
            let manifest_bytes = fs::read(&manifest)?;
            let media_name = media.file_name().and_then(|n| n.to_str()).unwrap_or("media.bin");
            let pkg = signmedia::archive::ArchivalPackage::new(&media_bytes, media_name, &manifest_bytes)?;
            pkg.pack_to_file(&output)?;
            println!("Archival package packed to {:?}", output);
        }
        Commands::ArchiveUnpack { input, output_dir } => {
            let pkg = signmedia::archive::ArchivalPackage::unpack_from_file(&input)?;
            pkg.unpack_and_extract(&output_dir)?;
            println!("Unpacked archival package into {:?}", output_dir);
        }
        Commands::ArchiveVerify { input } => {
            let pkg = signmedia::archive::ArchivalPackage::unpack_from_file(&input)?;
            pkg.verify_inventory()?;
            println!("Archival package inventory integrity verified successfully.");
        }
    }

    Ok(())
}

/// Writes a private key readable only by its owner, never replacing one silently.
fn write_private_key(path: &Path, key: &SigningKey, force: bool) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(anyhow!(
                "{:?} already exists. Replacing a private key cannot be undone; \
                 choose another path or pass --force.",
                path
            ));
        }
        Err(error) => {
            return Err(error).with_context(|| format!("Failed to write private key to {:?}", path))
        }
    };
    #[cfg(unix)]
    {
        // The mode above only applies to new files.
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(&key.to_bytes())
        .with_context(|| format!("Failed to write private key to {:?}", path))
}

fn read_signing_key(path: &Path) -> Result<SigningKey> {
    let bytes =
        fs::read(path).with_context(|| format!("Failed to read private key file {:?}", path))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow!("Invalid key size in {:?} (expected 32 bytes)", path))?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Stops an output path from overwriting the file it is made from.
fn ensure_not_input(input: &Path, output: &Path) -> Result<()> {
    if let (Ok(a), Ok(b)) = (fs::canonicalize(input), fs::canonicalize(output)) {
        if a == b {
            return Err(anyhow!("The output {:?} would overwrite the input", output));
        }
    }
    Ok(())
}

/// Reopens a file that was just written and verifies it, so a file that would
/// fail verification is never reported as a success.
fn check_written_file(output: &Path) -> Result<()> {
    let result = open_smed_reader(output)
        .and_then(|mut reader| verify_container(&mut reader, Some(&crypto::get_ttp_public_key())));
    if let Err(error) = result {
        let _ = fs::remove_file(output);
        return Err(error.context("The file that was written does not verify, so it was removed"));
    }
    Ok(())
}

fn open_smed_reader(input: &Path) -> Result<SmedReader<fs::File>> {
    let file = fs::File::open(input).with_context(|| format!("Failed to open file {:?}", input))?;
    SmedReader::new(file).map_err(|e| {
        if e.to_string().contains("Invalid magic") {
            anyhow!(
                "'{}' is not a valid SignMedia (.smed) container. If you are trying to verify an extracted and tagged media file, use 'verify-metadata' instead.",
                input.display()
            )
        } else {
            e.context("Failed to initialize SmedReader")
        }
    })
}

fn find_idr_start<R: Read + Seek>(
    reader: &mut SmedReader<R>,
    codec: &str,
    entries: &[TrackChunkIndexEntry],
    start: u64,
) -> Result<u64> {
    // Clips keep the original's chunk numbers, so look positions up by number.
    let position = entries
        .iter()
        .position(|entry| entry.chunk_index == start)
        .context("Clip start is not in this track")?;
    for entry in entries[..=position].iter().rev() {
        let data = reader.read_variable_chunk(entry.offset, entry.size)?;
        if codec::starts_with_keyframe(&data, codec) {
            return Ok(entry.chunk_index);
        }
    }
    // Nothing earlier to fall back on: start at the beginning.
    Ok(entries[0].chunk_index)
}

fn sign_command(
    inputs: Vec<PathBuf>,
    key_path: PathBuf,
    output: PathBuf,
    title: String,
    author_name: String,
    author_role: String,
    max_chunk_size: u64,
) -> Result<()> {
    // Check everything that can fail cheaply before processing the media.
    for input in &inputs {
        ensure_not_input(input, &output)?;
    }
    let signing_key = read_signing_key(&key_path)?;
    let ttp_signer = crypto::get_ttp_signing_key()?;
    let normalized_role = author_role.to_ascii_lowercase();
    if normalized_role != "original" && normalized_role != "derivative" {
        return Err(anyhow!(
            "Invalid author role: {} (expected \"original\" or \"derivative\")",
            author_role
        ));
    }

    let mut all_chunks = Vec::new();
    let mut track_metadata = Vec::new();
    let mut track_table = Vec::new();
    let mut chunk_table = Vec::with_capacity(inputs.len() * 10); // heuristic
    let mut global_offset = 0u64;
    let mut next_track_id = 0u32;

    for input in inputs.iter() {
        let file =
            fs::File::open(input).context(format!("Failed to open input file {:?}", input))?;
        let mut reader = BufReader::new(file);

        let chunked_tracks = codec::chunk_media_tracks(&mut reader, max_chunk_size)?;

        for track in chunked_tracks {
            let track_id = next_track_id;
            next_track_id = next_track_id.saturating_add(1);

            let mut current_track_chunks = Vec::new();
            let mut chunk_hashes = Vec::new();
            let mut first_chunk_data = None;
            let mut track_chunk_index = Vec::with_capacity(track.chunks.len());

            for (index, chunk) in track.chunks.into_iter().enumerate() {
                let size = chunk.data.len() as u64;
                if first_chunk_data.is_none() {
                    first_chunk_data = Some(chunk.data.clone());
                }
                chunk_hashes.push(crypto::hash_data(&chunk.data));
                let entry = TrackChunkIndexEntry {
                    chunk_index: index as u64,
                    pts: chunk.pts,
                    offset: global_offset,
                    size,
                };
                track_chunk_index.push(entry.clone());
                chunk_table.push(ChunkTableEntry {
                    track_id,
                    chunk: entry,
                });
                global_offset += size;
                current_track_chunks.push(chunk.data);
            }

            let tree = MerkleTree::new(chunk_hashes);
            let root = tree.root();
            let p_hash = first_chunk_data.and_then(|data| crypto::compute_perceptual_hash(&data));

            track_metadata.push(TrackMetadata {
                track_id,
                codec: track.playback.codec.clone(),
                container_type: track.playback.container_type.clone(),
                codec_extradata: track
                    .playback
                    .codec_extradata
                    .as_ref()
                    .map(|data| hex::encode(data)),
                width: track.playback.width,
                height: track.playback.height,
                sample_rate: track.playback.sample_rate,
                channel_count: track.playback.channels,
                timebase_num: track.playback.timebase_num,
                timebase_den: track.playback.timebase_den,
                merkle_root: hex::encode(root),
                perceptual_hash: p_hash,
                total_chunks: current_track_chunks.len() as u64,
                chunk_size: max_chunk_size,
                chunk_index: track_chunk_index,
            });

            track_table.push(TrackTableEntry {
                track_id,
                codec: track.playback.codec,
                total_chunks: current_track_chunks.len() as u64,
                chunk_size: max_chunk_size,
                chunk_index_count: current_track_chunks.len() as u64,
            });

            all_chunks.extend(current_track_chunks);
        }
    }

    let authors = vec![signmedia::models::AuthorMetadata {
        author_id: hex::encode(signing_key.verifying_key().to_bytes()),
        name: author_name,
        role: normalized_role,
    }];
    let author_display_name = authors.first().map(|author| author.name.clone());

    let authorship_fingerprint = Some(crypto::compute_authorship_fingerprint(&authors));

    let owd = OriginalWorkDescriptor {
        work_id: Uuid::new_v4(),
        title,
        authors,
        authorship_fingerprint,
        created_at: Utc::now(),
        tracks: track_metadata,
    };

    let content = ManifestContent::Original(owd);
    let content_hash = hash_manifest_content(&content)?;

    let author_signature = crypto::sign(&content_hash, &signing_key);

    let ttp_signature = crypto::sign_with_ttp(&content_hash, &ttp_signer);

    let manifest = SignedManifest {
        content,
        signatures: vec![
            signmedia::models::SignatureEntry {
                signature: hex::encode(author_signature.to_bytes()),
                public_key: hex::encode(signing_key.verifying_key().to_bytes()),
                display_name: author_display_name,
            },
            signmedia::models::SignatureEntry {
                signature: hex::encode(ttp_signature.to_bytes()),
                public_key: crypto::get_ttp_public_key(),
                display_name: Some(ttp_display_name()),
            },
        ],
    };

    let out_file = fs::File::create(&output).context("Failed to create output file")?;
    let mut writer = SmedWriter::new(out_file);
    writer.write_all(&manifest, &track_table, &chunk_table, &all_chunks)?;
    drop(writer);
    check_written_file(&output)?;

    println!("Successfully signed and saved to {:?}", output);
    Ok(())
}

fn print_verified_work(manifest: &SignedManifest, layouts: &[TrackLayout]) -> Result<()> {
    for sig_entry in &manifest.signatures {
        println!("Signature verified (Key: {})", sig_entry.public_key);
    }
    println!("Trusted Third Party (TTP) oversight verified.");
    match &manifest.content {
        ManifestContent::Original(owd) => {
            for author in &owd.authors {
                println!(
                    "Author signature verified: {} ({}, Key: {})",
                    author.name, author.role, author.author_id
                );
            }
        }
        ManifestContent::Derivative(dwd) => {
            println!("Clipper signature verified (Key: {})", dwd.clipper_id);
            for author in &dwd.original_owd.authors {
                println!(
                    "Original author signature verified: {} ({}, Key: {})",
                    author.name, author.role, author.author_id
                );
            }
            println!("\n[PROVENANCE CHAIN]");
            println!("  (Original: {})", dwd.original_owd.title);
            for (i, ancestor) in ancestor_chain(dwd)?.into_iter().enumerate() {
                let id = match &ancestor.content {
                    ManifestContent::Original(o) => o.work_id,
                    ManifestContent::Derivative(d) => d.derivative_id,
                };
                println!("     │");
                println!("     ▼");
                println!("  (Ancestor {}: {})", i + 1, id);
            }
            println!("     │");
            println!("     ▼");
            println!("  (Current: {})\n", dwd.derivative_id);
        }
    }
    for layout in layouts {
        println!(
            "Track {} ({} chunks) integrity verified.",
            layout.track.track_id,
            layout.entries.len()
        );
    }
    Ok(())
}

fn print_smed_info<R: Read + Seek>(reader: &SmedReader<R>, input: &PathBuf) -> Result<()> {
    println!("--- SignMedia File Information ---");
    println!("File: {:?}", input);

    let manifest = &reader.manifest;
    let track_map: HashMap<u32, &TrackMetadata> = match &manifest.content {
        ManifestContent::Original(owd) => owd.tracks.iter().map(|t| (t.track_id, t)).collect(),
        ManifestContent::Derivative(dwd) => dwd
            .original_owd
            .tracks
            .iter()
            .map(|t| (t.track_id, t))
            .collect(),
    };
    match &manifest.content {
        ManifestContent::Original(owd) => {
            println!("Type: Original Work");
            println!("Title: {}", owd.title);
            println!("Work ID: {}", owd.work_id);
            println!("Created: {}", owd.created_at);
            println!("Authors:");
            for author in &owd.authors {
                println!(
                    "  - {} ({}, ID: {})",
                    author.name, author.role, author.author_id
                );
            }
            println!("Tracks: {}", owd.tracks.len());
            for track in &owd.tracks {
                println!(
                    "  Track {} ({}): Codec: {}, Chunks: {}, Root: {}",
                    track.track_id,
                    track_type_label(track),
                    track.codec,
                    track.total_chunks,
                    track.merkle_root
                );
            }
        }
        ManifestContent::Derivative(dwd) => {
            println!("Type: Derivative Work");
            println!("Derivative ID: {}", dwd.derivative_id);
            println!("Clipper ID: {}", dwd.clipper_id);
            println!("Created: {}", dwd.created_at);
            println!("Original Work:");
            println!("  Title: {}", dwd.original_owd.title);
            println!("  Work ID: {}", dwd.original_owd.work_id);
            println!("  Authors:");
            for author in &dwd.original_owd.authors {
                println!("    - {} ({})", author.name, author.role);
            }
            if let Some(fp) = &dwd.authorship_fingerprint {
                println!("  Derivative Fingerprint: {}", fp);
            }
            println!("Ancestry: {} levels", ancestor_chain(dwd)?.len());
            println!("Clip Mappings: {}", dwd.clip_mappings.len());
            for mapping in &dwd.clip_mappings {
                let label = track_map
                    .get(&mapping.track_id)
                    .map(|track| track_type_label(track))
                    .unwrap_or("Unknown");
                println!(
                    "  Track {} ({}): Chunks {}..{}",
                    mapping.track_id, label, mapping.start_chunk_index, mapping.end_chunk_index
                );
            }
        }
    }

    if !reader.track_table.is_empty() {
        println!("Container Track Table:");
        for entry in &reader.track_table {
            let label = track_map
                .get(&entry.track_id)
                .map(|track| track_type_label(track))
                .unwrap_or("Unknown");
            println!(
                "  Track {} ({}): Codec: {}, Total Chunks: {}",
                entry.track_id, label, entry.codec, entry.total_chunks
            );
        }
    }

    let mut key_labels: HashMap<String, String> = HashMap::new();
    match &manifest.content {
        ManifestContent::Original(owd) => {
            for author in &owd.authors {
                key_labels.insert(
                    author.author_id.clone(),
                    format!("Author Key ({})", author.name),
                );
            }
        }
        ManifestContent::Derivative(dwd) => {
            // Unlike author names, this one sits outside the signed content.
            let name = manifest
                .signatures
                .iter()
                .find(|sig| sig.public_key == dwd.clipper_id)
                .and_then(|sig| sig.display_name.as_deref())
                .map(str::trim)
                .filter(|name| !name.is_empty());
            let label = match name {
                Some(name) => format!("Clipper Key ({}, unsigned name)", name),
                None => "Clipper Key".to_string(),
            };
            key_labels.insert(dwd.clipper_id.clone(), label);
        }
    }

    println!("Signatures: {}", manifest.signatures.len());
    let ttp_key = crypto::get_ttp_public_key();
    for sig in &manifest.signatures {
        let label = if sig.public_key == ttp_key {
            let ttp_name = sig
                .display_name
                .clone()
                .unwrap_or_else(|| "Trusted Third Party".to_string());
            if ttp_name == "Trusted Third Party" {
                "TTP Key".to_string()
            } else {
                format!("TTP Key ({})", ttp_name)
            }
        } else {
            key_labels
                .get(&sig.public_key)
                .cloned()
                .unwrap_or_else(|| "Other Key".to_string())
        };
        println!("  - {}: {}", label, sig.public_key);
    }

    Ok(())
}

fn verify_metadata_command(input: PathBuf) -> Result<()> {
    let output = std::process::Command::new("ffprobe")
        .args(["-v", "quiet", "-print_format", "json", "-show_format"])
        .arg(&input)
        .output()
        .context("Failed to invoke ffprobe")?;
    if !output.status.success() {
        if input.extension().map_or(false, |ext| ext == "smed") {
            return Err(anyhow!("ffprobe failed to read '{}'. This appears to be a .smed container; use 'VERIFY-SMED' instead.", input.display()));
        }
        return Err(anyhow!(
            "ffprobe failed with status {}. Ensure the input is a valid media file.",
            output.status
        ));
    }

    #[derive(serde::Deserialize)]
    struct FfprobeFormat {
        tags: Option<HashMap<String, String>>,
    }
    #[derive(serde::Deserialize)]
    struct FfprobeOutput {
        format: Option<FfprobeFormat>,
    }

    let parsed: FfprobeOutput =
        serde_json::from_slice(&output.stdout).context("Failed to parse ffprobe JSON")?;
    let tags = parsed
        .format
        .and_then(|fmt| fmt.tags)
        .ok_or_else(|| anyhow!("No metadata tags found in container"))?;

    let mut normalized = HashMap::new();
    for (key, value) in tags {
        normalized.insert(key.to_ascii_lowercase(), value);
    }

    let manifest_b64 = normalized.get("smed.manifest_b64").ok_or_else(|| {
        let mut msg = format!(
            "No SignMedia metadata found in '{}'. This file has not been tagged.",
            input.display()
        );
        if input.extension().map_or(false, |ext| ext == "smed") {
            msg.push_str("\nThis appears to be a .smed container. Use 'VERIFY-SMED' instead.");
        } else {
            msg.push_str("\nUse 'sign' to create a .smed container or 'extract' to create a tagged media file from a .smed container.");
        }
        anyhow!(msg)
    })?.to_string();
    let manifest_bytes = general_purpose::STANDARD
        .decode(manifest_b64.as_bytes())
        .context("Failed to decode smed.manifest_b64")?;

    let parsed_manifest: SignedManifest =
        serde_json::from_slice(&manifest_bytes).context("Failed to parse SignedManifest JSON")?;
    // 1. The manifest must be signed by the people it names. Everything else in the
    //    file could have been written by anyone.
    verify_manifest(&parsed_manifest, Some(&crypto::get_ttp_public_key()))
        .context("The embedded manifest is not valid")?;

    // 2. The readable tags must agree with the signed manifest.
    let mut mismatches = Vec::new();
    for (key, expected) in build_extract_metadata(&parsed_manifest)? {
        // The TTP name depends on local configuration.
        if key == "smed.ttp_name" {
            continue;
        }
        let is_hash = matches!(key.as_str(), "smed.manifest_hash" | "smed.content_hash");
        match normalized.get(&key) {
            Some(actual) if actual.trim() == expected.trim() => {}
            Some(actual) if is_hash && actual.eq_ignore_ascii_case(&expected) => {}
            Some(_) => mismatches.push(format!("{} does not match the signed manifest", key)),
            None => mismatches.push(format!("{} is missing", key)),
        }
    }
    if !mismatches.is_empty() {
        return Err(anyhow!(
            "Metadata verification failed: {}",
            mismatches.join("; ")
        ));
    }

    // 3. The audio and video must be what was signed. Tags alone can be copied onto
    //    any other file.
    verify_extracted_media(&parsed_manifest, &input).context(
        "The metadata is validly signed, but the audio/video in this file could not be matched to \
         it. The media was changed, re-encoded or re-muxed since signing, or the metadata was \
         copied from another file. Treat this file as unverified and check the .smed file instead",
    )?;

    println!("Signatures verified.");
    println!("Audio/video content matches the signed work.");
    println!("Metadata verification OK");
    println!(
        "Content hash: {}",
        hex::encode(hash_manifest_content(&parsed_manifest.content)?)
    );
    match &parsed_manifest.content {
        ManifestContent::Original(owd) => {
            println!("Work ID: {}", owd.work_id);
            println!("Title: {}", owd.title);
        }
        ManifestContent::Derivative(dwd) => {
            println!("Clip ID: {}", dwd.derivative_id);
            println!("Original Work ID: {}", dwd.original_owd.work_id);
            println!("Original Title: {}", dwd.original_owd.title);
        }
    }
    Ok(())
}

fn verify_extracted_media(manifest: &SignedManifest, path: &Path) -> Result<()> {
    let demuxed = codec::demux_extracted_file(path)?;
    if !demuxed.unsupported.is_empty() || !demuxed.skipped.is_empty() {
        let extra = [demuxed.unsupported, demuxed.skipped].concat();
        return Err(anyhow!("The file has unsigned streams: {}", extra.join(", ")));
    }
    verify_extracted_streams(manifest, &demuxed.streams)
}

struct ExtractTrackOutput {
    format: String,
    path: PathBuf,
    timebase_num: Option<u32>,
    timebase_den: Option<u32>,
    codec: String,
    /// When the first chunk plays, in seconds from the start of the original.
    start_time: f64,
}

fn ttp_display_name() -> String {
    std::env::var("SMED_TTP_NAME").unwrap_or_else(|_| "Trusted Third Party".to_string())
}

fn derive_ttp_display_name(
    manifest: &SignedManifest,
    author_names: &HashSet<String>,
) -> Option<String> {
    let ttp_key = crypto::get_ttp_public_key();
    if let Some(entry) = manifest
        .signatures
        .iter()
        .find(|entry| entry.public_key == ttp_key)
        .and_then(|entry| entry.display_name.clone())
    {
        return Some(entry);
    }

    let mut candidates = Vec::new();
    for entry in &manifest.signatures {
        if let Some(name) = &entry.display_name {
            if !author_names.contains(name) {
                candidates.push(name.clone());
            }
        }
    }

    if candidates.len() == 1 {
        return Some(candidates.remove(0));
    }

    let fallback = ttp_display_name();
    if fallback.is_empty() {
        None
    } else {
        Some(fallback)
    }
}

fn build_extract_metadata(manifest: &SignedManifest) -> Result<Vec<(String, String)>> {
    let mut metadata = Vec::new();

    let manifest_json = serde_json::to_vec(manifest)?;
    let manifest_hash = crypto::hash_data(&manifest_json);
    let content_hash = hash_manifest_content(&manifest.content)?;

    metadata.push((
        "smed.manifest_b64".to_string(),
        general_purpose::STANDARD.encode(&manifest_json),
    ));
    metadata.push(("smed.manifest_hash".to_string(), hex::encode(manifest_hash)));
    metadata.push(("smed.content_hash".to_string(), hex::encode(content_hash)));
    metadata.push((
        "smed.signature_count".to_string(),
        manifest.signatures.len().to_string(),
    ));

    let mut author_names = HashSet::new();
    match &manifest.content {
        ManifestContent::Original(owd) => {
            metadata.push(("smed.type".to_string(), "original".to_string()));
            metadata.push(("smed.work_id".to_string(), owd.work_id.to_string()));
            metadata.push(("smed.title".to_string(), owd.title.clone()));
            metadata.push(("smed.created_at".to_string(), owd.created_at.to_rfc3339()));
            metadata.push((
                "smed.author_count".to_string(),
                owd.authors.len().to_string(),
            ));
            metadata.push(("smed.track_count".to_string(), owd.tracks.len().to_string()));
            if let Some(fp) = &owd.authorship_fingerprint {
                metadata.push(("smed.authorship_fingerprint".to_string(), fp.clone()));
            }
            if !owd.authors.is_empty() {
                let names: Vec<String> = owd
                    .authors
                    .iter()
                    .map(|author| author.name.clone())
                    .collect();
                for name in &names {
                    author_names.insert(name.clone());
                }
                metadata.push(("smed.author_names".to_string(), names.join(", ")));
            }
        }
        ManifestContent::Derivative(dwd) => {
            metadata.push(("smed.type".to_string(), "derivative".to_string()));
            metadata.push((
                "smed.derivative_id".to_string(),
                dwd.derivative_id.to_string(),
            ));
            metadata.push((
                "smed.original_work_id".to_string(),
                dwd.original_owd.work_id.to_string(),
            ));
            metadata.push((
                "smed.original_title".to_string(),
                dwd.original_owd.title.clone(),
            ));
            metadata.push(("smed.clipper_id".to_string(), dwd.clipper_id.clone()));
            metadata.push(("smed.created_at".to_string(), dwd.created_at.to_rfc3339()));
            metadata.push((
                "smed.ancestry_count".to_string(),
                ancestor_chain(dwd)?.len().to_string(),
            ));
            metadata.push((
                "smed.clip_mapping_count".to_string(),
                dwd.clip_mappings.len().to_string(),
            ));
            if let Some(fp) = &dwd.authorship_fingerprint {
                metadata.push(("smed.derivative_fingerprint".to_string(), fp.clone()));
            }
            if let Some(fp) = &dwd.original_owd.authorship_fingerprint {
                metadata.push((
                    "smed.original_authorship_fingerprint".to_string(),
                    fp.clone(),
                ));
            }
            if !dwd.original_owd.authors.is_empty() {
                let names: Vec<String> = dwd
                    .original_owd
                    .authors
                    .iter()
                    .map(|author| author.name.clone())
                    .collect();
                for name in &names {
                    author_names.insert(name.clone());
                }
                metadata.push(("smed.author_names".to_string(), names.join(", ")));
            }
        }
    }

    if let Some(ttp_name) = derive_ttp_display_name(manifest, &author_names) {
        metadata.push(("smed.ttp_name".to_string(), ttp_name));
    }

    Ok(metadata)
}

fn write_chunks(
    reader: &mut SmedReader<fs::File>,
    entries: &[TrackChunkIndexEntry],
    writer: &mut impl Write,
) -> Result<()> {
    for entry in entries {
        writer.write_all(&reader.read_variable_chunk(entry.offset, entry.size)?)?;
    }
    Ok(())
}

fn output_ext_matches_container(output_ext: &str, container_type: &str) -> bool {
    let output_ext = output_ext.to_ascii_lowercase();
    let container_type = container_type.to_ascii_lowercase();
    match container_type.as_str() {
        "jpg" | "jpeg" => matches!(output_ext.as_str(), "jpg" | "jpeg"),
        "heic" | "heif" => matches!(output_ext.as_str(), "heic" | "heif"),
        "png" | "gif" | "webp" => output_ext == container_type,
        _ => output_ext == container_type,
    }
}

fn track_type_label(track: &TrackMetadata) -> &'static str {
    let codec = track.codec.to_ascii_lowercase();
    if let Some(container_type) = track.container_type.as_deref() {
        let container_type = container_type.to_ascii_lowercase();
        if matches!(
            container_type.as_str(),
            "png" | "jpg" | "jpeg" | "gif" | "webp" | "heic" | "heif"
        ) {
            return "Image";
        }
    }
    if track.width.is_some()
        || track.height.is_some()
        || matches!(
            codec.as_str(),
            "h264" | "h265" | "hevc" | "av1" | "vp9" | "vp8" | "mpeg4" | "mpeg2video"
        )
    {
        return "Video";
    }
    if track.sample_rate.is_some()
        || track.channel_count.is_some()
        || matches!(
            codec.as_str(),
            "aac" | "opus" | "flac" | "mp3" | "vorbis" | "pcm" | "alac"
        )
    {
        return "Audio";
    }
    "Unknown"
}

fn verify_smed_command(input: PathBuf) -> Result<()> {
    let mut reader = open_smed_reader(&input)?;

    print_smed_info(&reader, &input)?;
    println!("\n--- Cryptographic Verification ---");
    let layouts = verify_container(&mut reader, Some(&crypto::get_ttp_public_key()))?;
    print_verified_work(&reader.manifest, &layouts)?;
    println!("Verification OK");

    Ok(())
}

fn extract_command(input: PathBuf, output: PathBuf, allow_unverified: bool) -> Result<()> {
    ensure_not_input(&input, &output)?;
    let mut reader = open_smed_reader(&input)?;

    let (mut layouts, is_verified) =
        match verify_container(&mut reader, Some(&crypto::get_ttp_public_key())) {
            Ok(layouts) => (layouts, true),
            Err(error) if allow_unverified => {
                eprintln!(
                    "Warning: this file failed verification: {:#}\n\
                     The output will not carry any SignMedia metadata.",
                    error
                );
                (resolve_layout(&reader)?, false)
            }
            Err(error) => {
                return Err(error.context(
                    "Refusing to extract a file that fails verification \
                     (use --allow-unverified to extract it without metadata)",
                ))
            }
        };
    layouts.retain(|layout| !layout.entries.is_empty());
    layouts.sort_by_key(|layout| layout.track.track_id);
    if layouts.is_empty() {
        return Err(anyhow!("No tracks found in the .smed file"));
    }

    let output_ext = output
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.to_ascii_lowercase())
        .unwrap_or_default();
    let is_mux_container = matches!(output_ext.as_str(), "mkv" | "mp4" | "webm");
    if !is_mux_container {
        if layouts.len() != 1 {
            return Err(anyhow!(
                "Unsupported output container: {:?} (expected .mp4, .mkv, or .webm)",
                output
            ));
        }
        let track = &layouts[0].track;
        if !track.codec.eq_ignore_ascii_case("raw") {
            return Err(anyhow!(
                "Unsupported output container: {:?} (expected .mp4, .mkv, or .webm)",
                output
            ));
        }
        let Some(container_type) = track.container_type.as_deref() else {
            return Err(anyhow!(
                "Unsupported output container: {:?} (expected .mp4, .mkv, or .webm)",
                output
            ));
        };
        if !output_ext_matches_container(&output_ext, container_type) {
            return Err(anyhow!(
                "Track {} is a raw {} container; output extension .{} does not match",
                track.track_id,
                container_type,
                output_ext
            ));
        }
    }

    if let [layout] = layouts.as_slice() {
        let track = &layout.track;
        if track.codec.eq_ignore_ascii_case("raw") {
            let Some(container_type) = track.container_type.as_deref() else {
                return Err(anyhow!(
                    "Track {} is raw with an unknown container type; cannot extract without conversion",
                    track.track_id
                ));
            };
            if !output_ext_matches_container(&output_ext, container_type) {
                return Err(anyhow!(
                    "Track {} is a raw {} container; output extension .{} does not match",
                    track.track_id,
                    container_type,
                    output_ext
                ));
            }
            let mut writer =
                BufWriter::new(fs::File::create(&output).context("Failed to create output file")?);
            write_chunks(&mut reader, &layout.entries, &mut writer)?;
            writer.flush()?;
            println!("Extracted container written to {:?}", output);
            return Ok(());
        }
    }

    let temp_dir = tempfile::tempdir().context("Failed to create temp directory")?;
    let mut track_outputs = Vec::new();
    for TrackLayout { track, entries } in &layouts {
        if track.codec.eq_ignore_ascii_case("raw") {
            return Err(anyhow!(
                "Track {} is raw and cannot be muxed; re-sign with demuxable inputs or extract a single matching container",
                track.track_id
            ));
        }
        let format = codec::codec_to_ffmpeg_format(&track.codec)
            .ok_or_else(|| {
                anyhow!("Unsupported codec {} for container extraction", track.codec)
            })?
            .to_string();

        let track_path = temp_dir.path().join(format!("track-{}.bin", track.track_id));
        let mut writer = BufWriter::new(
            fs::File::create(&track_path).context("Failed to create extracted track file")?,
        );
        if let Some(extradata) = &track.codec_extradata {
            let setup = hex::decode(extradata).context("Failed to decode codec extradata")?;
            let first = reader.read_variable_chunk(entries[0].offset, entries[0].size)?;
            if codec::needs_setup_data(&first, &track.codec, &setup) {
                writer.write_all(&setup)?;
            }
        }
        write_chunks(&mut reader, entries, &mut writer)?;
        writer.flush()?;

        let start_time = match (entries[0].pts, track.timebase_num, track.timebase_den) {
            (Some(pts), Some(num), Some(den)) => {
                timecode::pts_to_seconds(pts, num, den).unwrap_or(0.0)
            }
            _ => 0.0,
        };
        track_outputs.push(ExtractTrackOutput {
            format,
            path: track_path,
            timebase_num: track.timebase_num,
            timebase_den: track.timebase_den,
            codec: track.codec.clone(),
            start_time,
        });
    }

    let metadata = if is_verified {
        build_extract_metadata(&reader.manifest)?
    } else {
        Vec::new()
    };
    let metadata_path = temp_dir.path().join("metadata.txt");
    fs::write(&metadata_path, format_ffmetadata(&metadata))
        .context("Failed to write metadata file")?;
    mux_tracks_with_ffmpeg(&track_outputs, &output, &metadata_path, &output_ext)?;

    println!("Extracted container written to {:?}", output);
    if is_verified {
        if let Err(error) = verify_extracted_media(&reader.manifest, &output) {
            eprintln!(
                "Note: 'verify-metadata' will not be able to confirm this copy, because muxing it \
                 changed the stream framing ({:#}). Keep the .smed file as proof.",
                error
            );
        }
    }
    Ok(())
}

/// Formats tags for ffmpeg's metadata file input. Long works have manifests that
/// are too big to pass as command line arguments.
fn format_ffmetadata(metadata: &[(String, String)]) -> String {
    let escape = |text: &str| {
        let mut escaped = String::with_capacity(text.len());
        for c in text.chars() {
            if matches!(c, '=' | ';' | '#' | '\\' | '\n') {
                escaped.push('\\');
            }
            escaped.push(c);
        }
        escaped
    };
    let mut out = String::from(";FFMETADATA1\n");
    for (key, value) in metadata {
        out.push_str(&format!("{}={}\n", escape(key), escape(value)));
    }
    out
}

/// Raw H.264 has no timestamps, and ffmpeg alone does not work out the display
/// order of B-frames. Its dts2pts filter does, where available (ffmpeg 6.1+).
fn has_dts2pts_filter() -> bool {
    std::process::Command::new("ffmpeg")
        .args(["-v", "error", "-bsfs"])
        .output()
        .is_ok_and(|output| {
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .any(|line| line.trim() == "dts2pts")
        })
}

fn mux_tracks_with_ffmpeg(
    tracks: &[ExtractTrackOutput],
    output: &Path,
    metadata_path: &Path,
    output_ext: &str,
) -> Result<()> {
    let mut command = std::process::Command::new("ffmpeg");
    command.args(["-v", "error", "-nostdin", "-y"]);

    // Tracks are cut at their own chunk boundaries, so in a clip they start at
    // slightly different times. Keep that offset or the clip loses sync.
    let first_start = tracks
        .iter()
        .map(|track| track.start_time)
        .fold(f64::INFINITY, f64::min);
    for track in tracks {
        command.args(["-fflags", "+genpts"]);
        if let (Some(num), Some(den)) = (track.timebase_num, track.timebase_den) {
            if num > 0 && den > 0 && matches!(track.codec.as_str(), "h264" | "h265" | "hevc") {
                command.arg("-r").arg(format!("{}/{}", den, num));
            }
        }
        command
            .arg("-itsoffset")
            .arg(format!("{:.6}", track.start_time - first_start));
        command.arg("-f").arg(&track.format);
        command.arg("-i").arg(&track.path);
    }
    command.args(["-f", "ffmetadata", "-i"]).arg(metadata_path);

    let h264_filter = if tracks.iter().any(|track| track.codec == "h264") && has_dts2pts_filter() {
        "dts2pts"
    } else {
        "setts=pts=DTS"
    };
    for (index, track) in tracks.iter().enumerate() {
        // Without an explicit map ffmpeg keeps only one track of each type.
        command.arg("-map").arg(format!("{}:0", index));
        match track.codec.as_str() {
            "h264" => {
                command.arg(format!("-bsf:{}", index)).arg(h264_filter);
            }
            "h265" | "hevc" => {
                command.arg(format!("-bsf:{}", index)).arg("setts=pts=DTS");
            }
            _ => {}
        }
    }
    command.arg("-map_metadata").arg(tracks.len().to_string());
    if output_ext == "mp4" {
        command.args(["-movflags", "use_metadata_tags"]);
    }
    command.args(["-avoid_negative_ts", "make_zero", "-c", "copy"]);
    let result = command
        .arg(output)
        .output()
        .context("Failed to invoke ffmpeg for muxing (is ffmpeg installed?)")?;
    if !result.status.success() {
        return Err(anyhow!(
            "ffmpeg could not write {:?}: {}",
            output,
            String::from_utf8_lossy(&result.stderr).trim()
        ));
    }
    Ok(())
}

fn clip_command(
    input: PathBuf,
    key_path: PathBuf,
    clipper_name: Option<String>,
    output: PathBuf,
    start: Option<u64>,
    end: Option<u64>,
    start_time: Option<f64>,
    end_time: Option<f64>,
    track_id_to_clip: u32,
) -> Result<()> {
    ensure_not_input(&input, &output)?;
    let signing_key = read_signing_key(&key_path)?;
    let ttp_signer = crypto::get_ttp_signing_key()?;
    let clipper_display_name = clipper_name.and_then(|name| {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    });

    let mut reader = open_smed_reader(&input)?;

    let original_manifest = reader.manifest.clone();

    // Never put a new signature on content that does not verify.
    let layouts = verify_container(&mut reader, Some(&crypto::get_ttp_public_key()))
        .context("The input file failed verification, so it cannot be clipped")?;
    let mut ancestry = Vec::new();
    let (original_owd, original_signature, input_mappings) = match &original_manifest.content {
        ManifestContent::Original(owd) => (
            owd.clone(),
            original_manifest
                .signatures
                .iter()
                .find(|entry| entry.public_key.eq_ignore_ascii_case(&owd.authors[0].author_id))
                .context("Author signature not found")?
                .signature
                .clone(),
            None,
        ),
        ManifestContent::Derivative(dwd) => {
            // The parent already contains its own ancestry. Repeating it here would
            // double the manifest with every generation.
            ancestry.push(original_manifest.clone());
            (
                dwd.original_owd.clone(),
                dwd.original_signature.clone(),
                Some(&dwd.clip_mappings),
            )
        }
    };

    let ref_track = original_owd
        .tracks
        .iter()
        .find(|t| t.track_id == track_id_to_clip)
        .context(format!(
            "Track {} not found in original work",
            track_id_to_clip
        ))?
        .clone();
    if ref_track.codec.eq_ignore_ascii_case("raw") {
        return Err(anyhow!(
            "Track {} uses codec \"raw\"; clipping opaque containers is unsupported.",
            ref_track.track_id
        ));
    }

    let ref_entries = layouts
        .iter()
        .find(|layout| layout.track.track_id == track_id_to_clip)
        .with_context(|| format!("Track {} is not in this clip", track_id_to_clip))?
        .entries
        .clone();
    let (mut target_start_time, target_end_time) =
        if let (Some(st), Some(et)) = (start_time, end_time) {
            (st, et)
        } else if let (Some(s), Some(e)) = (start, end) {
            timecode::chunk_range_to_time_range(&ref_track, &ref_entries, s, e)
                .context("Failed to determine time range from chunk range")?
        } else if start_time.is_some() || end_time.is_some() {
            let (s, e) =
                timecode::time_range_to_chunk_range(&ref_track, &ref_entries, start_time, end_time)
                    .context("Failed to determine chunk range for partial time range")?;
            timecode::chunk_range_to_time_range(&ref_track, &ref_entries, s, e)
                .context("Failed to resolve absolute time range")?
        } else {
            return Err(anyhow!(
                "Must provide either --start/--end or --start-time/--end-time"
            ));
        };

    if !(target_start_time >= 0.0 && target_end_time > target_start_time) {
        return Err(anyhow!(
            "Invalid clip range: the end must be after the start"
        ));
    }
    if let (Some(first), Some(last)) = (ref_entries.first(), ref_entries.last()) {
        let available = timecode::chunk_range_to_time_range(
            &ref_track,
            &ref_entries,
            first.chunk_index,
            last.chunk_index + 1,
        );
        if let Some((from, to)) = available {
            if target_start_time >= to || target_end_time <= from {
                return Err(anyhow!(
                    "The requested range {:.2}s to {:.2}s is outside this file, which covers about \
                     {:.2}s to {:.2}s of the original",
                    target_start_time,
                    target_end_time,
                    from,
                    to
                ));
            }
        }
    }

    // IDR adjustment: find the earliest IDR start across all video tracks
    let mut min_adjusted_start_time = target_start_time;
    for TrackLayout {
        track,
        entries: track_entries,
    } in &layouts
    {
        if matches!(track.codec.as_str(), "h264" | "h265" | "hevc") {
            if track_entries.is_empty() {
                continue;
            }
            if let Some((s, _)) = timecode::time_range_to_chunk_range(
                track,
                track_entries,
                Some(target_start_time),
                Some(target_end_time),
            ) {
                let adjusted_start_chunk =
                    find_idr_start(&mut reader, &track.codec, track_entries, s)?;
                if let Some((chunk_time, _)) = timecode::chunk_range_to_time_range(
                    track,
                    track_entries,
                    adjusted_start_chunk,
                    adjusted_start_chunk + 1,
                ) {
                    min_adjusted_start_time = min_adjusted_start_time.min(chunk_time);
                }
            }
        }
    }
    target_start_time = min_adjusted_start_time;

    let mut track_clip_results = Vec::new();
    let mut final_clip_mappings = Vec::new();

    for TrackLayout {
        track,
        entries: track_entries,
    } in &layouts
    {
        if track_entries.is_empty() {
            continue;
        }
        if track.codec.eq_ignore_ascii_case("raw") {
            eprintln!(
                "Warning: track {} is opaque data and is left out of the clip.",
                track.track_id
            );
            continue;
        }

        let range = timecode::time_range_to_chunk_range(
            track,
            track_entries,
            Some(target_start_time),
            Some(target_end_time),
        );
        let (s, e) = match range {
            Some(r) => r,
            None => {
                return Err(anyhow!(
                    "Track {} ({}) has no usable timing, so the clip would lose it. \
                     Sign the media again from an MP4 or MKV file to record its timing.",
                    track.track_id,
                    track.codec
                ))
            }
        };

        let mut clip_chunks = Vec::new();
        let mut proofs = Vec::new();

        if let Some(mappings) = input_mappings {
            let mapping = mappings.iter().find(|m| m.track_id == track.track_id);
            if let Some(m) = mapping {
                let proof_map: HashMap<u64, &signmedia::models::MerkleProof> =
                    m.proofs.iter().map(|p| (p.chunk_index, p)).collect();
                for entry in track_entries {
                    if entry.chunk_index >= s && entry.chunk_index < e {
                        let chunk = reader.read_variable_chunk(entry.offset, entry.size)?;
                        let proof = proof_map.get(&entry.chunk_index).context(format!(
                            "Missing proof for chunk {} in track {}",
                            entry.chunk_index, track.track_id
                        ))?;
                        clip_chunks.push(chunk);
                        proofs.push((*proof).clone());
                    }
                }
            }
        } else {
            let mut original_hashes = Vec::new();
            for entry in track_entries {
                let chunk = reader.read_variable_chunk(entry.offset, entry.size)?;
                original_hashes.push(crypto::hash_data(&chunk));
            }
            let tree = MerkleTree::new(original_hashes);

            for entry in track_entries {
                if entry.chunk_index >= s && entry.chunk_index < e {
                    let chunk = reader.read_variable_chunk(entry.offset, entry.size)?;
                    let mut proof = tree.generate_proof(entry.chunk_index as usize, entry.pts);
                    proof.chunk_size = entry.size;
                    clip_chunks.push(chunk);
                    proofs.push(proof);
                }
            }
        }

        if !clip_chunks.is_empty() {
            final_clip_mappings.push(signmedia::models::ClipMapping {
                track_id: track.track_id,
                start_chunk_index: s,
                end_chunk_index: e,
                proofs: proofs.clone(),
            });
            track_clip_results.push(TrackClipData {
                track_id: track.track_id,
                codec: track.codec.clone(),
                proofs,
                chunks: clip_chunks,
            });
        }
    }

    if track_clip_results.is_empty() {
        return Err(anyhow!("No chunks selected for clip across any tracks"));
    }

    let clipper_id = hex::encode(signing_key.verifying_key().to_bytes());
    let authorship_fingerprint = Some(crypto::compute_derivative_fingerprint(&clipper_id));
    let final_track_count = final_clip_mappings.len();
    let dwd = signmedia::models::DerivativeWorkDescriptor {
        derivative_id: Uuid::new_v4(),
        original_owd,
        original_signature,
        ancestry,
        clipper_id,
        authorship_fingerprint,
        created_at: Utc::now(),
        clip_mappings: final_clip_mappings,
    };

    let content = ManifestContent::Derivative(dwd);
    let content_hash = hash_manifest_content(&content)?;
    let author_signature = crypto::sign(&content_hash, &signing_key);

    let ttp_signature = crypto::sign_with_ttp(&content_hash, &ttp_signer);
    let manifest = SignedManifest {
        content,
        signatures: vec![
            signmedia::models::SignatureEntry {
                signature: hex::encode(author_signature.to_bytes()),
                public_key: hex::encode(signing_key.verifying_key().to_bytes()),
                display_name: clipper_display_name,
            },
            signmedia::models::SignatureEntry {
                signature: hex::encode(ttp_signature.to_bytes()),
                public_key: crypto::get_ttp_public_key(),
                display_name: Some(ttp_display_name()),
            },
        ],
    };

    let (track_table, chunk_table) = build_track_tables(&track_clip_results)?;
    let all_chunks: Vec<Vec<u8>> = track_clip_results
        .into_iter()
        .flat_map(|res| res.chunks)
        .collect();

    let out_file = fs::File::create(&output).context("Failed to create output file")?;
    let mut writer = SmedWriter::new(out_file);
    writer.write_all(&manifest, &track_table, &chunk_table, &all_chunks)?;
    drop(writer);
    check_written_file(&output)?;

    println!(
        "Successfully created clip with {} tracks: {:?}",
        final_track_count, output
    );
    Ok(())
}

struct TrackClipData {
    track_id: u32,
    codec: String,
    proofs: Vec<signmedia::models::MerkleProof>,
    chunks: Vec<Vec<u8>>,
}

fn build_track_tables(
    tracks_data: &[TrackClipData],
) -> Result<(Vec<TrackTableEntry>, Vec<ChunkTableEntry>)> {
    let mut track_table = Vec::new();
    let mut chunk_table = Vec::new();
    let mut current_offset = 0u64;

    for data in tracks_data {
        for (index, chunk) in data.chunks.iter().enumerate() {
            let size = chunk.len() as u64;
            let proof = &data.proofs[index];
            chunk_table.push(ChunkTableEntry {
                track_id: data.track_id,
                chunk: TrackChunkIndexEntry {
                    chunk_index: proof.chunk_index,
                    pts: proof.pts,
                    offset: current_offset,
                    size,
                },
            });
            current_offset += size;
        }

        let max_chunk_size = data
            .chunks
            .iter()
            .map(|chunk| chunk.len() as u64)
            .max()
            .unwrap_or(0);
        track_table.push(TrackTableEntry {
            track_id: data.track_id,
            codec: data.codec.clone(),
            total_chunks: data.chunks.len() as u64,
            chunk_size: max_chunk_size,
            chunk_index_count: data.chunks.len() as u64,
        });
    }
    Ok((track_table, chunk_table))
}
