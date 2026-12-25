//! Writes media files with C2PA Content Credentials.

use crate::c2pa_backend::metadata::{self, Declared};
use crate::c2pa_backend::{supported_format, verify};
use crate::lineage::{self, ChunkLineage, Inclusion, ParentMedia, RequestedRange};
use crate::media::{self, Cut};
use crate::models::SignedManifest;
use crate::provenance::{hash_manifest_content, manifest_id, IntegrityStatus, TimestampStatus};
use crate::trust::credentials::Credential;
use anyhow::{bail, ensure, Context as _, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use c2pa::{Builder, BuilderIntent, Context, DigitalSourceType};
use serde_json::{json, Value};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;

pub const SMED_EVIDENCE_LABEL: &str = "io.github.dozer404.signmedia.smed-evidence";
const GENERATOR: &str = "SignMedia";

/// Where the file being signed comes from.
#[derive(Debug, Clone, Default)]
pub enum Origin<'a> {
    /// An existing file. It becomes the C2PA parent, whether or not it has credentials.
    #[default]
    Import,
    /// Made from another file, which is named as the parent.
    DerivedFrom(&'a Path),
    /// Newly created, with an IPTC digital source type such as `digitalCapture`. Only
    /// use this when it is known to be true.
    Created(DigitalSourceType),
}

#[derive(Debug, Clone)]
pub struct TimestampOptions {
    pub url: String,
    pub is_required: bool,
    pub timeout_ms: u64,
    pub attempts: u32,
}

/// Everything about a signature except the files.
pub struct SignOptions<'a> {
    pub credential: &'a Credential,
    pub title: Option<String>,
    pub declared: Declared,
    pub timestamp: Option<TimestampOptions>,
    /// A person's own credential and CAWG roles such as `cawg.creator`.
    pub identity: Option<(&'a Credential, Vec<String>)>,
    /// DER-encoded OCSP responses to store with the signature, signer first.
    pub ocsp_responses: Vec<Vec<u8>>,
    /// More custom assertions, as (label, JSON).
    pub assertions: Vec<(String, Value)>,
    /// Replaces the software signer, for example with a hardware token.
    pub signer: Option<c2pa::BoxedSigner>,
}

impl<'a> SignOptions<'a> {
    pub fn new(credential: &'a Credential) -> Self {
        Self {
            credential,
            title: None,
            declared: Declared::default(),
            timestamp: None,
            identity: None,
            ocsp_responses: Vec::new(),
            assertions: Vec::new(),
            signer: None,
        }
    }
}

/// Things the caller should tell the user.
pub type Notes = Vec<String>;

struct Plan<'a> {
    origin: Origin<'a>,
    /// C2PA actions after the opening one.
    actions: Vec<Value>,
    range: Option<RequestedRange>,
    /// A parent that is described instead of read, for `.smed` files.
    described_parent: Option<Value>,
}

/// Signs `input` and writes `output`. The media itself is not re-encoded.
///
/// Video in another container is copied into an MP4 first.
pub fn sign_file(
    input: &Path,
    output: &Path,
    origin: Origin,
    options: SignOptions,
) -> Result<Notes> {
    let format = supported_format(output)?;
    let mut actions = Vec::new();
    let temp = tempfile::tempdir()?;
    let repackaged = temp.path().join("media.mp4");
    let mut source = input;
    if supported_format(input).ok() != Some(format) {
        ensure!(
            format == "video/mp4",
            "{:?} and {:?} are different formats, and SignMedia does not convert images",
            input,
            output
        );
        media::repackage_as_mp4(input, &repackaged)?;
        // C2PA wants this action to name the file it was done to. A new creation has none.
        if !matches!(origin, Origin::Created(_)) {
            actions.push(json!({
                "action": "c2pa.repackaged",
                "description": "Audio and video packets copied into an MP4 container",
                "parameters": { "ingredientIds": ["parent"] }
            }));
        }
        source = &repackaged;
    }
    let mut plan = Plan {
        actions,
        range: None,
        described_parent: None,
        origin,
    };
    if source != input && matches!(plan.origin, Origin::Import) {
        // The parent is the file the user gave, which C2PA may not be able to read.
        plan.described_parent = Some(describe_file(input)?);
    }
    write(source, output, format, plan, options)
}

fn describe_file(path: &Path) -> Result<Value> {
    let mut hasher = blake3::Hasher::new();
    std::io::copy(&mut File::open(path)?, &mut hasher)?;
    Ok(json!({
        "title": file_name(path),
        "format": "application/octet-stream",
        "instance_id": format!("blake3:{}", hasher.finalize().to_hex()),
        "relationship": "parentOf",
        "label": "parent"
    }))
}

/// Cuts a clip out of a signed MP4 and signs it, with the source as C2PA parent.
pub fn clip_file(
    input: &Path,
    output: &Path,
    range: RequestedRange,
    options: SignOptions,
) -> Result<(Cut, Notes)> {
    ensure!(
        supported_format(input)? == "video/mp4" && supported_format(output)? == "video/mp4",
        "Clips are made from an MP4 file and written to an MP4 file"
    );
    let report = verify::verify_file(input, &Default::default(), chrono::Utc::now())?;
    match report.content_integrity {
        IntegrityStatus::Verified if report.outcome != crate::provenance::Outcome::Invalid => {}
        IntegrityStatus::Absent => bail!(
            "{:?} has no Content Credentials. Sign it first, so that the clip can be traced to it",
            input
        ),
        _ => bail!(
            "{:?} does not verify, so it cannot be clipped: {}",
            input,
            report.details.join("; ")
        ),
    }
    let (tracks, skipped) = media::read_tracks(input)?;
    let temp = tempfile::tempdir()?;
    let cut_path = temp.path().join("clip.mp4");
    let cut = media::cut_mp4(input, &tracks, range, &cut_path)?;
    let plan = Plan {
        origin: Origin::DerivedFrom(input),
        actions: vec![json!({
            "action": "c2pa.edited",
            "description": format!(
                "Cut {:.3}s to {:.3}s out of the parent without re-encoding",
                cut.start, cut.end
            )
        })],
        range: Some(range),
        described_parent: None,
    };
    let mut notes = write(&cut_path, output, "video/mp4", plan, options)?;
    notes.extend(skipped.into_iter().map(|stream| format!("Left out: {stream}")));
    Ok((cut, notes))
}

/// Signs the media of a verified `.smed` file, which the caller extracted to
/// `extracted`. The original signed manifest is kept inside the new credentials.
pub fn convert_smed(
    manifest: &SignedManifest,
    extracted: &Path,
    output: &Path,
    mut options: SignOptions,
) -> Result<Notes> {
    let format = supported_format(output)?;
    let content_hash = hex::encode(hash_manifest_content(&manifest.content)?);
    options.assertions.push((
        SMED_EVIDENCE_LABEL.into(),
        json!({
            "version": 1,
            "content_hash": content_hash,
            "manifest_b64": STANDARD.encode(serde_json::to_vec(manifest)?)
        }),
    ));
    let plan = Plan {
        origin: Origin::Import,
        actions: vec![json!({
            "action": "c2pa.repackaged",
            "description": "Copied out of a SignMedia .smed container",
            "parameters": { "ingredientIds": ["parent"] }
        })],
        range: None,
        described_parent: Some(json!({
            "title": format!("SignMedia container {}", manifest_id(&manifest.content)),
            "format": "application/octet-stream",
            "instance_id": format!("blake3:{content_hash}"),
            "relationship": "parentOf",
            "label": "parent"
        })),
    };
    write(extracted, output, format, plan, options)
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "media".into())
}

fn write(
    source: &Path,
    output: &Path,
    format: &str,
    plan: Plan,
    mut options: SignOptions,
) -> Result<Notes> {
    let mut notes = Notes::new();
    // Read the media before signing, so that no half-finished file is left behind.
    let mut chunk_lineage = None;
    if format == "video/mp4" {
        let (tracks, _) = media::read_tracks(source)?;
        ensure!(!tracks.is_empty(), "{:?} has no audio or video", source);
        let mut lineage = ChunkLineage::for_media(&tracks);
        lineage.requested_range = plan.range;
        let parent = match &plan.origin {
            Origin::DerivedFrom(parent) => Some(*parent),
            Origin::Import if plan.described_parent.is_none() => Some(source),
            _ => None,
        };
        if let Some(parent) = parent {
            let start = plan.range.map(|range| i128::from(range.start_us));
            if let Some(note) = link_to_parent(&mut lineage, &tracks, parent, start)? {
                notes.push(note);
            }
        }
        chunk_lineage = Some(lineage);
    }

    let signer = match options.signer.take() {
        Some(signer) => signer,
        None => options
            .credential
            .signer(options.timestamp.as_ref().map(|tsa| tsa.url.clone()))?,
    };
    let result = embed(source, output, format, &plan, &options, &chunk_lineage, signer);
    match (result, &options.timestamp) {
        (Ok(()), _) => {}
        (Err(error), Some(tsa)) if !tsa.is_required => {
            // Try again without the timestamp. If that works, the TSA was the problem.
            embed(
                source,
                output,
                format,
                &plan,
                &options,
                &chunk_lineage,
                options.credential.signer(None)?,
            )?;
            notes.push(format!(
                "No trusted time: {} did not provide a timestamp ({:#})",
                tsa.url, error
            ));
        }
        (Err(error), _) => return Err(error),
    }
    Ok(notes)
}

/// Adds packet proofs if the parent has an index to prove against.
fn link_to_parent(
    lineage: &mut ChunkLineage,
    tracks: &[lineage::MediaTrack],
    parent: &Path,
    start_us: Option<i128>,
) -> Result<Option<String>> {
    if supported_format(parent).ok() != Some("video/mp4") {
        return Ok(None);
    }
    let Some(store) = verify::read_manifest_store(parent, &Default::default())? else {
        return Ok(None);
    };
    let chain = verify::lineage_chain(&store);
    let Some((label, Some(parent_lineage))) = chain.first() else {
        return Ok(Some("The source has no packet index, so exact inclusion cannot be shown".into()));
    };
    let (parent_tracks, _) = media::read_tracks(parent)?;
    // An importer may name any file as the parent, so do not build on unchecked proofs.
    let own = lineage::verify(parent_lineage, &parent_tracks, &chain[1..]);
    if own.result == Inclusion::Invalid {
        return Ok(Some(format!("The source's own packet index is not valid: {}", own.detail)));
    }
    let source = ParentMedia {
        manifest: label.clone(),
        lineage: parent_lineage,
        media: &parent_tracks,
    };
    let ancestor = |label: &str| {
        chain
            .iter()
            .find(|(candidate, _)| candidate == label)
            .and_then(|(_, lineage)| lineage.as_ref())
    };
    let is_exact = lineage::add_sources(lineage, tracks, &source, ancestor, start_us)?;
    Ok((!is_exact).then(|| {
        "This file's packets are not an exact copy of packets in the source (it was probably \
         re-encoded). The source is still named as the parent"
            .into()
    }))
}

fn embed(
    source: &Path,
    output: &Path,
    format: &str,
    plan: &Plan,
    options: &SignOptions,
    chunk_lineage: &Option<ChunkLineage>,
    mut signer: c2pa::BoxedSigner,
) -> Result<()> {
    let signer_has_tsa = signer.time_authority_url().is_some();
    if !options.ocsp_responses.is_empty() {
        signer = c2pa::create_signer::with_ocsp_responses(signer, options.ocsp_responses.clone());
    }
    if let Some((identity, roles)) = &options.identity {
        let roles: Vec<&str> = roles.iter().map(String::as_str).collect();
        signer = c2pa::create_signer::from_x509_identity(
            signer,
            identity.signer(None)?,
            &[metadata::LABEL],
            &roles,
        );
    }

    // Signing reaches the network only for a timestamp, and only the host asked for.
    let mut hosts = Vec::new();
    let mut core = json!({});
    if let Some(tsa) = &options.timestamp {
        let host = tsa
            .url
            .split_once("://")
            .and_then(|(_, rest)| rest.split('/').next())
            .context("The timestamp URL must start with http:// or https://")?;
        hosts.push(host.to_string());
        core["time_stamp_request_attempts"] = json!(tsa.attempts.max(1));
        core["time_stamp_request_timeout_in_ms"] = json!(tsa.timeout_ms);
    }
    core["allowed_network_hosts"] = json!(hosts);
    // The signer vouches for "created" assertions. The SDK would file ours under
    // "gathered", which means that they came from somebody else.
    let mut created: Vec<&str> = crate::KNOWN_ASSERTIONS.to_vec();
    created.push(metadata::LABEL);
    let settings = json!({
        "core": core,
        "builder": { "created_assertion_labels": created },
        "verify": { "remote_manifest_fetch": false, "ocsp_fetch": false }
    });
    let context = Context::new().with_settings(settings.to_string().as_str())?;
    let definition = json!({
        "title": options.title.clone().unwrap_or_else(|| file_name(output)),
        "claim_generator_info": [{ "name": GENERATOR, "version": env!("CARGO_PKG_VERSION") }]
    });
    let mut builder = Builder::from_context(context).with_definition(definition.to_string())?;

    let opened = json!({
        "action": "c2pa.opened",
        "parameters": { "ingredientIds": ["parent"] }
    });
    match &plan.origin {
        Origin::Created(kind) => {
            builder.set_intent(BuilderIntent::Create(kind.clone()));
        }
        Origin::DerivedFrom(parent) => {
            builder.set_intent(BuilderIntent::Edit);
            add_parent(&mut builder, parent)?;
            builder.add_action(opened)?;
        }
        Origin::Import => {
            builder.set_intent(BuilderIntent::Edit);
            match &plan.described_parent {
                Some(description) => {
                    builder.add_ingredient(c2pa::Ingredient::from_json(&description.to_string())?);
                }
                None => add_parent(&mut builder, source)?,
            }
            builder.add_action(opened)?;
        }
    }
    for action in &plan.actions {
        builder.add_action(action)?;
    }
    if let Some(data) = options.declared.to_assertion() {
        builder.add_assertion_json(metadata::LABEL, &data)?;
    } else if options.identity.is_some() {
        bail!("An identity needs a statement to sign, such as --author");
    }
    if let Some(lineage) = chunk_lineage {
        builder.add_assertion(lineage::LABEL, lineage)?;
    }
    for (label, data) in &options.assertions {
        builder.add_assertion(label.as_str(), data)?;
    }

    // Finish next to the output and move it into place, so a failure cannot destroy
    // an existing file.
    let directory = output
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let extension = output.extension().and_then(|ext| ext.to_str()).unwrap_or("tmp");
    let mut target = tempfile::Builder::new()
        .suffix(&format!(".{extension}"))
        .tempfile_in(directory)
        .with_context(|| format!("Cannot write to {:?}", directory))?;
    let mut reader = BufReader::new(File::open(source)?);
    builder
        .sign(signer.as_ref(), format, &mut reader, target.as_file_mut())
        .context("C2PA signing failed")?;

    let report = verify::verify_file(target.path(), &Default::default(), chrono::Utc::now())?;
    ensure!(
        report.outcome == crate::provenance::Outcome::Valid,
        "The signed file does not verify: {}",
        report.details.join("; ")
    );
    ensure!(
        !signer_has_tsa
            || matches!(
                report.timestamp_status,
                TimestampStatus::Trusted | TimestampStatus::Untrusted
            ),
        "The server's timestamp is not valid for this file"
    );
    let file = target.persist(output)?;
    #[cfg(unix)]
    {
        // Temporary files are private. The result should look like any other file.
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    }
    drop(file);
    Ok(())
}

fn add_parent(builder: &mut Builder, path: &Path) -> Result<()> {
    let description = json!({
        "title": file_name(path),
        "relationship": "parentOf",
        "label": "parent"
    });
    let mut stream = BufReader::new(File::open(path)?);
    builder
        .add_ingredient_from_stream(description.to_string(), supported_format(path)?, &mut stream)
        .with_context(|| format!("Could not use {:?} as the source", path))?;
    Ok(())
}
