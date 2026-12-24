//! Archives as BagIt bags (RFC 8493) in a tar file, with an optional CMS signature.
//!
//! Both are common formats, so the contents stay readable without SignMedia:
//! `tar -xf`, then `sha256sum -c manifest-sha256.txt`. Files are streamed, never held
//! in memory as a whole. The layout is described in `docs/archive-profile.md`.

use crate::archive::legacy::{validate_object_name, ArchivalPackage};
use crate::c2pa_backend::{supported_format, verify_file};
use crate::provenance::{IntegrityStatus, Outcome, TrustStatus};
use crate::trust::credentials::{common_name, verify_chain, Credential};
use crate::trust::policy::TrustConfig;
use anyhow::{bail, ensure, Context, Result};
use openssl::pkcs7::{Pkcs7, Pkcs7Flags};
use openssl::pkey::PKey;
use openssl::stack::Stack;
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::X509;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};

pub const PROFILE: &str = "signmedia-archive-v3";
const DECLARATION: &str = "BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n";
const PAYLOAD_MANIFEST: &str = "manifest-sha256.txt";
const TAG_MANIFEST: &str = "tagmanifest-sha256.txt";
const SIGNATURE: &str = "tagmanifest-sha256.txt.p7s";
const INDEX: &str = "signmedia.json";
/// Files outside `data/` are held in memory.
const MAX_TAG_FILE: u64 = 16 * 1024 * 1024;
const MAX_FILES: usize = 10_000;

/// What goes into an archive.
pub struct Contents<'a> {
    pub media: &'a Path,
    pub attachments: &'a [PathBuf],
    /// A trust configuration, stored with the files that it names.
    pub trust: Option<&'a Path>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveReport {
    pub outcome: Outcome,
    pub format: String,
    pub verified_files: usize,
    /// Signature over the inventory. This is not the signature of the media.
    pub signature: IntegrityStatus,
    pub signer: Option<String>,
    pub signer_trust: TrustStatus,
    pub details: Vec<String>,
}

enum Source {
    File(PathBuf),
    Bytes(Vec<u8>),
}

impl Source {
    fn open(&self) -> Result<(Box<dyn Read + '_>, u64)> {
        Ok(match self {
            Self::File(path) => {
                let file = File::open(path).with_context(|| format!("Failed to open {:?}", path))?;
                let metadata = file.metadata()?;
                ensure!(metadata.is_file(), "{:?} is not a file", path);
                (Box::new(BufReader::new(file)), metadata.len())
            }
            Self::Bytes(bytes) => (Box::new(bytes.as_slice()), bytes.len() as u64),
        })
    }
}

/// Copies and hashes, and fails if a file changes size on the way.
struct Hashing<R> {
    inner: R,
    hasher: Sha256,
    length: u64,
}

impl<R: Read> Hashing<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            length: 0,
        }
    }

    fn finish(self) -> (String, u64) {
        (hex::encode(self.hasher.finalize()), self.length)
    }
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.hasher.update(&buffer[..count]);
        self.length += count as u64;
        Ok(count)
    }
}

fn plain_name(path: &Path) -> Result<String> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .with_context(|| format!("{:?} has no usable file name", path))?;
    validate_object_name(name)?;
    Ok(name.to_string())
}

/// Writes an archive. The media must verify first, so that no broken file is preserved
/// by mistake. An existing output file is never replaced.
pub fn pack(contents: &Contents, credential: Option<&Credential>, output: &Path) -> Result<()> {
    ensure!(!output.exists(), "{:?} already exists", output);
    let now = chrono::Utc::now();
    let trust = match contents.trust {
        Some(path) => TrustConfig::load(path)?,
        None => TrustConfig::default(),
    };
    let report = verify_file(contents.media, &trust, now)?;
    ensure!(
        !matches!(report.outcome, Outcome::Invalid | Outcome::Absent | Outcome::Unsupported),
        "{:?} was not archived, because its credentials are {:?}: {}",
        contents.media,
        report.outcome,
        report.details.join("; ")
    );

    let mut payload: Vec<(String, &str, Source)> = Vec::new();
    let media = format!("data/media/{}", plain_name(contents.media)?);
    payload.push((media.clone(), "signed-media", Source::File(contents.media.into())));
    let store = c2pa::jumbf_io::load_jumbf_from_stream(
        supported_format(contents.media)?,
        &mut BufReader::new(File::open(contents.media)?),
    )?;
    payload.push((
        "data/c2pa/manifest-store.c2pa".into(),
        "c2pa-manifest-store",
        Source::Bytes(store),
    ));
    payload.push((
        "data/report.json".into(),
        "validation-report-at-packing",
        Source::Bytes(serde_json::to_vec_pretty(&report)?),
    ));
    for path in contents.attachments {
        payload.push((
            format!("data/attachments/{}", plain_name(path)?),
            "attachment",
            Source::File(path.clone()),
        ));
    }
    if let Some(path) = contents.trust {
        add_trust(path, &mut payload)?;
    }
    let mut names = HashSet::new();
    for (name, _, _) in &payload {
        ensure!(names.insert(name.to_lowercase()), "Two files would be called {:?}", name);
    }

    let mut hashes = Vec::new();
    let mut octets = 0;
    for (name, _, source) in &payload {
        let mut reader = Hashing::new(source.open()?.0);
        std::io::copy(&mut reader, &mut std::io::sink())?;
        let (hash, length) = reader.finish();
        octets += length;
        hashes.push((name.clone(), hash));
    }
    let index = json!({
        "profile": PROFILE,
        "media": media,
        "files": payload
            .iter()
            .map(|(name, role, _)| json!({ "path": name, "role": role }))
            .collect::<Vec<_>>()
    });
    let info = format!(
        "Bagging-Date: {}\nPayload-Oxum: {}.{}\nBag-Software-Agent: SignMedia {}\n\
         SignMedia-Profile: {PROFILE}\n",
        now.format("%Y-%m-%d"),
        octets,
        payload.len(),
        env!("CARGO_PKG_VERSION")
    );
    let mut tags: Vec<(&str, Vec<u8>)> = vec![
        ("bagit.txt", DECLARATION.into()),
        ("bag-info.txt", info.into_bytes()),
        (PAYLOAD_MANIFEST, manifest_text(&hashes).into_bytes()),
        (INDEX, serde_json::to_vec_pretty(&index)?),
    ];
    let tag_hashes: Vec<(String, String)> = tags
        .iter()
        .map(|(name, bytes)| (name.to_string(), hex::encode(Sha256::digest(bytes))))
        .collect();
    let tag_manifest = manifest_text(&tag_hashes).into_bytes();
    if let Some(credential) = credential {
        tags.push((SIGNATURE, sign(&tag_manifest, credential)?));
    }
    tags.push((TAG_MANIFEST, tag_manifest));

    let directory = output
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut target = tempfile::NamedTempFile::new_in(directory)?;
    {
        let mut writer = BufWriter::new(target.as_file_mut());
        let mut tar = tar::Builder::new(&mut writer);
        let mut append = |name: &str, source: &Source, expected: Option<&str>| -> Result<()> {
            let (reader, length) = source.open()?;
            let mut header = tar::Header::new_ustar();
            header.set_size(length);
            header.set_mode(0o644);
            header.set_mtime(now.timestamp() as u64);
            let mut reader = Hashing::new(reader.take(length));
            tar.append_data(&mut header, format!("archive/{name}"), &mut reader)?;
            let (hash, copied) = reader.finish();
            ensure!(
                copied == length && expected.is_none_or(|expected| expected == hash),
                "{} changed while it was being archived",
                name
            );
            Ok(())
        };
        // The inventory comes first, so readers know what to expect.
        for (name, bytes) in tags {
            append(name, &Source::Bytes(bytes), None)?;
        }
        for ((name, _, source), (_, hash)) in payload.iter().zip(&hashes) {
            append(name, source, Some(hash))?;
        }
        tar.finish()?;
        drop(tar);
        writer.flush()?;
    }
    target.as_file().sync_all()?;
    let file = target.persist_noclobber(output)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
    }
    drop(file);
    Ok(())
}

/// Adds a trust configuration and its files, with paths that work inside the archive.
fn add_trust(path: &Path, payload: &mut Vec<(String, &str, Source)>) -> Result<()> {
    let base = path.parent().unwrap_or(Path::new("."));
    let mut config: TrustConfig = serde_json::from_slice(&fs::read(path)?)?;
    let mut files: Vec<&mut PathBuf> = Vec::new();
    for list in [
        &mut config.signer_anchors,
        &mut config.tsa_anchors,
        &mut config.identity_anchors,
        &mut config.status_records,
    ] {
        files.extend(list.iter_mut());
    }
    files.extend(config.device_anchors.iter_mut().map(|anchor| &mut anchor.file));
    for (index, file) in files.into_iter().enumerate() {
        let name = format!("{}-{}", index + 1, plain_name(file)?);
        payload.push((
            format!("data/trust/{name}"),
            "trust-material",
            Source::File(base.join(&*file)),
        ));
        *file = name.into();
    }
    payload.push((
        "data/trust/trust.json".into(),
        "trust-configuration",
        Source::Bytes(serde_json::to_vec_pretty(&config)?),
    ));
    Ok(())
}

fn manifest_text(hashes: &[(String, String)]) -> String {
    hashes
        .iter()
        .map(|(name, hash)| format!("{hash}  {}\n", name.replace('%', "%25")))
        .collect()
}

fn parse_manifest(bytes: &[u8]) -> Result<BTreeMap<String, String>> {
    let text = std::str::from_utf8(bytes).context("A BagIt manifest is not UTF-8")?;
    let mut entries = BTreeMap::new();
    for line in text.lines().filter(|line| !line.is_empty()) {
        let (hash, name) = line
            .split_once(char::is_whitespace)
            .context("Malformed BagIt manifest line")?;
        ensure!(
            hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
            "Malformed checksum in a BagIt manifest"
        );
        let name = name.trim_start().trim_start_matches('*');
        let name = name.replace("%0D", "\r").replace("%0A", "\n").replace("%25", "%");
        ensure!(
            entries.insert(name.clone(), hash.to_ascii_lowercase()).is_none(),
            "{:?} is listed twice",
            name
        );
    }
    Ok(entries)
}

fn sign(data: &[u8], credential: &Credential) -> Result<Vec<u8>> {
    let mut chain = X509::stack_from_pem(&credential.chain_pem)?.into_iter();
    let leaf = chain.next().context("No signing certificate")?;
    let mut others = Stack::new()?;
    for certificate in chain {
        others.push(certificate)?;
    }
    let key = PKey::private_key_from_pem(&credential.key_pem)?;
    let flags = Pkcs7Flags::DETACHED | Pkcs7Flags::BINARY;
    let signature = Pkcs7::sign(&leaf, &key, &others, data, flags)
        .context("Could not sign the archive (use an EC or RSA key)")?;
    Ok(signature.to_der()?)
}

/// Checks the CMS signature. Whether its certificate is trusted is a separate matter.
fn check_signature(signature: &[u8], data: &[u8]) -> Result<Vec<X509>> {
    let signature = Pkcs7::from_der(signature).context("Unreadable signature")?;
    let none = Stack::new()?;
    let store = X509StoreBuilder::new()?.build();
    let flags = Pkcs7Flags::DETACHED | Pkcs7Flags::BINARY | Pkcs7Flags::NOVERIFY;
    signature
        .verify(&none, &store, Some(data), None, flags)
        .context("The archive's signature does not match its inventory")?;
    let signers = signature.signers(&none, Pkcs7Flags::empty())?;
    let leaf = signers.get(0).context("The archive's signature names no signer")?;
    let mut chain = vec![leaf.to_owned()];
    let extra = signature.signed().and_then(|signed| signed.certificates());
    for certificate in extra.into_iter().flatten() {
        if certificate.to_der()? != leaf.to_der()? {
            chain.push(certificate.to_owned());
        }
    }
    Ok(chain)
}

fn is_legacy(path: &Path) -> Result<bool> {
    let mut first = [0u8];
    let count = File::open(path)
        .with_context(|| format!("Failed to open {:?}", path))?
        .read(&mut first)?;
    Ok(count == 1 && first[0] == b'{')
}

/// Checks an archive without unpacking it. The media's own credentials are checked by
/// `verify`, once it is unpacked.
pub fn verify(path: &Path, trust: &TrustConfig) -> Result<ArchiveReport> {
    if is_legacy(path)? {
        return Ok(verify_legacy(path));
    }
    Ok(match read(path, None) {
        Ok(bag) => bag.report(trust),
        Err(error) => invalid(PROFILE, error),
    })
}

fn invalid(format: &str, error: anyhow::Error) -> ArchiveReport {
    ArchiveReport {
        outcome: Outcome::Invalid,
        format: format.into(),
        verified_files: 0,
        signature: IntegrityStatus::Absent,
        signer: None,
        signer_trust: TrustStatus::Unknown,
        details: vec![format!("{error:#}")],
    }
}

fn verify_legacy(path: &Path) -> ArchiveReport {
    match ArchivalPackage::unpack_from_file(path) {
        Ok(package) => ArchiveReport {
            outcome: Outcome::Valid,
            verified_files: 2,
            ..ArchiveReport {
                format: package.inventory.format_version,
                details: vec!["Old archive format. Its hashes are not signed".into()],
                ..invalid("", anyhow::anyhow!(""))
            }
        },
        Err(error) => invalid("smed-archive", error),
    }
}

/// Checks an archive and unpacks it into a directory that must not exist yet.
///
/// Nothing appears at `output` unless every file matched the inventory.
pub fn unpack(path: &Path, output: &Path) -> Result<()> {
    ensure!(
        fs::symlink_metadata(output).is_err(),
        "{:?} already exists. Choose a new directory",
        output
    );
    let parent = output
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let temp = tempfile::Builder::new().prefix(".unpack-").tempdir_in(parent)?;
    if is_legacy(path)? {
        ArchivalPackage::unpack_from_file(path)?.unpack_and_extract(temp.path())?;
    } else {
        let bag = read(path, Some(temp.path()))?;
        if let Some(Err(error)) = bag.signature {
            return Err(error);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755))?;
    }
    let temp = temp.keep();
    if let Err(error) = fs::rename(&temp, output) {
        let _ = fs::remove_dir_all(&temp);
        return Err(error).with_context(|| format!("Could not create {:?}", output));
    }
    Ok(())
}

struct Bag {
    files: usize,
    signature: Option<Result<Vec<X509>>>,
    details: Vec<String>,
}

impl Bag {
    fn report(self, trust: &TrustConfig) -> ArchiveReport {
        let mut report = ArchiveReport {
            outcome: Outcome::Valid,
            format: PROFILE.into(),
            verified_files: self.files,
            signature: IntegrityStatus::Absent,
            signer: None,
            signer_trust: TrustStatus::Unknown,
            details: self.details,
        };
        let anchors = &trust.loaded.c2pa_signer_pem;
        match self.signature {
            None if !anchors.trim().is_empty() => {
                report.outcome = Outcome::PolicyFailed;
                report.details.push("A signed archive is required".into());
            }
            None => {}
            Some(Err(error)) => {
                report.outcome = Outcome::Invalid;
                report.signature = IntegrityStatus::Invalid;
                report.details.push(format!("{error:#}"));
            }
            Some(Ok(chain)) => {
                report.signature = IntegrityStatus::Verified;
                report.signer = Some(common_name(&chain[0]));
                if !anchors.trim().is_empty() {
                    report.signer_trust = TrustStatus::Trusted;
                    if let Err(error) = verify_chain(&chain, anchors) {
                        report.signer_trust = TrustStatus::Untrusted;
                        report.outcome = Outcome::PolicyFailed;
                        report.details.push(format!("{error:#}"));
                    }
                }
            }
        }
        report
    }
}

/// Turns a tar entry's name into a path inside the bag, or refuses it.
fn safe_name(raw: &Path) -> Result<Option<String>> {
    let mut parts = Vec::new();
    for component in raw.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => {
                let part = part.to_str().context("A file name is not UTF-8")?;
                validate_object_name(part)?;
                // Reserved or special on Windows.
                ensure!(!part.contains(':'), "Unsafe file name {:?}", part);
                parts.push(part);
            }
            _ => bail!("Unsafe path {:?} in the archive", raw),
        }
    }
    // The first part is the bag's own directory.
    Ok((parts.len() > 1).then(|| parts[1..].join("/")))
}

/// Reads a bag once from start to end, checks it, and writes the files to `target`.
fn read(path: &Path, target: Option<&Path>) -> Result<Bag> {
    let mut archive = tar::Archive::new(BufReader::new(File::open(path)?));
    let mut hashes: BTreeMap<String, (String, u64)> = BTreeMap::new();
    let mut tags: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut seen = HashSet::new();
    let mut root = None;
    for entry in archive.entries().context("This is not a SignMedia archive")? {
        let mut entry = entry.context("The archive is damaged or cut short")?;
        let raw = entry.path()?.into_owned();
        let name = safe_name(&raw)?;
        let top = raw.components().find(|c| matches!(c, Component::Normal(_)));
        let top = top.map(|c| c.as_os_str().to_owned());
        ensure!(
            root.get_or_insert_with(|| top.clone()) == &top,
            "The archive holds more than one bag"
        );
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            continue;
        }
        // Links and special files could point outside the target directory.
        ensure!(kind.is_file(), "{:?} is not a regular file", raw);
        let name = name.with_context(|| format!("{:?} is outside the bag", raw))?;
        ensure!(seen.insert(name.to_lowercase()), "{:?} appears twice", name);
        ensure!(seen.len() <= MAX_FILES, "The archive has too many files");

        let is_tag = !name.starts_with("data/");
        ensure!(!is_tag || entry.size() <= MAX_TAG_FILE, "{:?} is too large", name);
        let declared = entry.size();
        let mut reader = Hashing::new(&mut entry);
        if is_tag {
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes)?;
            if let Some(target) = target {
                create(target, &name)?.write_all(&bytes)?;
            }
            tags.insert(name.clone(), bytes);
        } else if let Some(target) = target {
            std::io::copy(&mut reader, &mut create(target, &name)?)?;
        } else {
            std::io::copy(&mut reader, &mut std::io::sink())?;
        }
        let (hash, length) = reader.finish();
        ensure!(length == declared, "The archive is cut short");
        hashes.insert(name, (hash, length));
    }

    let tag = |name: &str| tags.get(name).with_context(|| format!("The archive has no {name}"));
    ensure!(tag("bagit.txt")?.starts_with(b"BagIt-Version: "), "Malformed bagit.txt");
    let payload = parse_manifest(tag(PAYLOAD_MANIFEST)?)?;
    let tag_manifest = tag(TAG_MANIFEST)?;
    let listed = parse_manifest(tag_manifest)?;
    ensure!(
        listed.contains_key(PAYLOAD_MANIFEST) && listed.contains_key(INDEX),
        "The inventory does not cover its own lists"
    );
    for (name, expected) in payload.iter().chain(&listed) {
        let (actual, _) = hashes.get(name).with_context(|| format!("{name:?} is missing"))?;
        ensure!(actual == expected, "{:?} was changed", name);
    }
    let mut details = Vec::new();
    let mut octets = 0;
    for (name, (_, length)) in &hashes {
        if name.starts_with("data/") {
            ensure!(payload.contains_key(name), "{:?} is not in the inventory", name);
            octets += length;
        } else if !listed.contains_key(name) && ![TAG_MANIFEST, SIGNATURE].contains(&name.as_str())
        {
            details.push(format!("{name:?} is an extra file that the inventory does not cover"));
        }
    }
    if payload.keys().any(|name| name.ends_with("/pq-receipt.json")) {
        details.push(
            "The archive has a post-quantum receipt. It is experimental and was not checked"
                .into(),
        );
    }
    let oxum = tags
        .get("bag-info.txt")
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .and_then(|text| text.lines().find_map(|line| line.strip_prefix("Payload-Oxum: ")));
    if let Some(oxum) = oxum {
        ensure!(
            oxum.trim() == format!("{octets}.{}", payload.len()),
            "The archive is incomplete"
        );
    }
    let index: serde_json::Value = serde_json::from_slice(tag(INDEX)?)?;
    ensure!(index["profile"] == PROFILE, "Unsupported archive profile {}", index["profile"]);
    Ok(Bag {
        files: payload.len() + listed.len(),
        signature: tags.get(SIGNATURE).map(|bytes| check_signature(bytes, tag_manifest)),
        details,
    })
}

fn create(target: &Path, name: &str) -> Result<File> {
    let path = target.join(name);
    fs::create_dir_all(path.parent().context("No directory")?)?;
    // `target` is a new directory of ours, so nothing can be there already.
    Ok(File::options().write(true).create_new(true).open(path)?)
}
