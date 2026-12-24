//! Full verification of SignMedia manifests, containers and extracted media.
//!
//! Every function here fails closed: `Ok` means each listed property was checked.

use crate::codec::{normalize_codec, split_nal_units, DemuxedStream};
use crate::container::{tracks_of, SmedReader};
use crate::crypto::{self, Hash, MerkleTree};
use crate::models::{
    ClipMapping, DerivativeWorkDescriptor, ManifestContent, OriginalWorkDescriptor, SignedManifest,
    TrackChunkIndexEntry, TrackMetadata,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use ed25519_dalek::{Signature, VerifyingKey};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek};

/// Longest accepted chain of clips of clips.
pub const MAX_ANCESTRY: usize = 32;

/// The hash that every manifest signature covers.
pub fn hash_manifest_content(content: &ManifestContent) -> Result<Hash> {
    Ok(crypto::hash_data(&serde_json::to_vec(content)?))
}

fn verify_signature_hex(hash: &Hash, signature: &str, public_key: &str) -> Result<()> {
    let key = crypto::decode_hash(public_key).context("Malformed public key")?;
    let key = VerifyingKey::from_bytes(&key).context("Invalid public key")?;
    let signature: [u8; 64] = hex::decode(signature)
        .context("Malformed signature")?
        .try_into()
        .map_err(|_| anyhow!("Invalid signature size"))?;
    ensure!(
        crypto::verify_signature(hash, &Signature::from_bytes(&signature), &key),
        "Signature verification failed for key {}",
        public_key
    );
    Ok(())
}

/// Keys that the manifest's own claims say must have signed it.
fn claimed_signers(content: &ManifestContent) -> Result<Vec<&str>> {
    match content {
        ManifestContent::Original(owd) => {
            ensure!(!owd.authors.is_empty(), "Manifest names no author");
            Ok(owd.authors.iter().map(|a| a.author_id.as_str()).collect())
        }
        ManifestContent::Derivative(dwd) => Ok(vec![dwd.clipper_id.as_str()]),
    }
}

/// Verifies every signature, and that the people the manifest names are the ones
/// who signed it. `ttp_key` additionally requires that co-signature.
pub fn verify_manifest_signatures(manifest: &SignedManifest, ttp_key: Option<&str>) -> Result<()> {
    let hash = hash_manifest_content(&manifest.content)?;
    for entry in &manifest.signatures {
        verify_signature_hex(&hash, &entry.signature, &entry.public_key)?;
    }
    let has_signed = |key: &str| {
        manifest
            .signatures
            .iter()
            .any(|entry| entry.public_key.eq_ignore_ascii_case(key))
    };
    for signer in claimed_signers(&manifest.content)? {
        ensure!(
            has_signed(signer),
            "The manifest names {} but carries no signature from that key",
            signer
        );
    }
    if let Some(ttp_key) = ttp_key {
        ensure!(
            has_signed(ttp_key),
            "Missing Trusted Third Party (TTP) signature from {}",
            ttp_key
        );
    }
    Ok(())
}

fn verify_original_descriptor(owd: &OriginalWorkDescriptor) -> Result<()> {
    if let Some(expected) = &owd.authorship_fingerprint {
        ensure!(
            *expected == crypto::compute_authorship_fingerprint(&owd.authors),
            "Authorship metadata does not match its fingerprint"
        );
    }
    let mut ids = HashSet::new();
    for track in &owd.tracks {
        ensure!(ids.insert(track.track_id), "Duplicate track {}", track.track_id);
    }
    Ok(())
}

/// Checks a clip's proofs against the original's Merkle root, without the media.
fn verify_mapping(owd: &OriginalWorkDescriptor, mapping: &ClipMapping) -> Result<()> {
    let track = owd
        .tracks
        .iter()
        .find(|track| track.track_id == mapping.track_id)
        .with_context(|| format!("Track {} is not in the original work", mapping.track_id))?;
    let root = crypto::decode_hash(&track.merkle_root).context("Invalid original root")?;
    let (start, end) = (mapping.start_chunk_index, mapping.end_chunk_index);
    ensure!(
        start < end && end <= track.total_chunks,
        "Track {} has an invalid clip range {}..{}",
        track.track_id,
        start,
        end
    );
    ensure!(
        mapping.proofs.len() as u64 == end - start,
        "Track {} claims chunks {}..{} but carries {} proofs",
        track.track_id,
        start,
        end,
        mapping.proofs.len()
    );
    let signed_entries: HashMap<u64, &TrackChunkIndexEntry> = track
        .chunk_index
        .iter()
        .map(|entry| (entry.chunk_index, entry))
        .collect();
    for (index, proof) in (start..end).zip(&mapping.proofs) {
        ensure!(
            proof.chunk_index == index,
            "Track {} has a proof for chunk {} where chunk {} belongs",
            track.track_id,
            proof.chunk_index,
            index
        );
        ensure!(
            crypto::verify_proof_at(root, proof, track.total_chunks),
            "Merkle proof verification failed for chunk {} of track {}",
            index,
            track.track_id
        );
        if let Some(signed) = signed_entries.get(&index) {
            ensure!(
                (proof.pts.is_none() || proof.pts == signed.pts)
                    && (proof.chunk_size == 0 || proof.chunk_size == signed.size),
                "Chunk {} of track {} has a different time or size than the original",
                index,
                track.track_id
            );
        }
    }
    Ok(())
}

/// The clips this work was cut from, oldest first.
///
/// Each parent carries its own ancestry, so only the last entry is needed. Files
/// from older versions repeat the whole chain; the copies must then agree.
pub fn ancestor_chain(dwd: &DerivativeWorkDescriptor) -> Result<Vec<&SignedManifest>> {
    let mut chain = Vec::new();
    let mut current = dwd;
    while let Some((parent, earlier)) = current.ancestry.split_last() {
        chain.push(parent);
        ensure!(
            chain.len() <= MAX_ANCESTRY,
            "The clip has more than {} ancestors",
            MAX_ANCESTRY
        );
        let ManifestContent::Derivative(parent_dwd) = &parent.content else {
            ensure!(earlier.is_empty(), "Ancestry continues past the original work");
            break;
        };
        ensure!(
            earlier.is_empty()
                || serde_json::to_vec(earlier)? == serde_json::to_vec(&parent_dwd.ancestry)?,
            "Ancestry list disagrees with the parent clip's own ancestry"
        );
        current = parent_dwd;
    }
    chain.reverse();
    Ok(chain)
}

/// Verifies the original author's signature, every ancestor, and that each clip
/// only uses chunks its parent actually had.
pub fn verify_lineage(dwd: &DerivativeWorkDescriptor, ttp_key: Option<&str>) -> Result<()> {
    let original = &dwd.original_owd;
    verify_original_descriptor(original)?;
    let author = original
        .authors
        .first()
        .context("The original work names no author")?;
    let original_hash = hash_manifest_content(&ManifestContent::Original(original.clone()))?;
    verify_signature_hex(&original_hash, &dwd.original_signature, &author.author_id)
        .context("Original author signature verification failed")?;

    verify_clip_descriptor(dwd)?;
    let mut child = dwd;
    for (depth, ancestor) in ancestor_chain(dwd)?.into_iter().enumerate().rev() {
        let label = || format!("Ancestor {}", depth + 1);
        verify_manifest_signatures(ancestor, ttp_key).with_context(label)?;
        match &ancestor.content {
            ManifestContent::Original(owd) => {
                let hash = hash_manifest_content(&ManifestContent::Original(owd.clone()))?;
                ensure!(hash == original_hash, "Ancestry names a different original work");
            }
            ManifestContent::Derivative(parent) => {
                let hash =
                    hash_manifest_content(&ManifestContent::Original(parent.original_owd.clone()))?;
                ensure!(hash == original_hash, "Ancestry names a different original work");
                verify_clip_descriptor(parent).with_context(label)?;
                for mapping in &child.clip_mappings {
                    let is_covered = parent.clip_mappings.iter().any(|candidate| {
                        candidate.track_id == mapping.track_id
                            && candidate.start_chunk_index <= mapping.start_chunk_index
                            && candidate.end_chunk_index >= mapping.end_chunk_index
                    });
                    ensure!(
                        is_covered,
                        "Track {} uses chunks that its parent clip does not contain",
                        mapping.track_id
                    );
                }
                child = parent;
            }
        }
    }
    Ok(())
}

fn verify_clip_descriptor(dwd: &DerivativeWorkDescriptor) -> Result<()> {
    if let Some(expected) = &dwd.authorship_fingerprint {
        ensure!(
            *expected == crypto::compute_derivative_fingerprint(&dwd.clipper_id),
            "Clip authorship metadata does not match its fingerprint"
        );
    }
    ensure!(!dwd.clip_mappings.is_empty(), "Clip contains no chunks");
    let mut ids = HashSet::new();
    for mapping in &dwd.clip_mappings {
        ensure!(ids.insert(mapping.track_id), "Duplicate track {}", mapping.track_id);
        verify_mapping(&dwd.original_owd, mapping)?;
    }
    Ok(())
}

/// Verifies everything a manifest claims that can be checked without the media.
pub fn verify_manifest(manifest: &SignedManifest, ttp_key: Option<&str>) -> Result<()> {
    verify_manifest_signatures(manifest, ttp_key)?;
    match &manifest.content {
        ManifestContent::Original(owd) => verify_original_descriptor(owd),
        ManifestContent::Derivative(dwd) => verify_lineage(dwd, ttp_key),
    }
}

/// Where one track's chunks are stored, in playback (chunk index) order.
#[derive(Debug, Clone)]
pub struct TrackLayout {
    pub track: TrackMetadata,
    pub entries: Vec<TrackChunkIndexEntry>,
}

/// Locates each track's chunks in the container.
///
/// The container index is not signed, so this alone proves nothing about the data.
pub fn resolve_layout<R: Read + Seek>(reader: &SmedReader<R>) -> Result<Vec<TrackLayout>> {
    verify_track_table(reader)?;
    let tracks = tracks_of(&reader.manifest);
    let mut layouts = Vec::new();
    match &reader.manifest.content {
        ManifestContent::Original(_) => {
            for track in tracks {
                let entries = match reader.chunk_index_for_track(track.track_id) {
                    Some(entries) => entries.clone(),
                    None if !track.chunk_index.is_empty() => track.chunk_index.clone(),
                    None => sequential_entries(track, reader.data_len())?,
                };
                layouts.push((track, entries));
            }
        }
        ManifestContent::Derivative(dwd) => {
            let mut offset = 0u64;
            for mapping in &dwd.clip_mappings {
                let track = tracks
                    .iter()
                    .find(|track| track.track_id == mapping.track_id)
                    .with_context(|| format!("Unknown track {}", mapping.track_id))?;
                let mut entries = Vec::new();
                for proof in &mapping.proofs {
                    entries.push(TrackChunkIndexEntry {
                        chunk_index: proof.chunk_index,
                        pts: proof.pts,
                        offset,
                        size: proof.chunk_size,
                    });
                    offset = offset
                        .checked_add(proof.chunk_size)
                        .context("Clip size overflows")?;
                }
                if let Some(indexed) = reader.chunk_index_for_track(track.track_id) {
                    entries = indexed.clone();
                }
                layouts.push((track, entries));
            }
        }
    }
    for track_id in reader.chunk_index.keys() {
        ensure!(
            layouts.iter().any(|(track, _)| track.track_id == *track_id),
            "Container index lists track {}, which the manifest does not",
            track_id
        );
    }
    Ok(layouts
        .into_iter()
        .map(|(track, mut entries)| {
            entries.sort_by_key(|entry| entry.chunk_index);
            TrackLayout {
                track: track.clone(),
                entries,
            }
        })
        .collect())
}

/// The track table repeats signed facts, so it must agree with them.
fn verify_track_table<R: Read + Seek>(reader: &SmedReader<R>) -> Result<()> {
    let mut seen = HashSet::new();
    for entry in &reader.track_table {
        ensure!(seen.insert(entry.track_id), "Track table lists track {} twice", entry.track_id);
        let signed = tracks_of(&reader.manifest)
            .iter()
            .find(|track| track.track_id == entry.track_id)
            .with_context(|| format!("Track table lists unknown track {}", entry.track_id))?;
        let expected = match &reader.manifest.content {
            ManifestContent::Original(_) => signed.total_chunks,
            ManifestContent::Derivative(dwd) => dwd
                .clip_mappings
                .iter()
                .filter(|mapping| mapping.track_id == entry.track_id)
                .map(|mapping| mapping.proofs.len() as u64)
                .sum(),
        };
        ensure!(
            entry.codec == signed.codec && entry.total_chunks == expected,
            "Track table disagrees with the manifest about track {}",
            entry.track_id
        );
    }
    Ok(())
}

fn sequential_entries(track: &TrackMetadata, data_len: u64) -> Result<Vec<TrackChunkIndexEntry>> {
    // Each chunk holds at least one byte, which bounds the allocation below.
    ensure!(
        track.total_chunks <= data_len,
        "Track {} claims more chunks than there is data",
        track.track_id
    );
    (0..track.total_chunks)
        .map(|chunk_index| {
            let offset = chunk_index
                .checked_mul(track.chunk_size)
                .context("Track size overflows")?;
            Ok(TrackChunkIndexEntry {
                chunk_index,
                pts: None,
                offset,
                size: track.chunk_size.min(data_len.saturating_sub(offset)),
            })
        })
        .collect()
}

/// Checks that the entries fill the data section exactly: no gaps, overlaps or
/// unsigned bytes left over.
fn verify_no_unsigned_data(layouts: &[TrackLayout], data_len: u64) -> Result<()> {
    let mut ranges: Vec<(u64, u64)> = layouts
        .iter()
        .flat_map(|layout| layout.entries.iter().map(|e| (e.offset, e.size)))
        .collect();
    ranges.sort_unstable();
    let mut position = 0u64;
    for (offset, size) in ranges {
        ensure!(
            offset == position,
            "Track data has unsigned or overlapping bytes at offset {}",
            position.min(offset)
        );
        position = position.checked_add(size).context("Track data overflows")?;
    }
    ensure!(
        position == data_len,
        "Track data has {} unsigned bytes at the end",
        data_len.saturating_sub(position)
    );
    Ok(())
}

/// Verifies a `.smed` container completely: signatures, lineage, and every byte of
/// track data. Returns the verified track layout.
pub fn verify_container<R: Read + Seek>(
    reader: &mut SmedReader<R>,
    ttp_key: Option<&str>,
) -> Result<Vec<TrackLayout>> {
    let manifest = reader.manifest.clone();
    verify_manifest(&manifest, ttp_key)?;
    let layouts = resolve_layout(reader)?;
    verify_no_unsigned_data(&layouts, reader.data_len())?;

    for layout in &layouts {
        let track_id = layout.track.track_id;
        let mut hashes = Vec::with_capacity(layout.entries.len());
        for entry in &layout.entries {
            let chunk = reader.read_variable_chunk(entry.offset, entry.size)?;
            hashes.push(crypto::hash_data(&chunk));
        }
        verify_track_hashes(&manifest, &layout.track, &layout.entries, hashes)
            .with_context(|| format!("Track {} failed verification", track_id))?;
    }
    Ok(layouts)
}

/// Checks a track's index and chunk hashes against what was signed.
fn verify_track_hashes(
    manifest: &SignedManifest,
    track: &TrackMetadata,
    entries: &[TrackChunkIndexEntry],
    hashes: Vec<Hash>,
) -> Result<()> {
    match &manifest.content {
        ManifestContent::Original(_) => {
            ensure!(
                entries.len() as u64 == track.total_chunks,
                "Expected {} chunks, found {}",
                track.total_chunks,
                entries.len()
            );
            for (expected, entry) in (0u64..).zip(entries) {
                ensure!(entry.chunk_index == expected, "Chunk {} is missing", expected);
            }
            if !track.chunk_index.is_empty() {
                let mut signed: Vec<_> = track.chunk_index.iter().collect();
                signed.sort_by_key(|entry| entry.chunk_index);
                let matches = signed.len() == entries.len()
                    && signed.iter().zip(entries).all(|(signed, entry)| {
                        signed.chunk_index == entry.chunk_index
                            && signed.size == entry.size
                            && signed.pts == entry.pts
                    });
                ensure!(matches, "Container index differs from the signed index");
            }
            let root = crypto::decode_hash(&track.merkle_root).context("Invalid Merkle root")?;
            ensure!(MerkleTree::new(hashes).root() == root, "Merkle root mismatch");
        }
        ManifestContent::Derivative(dwd) => {
            let mapping = dwd
                .clip_mappings
                .iter()
                .find(|mapping| mapping.track_id == track.track_id)
                .context("Track is not part of the clip")?;
            ensure!(
                mapping.proofs.len() == entries.len(),
                "Expected {} chunks, found {}",
                mapping.proofs.len(),
                entries.len()
            );
            for ((proof, entry), hash) in mapping.proofs.iter().zip(entries).zip(hashes) {
                ensure!(
                    proof.chunk_index == entry.chunk_index && proof.pts == entry.pts,
                    "Container index differs from the signed clip mapping"
                );
                ensure!(
                    crypto::decode_hash(&proof.hash) == Some(hash),
                    "Integrity mismatch for chunk {}",
                    proof.chunk_index
                );
            }
        }
    }
    Ok(())
}

/// Checks that the streams of an extracted media file are the signed essence.
///
/// Muxing can legitimately change framing bytes for some inputs (for example Opus
/// clips), so an error means "not confirmed", which is not always tampering.
pub fn verify_extracted_streams(
    manifest: &SignedManifest,
    streams: &[DemuxedStream],
) -> Result<()> {
    let tracks: Vec<&TrackMetadata> = match &manifest.content {
        ManifestContent::Original(owd) => {
            let mut tracks: Vec<_> = owd.tracks.iter().collect();
            tracks.sort_by_key(|track| track.track_id);
            tracks
        }
        ManifestContent::Derivative(dwd) => {
            let mut tracks = Vec::new();
            for mapping in &dwd.clip_mappings {
                let track = dwd
                    .original_owd
                    .tracks
                    .iter()
                    .find(|track| track.track_id == mapping.track_id);
                tracks.push(track.with_context(|| format!("Unknown track {}", mapping.track_id))?);
            }
            tracks.sort_by_key(|track| track.track_id);
            tracks
        }
    };
    ensure!(
        !tracks.is_empty() && tracks.len() == streams.len(),
        "The manifest covers {} audio/video tracks but the file has {}",
        tracks.len(),
        streams.len()
    );
    for (track, stream) in tracks.into_iter().zip(streams) {
        let codec = normalize_codec(&track.codec);
        ensure!(
            codec == normalize_codec(&stream.codec_name),
            "Track {} should be {} but is {}",
            track.track_id,
            codec,
            stream.codec_name
        );
        ensure!(
            stream_matches(manifest, track, &codec, &stream.data)?,
            "Track {} ({}) does not match the signed content",
            track.track_id,
            codec
        );
    }
    Ok(())
}

fn stream_matches(
    manifest: &SignedManifest,
    track: &TrackMetadata,
    codec: &str,
    data: &[u8],
) -> Result<bool> {
    let entries: Vec<TrackChunkIndexEntry> = match &manifest.content {
        ManifestContent::Original(_) => {
            let mut entries = track.chunk_index.clone();
            entries.sort_by_key(|entry| entry.chunk_index);
            entries
        }
        ManifestContent::Derivative(dwd) => dwd
            .clip_mappings
            .iter()
            .filter(|mapping| mapping.track_id == track.track_id)
            .flat_map(|mapping| &mapping.proofs)
            .map(|proof| TrackChunkIndexEntry {
                chunk_index: proof.chunk_index,
                pts: proof.pts,
                offset: 0,
                size: proof.chunk_size,
            })
            .collect(),
    };
    let Some(signed_len) = entries
        .iter()
        .try_fold(0u64, |total, entry| total.checked_add(entry.size))
    else {
        bail!("Track size overflows");
    };
    for candidate in framing_candidates(track, codec, data) {
        if candidate.len() as u64 != signed_len {
            continue;
        }
        let mut rest = candidate.as_ref();
        let mut hashes = Vec::with_capacity(entries.len());
        for entry in &entries {
            let (chunk, tail) = rest.split_at(entry.size as usize);
            hashes.push(crypto::hash_data(chunk));
            rest = tail;
        }
        if verify_track_hashes(manifest, track, &entries, hashes).is_ok() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The byte sequences that muxing could have turned into `data`.
///
/// Extraction puts decoder setup data in front of a track that lacks it, which can
/// also shorten the next start code, and muxers drop setup data left at the very
/// end. Undoing that is safe: a candidate only counts if its hashes are the signed ones.
fn framing_candidates<'a>(
    track: &TrackMetadata,
    codec: &str,
    data: &'a [u8],
) -> Vec<Cow<'a, [u8]>> {
    let mut candidates = vec![Cow::Borrowed(data)];
    let Some(setup) = track
        .codec_extradata
        .as_ref()
        .and_then(|extradata| hex::decode(extradata).ok())
        .filter(|setup| !setup.is_empty())
    else {
        return candidates;
    };
    let is_annexb = matches!(codec, "h264" | "h265");
    if is_annexb {
        if let Some(body) = strip_leading_units(data, &setup) {
            candidates.push(Cow::Borrowed(body));
            candidates.push(Cow::Owned([&[0], body].concat()));
        }
        for index in 0..candidates.len() {
            let extended = [candidates[index].as_ref(), setup.as_slice()].concat();
            candidates.push(Cow::Owned(extended));
        }
    } else if let Some(body) = data.strip_prefix(setup.as_slice()) {
        candidates.push(Cow::Borrowed(body));
    }
    candidates
}

/// Drops the NAL units of `setup` from the front of `data`, ignoring differences
/// in start code length.
fn strip_leading_units<'a>(data: &'a [u8], setup: &[u8]) -> Option<&'a [u8]> {
    let mut rest = data;
    for unit in split_nal_units(setup) {
        let code_len = rest.iter().position(|byte| *byte == 1)? + 1;
        if code_len < 3 || rest[..code_len - 1].iter().any(|byte| *byte != 0) {
            return None;
        }
        rest = rest[code_len..].strip_prefix(unit)?;
    }
    rest.starts_with(&[0, 0]).then_some(rest)
}
