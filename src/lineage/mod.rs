//! `io.github.dozer404.signmedia.chunk-lineage`: proof that a clip's exact packets come from its
//! C2PA parent, without needing the parent's media.
//!
//! C2PA already says which file a clip was made from and who signed it. This custom
//! assertion only adds what C2PA has no way to express. It is specified in
//! `docs/assertions/chunk-lineage-v1.md`. Tools that do not know it can skip it.

pub mod merkle;

use crate::crypto::{decode_hash, Hash};
use anyhow::{bail, ensure, Context, Result};
use merkle::{Packet, TrackContext};
use serde::{Deserialize, Serialize};

pub const LABEL: &str = "io.github.dozer404.signmedia.chunk-lineage";
pub const VERSION: u32 = 1;
/// Longest chain of clips of clips that carries proofs.
pub const MAX_SOURCES: usize = 32;
pub const MAX_TRACKS: usize = 64;
/// Tracks of a real cut keep their sync to within a packet or so.
const MAX_SYNC_DRIFT_US: i128 = 100_000;

/// An audio or video track with all of its packets, in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaTrack {
    pub codec: String,
    pub is_video: bool,
    pub timebase: (u32, u32),
    pub packets: Vec<Packet>,
    /// Whether each packet can be decoded without earlier ones.
    pub keyframes: Vec<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkLineage {
    pub version: u32,
    pub packet_hash: String,
    pub tree: String,
    /// Commitments to this file's own packets, for clips that will be made from it.
    pub tracks: Vec<TrackRoot>,
    /// Proofs against the parent, then its parent, and so on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<Source>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_range: Option<RequestedRange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackRoot {
    pub track_id: u32,
    pub codec: String,
    /// Numerator and denominator of the timestamp unit, in seconds.
    pub timebase: (u32, u32),
    pub packet_count: u64,
    pub root: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    /// Label of the C2PA manifest that holds the source's own `tracks`.
    pub manifest: String,
    pub tracks: Vec<SourceTrack>,
}

/// Says that all packets of `track_id` are a run of packets in the source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceTrack {
    pub track_id: u32,
    pub source_track_id: u32,
    pub first_packet: u64,
    pub packet_count: u64,
    /// Add this to a timestamp in this file to get the one in the source.
    pub pts_offset: i64,
    pub proof: Vec<String>,
}

/// What the editor asked for. The cut starts at a keyframe, so it can be longer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestedRange {
    pub start_us: u64,
    pub end_us: u64,
}

impl TrackRoot {
    pub fn context(&self) -> TrackContext {
        TrackContext {
            track_id: self.track_id,
            codec: self.codec.clone(),
            timebase: self.timebase,
        }
    }
}

impl ChunkLineage {
    pub fn for_media(media: &[MediaTrack]) -> Self {
        let tracks = (0u32..)
            .zip(media)
            .map(|(track_id, track)| {
                let context = TrackContext {
                    track_id,
                    codec: track.codec.clone(),
                    timebase: track.timebase,
                };
                let leaves = merkle::leaves(&context, 0, &track.packets);
                TrackRoot {
                    track_id,
                    codec: track.codec.clone(),
                    timebase: track.timebase,
                    packet_count: track.packets.len() as u64,
                    root: hex::encode(merkle::root(&context, &leaves)),
                }
            })
            .collect();
        Self {
            version: VERSION,
            packet_hash: "sha-256".into(),
            tree: "blake3-rfc6962-v1".into(),
            tracks,
            sources: Vec::new(),
            requested_range: None,
        }
    }

    fn check_format(&self) -> Result<()> {
        ensure!(
            self.version == VERSION
                && self.packet_hash == "sha-256"
                && self.tree == "blake3-rfc6962-v1",
            "Unsupported chunk lineage version"
        );
        Ok(())
    }

    fn track(&self, track_id: u32) -> Result<&TrackRoot> {
        self.tracks
            .iter()
            .find(|track| track.track_id == track_id)
            .with_context(|| format!("The source has no track {}", track_id))
    }
}

/// A signed source file that a clip is compared with.
pub struct ParentMedia<'a> {
    pub manifest: String,
    pub lineage: &'a ChunkLineage,
    pub media: &'a [MediaTrack],
}

/// Adds proofs that `media` was cut from `parent`, and from the parent's own sources.
///
/// `ancestor` returns the assertion in an earlier manifest of the parent's chain.
/// Returns false, and adds nothing, if any track is not an exact run of the parent's
/// packets. That is the normal result of re-encoding.
pub fn add_sources<'a>(
    lineage: &mut ChunkLineage,
    media: &[MediaTrack],
    parent: &ParentMedia<'a>,
    ancestor: impl Fn(&str) -> Option<&'a ChunkLineage>,
    expected_start_us: Option<i128>,
) -> Result<bool> {
    parent.lineage.check_format()?;
    ensure!(
        ChunkLineage::for_media(parent.media).tracks == parent.lineage.tracks,
        "The parent's packets do not match its own signed index"
    );
    let mut reference = expected_start_us;
    let mut runs = Vec::new();
    let mut used = std::collections::HashSet::new();
    for track in media {
        let run = (0u32..)
            .zip(parent.media)
            .filter(|(id, source)| {
                !used.contains(id) && source.codec == track.codec && source.timebase == track.timebase
            })
            .flat_map(|(id, source)| find_runs(source, track).into_iter().map(move |run| (id, run)))
            .min_by_key(|(id, (first, offset))| {
                let start = micros(*offset, track.timebase);
                (reference.map_or(0, |at| (start - at).abs()), *id, *first)
            });
        let Some((source_id, (first, offset))) = run else {
            return Ok(false);
        };
        used.insert(source_id);
        reference.get_or_insert(micros(offset, track.timebase));
        runs.push((source_id, first, offset));
    }

    let mut sources = vec![Source {
        manifest: parent.manifest.clone(),
        tracks: Vec::new(),
    }];
    for (track_id, (track, &(source_id, first, offset))) in (0u32..).zip(media.iter().zip(&runs)) {
        let root = parent.lineage.track(source_id)?;
        let source_packets = &parent.media[source_id as usize].packets;
        let leaves = merkle::leaves(&root.context(), 0, source_packets);
        let count = track.packets.len() as u64;
        sources[0].tracks.push(SourceTrack {
            track_id,
            source_track_id: source_id,
            first_packet: first,
            packet_count: count,
            pts_offset: offset,
            proof: to_hex(merkle::prove(&leaves, first..first + count)?),
        });
    }
    for earlier in parent.lineage.sources.iter().take(MAX_SOURCES - 1) {
        let Some(origin) = ancestor(&earlier.manifest) else {
            break;
        };
        let mut tracks = Vec::new();
        for (track_id, (track, &(source_id, first, offset))) in
            (0u32..).zip(media.iter().zip(&runs))
        {
            let Some(outer) = earlier.tracks.iter().find(|t| t.track_id == source_id) else {
                continue;
            };
            let root = origin.track(outer.source_track_id)?;
            let shifted = shift(&parent.media[source_id as usize].packets, outer.pts_offset)?;
            let leaves = merkle::leaves(&root.context(), outer.first_packet, &shifted);
            let inner = outer.first_packet + first;
            let count = track.packets.len() as u64;
            tracks.push(SourceTrack {
                track_id,
                source_track_id: outer.source_track_id,
                first_packet: inner,
                packet_count: count,
                pts_offset: offset
                    .checked_add(outer.pts_offset)
                    .context("Timestamp overflow")?,
                proof: to_hex(merkle::narrow(
                    root.packet_count,
                    outer.first_packet..outer.first_packet + outer.packet_count,
                    &leaves,
                    &from_hex(&outer.proof)?,
                    inner..inner + count,
                )?),
            });
        }
        sources.push(Source {
            manifest: earlier.manifest.clone(),
            tracks,
        });
    }
    lineage.sources = sources;
    Ok(true)
}

fn to_hex(hashes: Vec<Hash>) -> Vec<String> {
    hashes.into_iter().map(hex::encode).collect()
}

fn from_hex(hashes: &[String]) -> Result<Vec<Hash>> {
    ensure!(hashes.len() <= merkle::MAX_PROOF_HASHES, "The proof is too long");
    hashes
        .iter()
        .map(|hash| decode_hash(hash).context("Malformed hash in proof"))
        .collect()
}

fn micros(pts: i64, timebase: (u32, u32)) -> i128 {
    i128::from(pts) * i128::from(timebase.0) * 1_000_000 / i128::from(timebase.1.max(1))
}

fn shift(packets: &[Packet], offset: i64) -> Result<Vec<Packet>> {
    packets
        .iter()
        .map(|packet| {
            let pts = match packet.pts {
                Some(pts) => Some(pts.checked_add(offset).context("Timestamp overflow")?),
                None => None,
            };
            Ok(Packet {
                pts,
                ..packet.clone()
            })
        })
        .collect()
}

/// Every place where all of `track` appears in `source`, as (first packet, offset).
///
/// Silence repeats the same packet, so there can be many. This is a linear search
/// (Knuth-Morris-Pratt) over each packet and its distance in time from the previous.
fn find_runs(source: &MediaTrack, track: &MediaTrack) -> Vec<(u64, i64)> {
    fn steps(packets: &[Packet]) -> Vec<(Option<i128>, u64, Hash)> {
        packets
            .windows(2)
            .map(|pair| {
                let delta = pair[1]
                    .pts
                    .zip(pair[0].pts)
                    .map(|(b, a)| i128::from(b) - i128::from(a));
                (delta, pair[1].size, pair[1].sha256)
            })
            .collect()
    }
    let Some(first) = track.packets.first() else {
        return Vec::new();
    };
    let (text, pattern) = (steps(&source.packets), steps(&track.packets));
    let mut fallback = vec![0usize; pattern.len()];
    for i in 1..pattern.len() {
        let mut k = fallback[i - 1];
        while k > 0 && pattern[k] != pattern[i] {
            k = fallback[k - 1];
        }
        fallback[i] = if pattern[k] == pattern[i] { k + 1 } else { 0 };
    }
    let mut starts = Vec::new();
    if pattern.is_empty() {
        starts.extend(0..source.packets.len());
    } else {
        let mut k = 0;
        for (i, step) in text.iter().enumerate() {
            while k > 0 && (k == pattern.len() || pattern[k] != *step) {
                k = fallback[k - 1];
            }
            if pattern[k] == *step {
                k += 1;
            }
            if k == pattern.len() {
                starts.push(i + 1 - k);
            }
        }
    }
    starts
        .into_iter()
        .filter_map(|start| {
            let candidate = &source.packets[start];
            let offset = candidate.pts?.checked_sub(first.pts?)?;
            (candidate.size == first.size && candidate.sha256 == first.sha256)
                .then_some((start as u64, offset))
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Inclusion {
    /// Every packet is proven to come from every listed source.
    Proven,
    /// There is a source, but no exact match is claimed. Normal after re-encoding.
    Unavailable,
    /// There is no source to compare with.
    NotApplicable,
    /// A proof is present and wrong.
    Invalid,
    /// Written by a version this program does not know.
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionReport {
    pub result: Inclusion,
    pub proven_sources: Vec<String>,
    pub detail: String,
}

/// Checks a file's packets against its own assertion and those of its ancestors.
///
/// `chain` lists the C2PA parent, its parent, and so on, with the assertion each
/// carries. The caller must have validated those manifests, since the roots are only
/// as good as the signatures over them.
pub fn verify(
    lineage: &ChunkLineage,
    media: &[MediaTrack],
    chain: &[(String, Option<ChunkLineage>)],
) -> InclusionReport {
    let report = |result, detail: String| InclusionReport {
        result,
        proven_sources: Vec::new(),
        detail,
    };
    if let Err(error) = lineage.check_format() {
        return report(Inclusion::Unsupported, error.to_string());
    }
    match check(lineage, media, chain) {
        Err(error) => report(Inclusion::Invalid, format!("{:#}", error)),
        Ok(_) if chain.is_empty() => report(Inclusion::NotApplicable, "No source".into()),
        Ok(sources) if sources.is_empty() => report(
            Inclusion::Unavailable,
            "The source is named, but no exact match is claimed (re-encoded, or the source has \
             no packet index)"
                .into(),
        ),
        Ok(proven_sources) => InclusionReport {
            result: Inclusion::Proven,
            detail: format!("Every packet comes from {} source(s)", proven_sources.len()),
            proven_sources,
        },
    }
}

fn check(
    lineage: &ChunkLineage,
    media: &[MediaTrack],
    chain: &[(String, Option<ChunkLineage>)],
) -> Result<Vec<String>> {
    ensure!(
        lineage.tracks.len() <= MAX_TRACKS && lineage.sources.len() <= MAX_SOURCES,
        "Too many tracks or sources"
    );
    ensure!(
        ChunkLineage::for_media(media).tracks == lineage.tracks,
        "The packets in this file are not the ones that were signed"
    );
    let mut proven = Vec::new();
    for (position, source) in lineage.sources.iter().enumerate() {
        let Some((label, Some(origin))) = chain.get(position) else {
            bail!("Source {} is not among this file's C2PA ancestors", source.manifest);
        };
        ensure!(
            *label == source.manifest,
            "Source {} is not the C2PA ancestor at that position",
            source.manifest
        );
        origin.check_format()?;
        ensure!(
            source.tracks.len() == media.len(),
            "The proof for {} does not cover every track",
            label
        );
        let mut starts = Vec::new();
        for (track_id, (entry, track)) in (0u32..).zip(source.tracks.iter().zip(media)) {
            let root = origin.track(entry.source_track_id)?;
            ensure!(
                entry.track_id == track_id && entry.packet_count == track.packets.len() as u64,
                "The proof for track {} covers different packets",
                track_id
            );
            ensure!(
                root.codec == track.codec && root.timebase == track.timebase,
                "Track {} has another codec or timebase than its source",
                track_id
            );
            ensure!(root.packet_count <= merkle::MAX_LEAVES, "Too many packets");
            let shifted = shift(&track.packets, entry.pts_offset)?;
            let leaves = merkle::leaves(&root.context(), entry.first_packet, &shifted);
            let computed = merkle::root_from_range(
                &root.context(),
                root.packet_count,
                entry.first_packet,
                &leaves,
                &from_hex(&entry.proof)?,
            )?;
            ensure!(
                Some(computed) == decode_hash(&root.root),
                "Track {} does not match its source {}",
                track_id,
                label
            );
            starts.push(micros(entry.pts_offset, track.timebase));
        }
        let drift = starts.iter().max().zip(starts.iter().min()).map_or(0, |(a, b)| a - b);
        ensure!(
            drift <= MAX_SYNC_DRIFT_US,
            "The tracks were moved against each other by {} ms",
            drift / 1000
        );
        proven.push(source.manifest.clone());
    }
    Ok(proven)
}
