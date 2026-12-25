//! Attacks on the packet proofs, below the C2PA signature that normally stops them.

use signmedia::lineage::merkle::Packet;
use signmedia::lineage::*;

fn track(codec: &str, timebase: (u32, u32), step: i64, count: usize) -> MediaTrack {
    let packets: Vec<Packet> = (0..count)
        .map(|i| Packet {
            pts: Some(i as i64 * step),
            size: 100 + i as u64,
            sha256: *blake3::hash(format!("{codec} {i}").as_bytes()).as_bytes(),
        })
        .collect();
    MediaTrack {
        codec: codec.into(),
        is_video: codec == "h264",
        timebase,
        keyframes: vec![true; packets.len()],
        packets,
    }
}

/// Seconds `from` to `to` of a source, with timestamps that start at zero again.
fn cut(source: &[MediaTrack], from: usize, to: usize) -> Vec<MediaTrack> {
    let mut clip = source.to_vec();
    for track in &mut clip {
        let per_second = if track.is_video { 30 } else { 47 };
        track.packets = track.packets[from * per_second..to * per_second].to_vec();
        track.keyframes.truncate(track.packets.len());
        let first = track.packets[0].pts.unwrap();
        for packet in &mut track.packets {
            packet.pts = packet.pts.map(|pts| pts - first);
        }
    }
    clip
}

struct Chain {
    clip: Vec<MediaTrack>,
    lineage: ChunkLineage,
    sources: Vec<(String, Option<ChunkLineage>)>,
}

/// Original (10 s), clip (2..9), clip of the clip (1..4).
fn chain() -> Chain {
    let original =
        vec![track("h264", (1, 15360), 512, 300), track("aac", (1, 48000), 1024, 470)];
    let first = cut(&original, 2, 9);
    let second = cut(&first, 1, 4);
    let a = ChunkLineage::for_media(&original);
    let mut b = ChunkLineage::for_media(&first);
    let parent = ParentMedia { manifest: "A".into(), lineage: &a, media: &original };
    assert!(add_sources(&mut b, &first, &parent, |_| None, Some(2_000_000)).unwrap());
    let mut c = ChunkLineage::for_media(&second);
    let parent = ParentMedia { manifest: "B".into(), lineage: &b, media: &first };
    assert!(add_sources(&mut c, &second, &parent, |_| Some(&a), Some(1_000_000)).unwrap());
    Chain {
        clip: second,
        lineage: c,
        sources: vec![("B".into(), Some(b)), ("A".into(), Some(a))],
    }
}

fn result(chain: &Chain) -> Inclusion {
    verify(&chain.lineage, &chain.clip, &chain.sources).result
}

#[test]
fn nested_clip_is_proven_against_both_sources() {
    let chain = chain();
    let report = verify(&chain.lineage, &chain.clip, &chain.sources);
    assert_eq!(report.result, Inclusion::Proven, "{}", report.detail);
    assert_eq!(report.proven_sources, ["B", "A"]);
    let video = &chain.lineage.sources[1].tracks[0];
    assert_eq!((video.first_packet, video.packet_count), (90, 90));
    assert_eq!(video.pts_offset, 90 * 512);
}

#[test]
fn every_changed_field_is_rejected() {
    let changes: Vec<(&str, fn(&mut Chain))> = vec![
        ("packet hash", |c| c.clip[0].packets[5].sha256[0] ^= 1),
        ("packet size", |c| c.clip[0].packets[5].size += 1),
        ("timestamp", |c| c.clip[1].packets[5].pts = Some(7)),
        ("timebase", |c| c.clip[0].timebase = (1, 15361)),
        ("codec", |c| c.clip[1].codec = "opus".into()),
        ("dropped packet", |c| drop(c.clip[0].packets.pop())),
        ("dropped track", |c| drop(c.clip.pop())),
        ("reordered packets", |c| c.clip[0].packets.swap(1, 2)),
        ("first packet", |c| c.lineage.sources[0].tracks[0].first_packet += 1),
        ("huge first packet", |c| c.lineage.sources[0].tracks[0].first_packet = u64::MAX),
        ("packet count", |c| c.lineage.sources[0].tracks[0].packet_count -= 1),
        ("offset", |c| c.lineage.sources[0].tracks[0].pts_offset += 1),
        ("huge offset", |c| c.lineage.sources[0].tracks[0].pts_offset = i64::MAX),
        ("source track", |c| c.lineage.sources[0].tracks[0].source_track_id = 1),
        ("unknown source track", |c| c.lineage.sources[0].tracks[0].source_track_id = 9),
        ("track id", |c| c.lineage.sources[0].tracks[0].track_id = 1),
        ("missing track proof", |c| drop(c.lineage.sources[0].tracks.pop())),
        ("proof order", |c| c.lineage.sources[1].tracks[0].proof.reverse()),
        ("proof hash size", |c| c.lineage.sources[0].tracks[0].proof[0].truncate(62)),
        ("proof hash text", |c| c.lineage.sources[0].tracks[0].proof[0] = "zz".repeat(32)),
        ("long proof", |c| c.lineage.sources[0].tracks[0].proof = vec!["00".repeat(32); 99]),
        ("source label", |c| c.lineage.sources[0].manifest = "X".into()),
        ("swapped sources", |c| c.lineage.sources.swap(0, 1)),
        ("source is no ancestor", |c| c.sources.truncate(1)),
        ("source without index", |c| c.sources[1].1 = None),
        ("source leaf count", |c| {
            c.sources[1].1.as_mut().unwrap().tracks[0].packet_count += 1;
        }),
        ("huge source leaf count", |c| {
            c.sources[1].1.as_mut().unwrap().tracks[0].packet_count = u64::MAX;
        }),
        ("source root", |c| {
            c.sources[1].1.as_mut().unwrap().tracks[0].root = "00".repeat(32);
        }),
        ("too many sources", |c| {
            let source = c.lineage.sources[0].clone();
            c.lineage.sources = vec![source; MAX_SOURCES + 1];
        }),
    ];
    for (name, change) in changes {
        let mut changed = chain();
        change(&mut changed);
        assert_eq!(result(&changed), Inclusion::Invalid, "{name}");
    }
}

#[test]
fn audio_moved_against_video_is_rejected() {
    // Real packets of the same source, but the sound is from two seconds later.
    let original =
        vec![track("h264", (1, 15360), 512, 300), track("aac", (1, 48000), 1024, 470)];
    let mut forged = cut(&original, 2, 4);
    forged[1] = cut(&original, 4, 6).remove(1);
    let a = ChunkLineage::for_media(&original);
    let mut lineage = ChunkLineage::for_media(&forged);
    let parent = ParentMedia { manifest: "A".into(), lineage: &a, media: &original };
    add_sources(&mut lineage, &forged, &parent, |_| None, None).unwrap();
    let report = verify(&lineage, &forged, &[("A".into(), Some(a))]);
    assert_eq!(report.result, Inclusion::Invalid);
    assert!(report.detail.contains("moved against"), "{}", report.detail);
}

#[test]
fn unknown_versions_are_unsupported_not_wrong() {
    let mut chain = chain();
    chain.lineage.version = 2;
    assert_eq!(result(&chain), Inclusion::Unsupported);
}

#[test]
fn reencoded_media_gets_no_proof() {
    let original = vec![track("h264", (1, 15360), 512, 300)];
    let mut reencoded = original.clone();
    for packet in &mut reencoded[0].packets {
        packet.sha256[0] ^= 0xff;
    }
    let a = ChunkLineage::for_media(&original);
    let mut lineage = ChunkLineage::for_media(&reencoded);
    let parent = ParentMedia { manifest: "A".into(), lineage: &a, media: &original };
    assert!(!add_sources(&mut lineage, &reencoded, &parent, |_| None, None).unwrap());
    let report = verify(&lineage, &reencoded, &[("A".into(), Some(a))]);
    assert_eq!(report.result, Inclusion::Unavailable);
}

#[test]
fn repeated_silence_is_matched_at_the_requested_time() {
    let mut original = track("aac", (1, 48000), 1024, 470);
    for packet in &mut original.packets {
        packet.size = 6;
        packet.sha256 = [0; 32];
    }
    let original = vec![original];
    let clip = cut(&original, 5, 6);
    let a = ChunkLineage::for_media(&original);
    let mut lineage = ChunkLineage::for_media(&clip);
    let parent = ParentMedia { manifest: "A".into(), lineage: &a, media: &original };
    let start = 5 * 47 * 1024 * 1_000_000 / 48000;
    assert!(add_sources(&mut lineage, &clip, &parent, |_| None, Some(start)).unwrap());
    assert_eq!(lineage.sources[0].tracks[0].first_packet, 5 * 47);
}

#[test]
fn assertion_matches_the_published_schema_names() {
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../schemas/chunk-lineage-v1.json")).unwrap();
    let value = serde_json::to_value(chain().lineage).unwrap();
    let names = |value: &serde_json::Value| -> Vec<String> {
        let mut names: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
        names.sort();
        names
    };
    let properties = |name: &str| names(&schema["$defs"][name]["properties"]);
    assert_eq!(names(&value["tracks"][0]), properties("track"));
    assert_eq!(names(&value["sources"][0]), properties("source"));
    assert_eq!(names(&value["sources"][0]["tracks"][0]), properties("source_track"));
    let top = names(&schema["properties"]);
    assert!(names(&value).iter().all(|name| top.contains(name)));
}
