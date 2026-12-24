//! Attacks on containers and clips that verification has to catch.

use chrono::Utc;
use ed25519_dalek::SigningKey;
use signmedia::container::{ChunkTableEntry, SmedReader, SmedWriter, TrackTableEntry};
use signmedia::crypto::{self, MerkleTree};
use signmedia::models::*;
use signmedia::provenance::{
    ancestor_chain, hash_manifest_content, validate_signed_manifest, verify_container,
    verify_manifest_signatures, IntegrityStatus, LineageStatus, TrustStatus,
};
use std::io::Cursor;
use uuid::Uuid;

const CHUNKS: [&[u8]; 5] = [b"zero", b"one!", b"two!", b"three", b"four"];

struct Keys {
    author: SigningKey,
    clipper: SigningKey,
    ttp: SigningKey,
}

fn keys() -> Keys {
    Keys {
        author: crypto::generate_keypair(),
        clipper: crypto::generate_keypair(),
        ttp: crypto::generate_keypair(),
    }
}

fn public(key: &SigningKey) -> String {
    hex::encode(key.verifying_key().to_bytes())
}

fn sign(content: ManifestContent, signers: &[&SigningKey]) -> SignedManifest {
    let hash = hash_manifest_content(&content).unwrap();
    let signatures = signers
        .iter()
        .map(|key| SignatureEntry {
            signature: hex::encode(crypto::sign(&hash, key).to_bytes()),
            public_key: public(key),
            display_name: None,
        })
        .collect();
    SignedManifest { content, signatures }
}

fn tree() -> MerkleTree {
    MerkleTree::new(CHUNKS.iter().map(|chunk| crypto::hash_data(chunk)).collect())
}

fn index(chunks: &[(u64, &[u8])]) -> Vec<TrackChunkIndexEntry> {
    let mut offset = 0;
    chunks
        .iter()
        .map(|(chunk_index, data)| {
            let entry = TrackChunkIndexEntry {
                chunk_index: *chunk_index,
                pts: Some(*chunk_index as i64 * 10),
                offset,
                size: data.len() as u64,
            };
            offset += entry.size;
            entry
        })
        .collect()
}

fn numbered(range: std::ops::Range<usize>) -> Vec<(u64, &'static [u8])> {
    range.map(|i| (i as u64, CHUNKS[i])).collect()
}

fn original(keys: &Keys) -> SignedManifest {
    let authors = vec![AuthorMetadata {
        author_id: public(&keys.author),
        name: "Alice".into(),
        role: "original".into(),
    }];
    let owd = OriginalWorkDescriptor {
        work_id: Uuid::new_v4(),
        title: "Work".into(),
        authorship_fingerprint: Some(crypto::compute_authorship_fingerprint(&authors)),
        authors,
        created_at: Utc::now(),
        tracks: vec![TrackMetadata {
            track_id: 0,
            codec: "aac".into(),
            container_type: None,
            codec_extradata: None,
            width: None,
            height: None,
            sample_rate: None,
            channel_count: None,
            timebase_num: Some(1),
            timebase_den: Some(10),
            merkle_root: hex::encode(tree().root()),
            perceptual_hash: None,
            total_chunks: CHUNKS.len() as u64,
            chunk_size: 5,
            chunk_index: index(&numbered(0..5)),
        }],
    };
    sign(ManifestContent::Original(owd), &[&keys.author, &keys.ttp])
}

fn clip_descriptor(
    keys: &Keys,
    source: &SignedManifest,
    range: std::ops::Range<usize>,
) -> DerivativeWorkDescriptor {
    let (original_owd, original_signature, ancestry) = match &source.content {
        ManifestContent::Original(owd) => {
            (owd.clone(), source.signatures[0].signature.clone(), vec![])
        }
        ManifestContent::Derivative(dwd) => (
            dwd.original_owd.clone(),
            dwd.original_signature.clone(),
            vec![source.clone()],
        ),
    };
    let clipper_id = public(&keys.clipper);
    DerivativeWorkDescriptor {
        derivative_id: Uuid::new_v4(),
        original_owd,
        original_signature,
        ancestry,
        authorship_fingerprint: Some(crypto::compute_derivative_fingerprint(&clipper_id)),
        clipper_id,
        created_at: Utc::now(),
        clip_mappings: vec![ClipMapping {
            track_id: 0,
            start_chunk_index: range.start as u64,
            end_chunk_index: range.end as u64,
            proofs: range
                .map(|i| {
                    let mut proof = tree().generate_proof(i, Some(i as i64 * 10));
                    proof.chunk_size = CHUNKS[i].len() as u64;
                    proof
                })
                .collect(),
        }],
    }
}

fn sign_clip(keys: &Keys, dwd: DerivativeWorkDescriptor) -> SignedManifest {
    sign(ManifestContent::Derivative(dwd), &[&keys.clipper, &keys.ttp])
}

fn pack(
    manifest: &SignedManifest,
    entries: Vec<TrackChunkIndexEntry>,
    chunks: &[&[u8]],
) -> Vec<u8> {
    let table = [TrackTableEntry {
        track_id: 0,
        codec: "aac".into(),
        total_chunks: entries.len() as u64,
        chunk_size: 5,
        chunk_index_count: entries.len() as u64,
    }];
    let entries: Vec<_> = entries
        .into_iter()
        .map(|chunk| ChunkTableEntry { track_id: 0, chunk })
        .collect();
    let chunks: Vec<Vec<u8>> = chunks.iter().map(|chunk| chunk.to_vec()).collect();
    let mut buffer = Vec::new();
    SmedWriter::new(&mut buffer)
        .write_all(manifest, &table, &entries, &chunks)
        .unwrap();
    buffer
}

fn verify(keys: &Keys, file: Vec<u8>) -> anyhow::Result<()> {
    let mut reader = SmedReader::new(Cursor::new(file))?;
    verify_container(&mut reader, Some(&public(&keys.ttp))).map(|_| ())
}

fn verify_error(keys: &Keys, file: Vec<u8>) -> String {
    format!("{:#}", verify(keys, file).expect_err("must be rejected"))
}

#[test]
fn intact_original_and_clips_verify() {
    let keys = keys();
    let work = original(&keys);
    verify(&keys, pack(&work, index(&numbered(0..5)), &CHUNKS)).unwrap();

    let clip = sign_clip(&keys, clip_descriptor(&keys, &work, 1..5));
    verify(&keys, pack(&clip, index(&numbered(1..5)), &CHUNKS[1..5])).unwrap();

    let nested = sign_clip(&keys, clip_descriptor(&keys, &clip, 2..4));
    verify(&keys, pack(&nested, index(&numbered(2..4)), &CHUNKS[2..4])).unwrap();
}

#[test]
fn changed_reordered_or_retimed_chunks_are_rejected() {
    let keys = keys();
    let work = original(&keys);
    let entries = index(&numbered(0..5));

    let mut changed = CHUNKS;
    changed[2] = b"TWO!";
    let error = verify_error(&keys, pack(&work, entries.clone(), &changed));
    assert!(error.contains("Merkle root mismatch"), "{error}");

    let mut retimed = entries;
    retimed[1].pts = Some(999);
    let error = verify_error(&keys, pack(&work, retimed, &CHUNKS));
    assert!(error.contains("signed index"), "{error}");
}

#[test]
fn unsigned_trailing_data_is_rejected() {
    let keys = keys();
    let work = original(&keys);
    let mut chunks = CHUNKS.to_vec();
    chunks.push(b"smuggled");
    let error = verify_error(&keys, pack(&work, index(&numbered(0..5)), &chunks));
    assert!(error.contains("unsigned bytes"), "{error}");
}

#[test]
fn author_must_have_signed() {
    let keys = keys();
    let ManifestContent::Original(owd) = original(&keys).content else {
        unreachable!()
    };
    // Mallory signs a manifest that names Alice as the author.
    let mallory = crypto::generate_keypair();
    let forged = sign(ManifestContent::Original(owd), &[&mallory, &keys.ttp]);
    let ttp = public(&keys.ttp);
    let error = verify_manifest_signatures(&forged, Some(&ttp)).unwrap_err();
    assert!(error.to_string().contains("no signature"), "{error}");
    assert_eq!(
        validate_signed_manifest(&forged).content_integrity,
        IntegrityStatus::Invalid
    );
}

#[test]
fn ttp_signature_is_required_when_asked_for() {
    let keys = keys();
    let manifest = sign(original(&keys).content, &[&keys.author]);
    assert!(verify_manifest_signatures(&manifest, None).is_ok());
    assert!(verify_manifest_signatures(&manifest, Some(&public(&keys.ttp))).is_err());
}

#[test]
fn clip_cannot_hide_a_removed_chunk() {
    let keys = keys();
    let mut dwd = clip_descriptor(&keys, &original(&keys), 0..5);
    dwd.clip_mappings[0].proofs.remove(2);
    let kept = [0, 1, 3, 4].map(|i| (i as u64, CHUNKS[i]));
    let file = pack(&sign_clip(&keys, dwd), index(&kept), &kept.map(|(_, data)| data));
    let error = verify_error(&keys, file);
    assert!(error.contains("carries 4 proofs"), "{error}");
}

#[test]
fn clip_cannot_present_chunks_out_of_order() {
    let keys = keys();
    let mut dwd = clip_descriptor(&keys, &original(&keys), 0..2);
    let proofs = &mut dwd.clip_mappings[0].proofs;
    proofs.swap(0, 1);
    for (i, proof) in proofs.iter_mut().enumerate() {
        proof.chunk_index = i as u64;
        proof.pts = Some(i as i64 * 10);
    }
    let file = pack(
        &sign_clip(&keys, dwd),
        index(&[(0, CHUNKS[1]), (1, CHUNKS[0])]),
        &[CHUNKS[1], CHUNKS[0]],
    );
    let error = verify_error(&keys, file);
    assert!(error.contains("Merkle proof"), "{error}");
}

#[test]
fn clip_cannot_use_chunks_its_parent_lacked() {
    let keys = keys();
    let work = original(&keys);
    let parent = sign_clip(&keys, clip_descriptor(&keys, &work, 1..3));
    let child = sign_clip(&keys, clip_descriptor(&keys, &parent, 1..5));
    let error = verify_error(&keys, pack(&child, index(&numbered(1..5)), &CHUNKS[1..5]));
    assert!(error.contains("parent clip"), "{error}");
}

#[test]
fn legacy_flat_ancestry_is_still_accepted() {
    let keys = keys();
    let work = original(&keys);
    let first = sign_clip(&keys, clip_descriptor(&keys, &work, 0..5));
    let second = sign_clip(&keys, clip_descriptor(&keys, &first, 0..4));
    let mut dwd = clip_descriptor(&keys, &second, 1..3);
    // Older versions listed every ancestor again at each generation.
    dwd.ancestry = vec![first.clone(), second.clone()];
    assert_eq!(ancestor_chain(&dwd).unwrap().len(), 2);
    let clip = sign_clip(&keys, dwd.clone());
    verify(&keys, pack(&clip, index(&numbered(1..3)), &CHUNKS[1..3])).unwrap();

    // The repeated entries must agree with the parent's own ancestry.
    dwd.ancestry = vec![second.clone(), second];
    assert!(ancestor_chain(&dwd).is_err());
}

#[test]
fn a_valid_signature_alone_is_not_trust() {
    let keys = keys();
    let work = original(&keys);
    let report = validate_signed_manifest(&work);
    assert_eq!(report.content_integrity, IntegrityStatus::Verified);
    assert_eq!(report.signer_trust, TrustStatus::Unknown);

    let mut dwd = clip_descriptor(&keys, &work, 0..2);
    dwd.original_signature = hex::encode([0u8; 64]);
    let report = validate_signed_manifest(&sign_clip(&keys, dwd));
    assert_eq!(report.lineage_status, LineageStatus::Broken);
}
