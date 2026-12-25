//! The packet tree against vectors that `tests/conformance/reference.py` made.

use serde::Deserialize;
use signmedia::lineage::merkle::*;

#[derive(Deserialize)]
struct Vectors {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    track_id: u32,
    codec: String,
    timebase: (u32, u32),
    packets: Vec<VectorPacket>,
    context: String,
    leaves: Vec<String>,
    root: String,
    proofs: Vec<VectorProof>,
}

#[derive(Deserialize)]
struct VectorPacket {
    pts: Option<i64>,
    size: u64,
    sha256: String,
}

#[derive(Deserialize)]
struct VectorProof {
    first: u64,
    count: u64,
    hashes: Vec<String>,
}

fn hash(text: &str) -> [u8; 32] {
    signmedia::crypto::decode_hash(text).unwrap()
}

fn cases() -> Vec<(Case, TrackContext, Vec<Packet>)> {
    let vectors: Vectors =
        serde_json::from_str(include_str!("fixtures/merkle/vectors-v1.json")).unwrap();
    let build = |case: Case| {
        let context = TrackContext {
            track_id: case.track_id,
            codec: case.codec.clone(),
            timebase: case.timebase,
        };
        let packets = case.packets.iter();
        let packets = packets
            .map(|p| Packet { pts: p.pts, size: p.size, sha256: hash(&p.sha256) })
            .collect();
        (case, context, packets)
    };
    vectors.cases.into_iter().map(build).collect()
}

#[test]
fn published_vectors_are_reproduced() {
    for (case, context, packets) in cases() {
        let own = leaves(&context, 0, &packets);
        assert_eq!(hex::encode(context.hash()), case.context, "{}", case.name);
        assert_eq!(own.iter().map(hex::encode).collect::<Vec<_>>(), case.leaves);
        assert_eq!(hex::encode(root(&context, &own)), case.root, "{}", case.name);
        for proof in &case.proofs {
            let range = proof.first..proof.first + proof.count;
            let made = prove(&own, range.clone()).unwrap();
            assert_eq!(made.iter().map(hex::encode).collect::<Vec<_>>(), proof.hashes);
            let part = &own[range.start as usize..range.end as usize];
            let found =
                root_from_range(&context, own.len() as u64, proof.first, part, &made).unwrap();
            assert_eq!(hex::encode(found), case.root);
        }
    }
}

fn sample(count: usize) -> (TrackContext, Vec<Packet>) {
    let context = TrackContext { track_id: 3, codec: "h264".into(), timebase: (1, 90000) };
    let packets = (0..count)
        .map(|i| Packet { pts: Some(i as i64 * 3000), size: 10, sha256: [i as u8; 32] })
        .collect();
    (context, packets)
}

#[test]
fn proofs_work_for_every_range_and_narrow_exactly() {
    for count in 1..=17usize {
        let (context, packets) = sample(count);
        let all = leaves(&context, 0, &packets);
        let expected = root(&context, &all);
        let n = count as u64;
        for a in 0..n {
            for b in a + 1..=n {
                let proof = prove(&all, a..b).unwrap();
                let part = &all[a as usize..b as usize];
                assert_eq!(root_from_range(&context, n, a, part, &proof).unwrap(), expected);
                // A clip of the clip gets the same proof as one made from the original.
                let narrowed = narrow(n, a..b, part, &proof, a..a + 1).unwrap();
                assert_eq!(narrowed, prove(&all, a..a + 1).unwrap());
            }
        }
    }
}

#[test]
fn everything_in_a_leaf_and_the_shape_of_the_tree_matter() {
    let (context, packets) = sample(11);
    let all = leaves(&context, 0, &packets);
    let expected = root(&context, &all);
    let proof = prove(&all, 4..7).unwrap();
    let check = |context: &TrackContext, count, first, packets: &[Packet], proof: &[[u8; 32]]| {
        root_from_range(context, count, first, &leaves(context, first, packets), proof)
            .is_ok_and(|found| found == expected)
    };
    let part = &packets[4..7];
    assert!(check(&context, 11, 4, part, &proof));
    assert!(!check(&context, 11, 3, part, &proof), "index");
    assert!(!check(&context, 12, 4, part, &proof), "count");
    assert!(!check(&context, u64::MAX, 4, part, &proof), "huge count");
    assert!(!check(&context, 11, u64::MAX, part, &proof), "overflow");
    assert!(!check(&context, 11, 4, &part[..2], &proof), "missing packet");
    assert!(!check(&context, 11, 4, &[], &proof), "no packets");
    let changes: [fn(&mut Packet); 4] = [
        |p| p.pts = Some(1),
        |p| p.pts = None,
        |p| p.size += 1,
        |p| p.sha256[31] ^= 1,
    ];
    for change in changes {
        let mut changed = part.to_vec();
        change(&mut changed[1]);
        assert!(!check(&context, 11, 4, &changed, &proof));
    }
    let mut swapped = part.to_vec();
    swapped.swap(0, 1);
    assert!(!check(&context, 11, 4, &swapped, &proof), "order");
    for other in [
        TrackContext { track_id: 4, ..context.clone() },
        TrackContext { codec: "hevc".into(), ..context.clone() },
        TrackContext { timebase: (1, 90001), ..context.clone() },
    ] {
        assert!(!check(&other, 11, 4, part, &proof), "{other:?}");
    }
    let mut longer = proof.clone();
    longer.push([0; 32]);
    assert!(!check(&context, 11, 4, part, &longer), "extra sibling");
    assert!(!check(&context, 11, 4, part, &proof[1..]), "missing sibling");
    let mut reversed = proof.clone();
    reversed.reverse();
    assert!(!check(&context, 11, 4, part, &reversed), "sibling order");
    assert!(!check(&context, 11, 4, part, &vec![[0; 32]; 1000]), "long proof");
}

#[test]
fn ambiguities_of_the_legacy_tree_are_gone() {
    let (context, mut packets) = sample(3);
    let three = root(&context, &leaves(&context, 0, &packets));
    // Repeating the last packet gives another commitment.
    packets.push(packets[2].clone());
    assert_ne!(three, root(&context, &leaves(&context, 0, &packets)));
    // Two inner nodes cannot be passed off as two leaves.
    let all = leaves(&context, 0, &packets);
    let inner = [prove(&all, 2..4).unwrap()[0], prove(&all, 0..2).unwrap()[0]];
    assert_ne!(root(&context, &all), root(&context, &inner));
    // An empty track has a real commitment, not zeros.
    assert_ne!(root(&context, &[]), [0; 32]);
}
