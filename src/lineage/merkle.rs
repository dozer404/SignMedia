//! The packet tree behind `io.github.dozer404.signmedia.chunk-lineage`.
//!
//! `docs/merkle-profile.md` specifies it and `tests/fixtures/merkle/vectors-v1.json`
//! holds test vectors. The `.smed` tree in [`crate::crypto`] is older and different.

use crate::crypto::Hash;
use anyhow::{ensure, Context, Result};
use blake3::Hasher;

/// Most packets in one track. About 100 hours of 60 fps video.
pub const MAX_LEAVES: u64 = 1 << 26;
/// A range has at most two siblings per level.
pub const MAX_PROOF_HASHES: usize = 2 * 26;

/// What a tree commits to besides the packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackContext {
    pub track_id: u32,
    pub codec: String,
    pub timebase: (u32, u32),
}

/// One coded frame or audio packet as it is stored in the MP4 file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub pts: Option<i64>,
    pub size: u64,
    pub sha256: Hash,
}

impl TrackContext {
    pub fn hash(&self) -> Hash {
        let mut hasher = Hasher::new();
        hasher.update(b"io.github.dozer404.signmedia.chunk-lineage\0");
        hasher.update(&self.track_id.to_le_bytes());
        hasher.update(&(self.codec.len() as u64).to_le_bytes());
        hasher.update(self.codec.as_bytes());
        hasher.update(&self.timebase.0.to_le_bytes());
        hasher.update(&self.timebase.1.to_le_bytes());
        hasher.finalize().into()
    }
}

fn leaf(context: &Hash, index: u64, packet: &Packet) -> Hash {
    let mut hasher = Hasher::new();
    hasher.update(&[0x00]);
    hasher.update(context);
    hasher.update(&index.to_le_bytes());
    hasher.update(&[packet.pts.is_some() as u8]);
    hasher.update(&packet.pts.unwrap_or(0).to_le_bytes());
    hasher.update(&packet.size.to_le_bytes());
    hasher.update(&packet.sha256);
    hasher.finalize().into()
}

fn node(left: &Hash, right: &Hash) -> Hash {
    let mut hasher = Hasher::new();
    hasher.update(&[0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Binds the packet count, so a proof cannot be used with a tree of another shape.
fn finish(context: &Hash, leaf_count: u64, top: Option<Hash>) -> Hash {
    let mut hasher = Hasher::new();
    hasher.update(&[0x02]);
    hasher.update(context);
    hasher.update(&leaf_count.to_le_bytes());
    if let Some(top) = top {
        hasher.update(&top);
    }
    hasher.finalize().into()
}

/// Leaf hashes for packets that start at `first_index` of a track.
pub fn leaves(context: &TrackContext, first_index: u64, packets: &[Packet]) -> Vec<Hash> {
    let context = context.hash();
    // An index that overflows is refused later, by the range check.
    (0u64..)
        .zip(packets)
        .map(|(i, packet)| leaf(&context, first_index.wrapping_add(i), packet))
        .collect()
}

/// RFC 6962 split point: the largest power of two smaller than `len`.
fn split(len: u64) -> u64 {
    len.next_power_of_two() / 2
}

pub fn root(context: &TrackContext, leaves: &[Hash]) -> Hash {
    let top = (!leaves.is_empty()).then(|| subtree(leaves));
    finish(&context.hash(), leaves.len() as u64, top)
}

fn subtree(leaves: &[Hash]) -> Hash {
    if let [only] = leaves {
        return *only;
    }
    let (left, right) = leaves.split_at(split(leaves.len() as u64) as usize);
    node(&subtree(left), &subtree(right))
}

/// Where the hash of a subtree outside the proven range comes from.
trait Siblings {
    fn take(&mut self, start: u64, len: u64) -> Result<Hash>;
}

/// Proof for `range` of a track whose leaves are all known.
pub fn prove(leaves: &[Hash], range: std::ops::Range<u64>) -> Result<Vec<Hash>> {
    struct Record<'a> {
        leaves: &'a [Hash],
        proof: Vec<Hash>,
    }
    impl Siblings for Record<'_> {
        fn take(&mut self, start: u64, len: u64) -> Result<Hash> {
            let hash = subtree(&self.leaves[start as usize..(start + len) as usize]);
            self.proof.push(hash);
            Ok(hash)
        }
    }
    check_range(&range, leaves.len() as u64)?;
    let mut record = Record {
        leaves,
        proof: Vec::new(),
    };
    let inner = &leaves[range.start as usize..range.end as usize];
    walk(0, leaves.len() as u64, &range, inner, &mut record)?;
    Ok(record.proof)
}

struct FromProof<'a>(std::slice::Iter<'a, Hash>);

impl Siblings for FromProof<'_> {
    fn take(&mut self, _: u64, _: u64) -> Result<Hash> {
        self.0.next().copied().context("The proof is too short")
    }
}

/// Recomputes a track's root from a range of its leaves and a proof.
pub fn root_from_range(
    context: &TrackContext,
    leaf_count: u64,
    first_index: u64,
    range_leaves: &[Hash],
    proof: &[Hash],
) -> Result<Hash> {
    let end = first_index
        .checked_add(range_leaves.len() as u64)
        .context("The range overflows")?;
    let range = first_index..end;
    check_range(&range, leaf_count)?;
    ensure!(proof.len() <= MAX_PROOF_HASHES, "The proof is too long");
    let mut siblings = FromProof(proof.iter());
    let top = walk(0, leaf_count, &range, range_leaves, &mut siblings)?;
    ensure!(siblings.0.next().is_none(), "The proof has extra hashes");
    Ok(finish(&context.hash(), leaf_count, Some(top)))
}

/// Proof for `inner`, made from the leaves of the wider `outer` range and its proof.
///
/// This lets someone who only has a clip prove a shorter clip against the original.
pub fn narrow(
    leaf_count: u64,
    outer: std::ops::Range<u64>,
    outer_leaves: &[Hash],
    outer_proof: &[Hash],
    inner: std::ops::Range<u64>,
) -> Result<Vec<Hash>> {
    struct Narrow<'a> {
        leaf_count: u64,
        outer: std::ops::Range<u64>,
        leaves: &'a [Hash],
        known: std::collections::HashMap<(u64, u64), Hash>,
        proof: Vec<Hash>,
    }
    impl Narrow<'_> {
        fn hash(&self, start: u64, len: u64) -> Result<Hash> {
            if let Some(hash) = self.known.get(&(start, len)) {
                return Ok(*hash);
            }
            if start >= self.outer.start && start + len <= self.outer.end {
                let from = (start - self.outer.start) as usize;
                return Ok(subtree(&self.leaves[from..from + len as usize]));
            }
            ensure!(len > 1, "The outer proof does not cover the range");
            let left = split(len);
            Ok(node(&self.hash(start, left)?, &self.hash(start + left, len - left)?))
        }
    }
    impl Siblings for Narrow<'_> {
        fn take(&mut self, start: u64, len: u64) -> Result<Hash> {
            let hash = self.hash(start, len)?;
            self.proof.push(hash);
            Ok(hash)
        }
    }
    /// Notes which subtree each hash of the outer proof belongs to.
    struct Label<'a> {
        proof: FromProof<'a>,
        known: std::collections::HashMap<(u64, u64), Hash>,
    }
    impl Siblings for Label<'_> {
        fn take(&mut self, start: u64, len: u64) -> Result<Hash> {
            let hash = self.proof.take(start, len)?;
            self.known.insert((start, len), hash);
            Ok(hash)
        }
    }
    check_range(&outer, leaf_count)?;
    check_range(&inner, leaf_count)?;
    ensure!(
        outer.start <= inner.start
            && inner.end <= outer.end
            && outer_leaves.len() as u64 == outer.end - outer.start,
        "The inner range is not part of the outer range"
    );
    let mut label = Label {
        proof: FromProof(outer_proof.iter()),
        known: Default::default(),
    };
    walk(0, leaf_count, &outer, outer_leaves, &mut label)?;
    let from = (inner.start - outer.start) as usize;
    let inner_leaves = &outer_leaves[from..from + (inner.end - inner.start) as usize];
    let mut narrow = Narrow {
        leaf_count,
        outer,
        leaves: outer_leaves,
        known: label.known,
        proof: Vec::new(),
    };
    walk(0, narrow.leaf_count, &inner, inner_leaves, &mut narrow)?;
    Ok(narrow.proof)
}

fn check_range(range: &std::ops::Range<u64>, leaf_count: u64) -> Result<()> {
    ensure!(leaf_count <= MAX_LEAVES, "Too many packets in one track");
    ensure!(
        range.start < range.end && range.end <= leaf_count,
        "Packets {}..{} are not in a track of {}",
        range.start,
        range.end,
        leaf_count
    );
    Ok(())
}

/// Hashes the subtree at `start` with `len` leaves, left to right. Subtrees outside
/// the range come from `siblings`, so the tree shape alone fixes the proof's order.
fn walk(
    start: u64,
    len: u64,
    range: &std::ops::Range<u64>,
    range_leaves: &[Hash],
    siblings: &mut dyn Siblings,
) -> Result<Hash> {
    let end = start + len;
    if end <= range.start || start >= range.end {
        return siblings.take(start, len);
    }
    if start >= range.start && end <= range.end {
        let from = (start - range.start) as usize;
        return Ok(subtree(&range_leaves[from..from + len as usize]));
    }
    let left_len = split(len);
    let left = walk(start, left_len, range, range_leaves, siblings)?;
    let right = walk(start + left_len, len - left_len, range, range_leaves, siblings)?;
    Ok(node(&left, &right))
}
