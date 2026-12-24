use crate::models::{MerkleProof, ProofStep};
use anyhow::{anyhow, Context, Result};
use blake3::Hasher;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use img_hash::image;
use img_hash::{HashAlg, HasherConfig};
use std::convert::TryInto;

pub type Hash = [u8; 32];

pub fn hash_data(data: &[u8]) -> Hash {
    blake3::hash(data).into()
}

pub struct MerkleTree {
    pub nodes: Vec<Vec<Hash>>, // levels, from leaves to root
}

impl MerkleTree {
    pub fn new(leaves: Vec<Hash>) -> Self {
        if leaves.is_empty() {
            return Self {
                nodes: vec![vec![[0u8; 32]]],
            };
        }
        let mut nodes = vec![leaves];
        while nodes.last().unwrap().len() > 1 {
            let current_level = nodes.last().unwrap();
            let mut next_level = Vec::new();
            for chunk in current_level.chunks(2) {
                if chunk.len() == 2 {
                    let mut hasher = Hasher::new();
                    hasher.update(&chunk[0]);
                    hasher.update(&chunk[1]);
                    next_level.push(hasher.finalize().into());
                } else {
                    // Odd number of nodes, promote the last one
                    // In a standard Merkle tree, we might duplicate or just promote.
                    // Promoting can be insecure in some contexts (second preimage),
                    // but for this v1 it's simple.
                    // Better: hash(chunk[0] || chunk[0]) or just use a well-known construction.
                    // For simplicity, let's just promote but be aware.
                    next_level.push(chunk[0]);
                }
            }
            nodes.push(next_level);
        }
        Self { nodes }
    }

    pub fn root(&self) -> Hash {
        *self.nodes.last().unwrap().first().unwrap()
    }

    pub fn generate_proof(&self, index: usize, pts: Option<i64>) -> MerkleProof {
        build_proof(&self.nodes, index, pts)
    }
}

/// Collects the sibling path for `index`. A promoted odd node contributes no step.
fn build_proof(nodes: &[Vec<Hash>], index: usize, pts: Option<i64>) -> MerkleProof {
    let mut path = Vec::new();
    let mut current_index = index;
    for level in &nodes[..nodes.len() - 1] {
        let sibling_index = current_index ^ 1;
        if let Some(sibling) = level.get(sibling_index) {
            path.push(ProofStep {
                is_left: sibling_index < current_index,
                hash: hex::encode(sibling),
            });
        }
        current_index /= 2;
    }

    MerkleProof {
        chunk_index: index as u64,
        hash: hex::encode(nodes[0][index]),
        path,
        chunk_size: 0,
        pts,
    }
}

/// Decodes a hex hash, rejecting anything that is not exactly 32 bytes.
pub fn decode_hash(value: &str) -> Option<Hash> {
    hex::decode(value).ok()?.try_into().ok()
}

/// Checks that a proof path leads to `root`.
///
/// This does not tie the proof to its claimed `chunk_index`. When the number of
/// chunks in the tree is known, use [`verify_proof_at`] instead.
pub fn verify_proof(root: Hash, proof: &MerkleProof) -> bool {
    let Some(mut current_hash) = decode_hash(&proof.hash) else {
        return false;
    };
    for step in &proof.path {
        let Some(sibling) = decode_hash(&step.hash) else {
            return false;
        };
        current_hash = if step.is_left {
            hash_pair(&[], &sibling, &current_hash)
        } else {
            hash_pair(&[], &current_hash, &sibling)
        };
    }
    current_hash == root
}

/// Checks that `proof` is the proof for exactly `proof.chunk_index` in a tree of
/// `leaf_count` leaves.
///
/// The tree shape is fully determined by the leaf count, so the direction and
/// number of steps must match the claimed index. This stops a proof for one
/// chunk being presented as another, and an internal node being passed off as a leaf.
pub fn verify_proof_at(root: Hash, proof: &MerkleProof, leaf_count: u64) -> bool {
    let Some(leaf) = decode_hash(&proof.hash) else {
        return false;
    };
    walk_proof(leaf, proof, leaf_count, &[], None) == Some(root)
}

fn hash_pair(prefix: &[u8], left: &Hash, right: &Hash) -> Hash {
    let mut hasher = Hasher::new();
    hasher.update(prefix);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

fn walk_proof(
    leaf: Hash,
    proof: &MerkleProof,
    leaf_count: u64,
    node_prefix: &[u8],
    promote_prefix: Option<u8>,
) -> Option<Hash> {
    if proof.chunk_index >= leaf_count {
        return None;
    }
    let mut current = leaf;
    let mut index = proof.chunk_index;
    let mut level_len = leaf_count;
    let mut steps = proof.path.iter();
    while level_len > 1 {
        let is_right = index % 2 == 1;
        if is_right || index + 1 < level_len {
            let step = steps.next()?;
            if step.is_left != is_right {
                return None;
            }
            let sibling = decode_hash(&step.hash)?;
            current = if is_right {
                hash_pair(node_prefix, &sibling, &current)
            } else {
                hash_pair(node_prefix, &current, &sibling)
            };
        } else if let Some(prefix) = promote_prefix {
            let mut hasher = Hasher::new();
            hasher.update(&[prefix]);
            hasher.update(&current);
            current = hasher.finalize().into();
        }
        index /= 2;
        level_len = level_len.div_ceil(2);
    }
    steps.next().is_none().then_some(current)
}

pub struct MerkleTreeV2 {
    pub nodes: Vec<Vec<Hash>>,
}

impl MerkleTreeV2 {
    pub fn new(track_id: u32, chunks: &[&[u8]]) -> Self {
        if chunks.is_empty() {
            let mut hasher = Hasher::new();
            hasher.update(&[0x02]);
            hasher.update(b"EMPTY_TREE");
            let empty_root: Hash = hasher.finalize().into();
            return Self {
                nodes: vec![vec![empty_root]],
            };
        }

        let mut leaves: Vec<Hash> = Vec::with_capacity(chunks.len());
        for (idx, chunk) in chunks.iter().enumerate() {
            leaves.push(hash_leaf_v2(track_id, idx as u64, chunk));
        }

        let mut nodes: Vec<Vec<Hash>> = vec![leaves];
        while nodes.last().unwrap().len() > 1 {
            let current_level = nodes.last().unwrap();
            let mut next_level: Vec<Hash> = Vec::new();
            for chunk in current_level.chunks(2) {
                if chunk.len() == 2 {
                    let mut hasher = Hasher::new();
                    hasher.update(&[0x01]);
                    hasher.update(&chunk[0]);
                    hasher.update(&chunk[1]);
                    let h: Hash = hasher.finalize().into();
                    next_level.push(h);
                } else {
                    let mut hasher = Hasher::new();
                    hasher.update(&[0x03]);
                    hasher.update(&chunk[0]);
                    let h: Hash = hasher.finalize().into();
                    next_level.push(h);
                }
            }
            nodes.push(next_level);
        }

        Self { nodes }
    }

    pub fn generate_proof(&self, index: usize, pts: Option<i64>) -> MerkleProof {
        build_proof(&self.nodes, index, pts)
    }

    pub fn root(&self) -> Hash {
        *self.nodes.last().unwrap().first().unwrap()
    }
}

fn hash_leaf_v2(track_id: u32, chunk_index: u64, chunk: &[u8]) -> Hash {
    let mut hasher = Hasher::new();
    hasher.update(&[0x00]);
    hasher.update(&track_id.to_le_bytes());
    hasher.update(&chunk_index.to_le_bytes());
    hasher.update(chunk);
    hasher.finalize().into()
}

/// Verifies a v2 proof for `chunk` at `proof.chunk_index` of `track_id`, in a tree
/// of `leaf_count` leaves. The leaf is recomputed from the chunk bytes.
pub fn verify_proof_v2(
    root: Hash,
    proof: &MerkleProof,
    track_id: u32,
    leaf_count: u64,
    chunk: &[u8],
) -> bool {
    if proof.path.len() > 64 {
        return false;
    }
    let leaf = hash_leaf_v2(track_id, proof.chunk_index, chunk);
    decode_hash(&proof.hash) == Some(leaf)
        && walk_proof(leaf, proof, leaf_count, &[0x01], Some(0x03)) == Some(root)
}

pub trait SecureSigner {
    fn sign(&self, data: &[u8]) -> Signature;
    fn public_key(&self) -> VerifyingKey;
}

pub struct DefaultSigner {
    signing_key: SigningKey,
}

impl DefaultSigner {
    pub fn new(signing_key: SigningKey) -> Self {
        Self { signing_key }
    }
}

impl SecureSigner for DefaultSigner {
    fn sign(&self, data: &[u8]) -> Signature {
        self.signing_key.sign(data)
    }

    fn public_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }
}

pub fn sign(data: &[u8], signing_key: &SigningKey) -> Signature {
    signing_key.sign(data)
}

pub fn verify_signature(data: &[u8], signature: &Signature, public_key: &VerifyingKey) -> bool {
    public_key.verify(data, signature).is_ok()
}

pub fn generate_keypair() -> SigningKey {
    let mut csprng = rand::thread_rng();
    SigningKey::generate(&mut csprng)
}

pub const TTP_PUBLIC_KEY: &str = "92f2beb2bf58b85302ca00dab45efcbb74a3bfd8ed9a13966f8538f40c0b3e55";

pub fn get_ttp_public_key() -> String {
    std::env::var("SMED_TTP_PUBLIC_KEY")
        .ok()
        .map(|key| key.trim().to_ascii_lowercase())
        .filter(|key| !key.is_empty())
        .unwrap_or_else(|| TTP_PUBLIC_KEY.to_string())
}

/// Loads the TTP signing key from `SMED_TTP_PRIVATE_KEY` (hex) or from the key
/// file named by `SMED_TTP_PRIVATE_KEY_FILE` (as written by `gen-key`).
///
/// The key must match the configured TTP public key. Otherwise every file signed
/// with it would fail verification.
pub fn get_ttp_signing_key() -> Result<SigningKey> {
    let non_empty = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
    let key_bytes = if let Some(key_hex) = non_empty("SMED_TTP_PRIVATE_KEY") {
        hex::decode(key_hex.trim()).context("Invalid TTP key format (expected hex)")?
    } else if let Some(path) = non_empty("SMED_TTP_PRIVATE_KEY_FILE") {
        std::fs::read(&path).with_context(|| format!("Failed to read TTP key file {:?}", path))?
    } else {
        return Err(anyhow!(
            "Missing TTP private key. Set SMED_TTP_PRIVATE_KEY or SMED_TTP_PRIVATE_KEY_FILE."
        ));
    };
    let key_array: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| anyhow!("Invalid TTP key size (expected 32 bytes)"))?;
    let signing_key = SigningKey::from_bytes(&key_array);
    let actual = hex::encode(signing_key.verifying_key().to_bytes());
    let expected = get_ttp_public_key();
    if actual != expected {
        return Err(anyhow!(
            "TTP private key does not match the TTP public key: the private key belongs to {}, \
             but verification expects {}. Set SMED_TTP_PUBLIC_KEY to the matching key.",
            actual,
            expected
        ));
    }
    Ok(signing_key)
}

pub fn sign_with_ttp(data: &[u8], signing_key: &SigningKey) -> Signature {
    signing_key.sign(data)
}

pub fn compute_authorship_fingerprint(authors: &[crate::models::AuthorMetadata]) -> String {
    let mut hasher = Hasher::new();
    for author in authors {
        hasher.update(author.author_id.as_bytes());
        hasher.update(author.name.as_bytes());
        hasher.update(author.role.as_bytes());
    }
    hex::encode(hasher.finalize().as_bytes())
}

pub fn compute_authorship_fingerprint_v2(authors: &[crate::models::AuthorMetadata]) -> String {
    let mut hasher = Hasher::new();
    hasher.update(b"SignMedia-Authorship-v2\x00");
    hasher.update(&(authors.len() as u64).to_le_bytes());
    for author in authors {
        let id_bytes = author.author_id.as_bytes();
        hasher.update(&(id_bytes.len() as u64).to_le_bytes());
        hasher.update(id_bytes);

        let name_bytes = author.name.as_bytes();
        hasher.update(&(name_bytes.len() as u64).to_le_bytes());
        hasher.update(name_bytes);

        let role_bytes = author.role.as_bytes();
        hasher.update(&(role_bytes.len() as u64).to_le_bytes());
        hasher.update(role_bytes);
    }
    hex::encode(hasher.finalize().as_bytes())
}

pub fn compute_derivative_fingerprint(clipper_id: &str) -> String {
    let mut hasher = Hasher::new();
    hasher.update(clipper_id.as_bytes());
    hex::encode(hasher.finalize().as_bytes())
}

pub fn compute_perceptual_hash(data: &[u8]) -> Option<String> {
    // Treat data as a square grayscale image if possible
    let size = (data.len() as f64).sqrt() as u32;
    if size < 8 {
        return None;
    }

    let mut imgbuf = image::ImageBuffer::new(size, size);
    for (i, pixel) in imgbuf.pixels_mut().enumerate() {
        if i < data.len() {
            *pixel = image::Luma([data[i]]);
        }
    }
    let dynamic_img = image::DynamicImage::ImageLuma8(imgbuf);

    let hasher = HasherConfig::new()
        .hash_alg(HashAlg::Gradient)
        .hash_size(16, 16)
        .to_hasher();

    let hash = hasher.hash_image(&dynamic_img);
    Some(hash.to_base64())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merkle_tree() {
        let leaves = vec![
            hash_data(b"chunk1"),
            hash_data(b"chunk2"),
            hash_data(b"chunk3"),
            hash_data(b"chunk4"),
        ];
        let tree = MerkleTree::new(leaves.clone());
        let root = tree.root();

        for i in 0..leaves.len() {
            let proof = tree.generate_proof(i, None);
            assert!(verify_proof(root, &proof));
            assert!(verify_proof_at(root, &proof, leaves.len() as u64));
        }
    }

    #[test]
    fn test_merkle_tree_odd() {
        let leaves = vec![
            hash_data(b"chunk1"),
            hash_data(b"chunk2"),
            hash_data(b"chunk3"),
        ];
        let tree = MerkleTree::new(leaves.clone());
        let root = tree.root();

        for i in 0..leaves.len() {
            let proof = tree.generate_proof(i, None);
            assert!(verify_proof(root, &proof));
            assert!(verify_proof_at(root, &proof, leaves.len() as u64));
        }
    }

    #[test]
    fn proof_is_bound_to_its_index() {
        for count in 1..=17usize {
            let leaves: Vec<Hash> = (0..count).map(|i| hash_data(&[i as u8])).collect();
            let tree = MerkleTree::new(leaves);
            for i in 0..count {
                let proof = tree.generate_proof(i, None);
                for claimed in 0..=count as u64 {
                    let mut moved = proof.clone();
                    moved.chunk_index = claimed;
                    assert_eq!(
                        verify_proof_at(tree.root(), &moved, count as u64),
                        claimed == i as u64,
                        "leaf {i} of {count} presented as {claimed}"
                    );
                }
            }
        }
    }

    #[test]
    fn internal_node_is_not_a_leaf() {
        let tree = MerkleTree::new((0..4u8).map(|i| hash_data(&[i])).collect());
        let mut proof = tree.generate_proof(0, None);
        proof.path.remove(0);
        proof.hash = hex::encode(tree.nodes[1][0]);
        assert!(verify_proof(tree.root(), &proof));
        assert!(!verify_proof_at(tree.root(), &proof, 4));
    }

    #[test]
    fn test_signature() {
        let keypair = generate_keypair();
        let data = b"some media data";
        let sig = sign(data, &keypair);
        assert!(verify_signature(data, &sig, &VerifyingKey::from(&keypair)));
    }

    #[test]
    fn test_secure_signer() {
        let keypair = generate_keypair();
        let signer = DefaultSigner::new(keypair);
        let data = b"secure data";
        let sig = signer.sign(data);
        assert!(verify_signature(data, &sig, &signer.public_key()));
    }
}
