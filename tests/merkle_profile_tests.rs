use signmedia::crypto::{MerkleTreeV2, verify_proof_v2};
use signmedia::models::{MerkleProof, ProofStep};

#[test]
fn test_merkle_v2_domain_separation_and_validation() {
    let chunks: Vec<&[u8]> = vec![b"chunk1", b"chunk2", b"chunk3"];
    let tree = MerkleTreeV2::new(0, &chunks);
    let root = tree.root();

    assert_ne!(root, [0u8; 32]);

    let invalid_proof = MerkleProof {
        chunk_index: 0,
        hash: "invalid_hex".to_string(),
        path: vec![],
        chunk_size: 6,
        pts: None,
    };
    assert!(!verify_proof_v2(root, &invalid_proof, 0, 3, b"chunk1"));

    let oversized_path_proof = MerkleProof {
        chunk_index: 0,
        hash: hex::encode([1u8; 32]),
        path: vec![
            ProofStep {
                is_left: false,
                hash: hex::encode([2u8; 32]),
            };
            65
        ],
        chunk_size: 6,
        pts: None,
    };
    assert!(!verify_proof_v2(root, &oversized_path_proof, 0, 3, b"chunk1"));
}

#[test]
fn test_merkle_v2_empty_tree() {
    let chunks: Vec<&[u8]> = vec![];
    let tree = MerkleTreeV2::new(0, &chunks);
    let root = tree.root();
    assert_ne!(root, [0u8; 32]);
}

#[test]
fn test_merkle_v2_proofs_for_all_shapes() {
    for count in 1..=9usize {
        let data: Vec<Vec<u8>> = (0..count).map(|i| vec![i as u8; 4]).collect();
        let chunks: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
        let tree = MerkleTreeV2::new(7, &chunks);
        for (i, chunk) in chunks.iter().enumerate() {
            let proof = tree.generate_proof(i, None);
            let leaves = count as u64;
            assert!(verify_proof_v2(tree.root(), &proof, 7, leaves, chunk));
            assert!(!verify_proof_v2(tree.root(), &proof, 8, leaves, chunk));
            assert!(!verify_proof_v2(tree.root(), &proof, 7, leaves, b"other"));
            let mut moved = proof.clone();
            moved.chunk_index += 1;
            assert!(!verify_proof_v2(tree.root(), &moved, 7, leaves + 1, chunk));
        }
    }
}
