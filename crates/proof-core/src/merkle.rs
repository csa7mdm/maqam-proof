use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};

use crate::digest::decode_hex_32;
use crate::error::ProofError;

/// RFC 6962 domain separation prefix for leaf nodes (`0x00`).
pub const LEAF_DOMAIN_PREFIX: u8 = 0x00;

/// RFC 6962 domain separation prefix for interior nodes (`0x01`).
pub const NODE_DOMAIN_PREFIX: u8 = 0x01;

/// Computes the RFC 6962 leaf hash: `SHA-256(0x00 || data)`.
#[must_use]
pub fn hash_leaf(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([LEAF_DOMAIN_PREFIX]);
    hasher.update(data);
    hasher.finalize().into()
}

/// Computes the RFC 6962 interior node hash: `SHA-256(0x01 || left || right)`.
#[must_use]
pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([NODE_DOMAIN_PREFIX]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Side on which a sibling hash sits during Merkle audit path verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProofSide {
    /// Sibling hash is concatenated on the left: `hash_node(sibling, current)`.
    Left,
    /// Sibling hash is concatenated on the right: `hash_node(current, sibling)`.
    Right,
}

/// Single step in an RFC 6962 Merkle inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofStep {
    /// Position of the sibling hash relative to the running hash.
    pub side: ProofSide,
    /// Lowercase hex-encoded 32-byte sibling hash.
    pub hash: String,
}

/// Self-contained RFC 6962 Merkle inclusion proof verifiable offline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProof {
    /// Zero-based index of the leaf in the batch.
    pub leaf_index: usize,
    /// Total number of leaves in the batch.
    pub leaf_count: usize,
    /// Lowercase hex-encoded 32-byte RFC 6962 leaf hash (`SHA-256(0x00 || leaf_bytes)`).
    pub leaf_hash: String,
    /// Ordered bottom-up sibling steps from leaf to root.
    pub path: Vec<ProofStep>,
    /// Lowercase hex-encoded 32-byte Merkle root.
    pub root: String,
}

impl MerkleProof {
    /// Verifies that this inclusion proof is well-formed and recomputes `self.root`
    /// using canonical RFC 6962 tree geometry for `(leaf_index, leaf_count)`.
    ///
    /// # Errors
    /// Returns [`ProofError::EmptyTree`], [`ProofError::IndexOutOfBounds`],
    /// [`ProofError::InvalidHexLength`], or [`ProofError::InvalidMerkleProof`] on failure.
    pub fn verify(&self) -> Result<(), ProofError> {
        if self.leaf_count == 0 {
            return Err(ProofError::EmptyTree);
        }
        if self.leaf_index >= self.leaf_count {
            return Err(ProofError::IndexOutOfBounds {
                index: self.leaf_index,
                leaf_count: self.leaf_count,
            });
        }

        let expected_sides = expected_proof_sides(self.leaf_index, self.leaf_count);
        if self.path.len() != expected_sides.len() {
            return Err(ProofError::InvalidMerkleProof(format!(
                "expected {} proof steps for index {}/{}, got {}",
                expected_sides.len(),
                self.leaf_index,
                self.leaf_count,
                self.path.len()
            )));
        }

        let mut current = decode_hex_32(&self.leaf_hash, "merkle.leaf_hash")?;
        let expected_root = decode_hex_32(&self.root, "merkle.root")?;

        for (step, expected_side) in self.path.iter().zip(expected_sides) {
            if step.side != expected_side {
                return Err(ProofError::InvalidMerkleProof(
                    "proof step direction does not match canonical RFC 6962 geometry".to_owned(),
                ));
            }
            let sibling = decode_hex_32(&step.hash, "merkle.path.hash")?;
            current = match step.side {
                ProofSide::Left => hash_node(&sibling, &current),
                ProofSide::Right => hash_node(&current, &sibling),
            };
        }

        if current != expected_root {
            return Err(ProofError::InvalidMerkleProof(
                "recomputed root does not match expected root".to_owned(),
            ));
        }

        Ok(())
    }

    /// Verifies both that `leaf_bytes` hashes to `self.leaf_hash` (with `0x00` leaf prefix)
    /// and that the Merkle inclusion proof validly reaches `self.root`.
    ///
    /// # Errors
    /// Returns [`ProofError::InvalidMerkleProof`] if the leaf hash does not match `leaf_bytes`,
    /// or any error from [`Self::verify`].
    pub fn verify_leaf_bytes(&self, leaf_bytes: &[u8]) -> Result<(), ProofError> {
        let computed = hash_leaf(leaf_bytes);
        let declared = decode_hex_32(&self.leaf_hash, "merkle.leaf_hash")?;
        if computed != declared {
            return Err(ProofError::InvalidMerkleProof(
                "leaf bytes do not match declared leaf_hash".to_owned(),
            ));
        }
        self.verify()
    }
}

#[derive(Debug, Clone)]
struct TreeNode {
    hash: [u8; 32],
    left: Option<usize>,
    right: Option<usize>,
}

/// Deterministic RFC 6962 Merkle Tree built in `O(n)` time and memory.
#[derive(Debug, Clone)]
pub struct MerkleTree {
    nodes: Vec<TreeNode>,
    root_idx: usize,
    leaf_count: usize,
}

impl MerkleTree {
    /// Builds an RFC 6962 Merkle tree from raw leaf payloads.
    ///
    /// Each leaf is hashed with domain prefix `0x00` (`SHA-256(0x00 || leaf)`),
    /// and every interior node is hashed with domain prefix `0x01`.
    ///
    /// # Errors
    /// Returns [`ProofError::EmptyTree`] if `leaves` is empty.
    pub fn from_leaves<T: AsRef<[u8]>>(leaves: &[T]) -> Result<Self, ProofError> {
        if leaves.is_empty() {
            return Err(ProofError::EmptyTree);
        }
        let leaf_hashes: Vec<[u8; 32]> = leaves.iter().map(|l| hash_leaf(l.as_ref())).collect();
        Self::from_leaf_hashes(&leaf_hashes)
    }

    /// Builds an RFC 6962 Merkle tree from pre-hashed `0x00`-prefixed 32-byte leaf digests.
    ///
    /// # Errors
    /// Returns [`ProofError::EmptyTree`] if `leaf_hashes` is empty.
    pub fn from_leaf_hashes(leaf_hashes: &[[u8; 32]]) -> Result<Self, ProofError> {
        if leaf_hashes.is_empty() {
            return Err(ProofError::EmptyTree);
        }
        let mut nodes = Vec::with_capacity(leaf_hashes.len().saturating_mul(2));
        let root_idx = build_subtree(leaf_hashes, &mut nodes);
        Ok(Self {
            nodes,
            root_idx,
            leaf_count: leaf_hashes.len(),
        })
    }

    /// Returns the 32-byte Merkle root hash.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        self.nodes[self.root_idx].hash
    }

    /// Returns the lowercase hex-encoded 32-byte Merkle root.
    #[must_use]
    pub fn root_hex(&self) -> String {
        hex::encode(self.root())
    }

    /// Returns the number of leaves in the tree.
    #[must_use]
    pub const fn leaf_count(&self) -> usize {
        self.leaf_count
    }

    /// Generates an RFC 6962 inclusion proof for the leaf at `leaf_index`.
    ///
    /// # Errors
    /// Returns [`ProofError::IndexOutOfBounds`] if `leaf_index >= self.leaf_count()`.
    pub fn prove(&self, leaf_index: usize) -> Result<MerkleProof, ProofError> {
        if leaf_index >= self.leaf_count {
            return Err(ProofError::IndexOutOfBounds {
                index: leaf_index,
                leaf_count: self.leaf_count,
            });
        }

        let mut path = Vec::new();
        let leaf_hash = self.collect_proof(self.root_idx, leaf_index, self.leaf_count, &mut path);

        Ok(MerkleProof {
            leaf_index,
            leaf_count: self.leaf_count,
            leaf_hash: hex::encode(leaf_hash),
            path,
            root: self.root_hex(),
        })
    }

    /// Generates an RFC 6962 §2.1.2 / RFC 9162 consistency proof proving in `O(log n)`
    /// that an earlier tree of `first_size` leaves is a strict append-only prefix of `self`.
    ///
    /// # Errors
    /// Returns [`ProofError::InvalidMerkleProof`] if `first_size == 0` or `first_size > self.leaf_count()`.
    pub fn prove_consistency(
        &self,
        first_size: usize,
    ) -> Result<MerkleConsistencyProof, ProofError> {
        if first_size == 0 || first_size > self.leaf_count {
            return Err(ProofError::InvalidMerkleProof(format!(
                "invalid consistency proof sizes: first={first_size}, second={}",
                self.leaf_count
            )));
        }
        let mut path = Vec::new();
        if first_size < self.leaf_count {
            self.collect_consistency(first_size, self.root_idx, self.leaf_count, true, &mut path);
        }
        Ok(MerkleConsistencyProof {
            first_size,
            second_size: self.leaf_count,
            path,
        })
    }

    fn collect_consistency(
        &self,
        m: usize,
        node_idx: usize,
        n: usize,
        complete_subtree: bool,
        path: &mut Vec<String>,
    ) {
        if m == n {
            if !complete_subtree {
                path.push(hex::encode(self.nodes[node_idx].hash));
            }
            return;
        }
        let k = largest_power_of_two_less_than(n);
        let node = &self.nodes[node_idx];
        let left_idx = node.left.unwrap_or(node_idx);
        let right_idx = node.right.unwrap_or(node_idx);
        if m <= k {
            self.collect_consistency(m, left_idx, k, complete_subtree, path);
            path.push(hex::encode(self.nodes[right_idx].hash));
        } else {
            self.collect_consistency(m - k, right_idx, n - k, false, path);
            path.push(hex::encode(self.nodes[left_idx].hash));
        }
    }

    fn collect_proof(
        &self,
        node_idx: usize,
        local_index: usize,
        subtree_size: usize,
        path: &mut Vec<ProofStep>,
    ) -> [u8; 32] {
        if subtree_size == 1 {
            return self.nodes[node_idx].hash;
        }

        let split = largest_power_of_two_less_than(subtree_size);
        let node = &self.nodes[node_idx];
        let left_idx = node.left.unwrap_or(node_idx);
        let right_idx = node.right.unwrap_or(node_idx);

        if local_index < split {
            let leaf_hash = self.collect_proof(left_idx, local_index, split, path);
            path.push(ProofStep {
                side: ProofSide::Right,
                hash: hex::encode(self.nodes[right_idx].hash),
            });
            leaf_hash
        } else {
            let leaf_hash =
                self.collect_proof(right_idx, local_index - split, subtree_size - split, path);
            path.push(ProofStep {
                side: ProofSide::Left,
                hash: hex::encode(self.nodes[left_idx].hash),
            });
            leaf_hash
        }
    }
}

fn build_subtree(hashes: &[[u8; 32]], nodes: &mut Vec<TreeNode>) -> usize {
    if hashes.len() == 1 {
        let idx = nodes.len();
        nodes.push(TreeNode {
            hash: hashes[0],
            left: None,
            right: None,
        });
        return idx;
    }

    let split = largest_power_of_two_less_than(hashes.len());
    let left_idx = build_subtree(&hashes[..split], nodes);
    let right_idx = build_subtree(&hashes[split..], nodes);
    let hash = hash_node(&nodes[left_idx].hash, &nodes[right_idx].hash);

    let idx = nodes.len();
    nodes.push(TreeNode {
        hash,
        left: Some(left_idx),
        right: Some(right_idx),
    });
    idx
}

/// Returns the largest power of two strictly less than `n` (for `n >= 2`).
const fn largest_power_of_two_less_than(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}

fn expected_proof_sides(mut index: usize, mut size: usize) -> Vec<ProofSide> {
    let mut sides_top_down = Vec::new();
    while size > 1 {
        let split = largest_power_of_two_less_than(size);
        if index < split {
            sides_top_down.push(ProofSide::Right);
            size = split;
        } else {
            sides_top_down.push(ProofSide::Left);
            index -= split;
            size -= split;
        }
    }
    sides_top_down.reverse();
    sides_top_down
}

/// Self-contained RFC 6962 §2.1.2 / RFC 9162 consistency proof proving that an earlier
/// Merkle tree (`first_size`) is a strict append-only prefix of a newer tree (`second_size`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleConsistencyProof {
    /// Leaf count of the earlier tree (`1 <= first_size <= second_size`).
    pub first_size: usize,
    /// Leaf count of the newer tree.
    pub second_size: usize,
    /// Ordered hex-encoded 32-byte intermediate hashes produced by RFC 6962 `SUBPROOF`.
    pub path: Vec<String>,
}

impl MerkleConsistencyProof {
    /// Verifies offline that `first_root` (`first_size` leaves) is a strict append-only
    /// prefix of `second_root` (`second_size` leaves).
    ///
    /// # Errors
    /// Returns [`ProofError::InvalidMerkleProof`] or [`ProofError::InvalidHexLength`] on failure.
    pub fn verify(&self, first_root: &[u8; 32], second_root: &[u8; 32]) -> Result<(), ProofError> {
        if self.first_size == 0 || self.first_size > self.second_size {
            return Err(ProofError::InvalidMerkleProof(format!(
                "invalid consistency proof sizes: first={}, second={}",
                self.first_size, self.second_size
            )));
        }

        if self.first_size == self.second_size {
            if !self.path.is_empty() || first_root != second_root {
                return Err(ProofError::InvalidMerkleProof(
                    "equal-size consistency proof must have empty path and identical roots"
                        .to_owned(),
                ));
            }
            return Ok(());
        }

        if self.path.is_empty() {
            return Err(ProofError::InvalidMerkleProof(
                "non-trivial consistency proof cannot have empty path".to_owned(),
            ));
        }

        let mut hashes = Vec::with_capacity(self.path.len());
        for hex_node in &self.path {
            hashes.push(decode_hex_32(hex_node, "consistency.path")?);
        }

        let mut fn_idx = self.first_size - 1;
        let mut sn_idx = self.second_size - 1;
        while fn_idx & 1 == 1 {
            fn_idx >>= 1;
            sn_idx >>= 1;
        }

        let (mut fr, mut sr, start_idx) = if self.first_size.is_power_of_two() {
            (*first_root, *first_root, 0usize)
        } else {
            (hashes[0], hashes[0], 1usize)
        };

        for c in &hashes[start_idx..] {
            if sn_idx == 0 {
                return Err(ProofError::InvalidMerkleProof(
                    "consistency proof contains extra trailing nodes".to_owned(),
                ));
            }
            if (fn_idx & 1 == 1) || (fn_idx == sn_idx) {
                fr = hash_node(c, &fr);
                sr = hash_node(c, &sr);
                while fn_idx != 0 && (fn_idx & 1 == 0) {
                    fn_idx >>= 1;
                    sn_idx >>= 1;
                }
            } else {
                sr = hash_node(&sr, c);
            }
            fn_idx >>= 1;
            sn_idx >>= 1;
        }

        if sn_idx != 0 || &fr != first_root || &sr != second_root {
            return Err(ProofError::InvalidMerkleProof(
                "consistency proof failed to reconstruct both roots".to_owned(),
            ));
        }
        Ok(())
    }
}
