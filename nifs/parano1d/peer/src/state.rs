//! A manifest authenticates only relative to a separately verified header.
use anyhow::{ensure, Result};
use noid_chain::exact_state_hash::{state_node_hash, zero_slot_roots};

pub fn root(depth: u32, segments: &[(u16, [u8; 32], u32)]) -> Result<[u8; 32]> {
    ensure!((24..=32).contains(&depth), "invalid tree depth");
    let mut nodes = vec![zero_slot_roots(16)[16]; 1usize << (depth - 16)];
    let mut last = None;
    for &(id, digest, _) in segments {
        ensure!(
            (id as usize) < nodes.len() && last.is_none_or(|n| n < id),
            "duplicate or out-of-range segment"
        );
        nodes[id as usize] = digest;
        last = Some(id);
    }
    while nodes.len() > 1 {
        for i in 0..nodes.len() / 2 {
            nodes[i] = state_node_hash(nodes[i * 2], nodes[i * 2 + 1]);
        }
        nodes.truncate(nodes.len() / 2);
    }
    Ok(nodes[0])
}

/// An absent subtree in a verified sparse root is empty. Use unpredictable
/// output slots so concurrent wallets are unlikely to pick the same pair.
pub fn empty_slots(depth: u32, segments: &[(u16, [u8; 32], u32)]) -> Result<Vec<u32>> {
    use std::io::Read;
    ensure!((24..=32).contains(&depth), "invalid slot depth");
    let mut entropy = std::fs::File::open("/dev/urandom")?;
    let mut slots = Vec::new();
    for _ in 0..128 {
        let mut buf = [0; 4];
        entropy.read_exact(&mut buf)?;
        let slot = u32::from_le_bytes(buf) >> (32 - depth);
        let segment = (slot >> 16) as u16;
        if segments.binary_search_by_key(&segment, |d| d.0).is_err() && !slots.contains(&slot) {
            slots.push(slot);
        }
        if slots.len() == 2 {
            return Ok(slots);
        }
    }
    anyhow::bail!("no provably empty segment sampled")
}

/// Verify the full sparse segment before exposing any individual entry.
pub fn inputs(
    height: u64,
    segment: u16,
    expected: [u8; 32],
    bytes: &[u8],
    wanted: &[u32],
) -> Result<Vec<serde_json::Value>> {
    use anyhow::Context;
    use noid_chain::{
        exact_state_hash::slot_leaf_hash, storage::native_segment::SnapshotSegmentPayload,
    };
    let raw = SnapshotSegmentPayload::decode(bytes, height)
        .context("bad state segment")?
        .sparse();
    ensure!(raw.effective_log_segment() == 16, "wrong segment depth");
    let zeros = zero_slot_roots(16);
    let mut found = Vec::new();
    let mut nodes = std::collections::BTreeMap::new();
    for (index, value) in raw.entries() {
        ensure!(
            nodes
                .insert(u32::from(index), slot_leaf_hash(value))
                .is_none(),
            "duplicate leaf"
        );
        let slot = (u32::from(segment) << 16) | u32::from(index);
        if wanted.contains(&slot) {
            let mut owner = value.owner_hi.0.to_le_bytes().to_vec();
            owner.extend_from_slice(&value.owner_lo.0.to_le_bytes());
            found.push(serde_json::json!({"slot":slot,"amount":value.amount(),"creation_id":value.creation_id(),"owner_bytes":hex::encode(owner)}));
        }
    }
    for zero in zeros.iter().take(16) {
        let mut parents = std::collections::BTreeMap::new();
        for index in nodes.keys() {
            parents.entry(*index >> 1).or_insert_with(|| {
                state_node_hash(
                    *nodes.get(&(index & !1)).unwrap_or(zero),
                    *nodes.get(&(index | 1)).unwrap_or(zero),
                )
            });
        }
        nodes = parents;
    }
    ensure!(
        nodes.get(&0) == Some(&expected),
        "input segment root mismatch"
    );
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_segments_and_invalid_descriptors() {
        assert_eq!(root(24, &[]).unwrap(), zero_slot_roots(24)[24]);
        assert!(root(24, &[(256, [1; 32], 8)]).is_err());
        assert!(root(24, &[(0, [1; 32], 8); 2]).is_err());
        assert_ne!(
            root(24, &[(1, [1; 32], 8)]).unwrap(),
            root(24, &[(1, [2; 32], 8)]).unwrap()
        );
    }
}
