//! Only compare suffix work when candidates extend the very same trusted prefix.
use anyhow::{ensure, Context, Result};
use noid_chain::{
    add_work,
    block_header::{block_id, BlockHeader},
    block_work,
    consensus::{
        asert_anchor_height,
        epoch_anchor::tx_epoch_anchor_height_for_child,
        finalized_expansion_window,
        params::{CONSENSUS_FINALITY_DEPTH, MEDIAN_TIME_BLOCKS},
        validate_header,
    },
};
use serde_json::json;

pub struct Candidate {
    pub tip: BlockHeader,
    epoch: BlockHeader,
    base: BlockHeader,
    finalized: BlockHeader,
    batch: BlockHeader,
    branch: Vec<String>,
    recent_work: [u8; 32],
    work: [u8; 32],
}

pub fn check(headers: &[BlockHeader], height: u64, pin: [u8; 32], now: u64) -> Result<Candidate> {
    let first = headers.first().context("empty headers")?.height;
    let at = |n: u64| -> Result<&BlockHeader> {
        let i = n.checked_sub(first).context("short history")?;
        headers.get(usize::try_from(i)?).context("missing header")
    };
    let base = *at(height)?;
    ensure!(
        base.height == height && block_id(&base) == pin,
        "wrong checkpoint"
    );
    let tip = *headers.last().unwrap();
    ensure!(
        tip.height > height && tip.height - height >= CONSENSUS_FINALITY_DEPTH,
        "not enough successors"
    );
    let mut work = [0; 32];
    let mut recent_work = [0; 32];
    for pair in headers.windows(2) {
        let [parent, child] = pair else {
            unreachable!()
        };
        ensure!(
            parent.height.checked_add(1) == Some(child.height)
                && child.prev_block_hash == block_id(parent),
            "unlinked header"
        );
        if child.height <= height {
            continue;
        }
        let anchor = at(asert_anchor_height(parent.height))?;
        let times = (parent.height.saturating_sub(MEDIAN_TIME_BLOCKS as u64 - 1)..=parent.height)
            .map(|h| Ok(at(h)?.timestamp))
            .collect::<Result<Vec<_>>>()?;
        let counts = match finalized_expansion_window(parent.height) {
            Some((lo, hi)) => (lo..=hi)
                .map(|h| Ok(at(h)?.active_slot_count))
                .collect::<Result<Vec<_>>>()?,
            None => vec![],
        };
        validate_header(
            child,
            parent,
            &times,
            &counts,
            now,
            anchor.height,
            anchor.timestamp,
            &anchor.difficulty_target,
        )
        .map_err(|e| anyhow::anyhow!("header {}: {e:?}", child.height))?;
        work = add_work(&work, &block_work(&child.difficulty_target));
        if child.height > tip.height - CONSENSUS_FINALITY_DEPTH {
            recent_work = add_work(&recent_work, &block_work(&child.difficulty_target));
        }
    }
    let epoch = *at(tx_epoch_anchor_height_for_child(tip.height))?;
    let finalized = *at(tip.height - CONSENSUS_FINALITY_DEPTH)?;
    Ok(Candidate {
        tip,
        epoch,
        base,
        finalized,
        batch: *at(finalized.height.min(height.saturating_add(42)))?,
        branch: headers
            .iter()
            .filter(|h| h.height >= height)
            .map(|h| hex::encode(block_id(h)))
            .collect(),
        recent_work,
        work,
    })
}
impl Candidate {
    pub fn verify(self, bytes: Vec<u8>) -> Result<serde_json::Value> {
        verify(self.tip, self.epoch, bytes)?;
        Ok(self.summary(true))
    }
    pub fn summary(&self, verified: bool) -> serde_json::Value {
        let mut work = self.work;
        work.reverse();
        let mut recent = self.recent_work;
        recent.reverse();
        json!({
            "base_height": self.base.height, "base_hash": hex::encode(block_id(&self.base)),
            "tip_height": self.tip.height, "tip_hash": hex::encode(block_id(&self.tip)),
            "height": self.finalized.height, "hash": hex::encode(block_id(&self.finalized)),
            "batch_height": self.batch.height, "batch_hash": hex::encode(block_id(&self.batch)),
            "branch": self.branch, "recent_work":hex::encode(recent),
            "suffix_work": hex::encode(work), "history_verified": verified
        })
    }
}
#[cfg(feature = "history-verifier")]
fn verify(tip: BlockHeader, epoch: BlockHeader, bytes: Vec<u8>) -> Result<()> {
    history_verifier::verify(tip, epoch, bytes).map_err(anyhow::Error::msg)
}
#[cfg(not(feature = "history-verifier"))]
fn verify(_: BlockHeader, _: BlockHeader, _: Vec<u8>) -> Result<()> {
    anyhow::bail!("missing HistoryStep verifier")
}

#[cfg(test)]
mod tests {
    use super::*;
    const BASE: u64 = 398172;
    const NOW: u64 = 1_797_400_000;
    fn chain() -> Vec<BlockHeader> {
        include_bytes!("../tests/398172.headers")
            .chunks_exact(212)
            .map(|bytes| noid_chain::storage::decode_header(bytes).unwrap())
            .collect()
    }
    #[test]
    fn checks_work_and_finality() {
        let headers = chain();
        let pin = block_id(&headers[144]);
        assert_eq!(
            hex::encode(pin),
            "05a4aadbd3f1214bc465278ed1610b3da862ac8bd8031e9970f6f47e9f0b1e52"
        );
        assert!(check(&headers[..162], BASE, pin, NOW).is_err());
        assert_eq!(
            check(&headers[..163], BASE, pin, NOW)
                .unwrap()
                .finalized
                .height,
            BASE
        );
        let c = check(&headers, BASE, pin, NOW).unwrap();
        assert_eq!(c.finalized.height, BASE + 1);
        assert_eq!(
            c.work,
            headers.iter().skip(145).fold([0; 32], |w, h| add_work(
                &w,
                &block_work(&h.difficulty_target)
            ))
        );
        assert!(c.verify(vec![]).is_err());
    }
    #[test]
    fn rejects_tampering() {
        let headers = chain();
        let pin = block_id(&headers[144]);
        assert!(check(&headers, BASE, [0; 32], NOW).is_err());
        for field in 0..3 {
            let mut bad = headers.clone();
            match field {
                0 => bad[163].difficulty_target = [255; 32],
                1 => bad[163].nonce ^= 1,
                _ => bad[156].prev_block_hash = [0; 32],
            };
            assert!(check(&bad, BASE, pin, NOW).is_err());
        }
    }
}
