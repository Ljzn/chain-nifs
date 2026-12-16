//! Project the full ordered page stream. Only ordinary spends are candidate payments.
use anyhow::{ensure, Context, Result};
use noid_chain::{
    block::{
        native_assets::{validate_scheduled_block_page_stream, ScheduledSpendKind},
        Block,
    },
    block_id,
    consensus::{
        params::coinbase_creation_id,
        receipt::{generate_receipt, verify_against_header, verify_merkle_inclusion},
    },
};
use serde_json::{json, Value};

pub fn project(block: &Block) -> Result<Value> {
    let h = &block.header;
    let pages = &block.transactions;
    let stream = validate_scheduled_block_page_stream(pages, h.height)
        .map_err(|e| anyhow::anyhow!("invalid page stream: {e:?}"))?;
    let txids: Vec<_> = stream
        .logical_txids(pages)
        .into_iter()
        .map(|id| id.0)
        .collect();
    let count = pages
        .iter()
        .map(|t| t.body.live_outputs().count() as u64)
        .sum::<u64>();
    let mut counter = h
        .alloc_counter
        .checked_sub(count)
        .context("bad mint counter")?;
    let mut txs = Vec::new();
    let system = stream.user_start_index();
    let layout = (0..system)
        .map(|i| (i, 1, "reward"))
        .chain(stream.groups().map(|g| {
            let kind = match g.kind {
                ScheduledSpendKind::Ordinary(_) => "payment",
                ScheduledSpendKind::Native(_) => "native_contract",
            };
            (g.body_start, g.page_count, kind)
        }));
    for (index, (start, n, kind)) in layout.enumerate() {
        let range = &pages[start..start + n];
        let mut inputs = Vec::new();
        let mut outputs = Vec::new();
        for page in range {
            for (_, input) in page.body.live_inputs() {
                inputs.push(
                    json!({"slot":input.slot_index,"owner":page.body.input_owner.to_bech32(),"creation_id":input.creation_id,"amount":input.amount}),
                );
            }
            for (_, out) in page.body.live_outputs() {
                counter = counter.checked_add(1).context("counter overflow")?;
                let creation = if page.body.is_primary_coinbase_shape() {
                    coinbase_creation_id(h.height)
                } else {
                    counter
                };
                outputs.push(json!({"owner":out.owner.to_bech32(),"slot":out.slot_index,"amount":out.amount,"creation_id":if kind=="native_contract"{None}else{Some(creation)}}));
            }
        }
        let fee = if kind == "payment" {
            let receipt = generate_receipt(h, range, index, &txids);
            ensure!(
                verify_merkle_inclusion(&receipt) && verify_against_header(&receipt, h),
                "payment inclusion failed"
            );
            Some(receipt.summary.fee_micronoid)
        } else {
            None
        };
        txs.push(json!({"kind":kind,"txid":hex::encode(txids[index]),"inputs":inputs,"outputs":outputs,"fee":fee}));
    }
    ensure!(counter == h.alloc_counter, "mint counter mismatch");
    Ok(
        json!({"height":h.height,"hash":hex::encode(block_id(h)),"parent":hex::encode(h.prev_block_hash),"tx_root":hex::encode(h.tx_root),"canonical_verified":false,"transactions":txs}),
    )
}
