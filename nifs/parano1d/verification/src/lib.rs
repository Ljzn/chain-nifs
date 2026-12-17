use noid_chain::{
    block_header::{block_id, semantic_header_id},
    storage::decode_header,
};
use rustler::{Binary, Env, OwnedBinary};
#[path = "../../peer/src/consensus.rs"]
mod consensus;
#[path = "../../peer/src/projection.rs"]
mod projection;
#[path = "../../peer/src/state.rs"]
mod state;
rustler::init!("Elixir.Parano1dNif.Verifier");
#[rustler::nif(schedule = "DirtyCpu")]
fn checksum(bytes: Binary) -> Result<String, String> {
    if bytes.len() > 1_048_576 {
        return Err("size".into());
    }
    Ok(blake3::hash(bytes.as_slice()).to_hex().to_string())
}
#[rustler::nif(schedule = "DirtyCpu")]
fn snapshot(header: Binary, records: Binary) -> Result<String, String> {
    let h = decode_header(header.as_slice()).ok_or("header")?;
    if records.len() > 65536 * 38 || records.len() % 38 != 0 {
        return Err("invalid descriptors".into());
    }
    let descriptors: Vec<_> = records
        .as_slice()
        .chunks_exact(38)
        .map(|r| {
            (
                u16::from_le_bytes(r[..2].try_into().unwrap()),
                r[2..34].try_into().unwrap(),
                u32::from_le_bytes(r[34..].try_into().unwrap()),
            )
        })
        .collect();
    if state::root(h.log_slots, &descriptors).map_err(|e| e.to_string())? != h.state_root {
        return Err("root mismatch".into());
    }
    let fees: Vec<_> = (1..=noid_chain::consensus::BLOCK_MAX_LIVE_INPUTS as u64)
        .map(|n| {
            noid_chain::consensus::fees::fee_breakdown(n, 2, h.active_slot_count, h.log_slots)
                .required_total
        })
        .collect();
    Ok(serde_json::json!({"fees":fees,"pinned":true}).to_string())
}
#[rustler::nif(schedule = "DirtyCpu")]
fn segment(
    height: u64,
    id: u16,
    digest: Binary,
    len: usize,
    data: Binary,
    slots: Binary,
) -> Result<String, String> {
    if len > 8_388_608
        || data.len() > 8_388_608
        || slots.len() > noid_chain::consensus::BLOCK_MAX_LIVE_INPUTS * 4
        || slots.len() % 4 != 0
    {
        return Err("segment size".into());
    }
    let mut decoder = zstd::bulk::Decompressor::new().map_err(|e| e.to_string())?;
    decoder.window_log_max(22).map_err(|e| e.to_string())?;
    let buf;
    let raw = if len == 0 {
        data.as_slice()
    } else {
        buf = decoder
            .decompress(data.as_slice(), len)
            .map_err(|e| e.to_string())?;
        if buf.len() != len {
            return Err("segment length".into());
        }
        &buf
    };
    let wanted: Vec<_> = slots
        .as_slice()
        .chunks_exact(4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        .collect();
    let rows = state::inputs(
        height,
        id,
        digest.as_slice().try_into().map_err(|_| "digest")?,
        raw,
        &wanted,
    )
    .map_err(|e| e.to_string())?;
    Ok(serde_json::Value::Array(rows).to_string())
}
#[rustler::nif(schedule = "DirtyCpu")]
fn unpack<'a>(env: Env<'a>, data: Binary, count: usize) -> Result<Binary<'a>, String> {
    if !(1..=2048).contains(&count) || data.len() > 1_300_000 {
        return Err("header cap".into());
    }
    let mut d = zstd::bulk::Decompressor::new().map_err(|e| e.to_string())?;
    d.window_log_max(21).map_err(|e| e.to_string())?;
    let n = count * 288;
    let mut buf = OwnedBinary::new(n).ok_or("allocation")?;
    let len = d
        .decompress_to_buffer(data.as_slice(), buf.as_mut_slice())
        .map_err(|e| e.to_string())?;
    if len != n {
        return Err("header size".into());
    }
    Ok(buf.release(env))
}
#[rustler::nif(schedule = "DirtyCpu")]
fn header(data: Binary) -> Result<String, String> {
    let h = decode_header(data.as_slice()).ok_or("header")?;
    Ok(serde_json::json!({"hash":hex::encode(block_id(&h)),"semantic":hex::encode(semantic_header_id(&h)),"height":h.height,"parent":hex::encode(h.prev_block_hash),"state_root":hex::encode(h.state_root),"active":h.active_slot_count,"log_slots":h.log_slots,"alloc_counter":h.alloc_counter,"timestamp":h.timestamp}).to_string())
}
#[rustler::nif(schedule = "DirtyCpu")]
fn project(data: Binary, height: u64, hash: Binary) -> Result<String, String> {
    if data.len() > 1_048_576 {
        return Err("body cap".into());
    }
    let body = noid_chain::block::payload::BlockBodyPayload::decode(data.as_slice())
        .map_err(|_| "bad body")?;
    let b = body.block();
    if b.header.height != height || block_id(&b.header) != hash.as_slice() {
        return Err("body identity".into());
    }
    let root = noid_chain::block::native_assets::try_compute_tx_root_at(&b.transactions, height)
        .map_err(|_| "invalid pages")?;
    if root != b.header.tx_root {
        return Err("transaction root".into());
    }
    projection::project(b)
        .map(|v| v.to_string())
        .map_err(|e| e.to_string())
}
#[rustler::nif(schedule = "DirtyCpu")]
fn check(
    data: Binary,
    height: u64,
    pin: Binary,
    now: u64,
    proof: Binary,
) -> Result<String, String> {
    if !proof.is_empty() {
        return Err("HistoryStep is only available in the offline verifier".into());
    }
    if data.len() > 2048 * 212 || data.len() % 212 != 0 {
        return Err("batch cap".into());
    }
    let headers = data
        .as_slice()
        .chunks_exact(212)
        .map(decode_header)
        .collect::<Option<Vec<_>>>()
        .ok_or("header decode")?;
    let pin = pin.as_slice().try_into().map_err(|_| "base hash")?;
    let candidate = consensus::check(&headers, height, pin, now).map_err(|e| e.to_string())?;
    let mut out = candidate.summary(false);
    out["pow_verified"] = serde_json::Value::Bool(true);
    Ok(out.to_string())
}
