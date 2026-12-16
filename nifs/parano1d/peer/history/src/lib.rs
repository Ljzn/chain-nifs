use noid_chain::block_header::BlockHeader;
use noid_miner::HistoryProtocolRuntime;
use std::sync::Arc;
#[allow(dead_code, unexpected_cfgs)]
#[path = "../../../vendor/parano1d/noid_node/src/embedded_history_step_pack.rs"]
mod pack;

struct Runtime { verifier: HistoryProtocolRuntime, _dir: tempfile::TempDir }
fn init() -> Result<Runtime,String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let pack = pack::embedded_history_step_pack().ok_or("missing legacy metadata")?;
    let metadata = noid_miner::decode_history_step_runtime_metadata_pinned(
        &pack.runtime_metadata()?,
        pack.runtime_metadata_digest(),
    )
    .map_err(|e| e.to_string())?;
    let keys = pack::embedded_retirement_keys(metadata.bank())?.ok_or("missing retirement keys")?;
    let (bank, parts) = metadata.into_parts();
    let legacy = noid_recursive::acceptance::history_step::HistoryStepRuntime::new(
        bank,
        pack.matrix_source(None).map_err(|e| e.to_string())?,
        parts,
    )
    .map_err(|e| e.to_string())?;
    let runtime = HistoryProtocolRuntime::new(
        Some(Arc::new(legacy)),
        pack::embedded_v2_runtime()?,
        dir.path().to_owned(),
    )?
    .with_finance_runtime(pack::embedded_finance_runtime()?)?
    .with_authorization_runtime(pack::embedded_authorization_runtime()?)?
    .with_legacy_matrix_cache_available(false)
    .with_retirement_keys(keys)?;
    let keys = pack::embedded_v2_retirement_keys(runtime.v2()?.bank())?.ok_or("missing v2 keys")?;
    let runtime = runtime.with_v2_retirement_keys(Some(keys))?;
    runtime.install_embedded_origin_bytes(
        pack::embedded_retirement_origin().ok_or("missing fork origin")?,
    )?;
    Ok(Runtime{verifier:runtime,_dir:dir})
}
pub fn verify(tip: BlockHeader, epoch: BlockHeader, bytes: Vec<u8>) -> Result<(), String> {
    static RUNTIME:std::sync::OnceLock<Result<Runtime,String>>=std::sync::OnceLock::new();
    static GATE:std::sync::Mutex<()>=std::sync::Mutex::new(());
    let _guard=GATE.try_lock().map_err(|_|"busy")?;
    noid_chain::storage::verify_history_step_terminal_candidate(tip, epoch, bytes, |claim| {
        let runtime=&RUNTIME.get_or_init(init).as_ref().map_err(Clone::clone)?.verifier;
        runtime.verify_terminal(
            claim.terminal_bytes,
            &claim.header,
            &claim.epoch_anchor_header,
        )
    })
    .map_err(|e| e.to_string())?;
    Ok(())
}
