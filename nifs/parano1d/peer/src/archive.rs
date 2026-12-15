//! Local copies of observed bodies. Re-read only against a separately supplied hash.
use anyhow::{ensure, Result};
use noid_chain::{
    block::native_assets::try_compute_tx_root_at,
    block::payload::{BlockBodyPayload, MAX_BLOCK_BODY_PAYLOAD_BYTES},
    block_header::block_id,
};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

fn name(root: &Path, height: u64, hash: &[u8; 32]) -> PathBuf {
    root.join((height / 1000).to_string())
        .join(format!("{}-{}.body", height, hex::encode(hash)))
}

pub fn check(bytes: &[u8], height: u64, hash: &[u8; 32]) -> Result<BlockBodyPayload> {
    let body =
        BlockBodyPayload::decode(bytes).map_err(|e| anyhow::anyhow!("invalid body: {e:?}"))?;
    let block = body.block();
    ensure!(
        block.header.height == height && block_id(&block.header) == *hash,
        "unexpected block"
    );
    let root = try_compute_tx_root_at(&block.transactions, height)
        .map_err(|e| anyhow::anyhow!("invalid pages: {e:?}"))?;
    ensure!(root == block.header.tx_root, "transaction root mismatch");
    Ok(body)
}

pub fn save(root: &Path, height: u64, hash: &[u8; 32], bytes: &[u8]) -> Result<()> {
    check(bytes, height, hash)?;
    let path = name(root, height, hash);
    let dir = path.parent().unwrap();
    fs::create_dir_all(dir)?;
    let mut f = NamedTempFile::new_in(dir)?;
    f.write_all(blake3::hash(bytes).as_bytes())?;
    f.write_all(bytes)?;
    f.as_file().sync_all()?;
    match f.persist_noclobber(&path) {
        Ok(_) => File::open(dir)?.sync_all()?,
        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {
            ensure!(read_bytes(&path)? == bytes, "conflicting retained payload");
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}
fn read_bytes(path: &Path) -> Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let mut digest = [0; 32];
    file.read_exact(&mut digest)?;
    let mut bytes = Vec::new();
    file.take(MAX_BLOCK_BODY_PAYLOAD_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_BLOCK_BODY_PAYLOAD_BYTES && blake3::hash(&bytes).as_bytes() == &digest,
        "damaged retained payload"
    );
    Ok(bytes)
}

pub fn load(root: &Path, height: u64, hash: &[u8; 32]) -> Result<BlockBodyPayload> {
    check(&read_bytes(&name(root, height, hash))?, height, hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_bad_payloads_and_distinguishes_forks() {
        let dir = tempfile::tempdir().unwrap();
        let path = name(dir.path(), 7, &[1; 32]);
        assert_ne!(path, name(dir.path(), 7, &[2; 32]));
        assert!(save(dir.path(), 7, &[1; 32], b"invalid").is_err());
        assert!(!path.exists());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, [1; 48]).unwrap();
        assert!(read_bytes(&path).is_err());
        assert!(load(dir.path(), 7, &[2; 32]).is_err());
    }
}
