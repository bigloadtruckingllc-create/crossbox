use std::fs::File;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::error::{AppError, AppResult};

pub fn hash_file_sha256(path: &Path) -> AppResult<String> {
    let mut file = File::open(path).map_err(|source| AppError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16384];

    loop {
        let n = file.read(&mut buf).map_err(|source| AppError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }

    Ok(hex::encode(hasher.finalize()))
}

pub fn verify_runtime_integrity(path: &Path, expected_sha256: Option<&str>, enforce: bool) -> AppResult<()> {
    if !path.exists() {
        return Err(AppError::Security(format!(
            "runtime binary is missing: {}",
            path.display()
        )));
    }

    match expected_sha256 {
        Some(expected) => {
            let actual = hash_file_sha256(path)?;
            if actual != expected.to_ascii_lowercase() {
                return Err(AppError::Security(format!(
                    "runtime binary hash mismatch for {}. expected={}, actual={}",
                    path.display(),
                    expected,
                    actual
                )));
            }
            Ok(())
        }
        None if enforce => Err(AppError::Security(
            "runtime.expected_sha256 is required when security.require_sha256=true".to_string(),
        )),
        None => Ok(()),
    }
}
