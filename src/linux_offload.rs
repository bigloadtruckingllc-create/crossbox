use std::fs;
use std::path::{Path, PathBuf};

use tracing::info;

use crate::audit::{self, AuditEventKind};
use crate::config::{load_and_validate, resolve_path};
use crate::error::{AppError, AppResult};
use crate::manifest::verify_signed_manifest;
use crate::security::hash_file_sha256;

const DEFAULT_MAX_LIGHT_IMAGE_MIB: u64 = 512;

pub fn offload_light_linux(
    config_path: &Path,
    source_image_path: &Path,
    expected_source_sha256: &str,
    max_image_mib: Option<u64>,
) -> AppResult<()> {
    validate_sha256(expected_source_sha256)?;

    let cfg = load_and_validate(config_path)?;
    let source = resolve_path(config_path, source_image_path);
    let target = resolve_path(config_path, &cfg.vm.disk_image);

    ensure_regular_file(&source, "source image")?;

    let max_bytes = mib_to_bytes(max_image_mib.unwrap_or(DEFAULT_MAX_LIGHT_IMAGE_MIB))?;
    let source_size = file_size(&source)?;
    if source_size == 0 {
        return Err(AppError::Security(
            "source image size is zero bytes".to_string(),
        ));
    }

    if source_size > max_bytes {
        return Err(AppError::Security(format!(
            "source image is too large for lightweight policy: {} bytes exceeds {} bytes",
            source_size, max_bytes
        )));
    }

    let source_hash = hash_file_sha256(&source)?;
    let expected = expected_source_sha256.to_ascii_lowercase();
    if source_hash != expected {
        return Err(AppError::Security(format!(
            "source image hash mismatch. expected={}, actual={}",
            expected, source_hash
        )));
    }

    if source == target {
        info!("source image already matches configured VM disk path; copy step skipped");
    } else {
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|source| AppError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        let tmp_path = temporary_copy_path(&target);
        fs::copy(&source, &tmp_path).map_err(|source| AppError::Io {
            path: tmp_path.clone(),
            source,
        })?;

        let copied_hash = hash_file_sha256(&tmp_path)?;
        if copied_hash != expected {
            let _ = fs::remove_file(&tmp_path);
            return Err(AppError::Security(format!(
                "copied image hash mismatch. expected={}, actual={}",
                expected, copied_hash
            )));
        }

        if target.exists() {
            ensure_regular_file(&target, "target image")?;
            fs::remove_file(&target).map_err(|source| AppError::Io {
                path: target.clone(),
                source,
            })?;
        }

        fs::rename(&tmp_path, &target).map_err(|source| AppError::Io {
            path: target.clone(),
            source,
        })?;
    }

    let final_hash = hash_file_sha256(&target)?;
    if final_hash != expected {
        return Err(AppError::Security(format!(
            "final image hash mismatch after rename. expected={}, actual={}",
            expected, final_hash
        )));
    }

    if cfg.supply_chain.require_signed_manifest {
        let manifest_path = cfg.supply_chain.manifest_path.as_deref().ok_or_else(|| {
            AppError::ConfigValidation("missing supply_chain.manifest_path".to_string())
        })?;
        let signature_path = cfg.supply_chain.signature_path.as_deref().ok_or_else(|| {
            AppError::ConfigValidation("missing supply_chain.signature_path".to_string())
        })?;
        let public_key_path = cfg.supply_chain.public_key_path.as_deref().ok_or_else(|| {
            AppError::ConfigValidation("missing supply_chain.public_key_path".to_string())
        })?;
        let runtime_path = cfg.runtime.binary_path.as_deref().ok_or_else(|| {
            AppError::ConfigValidation(
                "runtime.binary_path is required for manifest verification during offload"
                    .to_string(),
            )
        })?;
        let runtime_abs = resolve_path(config_path, runtime_path);

        ensure_regular_file(&runtime_abs, "runtime binary")?;

        verify_signed_manifest(
            config_path,
            manifest_path,
            signature_path,
            public_key_path,
            &runtime_abs,
            &target,
        )?;

        info!("signed manifest verification succeeded for offloaded image");
    }

    let log_path = cfg.audit.as_ref().filter(|a| a.enable).map(|a| a.log_path.as_path());
    audit::try_append(
        log_path,
        AuditEventKind::ImageOffloadComplete,
        &format!("target={} bytes={source_size}", target.display()),
    );

    info!(
        source = %source.display(),
        target = %target.display(),
        bytes = source_size,
        "lightweight Linux image offload completed"
    );

    Ok(())
}

fn temporary_copy_path(target: &Path) -> PathBuf {
    let mut p = target.to_path_buf();
    p.set_extension("staging.tmp");
    p
}

fn ensure_regular_file(path: &Path, label: &str) -> AppResult<()> {
    let metadata = fs::symlink_metadata(path).map_err(|source| AppError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    if metadata.file_type().is_symlink() {
        return Err(AppError::Security(format!(
            "{} must not be a symlink: {}",
            label,
            path.display()
        )));
    }

    if !metadata.is_file() {
        return Err(AppError::ConfigValidation(format!(
            "{} must be a regular file: {}",
            label,
            path.display()
        )));
    }

    Ok(())
}

fn file_size(path: &Path) -> AppResult<u64> {
    let meta = fs::metadata(path).map_err(|source| AppError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(meta.len())
}

fn validate_sha256(value: &str) -> AppResult<()> {
    let v = value.trim();
    if v.len() != 64 {
        return Err(AppError::ConfigValidation(
            "source-sha256 must be exactly 64 hex characters".to_string(),
        ));
    }
    if !v.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AppError::ConfigValidation(
            "source-sha256 must contain only hex characters".to_string(),
        ));
    }
    Ok(())
}

fn mib_to_bytes(mib: u64) -> AppResult<u64> {
    if mib == 0 {
        return Err(AppError::ConfigValidation(
            "max-image-mib must be greater than zero".to_string(),
        ));
    }
    mib.checked_mul(1024)
        .and_then(|v| v.checked_mul(1024))
        .ok_or_else(|| AppError::ConfigValidation("max-image-mib is too large".to_string()))
}
