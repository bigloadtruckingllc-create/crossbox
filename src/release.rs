use std::fs;
use std::path::Path;

use serde::Deserialize;
use tracing::info;

use crate::audit::{self, AuditEventKind};
use crate::config::{load_and_validate, resolve_path};
use crate::error::{AppError, AppResult};
use crate::manifest::{create_signed_manifest, verify_signed_manifest, SignedManifest};
use crate::security::hash_file_sha256;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseLock {
    version: u8,
    config_sha256: String,
    runtime_binary_sha256: String,
    disk_image_sha256: String,
    manifest_sha256: String,
    signature_sha256: String,
    public_key_sha256: String,
}

pub fn verify_release_lock(
    config_path: &Path,
    lock_path: &Path,
    manifest_path: &Path,
    signature_path: &Path,
    public_key_path: &Path,
) -> AppResult<()> {
    let cfg = load_and_validate(config_path)?;

    let runtime_path = cfg.runtime.binary_path.as_deref().ok_or_else(|| {
        AppError::ConfigValidation(
            "runtime.binary_path is required for release lock verification".to_string(),
        )
    })?;
    let runtime_abs = resolve_path(config_path, runtime_path);
    let disk_abs = resolve_path(config_path, &cfg.vm.disk_image);

    for (path, label) in [
        (lock_path, "lock file"),
        (manifest_path, "manifest"),
        (signature_path, "signature"),
        (public_key_path, "public key"),
        (&runtime_abs, "runtime binary"),
        (&disk_abs, "disk image"),
    ] {
        ensure_file_exists(path, label)?;
    }

    let lock = load_lock(lock_path)?;

    if lock.version != 1 {
        return Err(AppError::Security(
            "release.lock.toml version must be exactly 1".to_string(),
        ));
    }

    let checks: &[(&Path, &str, &str)] = &[
        (config_path,       "config",           &lock.config_sha256),
        (&runtime_abs,      "runtime binary",   &lock.runtime_binary_sha256),
        (&disk_abs,         "disk image",        &lock.disk_image_sha256),
        (manifest_path,     "manifest",          &lock.manifest_sha256),
        (signature_path,    "signature",         &lock.signature_sha256),
        (public_key_path,   "public key",        &lock.public_key_sha256),
    ];

    for (path, label, expected) in checks {
        validate_sha256(expected).map_err(|_| {
            AppError::Security(format!("lock file contains invalid hash for {label}"))
        })?;
        let actual = hash_file_sha256(path)?;
        if &actual != expected {
            return Err(AppError::Security(format!(
                "release lock mismatch for {label}. expected={expected}, actual={actual}"
            )));
        }
        info!(label, "release lock check passed");
    }

    verify_signed_manifest(
        config_path,
        manifest_path,
        signature_path,
        public_key_path,
        &runtime_abs,
        &disk_abs,
    )?;

    info!("all release lock checks passed");
    audit::try_append(
        None,
        AuditEventKind::ReleaseLockPass,
        &format!("lock={}", lock_path.display()),
    );
    Ok(())
}

fn load_lock(path: &Path) -> AppResult<ReleaseLock> {
    let raw = fs::read_to_string(path).map_err(|source| AppError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    toml::from_str(&raw).map_err(|source| AppError::ConfigParse {
        path: path.to_path_buf(),
        source,
    })
}

fn validate_sha256(value: &str) -> AppResult<()> {
    if value.len() != 64 || !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AppError::Security(
            "lock file hash must be 64 hex characters".to_string(),
        ));
    }
    Ok(())
}

pub fn build_locked_release(config_path: &Path, private_key_path: &Path, output_dir: &Path) -> AppResult<()> {
    let cfg = load_and_validate(config_path)?;

    let runtime_path = cfg.runtime.binary_path.as_deref().ok_or_else(|| {
        AppError::ConfigValidation(
            "runtime.binary_path is required for locked release generation".to_string(),
        )
    })?;

    let runtime_abs = resolve_path(config_path, runtime_path);
    let disk_abs = resolve_path(config_path, &cfg.vm.disk_image);

    ensure_file_exists(&runtime_abs, "runtime binary")?;
    ensure_file_exists(&disk_abs, "disk image")?;

    fs::create_dir_all(output_dir).map_err(|source| AppError::Io {
        path: output_dir.to_path_buf(),
        source,
    })?;

    let manifest_path = output_dir.join("release-manifest.toml");
    let signature_path = output_dir.join("release-manifest.sig.b64");
    let public_key_path = output_dir.join("release-ed25519-pub.b64");
    let lock_path = output_dir.join("release.lock.toml");

    create_signed_manifest(
        &runtime_abs,
        &disk_abs,
        private_key_path,
        &manifest_path,
        &signature_path,
        Some(&public_key_path),
    )?;

    verify_signed_manifest(
        config_path,
        &manifest_path,
        &signature_path,
        &public_key_path,
        &runtime_abs,
        &disk_abs,
    )?;

    let manifest = load_manifest(&manifest_path)?;
    let lock_text = build_lockfile(
        config_path,
        &manifest_path,
        &signature_path,
        &public_key_path,
        &manifest,
    )?;

    fs::write(&lock_path, lock_text).map_err(|source| AppError::Io {
        path: lock_path,
        source,
    })?;

    Ok(())
}

fn ensure_file_exists(path: &Path, label: &str) -> AppResult<()> {
    if !path.exists() {
        return Err(AppError::ConfigValidation(format!(
            "{label} is missing: {}",
            path.display()
        )));
    }

    if !path.is_file() {
        return Err(AppError::ConfigValidation(format!(
            "{label} must be a regular file: {}",
            path.display()
        )));
    }

    Ok(())
}

fn load_manifest(path: &Path) -> AppResult<SignedManifest> {
    let raw = fs::read_to_string(path).map_err(|source| AppError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    toml::from_str(&raw).map_err(|source| AppError::ConfigParse {
        path: path.to_path_buf(),
        source,
    })
}

fn build_lockfile(
    config_path: &Path,
    manifest_path: &Path,
    signature_path: &Path,
    public_key_path: &Path,
    manifest: &SignedManifest,
) -> AppResult<String> {
    let config_sha = hash_file_sha256(config_path)?;
    let manifest_sha = hash_file_sha256(manifest_path)?;
    let signature_sha = hash_file_sha256(signature_path)?;
    let public_key_sha = hash_file_sha256(public_key_path)?;

    let text = format!(
        "version = 1\nconfig_sha256 = \"{}\"\nruntime_binary_sha256 = \"{}\"\ndisk_image_sha256 = \"{}\"\nmanifest_sha256 = \"{}\"\nsignature_sha256 = \"{}\"\npublic_key_sha256 = \"{}\"\n",
        config_sha,
        manifest.runtime_binary_sha256,
        manifest.disk_image_sha256,
        manifest_sha,
        signature_sha,
        public_key_sha
    );

    Ok(text)
}
