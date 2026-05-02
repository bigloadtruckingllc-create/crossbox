use std::fs;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::config::resolve_path;
use crate::error::{AppError, AppResult};
use crate::security::hash_file_sha256;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedManifest {
    pub version: u8,
    pub runtime_binary_sha256: String,
    pub disk_image_sha256: String,
}

pub fn create_signed_manifest(
    runtime_path: &Path,
    disk_image_path: &Path,
    private_key_path: &Path,
    manifest_out_path: &Path,
    signature_out_path: &Path,
    public_key_out_path: Option<&Path>,
) -> AppResult<()> {
    let runtime_hash = hash_file_sha256(runtime_path)?;
    let disk_hash = hash_file_sha256(disk_image_path)?;

    validate_sha256(&runtime_hash)?;
    validate_sha256(&disk_hash)?;

    let manifest_text = format!(
        "version = 1\nruntime_binary_sha256 = \"{}\"\ndisk_image_sha256 = \"{}\"\n",
        runtime_hash, disk_hash
    );
    let manifest_bytes = manifest_text.as_bytes();

    let signing_key = load_signing_key(private_key_path)?;
    let signature = signing_key.sign(manifest_bytes);

    fs::write(manifest_out_path, manifest_bytes).map_err(|source| AppError::Io {
        path: manifest_out_path.to_path_buf(),
        source,
    })?;

    let signature_b64 = STANDARD.encode(signature.to_bytes());
    fs::write(signature_out_path, format!("{signature_b64}\n")).map_err(|source| AppError::Io {
        path: signature_out_path.to_path_buf(),
        source,
    })?;

    if let Some(path) = public_key_out_path {
        let verifying_key = signing_key.verifying_key();
        let key_b64 = STANDARD.encode(verifying_key.to_bytes());
        fs::write(path, format!("{key_b64}\n")).map_err(|source| AppError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    }

    Ok(())
}

pub fn verify_signed_manifest(
    config_path: &Path,
    manifest_path: &Path,
    signature_path: &Path,
    public_key_path: &Path,
    runtime_path: &Path,
    disk_image_path: &Path,
) -> AppResult<()> {
    let manifest_full = resolve_path(config_path, manifest_path);
    let signature_full = resolve_path(config_path, signature_path);
    let public_key_full = resolve_path(config_path, public_key_path);

    let manifest_bytes = fs::read(&manifest_full).map_err(|source| AppError::Io {
        path: manifest_full.clone(),
        source,
    })?;

    verify_signature(&manifest_bytes, &signature_full, &public_key_full)?;

    let manifest_text = String::from_utf8(manifest_bytes)
        .map_err(|_| AppError::Security("manifest is not valid UTF-8".to_string()))?;

    let parsed: SignedManifest = toml::from_str(&manifest_text).map_err(|source| AppError::ConfigParse {
        path: manifest_full,
        source,
    })?;

    validate_manifest_schema(&parsed)?;

    let runtime_hash = hash_file_sha256(runtime_path)?;
    if runtime_hash != parsed.runtime_binary_sha256 {
        return Err(AppError::Security(format!(
            "runtime hash mismatch against signed manifest. expected={}, actual={}",
            parsed.runtime_binary_sha256, runtime_hash
        )));
    }

    let disk_hash = hash_file_sha256(disk_image_path)?;
    if disk_hash != parsed.disk_image_sha256 {
        return Err(AppError::Security(format!(
            "disk image hash mismatch against signed manifest. expected={}, actual={}",
            parsed.disk_image_sha256, disk_hash
        )));
    }

    Ok(())
}

fn verify_signature(
    message: &[u8],
    signature_path: &Path,
    public_key_path: &Path,
) -> AppResult<()> {
    let signature_bytes = decode_base64_file(signature_path, "invalid base64 signature format")?;

    let signature = Signature::try_from(signature_bytes.as_slice()).map_err(|_| {
        AppError::Security("invalid Ed25519 signature byte length".to_string())
    })?;

    let key_bytes = decode_base64_file(public_key_path, "invalid base64 public key format")?;

    let key_arr: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| AppError::Security("Ed25519 public key must be exactly 32 bytes".to_string()))?;

    let verifying_key = VerifyingKey::from_bytes(&key_arr)
        .map_err(|_| AppError::Security("invalid Ed25519 public key".to_string()))?;

    verifying_key
        .verify(message, &signature)
        .map_err(|_| AppError::Security("manifest signature verification failed".to_string()))
}

fn load_signing_key(private_key_path: &Path) -> AppResult<SigningKey> {
    let key_bytes: Zeroizing<Vec<u8>> =
        Zeroizing::new(decode_base64_file(private_key_path, "invalid base64 private key format")?);

    let mut key_arr = Zeroizing::new([0u8; 32]);
    if key_bytes.len() != 32 {
        return Err(AppError::Security(
            "Ed25519 private key must be exactly 32 bytes".to_string(),
        ));
    }
    key_arr.copy_from_slice(&key_bytes);
    Ok(SigningKey::from_bytes(&key_arr))
}

fn decode_base64_file(path: &Path, parse_error: &str) -> AppResult<Vec<u8>> {
    let raw: Zeroizing<String> = Zeroizing::new(fs::read_to_string(path).map_err(|source| AppError::Io {
        path: path.to_path_buf(),
        source,
    })?);

    STANDARD
        .decode(raw.trim())
        .map_err(|_| AppError::Security(parse_error.to_string()))
}

fn validate_manifest_schema(manifest: &SignedManifest) -> AppResult<()> {
    if manifest.version != 1 {
        return Err(AppError::Security(
            "manifest version must be exactly 1".to_string(),
        ));
    }

    validate_sha256(&manifest.runtime_binary_sha256)?;
    validate_sha256(&manifest.disk_image_sha256)?;

    Ok(())
}

fn validate_sha256(value: &str) -> AppResult<()> {
    if value.len() != 64 {
        return Err(AppError::Security(
            "manifest hash must be 64 hex characters".to_string(),
        ));
    }

    if !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AppError::Security(
            "manifest hash must contain only hex characters".to_string(),
        ));
    }

    Ok(())
}
