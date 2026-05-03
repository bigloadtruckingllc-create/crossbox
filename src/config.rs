use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::{AppError, AppResult};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    pub version: u8,
    pub vm: VmConfig,
    pub runtime: RuntimeConfig,
    pub network: NetworkConfig,
    pub security: SecurityConfig,
    pub supply_chain: SupplyChainConfig,
    pub logging: LoggingConfig,
    #[serde(default)]
    pub audit: Option<AuditConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    pub enable: bool,
    pub log_path: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmConfig {
    pub name: String,
    pub cpu_cores: u8,
    pub memory_mib: u32,
    pub disk_image: PathBuf,
    #[serde(default)]
    pub identity_cdrom: Option<PathBuf>,
    pub disk_format: DiskFormat,
    pub firmware: Firmware,
    pub headless: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiskFormat {
    Raw,
    Qcow2,
    Vmdk,
}

impl DiskFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Qcow2 => "qcow2",
            Self::Vmdk => "vmdk",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Firmware {
    Bios,
    Uefi,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    pub binary_path: Option<PathBuf>,
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub extra_args: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    pub mode: NetworkMode,
    #[serde(default)]
    pub forwards: Vec<PortForward>,
    #[serde(default)]
    pub bridge_interface: Option<String>,
    #[serde(default)]
    pub mac_address: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    User,
    Bridged,
    Disabled,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortForward {
    pub host_port: u16,
    pub guest_port: u16,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    pub require_sha256: bool,
    pub block_unsupported_platforms: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupplyChainConfig {
    pub require_signed_manifest: bool,
    pub manifest_path: Option<PathBuf>,
    pub signature_path: Option<PathBuf>,
    pub public_key_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    pub level: LogLevel,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub fn as_filter(&self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

pub fn load_and_validate(path: &Path) -> AppResult<AppConfig> {
    let raw = fs::read_to_string(path).map_err(|source| AppError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    let cfg: AppConfig = toml::from_str(&raw).map_err(|source| AppError::ConfigParse {
        path: path.to_path_buf(),
        source,
    })?;

    validate(path, &cfg)?;
    Ok(cfg)
}

fn validate(config_path: &Path, cfg: &AppConfig) -> AppResult<()> {
    if cfg.version != 1 {
        return Err(AppError::ConfigValidation(
            "unsupported config version; only version=1 is accepted".to_string(),
        ));
    }

    if cfg.vm.name.trim().is_empty() {
        return Err(AppError::ConfigValidation(
            "vm.name must not be empty".to_string(),
        ));
    }

    if cfg.vm.cpu_cores == 0 {
        return Err(AppError::ConfigValidation(
            "vm.cpu_cores must be at least 1".to_string(),
        ));
    }

    if cfg.vm.memory_mib < 512 {
        return Err(AppError::ConfigValidation(
            "vm.memory_mib must be at least 512".to_string(),
        ));
    }

    let disk = resolve_path(config_path, &cfg.vm.disk_image);
    if !disk.exists() {
        return Err(AppError::ConfigValidation(format!(
            "vm.disk_image does not exist: {}",
            disk.display()
        )));
    }

    if !disk.is_file() {
        return Err(AppError::ConfigValidation(format!(
            "vm.disk_image must be a file: {}",
            disk.display()
        )));
    }

    if let Some(identity_cdrom) = cfg.vm.identity_cdrom.as_deref() {
        let image = resolve_path(config_path, identity_cdrom);
        if !image.exists() {
            return Err(AppError::ConfigValidation(format!(
                "vm.identity_cdrom does not exist: {}",
                image.display()
            )));
        }

        let metadata = fs::symlink_metadata(&image).map_err(|source| AppError::Io {
            path: image.clone(),
            source,
        })?;

        if metadata.file_type().is_symlink() {
            return Err(AppError::Security(format!(
                "vm.identity_cdrom must not be a symlink: {}",
                image.display()
            )));
        }

        if !metadata.is_file() {
            return Err(AppError::ConfigValidation(format!(
                "vm.identity_cdrom must be a regular file: {}",
                image.display()
            )));
        }
    }

    if cfg.security.require_sha256 {
        let expected = cfg.runtime.expected_sha256.as_deref().ok_or_else(|| {
            AppError::ConfigValidation(
                "runtime.expected_sha256 is required when security.require_sha256=true".to_string(),
            )
        })?;
        validate_sha256(expected)?;
    } else if let Some(expected) = cfg.runtime.expected_sha256.as_deref() {
        validate_sha256(expected)?;
    }

    if cfg.network.forwards.len() > 32 {
        return Err(AppError::ConfigValidation(
            "network.forwards exceeds limit of 32 rules".to_string(),
        ));
    }

    if cfg.supply_chain.require_signed_manifest {
        if cfg.supply_chain.manifest_path.is_none() {
            return Err(AppError::ConfigValidation(
                "supply_chain.manifest_path is required when supply_chain.require_signed_manifest=true"
                    .to_string(),
            ));
        }
        if cfg.supply_chain.signature_path.is_none() {
            return Err(AppError::ConfigValidation(
                "supply_chain.signature_path is required when supply_chain.require_signed_manifest=true"
                    .to_string(),
            ));
        }
        if cfg.supply_chain.public_key_path.is_none() {
            return Err(AppError::ConfigValidation(
                "supply_chain.public_key_path is required when supply_chain.require_signed_manifest=true"
                    .to_string(),
            ));
        }
    }

    for fwd in &cfg.network.forwards {
        if fwd.host_port == 0 || fwd.guest_port == 0 {
            return Err(AppError::ConfigValidation(
                "network forwards must use non-zero ports".to_string(),
            ));
        }
    }

    Ok(())
}

fn validate_sha256(value: &str) -> AppResult<()> {
    let normalized = value.trim().to_ascii_lowercase();
    if normalized.len() != 64 {
        return Err(AppError::ConfigValidation(
            "runtime.expected_sha256 must be a 64-character lowercase hex string".to_string(),
        ));
    }

    if !normalized.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AppError::ConfigValidation(
            "runtime.expected_sha256 must contain only hex characters".to_string(),
        ));
    }

    Ok(())
}

pub fn resolve_path(config_path: &Path, candidate: &Path) -> PathBuf {
    if candidate.is_absolute() {
        return candidate.to_path_buf();
    }

    let base = config_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));

    base.join(candidate)
}
