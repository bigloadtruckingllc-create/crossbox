use std::path::Path;

use tracing::{info, warn};

use crate::audit::{self, AuditEventKind};
use crate::config::{AppConfig, NetworkMode};
use crate::error::{AppError, AppResult};
use crate::linux_offload::offload_light_linux;
use crate::runner::run_vm;

const DME_MIN_CPU_CORES: u8 = 2;
const DME_MIN_MEMORY_MIB: u32 = 4096;

pub fn validate_dme_profile(cfg: &AppConfig) -> AppResult<()> {
    if cfg.vm.cpu_cores < DME_MIN_CPU_CORES {
        return Err(AppError::ConfigValidation(format!(
            "DME platform requires at least {DME_MIN_CPU_CORES} CPU cores; configured={}",
            cfg.vm.cpu_cores
        )));
    }

    if cfg.vm.memory_mib < DME_MIN_MEMORY_MIB {
        return Err(AppError::ConfigValidation(format!(
            "DME platform requires at least {DME_MIN_MEMORY_MIB} MiB RAM; configured={}",
            cfg.vm.memory_mib
        )));
    }

    if !cfg.vm.headless {
        return Err(AppError::ConfigValidation(
            "DME platform must run headless in production; set vm.headless=true".to_string(),
        ));
    }

    if cfg.vm.identity_cdrom.is_none() {
        return Err(AppError::ConfigValidation(
            "DME platform requires vm.identity_cdrom to be set to the read-only identity ISO (for example /opt/dme/dme-identity.iso)"
                .to_string(),
        ));
    }

    match cfg.network.mode {
        NetworkMode::Disabled | NetworkMode::User => {
            return Err(AppError::ConfigValidation(
                "DME platform requires network.mode=bridged; user-mode NAT can expose guest services on the hostile clinic LAN"
                    .to_string(),
            ));
        }
        NetworkMode::Bridged => {
            if cfg.network.bridge_interface.is_none() {
                warn!(
                    "network.bridge_interface not set; defaulting to br0. \
                     Ensure the host bridge interface is pre-configured before launch."
                );
            }
        }
    }

    if !cfg.security.require_sha256 {
        warn!("security.require_sha256 is disabled; recommend enabling for production DME deployment");
    }

    if !cfg.supply_chain.require_signed_manifest {
        warn!("supply_chain.require_signed_manifest is disabled; recommend enabling for production DME deployment");
    }

    info!(
        cpu_cores = cfg.vm.cpu_cores,
        memory_mib = cfg.vm.memory_mib,
        "DME platform profile validation passed"
    );

    Ok(())
}

pub fn deploy_dme_linux(
    config_path: &Path,
    cfg: &AppConfig,
    source_image: Option<&Path>,
    source_sha256: Option<&str>,
    max_image_mib: Option<u64>,
) -> AppResult<()> {
    let log_path = cfg.audit.as_ref().filter(|a| a.enable).map(|a| a.log_path.as_path());

    audit::try_append(log_path, AuditEventKind::DmeDeployStart, cfg.vm.name.as_str());

    let result = deploy_inner(config_path, cfg, log_path, source_image, source_sha256, max_image_mib);
    if let Err(ref e) = result {
        audit::try_append(log_path, AuditEventKind::DmeDeployFail, &e.to_string());
    }
    result
}

fn deploy_inner(
    config_path: &Path,
    cfg: &AppConfig,
    log_path: Option<&Path>,
    source_image: Option<&Path>,
    source_sha256: Option<&str>,
    max_image_mib: Option<u64>,
) -> AppResult<()> {
    let _ = log_path;
    validate_dme_profile(cfg)?;

    if let (Some(img), Some(sha)) = (source_image, source_sha256) {
        info!("staging DME Linux appliance image");
        offload_light_linux(config_path, img, sha, max_image_mib)?;
    } else if source_image.is_some() || source_sha256.is_some() {
        return Err(AppError::ConfigValidation(
            "--source-image and --source-sha256 must both be provided together or both omitted"
                .to_string(),
        ));
    }

    info!("launching DME cloud platform on Linux guest");
    run_vm(config_path, cfg)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::config::{
        AppConfig, DiskFormat, Firmware, LogLevel, LoggingConfig, NetworkConfig, NetworkMode,
        RuntimeConfig, SecurityConfig, SupplyChainConfig, VmConfig,
    };
    use crate::error::AppError;

    use super::validate_dme_profile;

    fn base_config(network_mode: NetworkMode) -> AppConfig {
        AppConfig {
            version: 1,
            vm: VmConfig {
                name: "dme-test".to_string(),
                cpu_cores: 4,
                memory_mib: 8192,
                disk_image: PathBuf::from("disk.qcow2"),
                identity_cdrom: None,
                disk_format: DiskFormat::Qcow2,
                firmware: Firmware::Bios,
                headless: true,
            },
            runtime: RuntimeConfig {
                binary_path: None,
                expected_sha256: None,
                extra_args: Vec::new(),
            },
            network: NetworkConfig {
                mode: network_mode,
                forwards: Vec::new(),
                bridge_interface: Some("br0".to_string()),
                mac_address: Some("auto".to_string()),
            },
            security: SecurityConfig {
                require_sha256: true,
                block_unsupported_platforms: true,
            },
            supply_chain: SupplyChainConfig {
                require_signed_manifest: true,
                manifest_path: Some(PathBuf::from("manifest.toml")),
                signature_path: Some(PathBuf::from("manifest.sig")),
                public_key_path: Some(PathBuf::from("manifest.pub")),
            },
            logging: LoggingConfig {
                level: LogLevel::Info,
            },
            audit: None,
        }
    }

    #[test]
    fn dme_profile_accepts_bridged_mode() {
        let mut cfg = base_config(NetworkMode::Bridged);
        cfg.vm.identity_cdrom = Some(PathBuf::from("identity.iso"));
        assert!(validate_dme_profile(&cfg).is_ok());
    }

    #[test]
    fn dme_profile_rejects_missing_identity_cdrom() {
        let cfg = base_config(NetworkMode::Bridged);
        let err = validate_dme_profile(&cfg).expect_err("missing identity cdrom must be rejected");

        match err {
            AppError::ConfigValidation(msg) => {
                assert!(msg.contains("vm.identity_cdrom"));
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn dme_profile_rejects_user_mode_networking() {
        let mut cfg = base_config(NetworkMode::User);
        cfg.vm.identity_cdrom = Some(PathBuf::from("identity.iso"));
        let err = validate_dme_profile(&cfg).expect_err("user mode must be rejected");

        match err {
            AppError::ConfigValidation(msg) => {
                assert!(msg.contains("network.mode=bridged"));
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn dme_profile_rejects_disabled_networking() {
        let mut cfg = base_config(NetworkMode::Disabled);
        cfg.vm.identity_cdrom = Some(PathBuf::from("identity.iso"));
        let err = validate_dme_profile(&cfg).expect_err("disabled networking must be rejected");

        match err {
            AppError::ConfigValidation(msg) => {
                assert!(msg.contains("network.mode=bridged"));
            }
            other => panic!("unexpected error: {other}"),
        }
    }
}
