use std::path::Path;

use tracing::{info, warn};

use crate::audit::{self, AuditEventKind};
use crate::config::{AppConfig, NetworkMode};
use crate::error::{AppError, AppResult};
use crate::linux_offload::offload_light_linux;
use crate::runner::run_vm;

const DME_MIN_CPU_CORES: u8 = 2;
const DME_MIN_MEMORY_MIB: u32 = 4096;

struct RequiredForward {
    guest_port: u16,
    service: &'static str,
}

const DME_REQUIRED_FORWARDS: &[RequiredForward] = &[
    RequiredForward { guest_port: 7443, service: "api-mtls" },
    RequiredForward { guest_port: 5432, service: "postgres" },
    RequiredForward { guest_port: 22,   service: "ssh-management" },
];

const DME_FORBIDDEN_PLAINTEXT_PORTS: &[u16] = &[80, 8080, 3000, 4000];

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

    match cfg.network.mode {
        NetworkMode::Disabled => {
            return Err(AppError::ConfigValidation(
                "DME platform requires network.mode=user or network.mode=bridged".to_string(),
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
        NetworkMode::User => {
            for required in DME_REQUIRED_FORWARDS {
                let present = cfg
                    .network
                    .forwards
                    .iter()
                    .any(|f| f.guest_port == required.guest_port);
                if !present {
                    return Err(AppError::ConfigValidation(format!(
                        "DME platform requires a port forward for guest:{} ({}); add it to network.forwards",
                        required.guest_port, required.service
                    )));
                }
            }

            for fwd in &cfg.network.forwards {
                if DME_FORBIDDEN_PLAINTEXT_PORTS.contains(&fwd.guest_port) {
                    return Err(AppError::Security(format!(
                        "DME platform forbids plaintext port forward to guest:{}; use mTLS-only ports",
                        fwd.guest_port
                    )));
                }
                if DME_FORBIDDEN_PLAINTEXT_PORTS.contains(&fwd.host_port) {
                    return Err(AppError::Security(format!(
                        "DME platform forbids plaintext port exposure on host:{}",
                        fwd.host_port
                    )));
                }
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
