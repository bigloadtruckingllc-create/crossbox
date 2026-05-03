use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

use sha2::{Digest, Sha256};
use tracing::{error, info, warn};

use crate::config::{resolve_path, AppConfig, Firmware, NetworkMode};
use crate::error::{AppError, AppResult};
use crate::audit::{self, AuditEventKind};
use crate::manifest::verify_signed_manifest;
use crate::platform::{bundled_qemu_binary_path, current_platform, HostPlatform};
use crate::security::verify_runtime_integrity;

pub fn spawn_vm(config_path: &Path, cfg: &AppConfig) -> AppResult<std::process::Child> {
    let runtime_binary = run_preflight_checks(config_path, cfg)?;
    let platform = current_platform()?;

    let mut cmd = Command::new(&runtime_binary);
    for arg in build_qemu_args(config_path, cfg, platform)? {
        cmd.arg(arg);
    }

    let log_path = audit_log_path(cfg);
    audit::try_append(log_path, AuditEventKind::VmLaunchStart, &runtime_binary.display().to_string());

    info!(binary = %runtime_binary.display(), "spawning virtual appliance");
    cmd.spawn().map_err(|source| AppError::ProcessLaunch {
        binary: runtime_binary,
        source,
    })
}

pub fn run_vm(config_path: &Path, cfg: &AppConfig) -> AppResult<()> {
    let runtime_binary = run_preflight_checks(config_path, cfg)?;
    let platform = current_platform()?;

    let mut cmd = Command::new(&runtime_binary);
    for arg in build_qemu_args(config_path, cfg, platform)? {
        cmd.arg(arg);
    }

    let log_path = audit_log_path(cfg);
    audit::try_append(log_path, AuditEventKind::VmLaunchStart, &runtime_binary.display().to_string());

    info!(binary = %runtime_binary.display(), "launching virtual appliance");
    let status = cmd.status().map_err(|source| AppError::ProcessLaunch {
        binary: runtime_binary,
        source,
    })?;

    audit::try_append(log_path, AuditEventKind::VmLaunchExit, &format!("code={:?}", status.code()));
    check_exit_status(status)
}

pub fn run_preflight_checks(config_path: &Path, cfg: &AppConfig) -> AppResult<PathBuf> {
    let log_path = cfg.audit.as_ref().filter(|a| a.enable).map(|a| a.log_path.as_path());

    let platform = current_platform()?;
    if cfg.security.block_unsupported_platforms {
        validate_platform(platform)?;
    }

    validate_bridged_host_requirements(cfg, platform)?;

    let runtime_binary = resolve_runtime_binary(config_path, cfg, platform)?;

    verify_runtime_integrity(
        &runtime_binary,
        cfg.runtime.expected_sha256.as_deref(),
        cfg.security.require_sha256,
    )?;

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
        let disk_path = resolve_path(config_path, &cfg.vm.disk_image);

        verify_signed_manifest(
            config_path,
            manifest_path,
            signature_path,
            public_key_path,
            &runtime_binary,
            &disk_path,
        )?;
    }

    audit::try_append(log_path, AuditEventKind::PreflightPass, &runtime_binary.display().to_string());
    Ok(runtime_binary)
}

fn validate_bridged_host_requirements(cfg: &AppConfig, platform: HostPlatform) -> AppResult<()> {
    if !matches!(cfg.network.mode, NetworkMode::Bridged) {
        return Ok(());
    }

    let bridge_name = cfg
        .network
        .bridge_interface
        .as_deref()
        .unwrap_or("br0");

    let _effective_mac = resolve_effective_bridged_mac(cfg, platform)?;

    if matches!(platform, HostPlatform::Windows) {
        if cfg.network.bridge_interface.as_deref().unwrap_or("").trim().is_empty() {
            return Err(AppError::ConfigValidation(
                "network.bridge_interface is required for bridged mode on Windows; set it to the TAP adapter name"
                    .to_string(),
            ));
        }
        return Ok(());
    }

    if matches!(platform, HostPlatform::Macos) {
        return Err(AppError::Platform(
            "bridged mode is not supported on macOS in this build; use network.mode=user"
                .to_string(),
        ));
    }

    let helper = find_qemu_bridge_helper()?;
    ensure_qemu_bridge_helper_setuid(&helper)?;
    ensure_bridge_allowed_in_acl(Path::new("/etc/qemu/bridge.conf"), bridge_name)?;
    Ok(())
}

fn find_qemu_bridge_helper() -> AppResult<PathBuf> {
    const CANDIDATES: [&str; 2] = [
        "/usr/lib/qemu/qemu-bridge-helper",
        "/usr/libexec/qemu-bridge-helper",
    ];

    for candidate in CANDIDATES {
        let path = PathBuf::from(candidate);
        if path.exists() && path.is_file() {
            return Ok(path);
        }
    }

    Err(AppError::Security(
        "CRITICAL: qemu-bridge-helper not found in /usr/lib/qemu or /usr/libexec. \
Fix: install the host QEMU bridge helper package and verify the helper exists before launching bridged mode."
            .to_string(),
    ))
}

#[cfg(target_family = "unix")]
fn ensure_qemu_bridge_helper_setuid(path: &Path) -> AppResult<()> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = std::fs::metadata(path).map_err(|source| AppError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mode = metadata.permissions().mode();

    if mode & 0o4000 == 0 {
        return Err(AppError::Security(format!(
            "CRITICAL: {} is missing the setuid bit. Fix: run `sudo chmod u+s {}` on the host.",
            path.display(),
            path.display()
        )));
    }

    Ok(())
}

#[cfg(not(target_family = "unix"))]
fn ensure_qemu_bridge_helper_setuid(_path: &Path) -> AppResult<()> {
    Ok(())
}

fn ensure_bridge_allowed_in_acl(bridge_conf: &Path, bridge_name: &str) -> AppResult<()> {
    if !bridge_conf.exists() || !bridge_conf.is_file() {
        return Err(AppError::Security(format!(
            "CRITICAL: ACL file {} does not exist. Fix: create it and add `allow {}`.",
            bridge_conf.display(),
            bridge_name
        )));
    }

    let raw = std::fs::read_to_string(bridge_conf).map_err(|source| AppError::Io {
        path: bridge_conf.to_path_buf(),
        source,
    })?;

    if bridge_acl_allows(&raw, bridge_name) {
        return Ok(());
    }

    Err(AppError::Security(format!(
        "CRITICAL: bridge '{}' is not authorized in {}. Fix: add `allow {}` to the file.",
        bridge_name,
        bridge_conf.display(),
        bridge_name
    )))
}

fn bridge_acl_allows(bridge_acl: &str, bridge_name: &str) -> bool {
    for line in bridge_acl.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let content = trimmed.split('#').next().unwrap_or("").trim();
        if content.is_empty() {
            continue;
        }

        let mut parts = content.split_whitespace();
        let directive = parts.next();
        let value = parts.next();
        if let (Some("allow"), Some(allowed)) = (directive, value) {
            if allowed == bridge_name {
                return true;
            }
        }
    }

    false
}

fn resolve_effective_bridged_mac(cfg: &AppConfig, platform: HostPlatform) -> AppResult<String> {
    let configured = cfg.network.mac_address.as_deref().map(str::trim).unwrap_or("");

    if !configured.is_empty() && !is_placeholder_mac(configured) {
        validate_mac_address(configured)?;
        return Ok(configured.to_ascii_lowercase());
    }

    match platform {
        HostPlatform::Linux => {
            let machine_id = read_linux_machine_id()?;
            let bridge_name = cfg
                .network
                .bridge_interface
                .as_deref()
                .unwrap_or("br0");
            let generated = generate_deterministic_mac(machine_id.as_bytes(), bridge_name.as_bytes());
            info!(mac = %generated, bridge = %bridge_name, "generated deterministic bridged MAC from host identity");
            Ok(generated)
        }
        HostPlatform::Windows | HostPlatform::Macos => Err(AppError::ConfigValidation(
            "network.mac_address must be explicitly set for bridged mode on non-Linux hosts"
                .to_string(),
        )),
    }
}

fn is_placeholder_mac(value: &str) -> bool {
    let normalized = value.trim().to_ascii_lowercase();
    normalized.is_empty()
        || normalized == "auto"
        || normalized == "placeholder"
        || normalized == "52:54:00:de:ad:01"
}

fn validate_mac_address(value: &str) -> AppResult<()> {
    let parts: Vec<&str> = value.split(':').collect();
    if parts.len() != 6 {
        return Err(AppError::ConfigValidation(
            "network.mac_address must be 6 octets in colon-separated hex format (xx:xx:xx:xx:xx:xx)"
                .to_string(),
        ));
    }

    for part in parts {
        if part.len() != 2 || !part.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(AppError::ConfigValidation(
                "network.mac_address contains invalid hex octets".to_string(),
            ));
        }
    }

    Ok(())
}

fn read_linux_machine_id() -> AppResult<String> {
    const CANDIDATES: [&str; 2] = ["/etc/machine-id", "/var/lib/dbus/machine-id"];

    for candidate in CANDIDATES {
        let path = PathBuf::from(candidate);
        if !path.exists() || !path.is_file() {
            continue;
        }

        let raw = std::fs::read_to_string(&path).map_err(|source| AppError::Io {
            path: path.clone(),
            source,
        })?;
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    Err(AppError::Security(
        "unable to derive deterministic bridged MAC: host machine-id is unavailable"
            .to_string(),
    ))
}

fn generate_deterministic_mac(seed: &[u8], bridge_name: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(seed);
    hasher.update(b"|");
    hasher.update(bridge_name);
    let digest = hasher.finalize();

    let mut mac = [0u8; 6];
    mac.copy_from_slice(&digest[0..6]);

    mac[0] = (mac[0] | 0x02) & 0xfe;
    if mac.iter().all(|b| *b == 0) {
        mac[5] = 1;
    }

    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn audit_log_path(cfg: &AppConfig) -> Option<&std::path::Path> {
    cfg.audit
        .as_ref()
        .filter(|a| a.enable)
        .map(|a| a.log_path.as_path())
}

fn validate_platform(platform: HostPlatform) -> AppResult<()> {
    match platform {
        HostPlatform::Windows | HostPlatform::Linux | HostPlatform::Macos => Ok(()),
    }
}

fn resolve_runtime_binary(config_path: &Path, cfg: &AppConfig, platform: HostPlatform) -> AppResult<PathBuf> {
    if let Some(path) = cfg.runtime.binary_path.as_deref() {
        return Ok(resolve_path(config_path, path));
    }

    let exe = std::env::current_exe().map_err(|source| AppError::Io {
        path: PathBuf::from("<current_exe>"),
        source,
    })?;

    let exe_dir = exe.parent().ok_or_else(|| {
        AppError::Platform("failed to determine executable directory".to_string())
    })?;

    let bundled = bundled_qemu_binary_path(exe_dir, platform);
    if !bundled.exists() {
        return Err(AppError::Security(format!(
            "runtime binary not found. Provide runtime.binary_path or bundle binary at {}",
            bundled.display()
        )));
    }

    Ok(bundled)
}

fn build_qemu_args(config_path: &Path, cfg: &AppConfig, platform: HostPlatform) -> AppResult<Vec<String>> {
    let mut args = Vec::<String>::new();
    let disk = resolve_path(config_path, &cfg.vm.disk_image);

    args.push("-name".to_string());
    args.push(cfg.vm.name.clone());

    args.push("-machine".to_string());
    args.push("q35,accel=tcg".to_string());

    args.push("-cpu".to_string());
    args.push("qemu64".to_string());

    args.push("-smp".to_string());
    args.push(cfg.vm.cpu_cores.to_string());

    args.push("-m".to_string());
    args.push(cfg.vm.memory_mib.to_string());

    args.push("-drive".to_string());
    args.push(format!(
        "file={},if=virtio,format={}",
        disk.display(),
        cfg.vm.disk_format.as_str()
    ));

    if let Some(identity_cdrom) = cfg.vm.identity_cdrom.as_deref() {
        let image = resolve_path(config_path, identity_cdrom);
        args.push("-cdrom".to_string());
        args.push(image.display().to_string());
    }

    match cfg.vm.firmware {
        Firmware::Bios => {}
        Firmware::Uefi => {
            warn!("UEFI selected. Ensure OVMF firmware blobs are bundled and provided via runtime.extra_args");
        }
    }

    match cfg.network.mode {
        NetworkMode::Disabled => {
            args.push("-nic".to_string());
            args.push("none".to_string());
        }
        NetworkMode::User => {
            let mut netdev = String::from("user,id=net0");
            for fwd in &cfg.network.forwards {
                netdev.push_str(&format!(",hostfwd=tcp::{}-:{}", fwd.host_port, fwd.guest_port));
            }
            args.push("-netdev".to_string());
            args.push(netdev);
            args.push("-device".to_string());
            args.push("virtio-net-pci,netdev=net0".to_string());
        }
        NetworkMode::Bridged => {
            let br = cfg
                .network
                .bridge_interface
                .as_deref()
                .unwrap_or("br0");
            let mac = resolve_effective_bridged_mac(cfg, platform)?;
            args.push("-netdev".to_string());
            match platform {
                HostPlatform::Linux => {
                    args.push(format!("bridge,id=net0,br={}", br));
                }
                HostPlatform::Windows => {
                    args.push(format!("tap,id=net0,ifname={},script=no,downscript=no", br));
                }
                HostPlatform::Macos => {
                    return Err(AppError::Platform(
                        "bridged mode is not supported on macOS in this build; use network.mode=user"
                            .to_string(),
                    ));
                }
            }
            let mut dev = "virtio-net-pci,netdev=net0".to_string();
            dev.push_str(&format!(",mac={}", mac));
            args.push("-device".to_string());
            args.push(dev);
        }
    }

    if cfg.vm.headless {
        args.push("-display".to_string());
        args.push("none".to_string());
        args.push("-serial".to_string());
        args.push("stdio".to_string());
    }

    for arg in &cfg.runtime.extra_args {
        args.push(arg.clone());
    }

    Ok(args)
}

fn check_exit_status(status: ExitStatus) -> AppResult<()> {
    if status.success() {
        info!("virtual appliance exited successfully");
        return Ok(());
    }

    let code = status.code();
    error!(?code, "virtual appliance exited with failure");
    Err(AppError::ProcessExit { code })
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use crate::config::{
        AppConfig, DiskFormat, Firmware, LogLevel, LoggingConfig, NetworkConfig, NetworkMode,
        PortForward, RuntimeConfig, SecurityConfig, SupplyChainConfig, VmConfig,
    };
    use crate::error::AppError;

    use crate::platform::HostPlatform;

    use super::{
        bridge_acl_allows, build_qemu_args, generate_deterministic_mac, is_placeholder_mac,
        validate_mac_address,
    };

    fn base_config(mode: NetworkMode, headless: bool) -> AppConfig {
        AppConfig {
            version: 1,
            vm: VmConfig {
                name: "dme-test".to_string(),
                cpu_cores: 2,
                memory_mib: 4096,
                disk_image: PathBuf::from("disk.qcow2"),
                identity_cdrom: None,
                disk_format: DiskFormat::Qcow2,
                firmware: Firmware::Bios,
                headless,
            },
            runtime: RuntimeConfig {
                binary_path: None,
                expected_sha256: None,
                extra_args: vec!["-sandbox".to_string(), "on".to_string()],
            },
            network: NetworkConfig {
                mode,
                forwards: Vec::new(),
                bridge_interface: None,
                mac_address: None,
            },
            security: SecurityConfig {
                require_sha256: false,
                block_unsupported_platforms: false,
            },
            supply_chain: SupplyChainConfig {
                require_signed_manifest: false,
                manifest_path: None,
                signature_path: None,
                public_key_path: None,
            },
            logging: LoggingConfig {
                level: LogLevel::Info,
            },
            audit: None,
        }
    }

    #[test]
    fn bridge_acl_allows_exact_interface() {
        let acl = "\n# clinic bridge list\nallow br0 # managed by deploy\nallow virbr1\n";
        assert!(bridge_acl_allows(acl, "br0"));
        assert!(!bridge_acl_allows(acl, "br1"));
    }

    #[test]
    fn bridge_acl_rejects_all_directive() {
        let acl = "allow all\n";
        assert!(!bridge_acl_allows(acl, "br0"));
        assert!(!bridge_acl_allows(acl, "clinic0"));
    }

    #[test]
    fn build_qemu_args_bridged_includes_netdev_device_and_headless() {
        let mut cfg = base_config(NetworkMode::Bridged, true);
        cfg.network.bridge_interface = Some("br0".to_string());
        cfg.network.mac_address = Some("52:54:00:01:02:03".to_string());

        let args = build_qemu_args(Path::new("/tmp/crossbox.toml"), &cfg, HostPlatform::Linux)
            .expect("build_qemu_args should succeed");

        assert!(args.contains(&"-netdev".to_string()));
        assert!(args.contains(&"bridge,id=net0,br=br0".to_string()));
        assert!(args.contains(&"-device".to_string()));
        assert!(args.iter().any(|a| a.starts_with("virtio-net-pci,netdev=net0,mac=")));
        assert!(args.contains(&"-display".to_string()));
        assert!(args.contains(&"none".to_string()));
        assert!(args.contains(&"-serial".to_string()));
        assert!(args.contains(&"stdio".to_string()));
        assert!(args.ends_with(&["-sandbox".to_string(), "on".to_string()]));
    }

    #[test]
    fn build_qemu_args_bridged_defaults_bridge_and_includes_explicit_mac() {
        let mut cfg = base_config(NetworkMode::Bridged, false);
        cfg.network.mac_address = Some("52:54:00:10:20:30".to_string());

        let args = build_qemu_args(Path::new("/tmp/crossbox.toml"), &cfg, HostPlatform::Linux)
            .expect("build_qemu_args should succeed");

        assert!(args.contains(&"bridge,id=net0,br=br0".to_string()));
        assert!(args.contains(&"virtio-net-pci,netdev=net0,mac=52:54:00:10:20:30".to_string()));
        assert!(!args.contains(&"-display".to_string()));
    }

    #[test]
    fn build_qemu_args_includes_identity_cdrom_when_configured() {
        let mut cfg = base_config(NetworkMode::Bridged, true);
        cfg.network.bridge_interface = Some("br0".to_string());
        cfg.network.mac_address = Some("52:54:00:10:20:30".to_string());
        cfg.vm.identity_cdrom = Some(PathBuf::from("identity/dme-identity.iso"));

        let args = build_qemu_args(Path::new("/opt/dme/dme.linux.toml"), &cfg, HostPlatform::Linux)
            .expect("build_qemu_args should succeed");

        assert!(args.contains(&"-cdrom".to_string()));
        assert!(args.iter().any(|arg| {
            arg.ends_with("identity/dme-identity.iso")
                || arg.ends_with("identity\\dme-identity.iso")
        }));
    }

    #[test]
    fn build_qemu_args_user_mode_includes_expected_forwards() {
        let mut cfg = base_config(NetworkMode::User, true);
        cfg.network.forwards = vec![
            PortForward {
                host_port: 7443,
                guest_port: 7443,
            },
            PortForward {
                host_port: 5432,
                guest_port: 5432,
            },
        ];

        let args = build_qemu_args(Path::new("/tmp/crossbox.toml"), &cfg, HostPlatform::Linux)
            .expect("build_qemu_args should succeed");

        assert!(args.contains(&"-netdev".to_string()));
        assert!(args.contains(&"user,id=net0,hostfwd=tcp::7443-:7443,hostfwd=tcp::5432-:5432".to_string()));
        assert!(args.contains(&"virtio-net-pci,netdev=net0".to_string()));
    }

    #[test]
    fn build_qemu_args_windows_bridged_uses_tap_netdev() {
        let mut cfg = base_config(NetworkMode::Bridged, true);
        cfg.network.bridge_interface = Some("Ethernet TAP".to_string());
        cfg.network.mac_address = Some("52:54:00:10:20:30".to_string());

        let args = build_qemu_args(Path::new("C:/opt/dme/dme.windows.toml"), &cfg, HostPlatform::Windows)
            .expect("build_qemu_args should succeed on windows bridged");

        assert!(args.contains(&"-netdev".to_string()));
        assert!(args.contains(&"tap,id=net0,ifname=Ethernet TAP,script=no,downscript=no".to_string()));
        assert!(args.contains(&"virtio-net-pci,netdev=net0,mac=52:54:00:10:20:30".to_string()));
    }

    #[test]
    fn build_qemu_args_macos_bridged_returns_error() {
        let mut cfg = base_config(NetworkMode::Bridged, false);
        cfg.network.mac_address = Some("52:54:00:10:20:30".to_string());

        let err = build_qemu_args(Path::new("/tmp/crossbox.toml"), &cfg, HostPlatform::Macos)
            .expect_err("bridged mode must be rejected on macos");

        match err {
            AppError::Platform(msg) => assert!(msg.contains("bridged mode")),
            other => panic!("unexpected error variant: {other}"),
        }
    }

    #[test]
    fn generate_deterministic_mac_is_stable_for_same_seed() {
        let seed = b"host-machine-id-123";
        let bridge = b"br0";
        let mac_a = generate_deterministic_mac(seed, bridge);
        let mac_b = generate_deterministic_mac(seed, bridge);
        assert_eq!(mac_a, mac_b);
        assert!(validate_mac_address(&mac_a).is_ok());
    }

    #[test]
    fn generate_deterministic_mac_changes_with_bridge_name() {
        let seed = b"host-machine-id-123";
        let mac_a = generate_deterministic_mac(seed, b"br0");
        let mac_b = generate_deterministic_mac(seed, b"clinic-br");
        assert_ne!(mac_a, mac_b);
    }

    #[test]
    fn placeholder_mac_detection_catches_default_and_auto() {
        assert!(is_placeholder_mac("52:54:00:de:ad:01"));
        assert!(is_placeholder_mac("AUTO"));
        assert!(is_placeholder_mac("placeholder"));
        assert!(!is_placeholder_mac("52:54:00:01:02:03"));
    }
}
