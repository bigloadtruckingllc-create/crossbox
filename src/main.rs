mod audit;
mod config;
mod dme_platform;
mod error;
mod linux_offload;
mod manifest;
mod platform;
mod release;
mod runner;
mod security;
#[cfg(windows)]
mod windows_svc;

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use crate::config::load_and_validate;
use crate::error::AppResult;

#[derive(Debug, Parser)]
#[command(name = "crossbox")]
#[command(author, version, about = "Deterministic cross-platform virtual appliance launcher")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    Validate {
        #[arg(long)]
        config: PathBuf,
    },
    Run {
        #[arg(long)]
        config: PathBuf,
    },
    Preflight {
        #[arg(long)]
        config: PathBuf,
    },
    Hash {
        #[arg(long)]
        file: PathBuf,
    },
    SignManifest {
        #[arg(long)]
        runtime: PathBuf,
        #[arg(long)]
        disk: PathBuf,
        #[arg(long = "private-key")]
        private_key: PathBuf,
        #[arg(long = "manifest-out")]
        manifest_out: PathBuf,
        #[arg(long = "signature-out")]
        signature_out: PathBuf,
        #[arg(long = "public-key-out")]
        public_key_out: Option<PathBuf>,
    },
    BuildLockedRelease {
        #[arg(long)]
        config: PathBuf,
        #[arg(long = "private-key")]
        private_key: PathBuf,
        #[arg(long = "output-dir")]
        output_dir: PathBuf,
    },
    VerifyReleaseLock {
        #[arg(long)]
        config: PathBuf,
        #[arg(long = "lock")]
        lock: PathBuf,
        #[arg(long = "manifest")]
        manifest: PathBuf,
        #[arg(long = "signature")]
        signature: PathBuf,
        #[arg(long = "public-key")]
        public_key: PathBuf,
    },
    OffloadLightLinux {
        #[arg(long)]
        config: PathBuf,
        #[arg(long = "source-image")]
        source_image: PathBuf,
        #[arg(long = "source-sha256")]
        source_sha256: String,
        #[arg(long = "max-image-mib")]
        max_image_mib: Option<u64>,
    },
    DeployDmeLinux {
        #[arg(long)]
        config: PathBuf,
        #[arg(long = "source-image")]
        source_image: Option<PathBuf>,
        #[arg(long = "source-sha256")]
        source_sha256: Option<String>,
        #[arg(long = "max-image-mib")]
        max_image_mib: Option<u64>,
    },
    VerifyAuditChain {
        #[arg(long)]
        log: PathBuf,
    },
    /// Run the crossbox-dme Windows service (called by the Windows SCM).
    /// Register with: sc.exe create crossbox-dme binPath= "<exe> run-service --config <path>"
    #[cfg(windows)]
    RunService {
        #[arg(long)]
        config: PathBuf,
    },
}

fn main() {
    if let Err(err) = real_main() {
        eprintln!("fatal: {err}");
        std::process::exit(1);
    }
}

fn real_main() -> AppResult<()> {
    init_logger("info")?;

    let cli = Cli::parse();

    match cli.command {
        Commands::Validate { config } => {
            let cfg = load_and_validate(&config)?;
            init_logger(cfg.logging.level.as_filter())?;
            info!("configuration is valid");
            Ok(())
        }
        Commands::Run { config } => {
            let cfg = load_and_validate(&config)?;
            init_logger(cfg.logging.level.as_filter())?;
            info!("configuration loaded successfully");
            runner::run_vm(&config, &cfg)
        }
        Commands::Preflight { config } => {
            let cfg = load_and_validate(&config)?;
            init_logger(cfg.logging.level.as_filter())?;
            let runtime_binary = runner::run_preflight_checks(&config, &cfg)?;
            info!(runtime = %runtime_binary.display(), "preflight checks passed");
            Ok(())
        }
        Commands::Hash { file } => {
            let hash = security::hash_file_sha256(&file)?;
            println!("{hash}");
            Ok(())
        }
        Commands::SignManifest {
            runtime,
            disk,
            private_key,
            manifest_out,
            signature_out,
            public_key_out,
        } => {
            manifest::create_signed_manifest(
                &runtime,
                &disk,
                &private_key,
                &manifest_out,
                &signature_out,
                public_key_out.as_deref(),
            )?;
            info!("signed release manifest generated successfully");
            Ok(())
        }
        Commands::BuildLockedRelease {
            config,
            private_key,
            output_dir,
        } => {
            release::build_locked_release(&config, &private_key, &output_dir)?;
            info!("locked release artifacts generated successfully");
            Ok(())
        }
        Commands::VerifyReleaseLock {
            config,
            lock,
            manifest,
            signature,
            public_key,
        } => {
            let cfg = load_and_validate(&config)?;
            init_logger(cfg.logging.level.as_filter())?;
            release::verify_release_lock(&config, &lock, &manifest, &signature, &public_key)?;
            info!("release lock verification passed");
            Ok(())
        }
        Commands::OffloadLightLinux {
            config,
            source_image,
            source_sha256,
            max_image_mib,
        } => {
            linux_offload::offload_light_linux(
                &config,
                &source_image,
                &source_sha256,
                max_image_mib,
            )?;
            info!("lightweight Linux VM image offloaded successfully");
            Ok(())
        }
        Commands::DeployDmeLinux {
            config,
            source_image,
            source_sha256,
            max_image_mib,
        } => {
            let cfg = load_and_validate(&config)?;
            init_logger(cfg.logging.level.as_filter())?;
            dme_platform::deploy_dme_linux(
                &config,
                &cfg,
                source_image.as_deref(),
                source_sha256.as_deref(),
                max_image_mib,
            )?;
            Ok(())
        }
        Commands::VerifyAuditChain { log } => {
            let count = audit::verify_chain(&log)?;
            info!(records = count, "audit chain integrity verified");
            Ok(())
        }
        #[cfg(windows)]
        Commands::RunService { config } => {
            windows_svc::run_as_service(config)
        }
    }
}

fn init_logger(level: &str) -> AppResult<()> {
    let env_filter = EnvFilter::try_new(level).map_err(|e| {
        crate::error::AppError::ConfigValidation(format!("invalid logging filter: {e}"))
    })?;

    let result = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(true)
        .with_thread_ids(true)
        .with_ansi(false)
        .try_init();

    if let Err(init_err) = result {
        let text = init_err.to_string();
        if !text.contains("global default trace dispatcher has already been set") {
            error!("logger initialization failed: {text}");
            return Err(crate::error::AppError::ConfigValidation(format!(
                "failed to initialize logger: {text}"
            )));
        }
    }

    Ok(())
}
