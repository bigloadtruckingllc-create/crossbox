/// Windows Service Control Manager integration for the crossbox DME appliance launcher.
///
/// This module implements a proper SCM-compatible service entry point so that
/// `crossbox run-service --config <path>` can be registered with `sc.exe create`.
/// Without this, Windows SCM kills the process with error 1053 (service did not
/// respond to the start request) because no binary signals SERVICE_RUNNING.
///
/// Architecture:
///   1. `run_as_service(config_path)` stores the config path in a `OnceLock` then
///      calls `service_dispatcher::start`, handing control to SCM.
///   2. SCM calls `ffi_service_main` on a dedicated thread, which invokes
///      `service_main_impl`.
///   3. `service_main_impl` registers a stop-event handler, reports SERVICE_RUNNING,
///      spawns QEMU via `runner::spawn_vm`, waits for the process to exit (or for a
///      STOP signal), then reports SERVICE_STOPPED.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use tracing::{error, info, warn};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

use crate::config::load_and_validate;
use crate::error::{AppError, AppResult};
use crate::runner::spawn_vm;

pub const SERVICE_NAME: &str = "crossbox-dme";

/// Stores the config path before handing control to SCM so the SCM-spawned
/// service main thread can retrieve it without relying on process-level argv.
static CONFIG_PATH: OnceLock<PathBuf> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main_dispatch);

fn service_main_dispatch(arguments: Vec<OsString>) {
    // `arguments[0]` is the service name; remaining elements are extra args
    // from `binPath` (unused — we rely on CONFIG_PATH instead).
    let _ = arguments;
    if let Err(e) = service_main_impl() {
        error!(error = %e, "Windows service main returned an error");
    }
}

fn service_main_impl() -> AppResult<()> {
    let config_path = CONFIG_PATH
        .get()
        .ok_or_else(|| AppError::ConfigValidation("service config path not initialised".to_string()))?
        .clone();

    // ── Register stop-event handler ──────────────────────────────────────────
    // The handler is called by SCM on a separate thread; it signals the main
    // service thread via a channel.
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    let stop_tx_clone = stop_tx.clone();

    let status_handle = service_control_handler::register(SERVICE_NAME, move |control| {
        match control {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Stop => {
                let _ = stop_tx_clone.send(());
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    })
    .map_err(|e| AppError::ConfigValidation(format!("SCM registration failed: {e}")))?;

    // ── Report SERVICE_RUNNING ───────────────────────────────────────────────
    status_handle
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        })
        .map_err(|e| AppError::ConfigValidation(format!("set_service_status(Running) failed: {e}")))?;

    info!("crossbox-dme service running");

    // ── Spawn QEMU ───────────────────────────────────────────────────────────
    let cfg = load_and_validate(&config_path)?;
    let mut child = spawn_vm(&config_path, &cfg)?;

    // Wait for QEMU to exit OR for a STOP signal from SCM.
    let exit_code = loop {
        // Poll the stop channel without blocking.
        if stop_rx.try_recv().is_ok() {
            info!("STOP signal received; terminating QEMU process");
            if let Err(e) = child.kill() {
                warn!(error = %e, "failed to kill QEMU child process");
            }
            let _ = child.wait();
            break ServiceExitCode::Win32(0);
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                let raw = status.code().unwrap_or(1) as u32;
                if raw != 0 {
                    error!(code = raw, "QEMU exited with non-zero code");
                } else {
                    info!("QEMU process exited normally");
                }
                break ServiceExitCode::Win32(raw);
            }
            Ok(None) => {
                // QEMU still running; sleep briefly then poll again.
                std::thread::sleep(Duration::from_millis(500));
            }
            Err(e) => {
                error!(error = %e, "error while waiting for QEMU child process");
                break ServiceExitCode::Win32(1);
            }
        }
    };

    // ── Report SERVICE_STOPPED ───────────────────────────────────────────────
    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code,
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    info!("crossbox-dme service stopped");
    Ok(())
}

/// Entry point called from the `run-service` CLI subcommand.
/// Stores `config_path` in a global then hands execution to the SCM dispatcher.
/// This function blocks until the service is stopped.
pub fn run_as_service(config_path: PathBuf) -> AppResult<()> {
    CONFIG_PATH
        .set(config_path)
        .map_err(|_| AppError::ConfigValidation("config path already set (double invocation?)".to_string()))?;

    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|e| AppError::ConfigValidation(format!("service_dispatcher::start failed: {e}")))
}
