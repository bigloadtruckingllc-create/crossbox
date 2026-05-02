use std::path::{Path, PathBuf};

use crate::error::{AppError, AppResult};

#[derive(Debug, Clone, Copy)]
pub enum HostPlatform {
    Windows,
    Linux,
    Macos,
}

pub fn current_platform() -> AppResult<HostPlatform> {
    if cfg!(target_os = "windows") {
        return Ok(HostPlatform::Windows);
    }
    if cfg!(target_os = "linux") {
        return Ok(HostPlatform::Linux);
    }
    if cfg!(target_os = "macos") {
        return Ok(HostPlatform::Macos);
    }
    Err(AppError::Platform(
        "unsupported host OS; supported values are windows, linux, macos".to_string(),
    ))
}

pub fn bundled_qemu_binary_path(exe_dir: &Path, platform: HostPlatform) -> PathBuf {
    match platform {
        HostPlatform::Windows => exe_dir
            .join("runtime")
            .join("windows")
            .join("qemu-system-x86_64.exe"),
        HostPlatform::Linux => exe_dir
            .join("runtime")
            .join("linux")
            .join("qemu-system-x86_64"),
        HostPlatform::Macos => exe_dir
            .join("runtime")
            .join("macos")
            .join("qemu-system-x86_64"),
    }
}
