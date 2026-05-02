use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::error::{AppError, AppResult};

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub enum AuditEventKind {
    PreflightPass,
    PreflightFail,
    ImageOffloadComplete,
    ImageOffloadFail,
    ManifestVerifyPass,
    ManifestVerifyFail,
    ReleaseLockPass,
    ReleaseLockFail,
    VmLaunchStart,
    VmLaunchExit,
    DmeDeployStart,
    DmeDeployFail,
}

impl AuditEventKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::PreflightPass         => "PREFLIGHT_PASS",
            Self::PreflightFail         => "PREFLIGHT_FAIL",
            Self::ImageOffloadComplete  => "IMAGE_OFFLOAD_COMPLETE",
            Self::ImageOffloadFail      => "IMAGE_OFFLOAD_FAIL",
            Self::ManifestVerifyPass    => "MANIFEST_VERIFY_PASS",
            Self::ManifestVerifyFail    => "MANIFEST_VERIFY_FAIL",
            Self::ReleaseLockPass       => "RELEASE_LOCK_PASS",
            Self::ReleaseLockFail       => "RELEASE_LOCK_FAIL",
            Self::VmLaunchStart         => "VM_LAUNCH_START",
            Self::VmLaunchExit          => "VM_LAUNCH_EXIT",
            Self::DmeDeployStart        => "DME_DEPLOY_START",
            Self::DmeDeployFail         => "DME_DEPLOY_FAIL",
        }
    }
}

struct AuditState {
    next_seq: u64,
    prev_hash: String,
}

fn read_tail_state(log_path: &Path) -> AppResult<AuditState> {
    if !log_path.exists() {
        return Ok(AuditState {
            next_seq: 0,
            prev_hash: GENESIS_HASH.to_string(),
        });
    }

    let file = File::open(log_path).map_err(|source| AppError::Io {
        path: log_path.to_path_buf(),
        source,
    })?;

    let reader = BufReader::new(file);
    let mut last_seq: Option<u64> = None;
    let mut last_hash = GENESIS_HASH.to_string();

    for line in reader.lines() {
        let line = line.map_err(|source| AppError::Io {
            path: log_path.to_path_buf(),
            source,
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let fields: Vec<&str> = trimmed.splitn(6, '\t').collect();
        if fields.len() == 6 {
            if let Ok(seq) = fields[0].parse::<u64>() {
                last_seq = Some(seq);
                last_hash = fields[5].to_string();
            }
        }
    }

    Ok(AuditState {
        next_seq: last_seq.map_or(0, |s| s + 1),
        prev_hash: last_hash,
    })
}

pub fn append_event(log_path: &Path, event: AuditEventKind, detail: &str) -> AppResult<()> {
    if let Some(parent) = log_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|source| AppError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }

    let state = read_tail_state(log_path)?;

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AppError::Platform("system clock is before UNIX epoch".to_string()))?
        .as_secs();

    let detail_safe = escape_field(detail);
    let prefix = format!(
        "{}\t{}\t{}\t{}\t{}",
        state.next_seq, ts, event.as_str(), detail_safe, state.prev_hash,
    );

    let self_hash = hex::encode(Sha256::digest(prefix.as_bytes()));
    let record = format!("{prefix}\t{self_hash}\n");

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .map_err(|source| AppError::Io {
            path: log_path.to_path_buf(),
            source,
        })?;

    file.write_all(record.as_bytes()).map_err(|source| AppError::Io {
        path: log_path.to_path_buf(),
        source,
    })?;

    file.flush().map_err(|source| AppError::Io {
        path: log_path.to_path_buf(),
        source,
    })
}

pub fn try_append(log_path: Option<&Path>, event: AuditEventKind, detail: &str) {
    if let Some(path) = log_path {
        if let Err(e) = append_event(path, event, detail) {
            tracing::error!("audit log write failed: {e}");
        }
    }
}

pub fn verify_chain(log_path: &Path) -> AppResult<u64> {
    if !log_path.exists() {
        return Ok(0);
    }

    let file = File::open(log_path).map_err(|source| AppError::Io {
        path: log_path.to_path_buf(),
        source,
    })?;

    let reader = BufReader::new(file);
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut expected_seq: u64 = 0;
    let mut count: u64 = 0;

    for (line_num, line) in reader.lines().enumerate() {
        let line = line.map_err(|source| AppError::Io {
            path: log_path.to_path_buf(),
            source,
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let fields: Vec<&str> = trimmed.splitn(6, '\t').collect();
        if fields.len() != 6 {
            return Err(AppError::Security(format!(
                "audit log line {}: malformed record; expected 6 tab-delimited fields, got {}",
                line_num + 1,
                fields.len()
            )));
        }

        let seq: u64 = fields[0].parse().map_err(|_| {
            AppError::Security(format!(
                "audit log line {}: non-numeric sequence field",
                line_num + 1
            ))
        })?;

        if seq != expected_seq {
            return Err(AppError::Security(format!(
                "audit log line {}: sequence gap; expected={expected_seq}, got={seq}",
                line_num + 1
            )));
        }

        if fields[4] != expected_prev {
            return Err(AppError::Security(format!(
                "audit log line {}: prev_hash mismatch; expected={expected_prev}, got={}",
                line_num + 1,
                fields[4]
            )));
        }

        let prefix = format!(
            "{}\t{}\t{}\t{}\t{}",
            fields[0], fields[1], fields[2], fields[3], fields[4]
        );
        let computed = hex::encode(Sha256::digest(prefix.as_bytes()));
        if computed != fields[5] {
            return Err(AppError::Security(format!(
                "audit log line {}: self_hash tamper detected; computed={computed}, stored={}",
                line_num + 1,
                fields[5]
            )));
        }

        expected_prev = fields[5].to_string();
        expected_seq += 1;
        count += 1;
    }

    Ok(count)
}

fn escape_field(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}
