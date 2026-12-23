// SPDX-License-Identifier: MIT

use crate::error::{CoreError, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;
use sysinfo::{Disks, System};

pub const DISK_SAFETY_MULTIPLIER: f64 = 1.25;
pub const MEMORY_BUDGET_RATIO: f64 = 0.70;
pub const DEFAULT_NUM_CTX: u32 = 4096;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HardwareInfo {
    pub total_memory_bytes: u64,
    pub safe_memory_budget_bytes: u64,
    pub available_disk_bytes: u64,
    pub is_apple_silicon: bool,
    pub memory_label: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MemoryFitLevel {
    Recommended,
    Tight,
    NotRecommended,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MemoryFitAssessment {
    pub level: MemoryFitLevel,
    pub estimated_peak_bytes: u64,
    pub budget_bytes: u64,
    pub ratio: f64,
}

pub fn probe_hardware(models_dir: &Path) -> HardwareInfo {
    let total_memory_bytes = match System::new() {
        Ok(mut sys) => {
            sys.refresh_memory();
            sys.total_memory()
        }
        Err(_) => 0,
    };
    let safe_memory_budget_bytes = (total_memory_bytes as f64 * MEMORY_BUDGET_RATIO).floor() as u64;
    let is_apple_silicon = cfg!(all(target_os = "macos", target_arch = "aarch64"));
    let available_disk_bytes = probe_available_disk(models_dir);
    let total_gb = (total_memory_bytes as f64 / (1024.0 * 1024.0 * 1024.0)).round() as u64;
    let memory_label = if is_apple_silicon {
        format!("{total_gb} GB Unified Memory")
    } else {
        format!("{total_gb} GB RAM")
    };
    HardwareInfo {
        total_memory_bytes,
        safe_memory_budget_bytes,
        available_disk_bytes,
        is_apple_silicon,
        memory_label,
    }
}

pub fn probe_available_disk(target_path: &Path) -> u64 {
    let Ok(disks) = Disks::new_with_refreshed_list() else {
        return 0;
    };
    let check_path = if target_path.exists() {
        target_path.to_path_buf()
    } else {
        target_path
            .ancestors()
            .find(|p| p.exists())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| Path::new("/").to_path_buf())
    };

    let mut best_match_len = 0usize;
    let mut best_available = 0u64;
    for disk in disks.iter() {
        let mount = disk.mount_point();
        if check_path.starts_with(mount) {
            let len = mount.as_os_str().len();
            if len >= best_match_len {
                best_match_len = len;
                best_available = disk.available_space();
            }
        }
    }
    if best_available > 0 {
        best_available
    } else {
        disks
            .iter()
            .map(|d| d.available_space())
            .max()
            .unwrap_or(0)
    }
}

pub fn kv_cache_overhead_bytes(weight_bytes: u64, num_ctx: u32) -> u64 {
    let gib = 1024u64 * 1024 * 1024;
    let base_4k: u64 = if weight_bytes < 2 * gib {
        gib / 2
    } else if weight_bytes < 4 * gib {
        gib
    } else if weight_bytes < 8 * gib {
        (gib * 3) / 2
    } else if weight_bytes < 16 * gib {
        (gib * 5) / 2
    } else {
        4 * gib
    };
    let ctx_scale = (num_ctx.max(512) as f64) / (DEFAULT_NUM_CTX as f64);
    (base_4k as f64 * ctx_scale).ceil() as u64
}

pub fn evaluate_memory_fit(
    weight_bytes: u64,
    num_ctx: u32,
    hardware: &HardwareInfo,
) -> MemoryFitAssessment {
    let kv = kv_cache_overhead_bytes(weight_bytes, num_ctx);
    let estimated_peak_bytes = ((weight_bytes as f64 * 1.2).ceil() as u64).saturating_add(kv);
    let budget_bytes = hardware.safe_memory_budget_bytes;
    let total = hardware.total_memory_bytes.max(1);
    let ratio = estimated_peak_bytes as f64 / total as f64;
    let comfortable_cap = (budget_bytes as f64 * 0.75).floor() as u64;

    let level = if estimated_peak_bytes <= comfortable_cap && ratio <= 0.60 {
        MemoryFitLevel::Recommended
    } else if estimated_peak_bytes <= budget_bytes && ratio <= 0.85 {
        MemoryFitLevel::Tight
    } else {
        MemoryFitLevel::NotRecommended
    };

    MemoryFitAssessment {
        level,
        estimated_peak_bytes,
        budget_bytes,
        ratio,
    }
}

pub fn required_disk_bytes(model_bytes: u64) -> u64 {
    (model_bytes as f64 * DISK_SAFETY_MULTIPLIER).ceil() as u64
}

pub fn check_disk_space(required_model_bytes: u64, available_disk_bytes: u64) -> Result<()> {
    let required = required_disk_bytes(required_model_bytes);
    if available_disk_bytes < required {
        return Err(CoreError::InsufficientDisk {
            required_bytes: required,
            available_bytes: available_disk_bytes,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_hw(gb: u64) -> HardwareInfo {
        let total = gb * 1024 * 1024 * 1024;
        HardwareInfo {
            total_memory_bytes: total,
            safe_memory_budget_bytes: (total as f64 * MEMORY_BUDGET_RATIO) as u64,
            available_disk_bytes: 100 * 1024 * 1024 * 1024,
            is_apple_silicon: true,
            memory_label: format!("{gb} GB Unified Memory"),
        }
    }

    #[test]
    fn memory_fit_scales_for_16gb_vs_48gb() {
        let gib = 1024u64 * 1024 * 1024;
        let hw16 = fake_hw(16);
        let hw48 = fake_hw(48);

        // 4B Q4_K_M (~2.9 GiB) is comfortable on both 16 GB and 48 GB
        let small = evaluate_memory_fit((2.9 * gib as f64) as u64, 4096, &hw16);
        assert_eq!(small.level, MemoryFitLevel::Recommended);

        // 14B Q4_K_M (~8.5 GiB) -> peak ~11.7 GiB > 11.2 GiB (70% of 16 GB) => not recommended on 16 GB, recommended on 48 GB
        let mid_16 = evaluate_memory_fit((8.5 * gib as f64) as u64, 4096, &hw16);
        let mid_48 = evaluate_memory_fit((8.5 * gib as f64) as u64, 4096, &hw48);
        assert_eq!(mid_16.level, MemoryFitLevel::NotRecommended);
        assert_eq!(mid_48.level, MemoryFitLevel::Recommended);

        // 9B Q4_K_M (~5.8 GiB) -> peak ~8.46 GiB: between 8.4 (0.75 * 11.2) and 11.2 => Tight on 16 GB
        let tight_16 = evaluate_memory_fit((5.8 * gib as f64) as u64, 4096, &hw16);
        assert_eq!(tight_16.level, MemoryFitLevel::Tight);
    }

    #[test]
    fn disk_preflight_enforces_1_25_multiplier() {
        assert!(check_disk_space(1000, 1250).is_ok());
        assert!(check_disk_space(1000, 2000).is_ok());
        let err = check_disk_space(1000, 1249).unwrap_err();
        assert!(matches!(
            err,
            CoreError::InsufficientDisk {
                required_bytes: 1250,
                available_bytes: 1249
            }
        ));
    }
}
