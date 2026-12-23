// SPDX-License-Identifier: MIT

use crate::config::RuntimeConfig;
use crate::error::{CoreError, Result};
use crate::gguf::{has_gguf_magic, parse_gguf_header};
use crate::hardware::{evaluate_memory_fit, probe_available_disk, probe_hardware, MemoryFitAssessment};
use crate::paths::{write_owner_only_file, AppPaths};
use crate::redact::redact_sensitive;
use crate::runtime::{scan_ollama_offline_manifests, OllamaBackend};
use crate::types::{DaemonEvent, DownloadJobState, ModelDownloadJob};
use chrono::Utc;
use futures_util::StreamExt;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncReadExt;
use tokio::sync::broadcast;
use uuid::Uuid;
use walkdir::WalkDir;

const QUICK_SAMPLE_BYTES: usize = 64 * 1024;
const QUICK_FULL_THRESHOLD: u64 = (QUICK_SAMPLE_BYTES as u64) * 3; // 192 KiB
const QUIET_WINDOW_SECS: u64 = 24 * 60 * 60;
const MAX_SYMLINK_DEPTH: usize = 8;
const SSE_THROTTLE_MS: u64 = 200; // <= 5 Hz

pub const COMFYUI_MODEL_SUBDIRS: &[&str] = &[
    "checkpoints",
    "clip",
    "clip_vision",
    "configs",
    "controlnet",
    "diffusers",
    "diffusion_models",
    "embeddings",
    "gligen",
    "hypernetworks",
    "loras",
    "model_patches",
    "photomaker",
    "style_models",
    "text_encoders",
    "unet",
    "upscale_models",
    "vae",
    "vae_approx",
    "audio_encoders",
    "latent_upscale_models",
    "loras_cache",
    "sams",
    "ultralytics",
    "facerestore_models",
    "insightface",
];

// MARK: - TrashMover abstraction (avoids unmaintained `trash` crate on macOS)

pub trait TrashMover: Send + Sync {
    fn move_to_trash(&self, path: &Path) -> Result<PathBuf>;
}

#[derive(Debug, Default)]
pub struct SystemTrashMover;

impl TrashMover for SystemTrashMover {
    fn move_to_trash(&self, path: &Path) -> Result<PathBuf> {
        if !path.exists() && fs::symlink_metadata(path).is_err() {
            return Err(CoreError::NotFound(format!(
                "Path does not exist: {}",
                path.display()
            )));
        }

        #[cfg(target_os = "macos")]
        {
            return move_to_trash_macos(path);
        }

        #[cfg(target_os = "linux")]
        {
            return move_to_trash_linux(path);
        }

        #[cfg(target_os = "windows")]
        {
            return move_to_trash_windows(path);
        }

        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            let _ = path;
            Err(CoreError::Runtime("Trash operation is not supported on this platform".to_string()))
        }
    }
}

#[cfg(target_os = "macos")]
fn move_to_trash_macos(path: &Path) -> Result<PathBuf> {
    let home = directories::BaseDirs::new()
        .map(|b| b.home_dir().to_path_buf())
        .ok_or_else(|| CoreError::Runtime("Cannot resolve HOME for Trash".to_string()))?;
    let home_trash = home.join(".Trash");
    let src_dev = file_device_id(path);
    let trash_dev = fs::create_dir_all(&home_trash)
        .ok()
        .and_then(|_| file_device_id(&home_trash));

    if src_dev.is_some() && src_dev == trash_dev {
        let dest = unique_trash_dest(&home_trash, path);
        fs::rename(path, &dest)?;
        return Ok(dest);
    }

    // Check per-volume .Trashes/<uid> for external disks before resorting to Finder script.
    #[cfg(unix)]
    {
        if let Some(vol_root) = macos_volume_root(path) {
            let uid = unsafe { libc::getuid() };
            let vol_trash = vol_root.join(".Trashes").join(uid.to_string());
            if vol_trash.is_dir() && file_device_id(&vol_trash) == src_dev {
                let dest = unique_trash_dest(&vol_trash, path);
                if fs::rename(path, &dest).is_ok() {
                    return Ok(dest);
                }
            }
        }
    }

    // Last resort: Finder AppleScript trash (safe fallback for cross-volume non-writable .Trashes).
    let escaped = path.to_string_lossy().replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!(
        "tell application \"Finder\" to delete POSIX file \"{escaped}\""
    );
    let status = std::process::Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .status()
        .map_err(|e| CoreError::Runtime(format!("Failed to invoke osascript Trash: {e}")))?;
    if !status.success() {
        return Err(CoreError::Runtime(format!(
            "Failed to move {} to Trash (osascript exit {status})",
            path.display()
        )));
    }
    Ok(home_trash.join(path.file_name().unwrap_or_default()))
}

#[cfg(target_os = "macos")]
fn macos_volume_root(path: &Path) -> Option<PathBuf> {
    let mut comps = path.components();
    let root = comps.next()?;
    let volumes = comps.next()?;
    let vol_name = comps.next()?;
    if volumes.as_os_str() == "Volumes" {
        let mut p = PathBuf::from(root.as_os_str());
        p.push(volumes.as_os_str());
        p.push(vol_name.as_os_str());
        Some(p)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn move_to_trash_linux(path: &Path) -> Result<PathBuf> {
    let home = directories::BaseDirs::new()
        .map(|b| b.home_dir().to_path_buf())
        .ok_or_else(|| CoreError::Runtime("Cannot resolve HOME for Trash".to_string()))?;
    let files_dir = home.join(".local/share/Trash/files");
    let info_dir = home.join(".local/share/Trash/info");
    fs::create_dir_all(&files_dir)?;
    fs::create_dir_all(&info_dir)?;
    let dest = unique_trash_dest(&files_dir, path);
    let name = dest
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "item".to_string());
    let now = Utc::now().format("%Y-%m-%dT%H:%M:%S").to_string();
    let trashinfo = format!(
        "[Trash Info]\nPath={}\nDeletionDate={now}\n",
        urlencoding::encode(&path.to_string_lossy())
    );
    fs::write(info_dir.join(format!("{name}.trashinfo")), trashinfo)?;
    fs::rename(path, &dest)?;
    Ok(dest)
}

#[cfg(target_os = "windows")]
fn move_to_trash_windows(path: &Path) -> Result<PathBuf> {
    let escaped = path.to_string_lossy().replace('\'', "''");
    let is_dir = path.is_dir();
    let cmd = if is_dir {
        format!(
            "Add-Type -AssemblyName Microsoft.VisualBasic; [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory('{escaped}','OnlyErrorDialogs','SendToRecycleBin')"
        )
    } else {
        format!(
            "Add-Type -AssemblyName Microsoft.VisualBasic; [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile('{escaped}','OnlyErrorDialogs','SendToRecycleBin')"
        )
    };
    let status = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &cmd])
        .status()
        .map_err(|e| CoreError::Runtime(format!("Recycle Bin error: {e}")))?;
    if !status.success() {
        return Err(CoreError::Runtime(
            "Failed to move item to Recycle Bin".to_string(),
        ));
    }
    Ok(path.to_path_buf())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn unique_trash_dest(trash_dir: &Path, src: &Path) -> PathBuf {
    let fname = src
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "item".to_string());
    let candidate = trash_dir.join(&fname);
    if !candidate.exists() && fs::symlink_metadata(&candidate).is_err() {
        return candidate;
    }
    let p = Path::new(&fname);
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or(&fname);
    let ext = p.extension().and_then(|s| s.to_str());
    for idx in 1..10_000 {
        let next_name = match ext {
            Some(e) if !e.is_empty() => format!("{stem} ({idx}).{e}"),
            _ => format!("{stem} ({idx})"),
        };
        let next = trash_dir.join(next_name);
        if !next.exists() && fs::symlink_metadata(&next).is_err() {
            return next;
        }
    }
    trash_dir.join(format!("{fname}-{}", Uuid::new_v4()))
}

#[derive(Debug, Default)]
pub struct MockTrashMover {
    pub trashed: Mutex<Vec<PathBuf>>,
}

impl MockTrashMover {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn trashed_paths(&self) -> Vec<PathBuf> {
        self.trashed.lock().unwrap().clone()
    }
}

impl TrashMover for MockTrashMover {
    fn move_to_trash(&self, path: &Path) -> Result<PathBuf> {
        let meta = fs::symlink_metadata(path)?;
        if meta.is_dir() {
            fs::remove_dir_all(path)?;
        } else {
            fs::remove_file(path)?;
        }
        self.trashed.lock().unwrap().push(path.to_path_buf());
        Ok(PathBuf::from("mock-trash").join(path.file_name().unwrap_or_default()))
    }
}

// MARK: - Domain DTOs

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModelHubCategory {
    Llm,
    Embedding,
    Audio,
    Vision,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModelHubFormat {
    GgufLlm,
    GgufVlm,
    GgufMmproj,
    ComfyuiGguf,
    Mlx,
    Safetensors,
    OnnxAsr,
    OnnxTts,
    OnnxEmbed,
    Diffusion,
    Coreml,
    OllamaBlob,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModelHubStorageMode {
    Managed,
    ReadonlyRef,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModelHubLinkKind {
    ApfsClone,
    Hardlink,
    Symlink,
    Junction,
    OllamaRegister,
    ExtraPathsYaml,
    Copy,
}

impl ModelHubLinkKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ModelHubLinkKind::ApfsClone => "apfs_clone",
            ModelHubLinkKind::Hardlink => "hardlink",
            ModelHubLinkKind::Symlink => "symlink",
            ModelHubLinkKind::Junction => "junction",
            ModelHubLinkKind::OllamaRegister => "ollama_register",
            ModelHubLinkKind::ExtraPathsYaml => "extra_paths_yaml",
            ModelHubLinkKind::Copy => "copy",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelHubAsset {
    pub id: String,
    pub display_name: String,
    pub category: ModelHubCategory,
    pub format: ModelHubFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quantization: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_length: Option<u64>,
    pub logical_size_bytes: u64,
    pub deduped_disk_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub canonical_path: String,
    pub storage_mode: ModelHubStorageMode,
    pub is_readonly_source: bool,
    pub enabled: bool,
    pub origin_tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    pub discovered_at: String,
    pub volume_online: bool,
    #[serde(default)]
    pub shared_tools: Vec<String>,
    #[serde(default)]
    pub previously_shared_tools: Vec<String>,
    #[serde(default)]
    pub has_external_onnx_data: bool,
    #[serde(default)]
    pub is_directory: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_fit: Option<MemoryFitAssessment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ollama_model_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelHubDeletePreview {
    pub asset_id: String,
    pub confirm_token: String,
    pub nlink: u64,
    pub deployment_count: usize,
    pub honest_freed_bytes: u64,
    pub freed_hint: String,
    pub uses_ollama_api: bool,
    pub is_readonly_source: bool,
    pub is_active_in_use: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelHubAssetDetail {
    pub asset: ModelHubAsset,
    pub matrix: Vec<ToolShareEntry>,
    pub delete_preview: ModelHubDeletePreview,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolShareEntry {
    pub tool_id: String,
    pub tool_name: String,
    pub compatible: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incompatible_reason: Option<String>,
    pub is_readonly_source: bool,
    pub shared: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelHubMatrixResponse {
    pub asset_id: String,
    pub entries: Vec<ToolShareEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedupeGroupPreview {
    pub group_id: String,
    pub sha256: String,
    pub keep_canonical_path: String,
    pub keep_reason: String,
    pub keep_is_readonly: bool,
    pub replace_targets: Vec<String>,
    pub file_size_bytes: u64,
    pub reclaimable_bytes: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedupePreviewResponse {
    pub plan_id: String,
    pub total_reclaimable_bytes: u64,
    pub groups: Vec<DedupeGroupPreview>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedupeApplyResult {
    pub plan_id: String,
    pub replaced_count: usize,
    pub skipped_count: usize,
    pub freed_bytes: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartialArtifactItem {
    pub path: String,
    pub source_tool: String,
    pub kind: String,
    pub size_bytes: u64,
    pub modified_at: String,
    pub age_seconds: u64,
    pub is_active_download: bool,
    pub quiet_window_blocked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokenLinkItem {
    pub path: String,
    pub target: String,
    pub source_tool: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineVolumeItem {
    pub root_path: String,
    pub affected_assets: usize,
    pub tool_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelHubHealthResponse {
    pub duplicate_groups: Vec<DedupeGroupPreview>,
    pub total_reclaimable_bytes: u64,
    pub partial_artifacts: Vec<PartialArtifactItem>,
    pub total_partial_bytes: u64,
    pub broken_links: Vec<BrokenLinkItem>,
    pub offline_volumes: Vec<OfflineVolumeItem>,
    pub scanned_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomScanDir {
    pub path: String,
    #[serde(default)]
    pub readonly: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelHubSettings {
    pub hub_root_dir: String,
    #[serde(default)]
    pub custom_scan_dirs: Vec<CustomScanDir>,
    #[serde(default = "default_link_mode")]
    pub default_link_mode: String,
    #[serde(default = "default_offline_policy")]
    pub offline_volume_policy: String,
}

fn default_link_mode() -> String {
    "auto_zero_copy".to_string()
}

fn default_offline_policy() -> String {
    "keep_readonly".to_string()
}

impl ModelHubSettings {
    pub fn with_default_hub(default_hub: &Path) -> Self {
        Self {
            hub_root_dir: default_hub.to_string_lossy().into_owned(),
            custom_scan_dirs: Vec::new(),
            default_link_mode: default_link_mode(),
            offline_volume_policy: default_offline_policy(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModelHubSettingsPatch {
    pub hub_root_dir: Option<String>,
    pub custom_scan_dirs: Option<Vec<CustomScanDir>>,
    pub default_link_mode: Option<String>,
    pub offline_volume_policy: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubMigrationPlan {
    pub source_root: String,
    pub target_root: String,
    pub total_bytes: u64,
    pub target_free_bytes: u64,
    pub source_free_bytes: u64,
    pub is_cross_volume: bool,
    pub sufficient_space: bool,
    pub asset_count: usize,
    pub estimated_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubMigrationResult {
    pub new_hub_root: String,
    pub moved_assets: usize,
    pub verified_bytes: u64,
    pub trashed_old_root: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedRootInfo {
    pub tool_id: String,
    pub path: String,
    pub readonly: bool,
    pub asset_count: usize,
    pub logical_bytes: u64,
    pub deduped_disk_bytes: u64,
    pub subdir_count: usize,
    pub has_manifests_v2: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelHubScanSummary {
    pub managed_count: usize,
    pub unmanaged_count: usize,
    pub logical_total_bytes: u64,
    pub deduped_disk_bytes: u64,
    pub duplicate_groups: usize,
    pub partial_count: usize,
    pub offline_volume_count: usize,
    pub elapsed_ms: u64,
    pub by_tool: BTreeMap<String, usize>,
    #[serde(default)]
    pub detected_roots: Vec<DetectedRootInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdoptItemRequest {
    pub path: String,
    #[serde(default)]
    pub mode: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdoptRequest {
    #[serde(default)]
    pub items: Vec<AdoptItemRequest>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub allow_cross_volume_copy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdoptResult {
    pub adopted: Vec<ModelHubAsset>,
    pub skipped: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ShareRequest {
    pub tool_id: String,
    #[serde(default)]
    pub allow_cross_volume_copy: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UnshareRequest {
    pub tool_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToggleAssetRequest {
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CleanupPartialsRequest {
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub ignore_quiet_window: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupPartialsResult {
    pub trashed_paths: Vec<String>,
    pub freed_bytes: u64,
    pub skipped: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeleteAssetRequest {
    pub confirm_token: String,
    #[serde(default)]
    pub unlink_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteAssetResult {
    pub asset_id: String,
    pub deleted: bool,
    pub method: String,
    pub honest_freed_bytes: u64,
    pub freed_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrateRequest {
    pub target_root: String,
}

// MARK: - Runtime tool descriptors

struct RuntimeToolSpec {
    id: &'static str,
    name: &'static str,
    readonly: bool,
}

const RUNTIME_TOOLS: &[RuntimeToolSpec] = &[
    RuntimeToolSpec { id: "ollama", name: "Ollama", readonly: false },
    RuntimeToolSpec { id: "lm_studio", name: "LM Studio", readonly: false },
    RuntimeToolSpec { id: "llama_cpp", name: "llama.cpp", readonly: false },
    RuntimeToolSpec { id: "jan", name: "Jan", readonly: false },
    RuntimeToolSpec { id: "prismkit_voice", name: "PrismKit Voice", readonly: false },
    RuntimeToolSpec { id: "comfyui", name: "ComfyUI", readonly: false },
    RuntimeToolSpec { id: "mlx_lm", name: "MLX (mlx-lm)", readonly: false },
    RuntimeToolSpec { id: "openbot", name: "OpenBot", readonly: true },
    RuntimeToolSpec { id: "hf_hub", name: "Hugging Face Hub", readonly: true },
    RuntimeToolSpec { id: "modelscope", name: "ModelScope", readonly: true },
    RuntimeToolSpec { id: "magpie", name: "Magpie", readonly: true },
];

pub fn validate_deployment(format: ModelHubFormat, tool_id: &str) -> Result<()> {
    if let Some(spec) = RUNTIME_TOOLS.iter().find(|t| t.id == tool_id) {
        if spec.readonly {
            return Err(CoreError::TargetReadOnly(format!(
                "{} is a read-only external source and cannot be modified",
                spec.name
            )));
        }
    }

    let (ok, reason) = check_format_compatibility(format, tool_id);
    if !ok {
        return Err(CoreError::FormatIncompatible(reason.unwrap_or_else(|| {
            format!("Format {format:?} is incompatible with {tool_id}")
        })));
    }
    Ok(())
}

pub fn check_format_compatibility(format: ModelHubFormat, tool_id: &str) -> (bool, Option<String>) {
    match format {
        ModelHubFormat::GgufMmproj => (
            false,
            Some("mmproj 视觉投影器不能单独部署为对话模型，须随主权重成对引用".to_string()),
        ),
        ModelHubFormat::Coreml => (
            false,
            Some("CoreML 模型仅限专项宿主或自定义目录纳管".to_string()),
        ),
        ModelHubFormat::GgufLlm | ModelHubFormat::GgufVlm | ModelHubFormat::OllamaBlob => match tool_id {
            "ollama" | "lm_studio" | "llama_cpp" | "jan" | "openbot" => (true, None),
            "prismkit_voice" => (false, Some("PrismKit Voice 仅支持 Sherpa-ONNX 语音识别模型".to_string())),
            "comfyui" => (false, Some("ComfyUI 不接受通用对话 GGUF，仅支持扩散模型或标记为 comfyui_gguf 的权重".to_string())),
            "mlx_lm" => (false, Some("mlx-lm 仅支持 MLX Safetensors 量化格式".to_string())),
            _ => (false, Some("目标工具不支持 GGUF 对话模型".to_string())),
        },
        ModelHubFormat::ComfyuiGguf => match tool_id {
            "comfyui" => (true, None),
            _ => (false, Some("ComfyUI 量化权重仅适用于 ComfyUI".to_string())),
        },
        ModelHubFormat::Mlx => match tool_id {
            "ollama" | "lm_studio" | "mlx_lm" => (true, None),
            "llama_cpp" => (false, Some("llama.cpp 不支持 MLX Safetensors 格式".to_string())),
            "jan" => (false, Some("Jan 不支持 MLX 格式".to_string())),
            "prismkit_voice" => (false, Some("PrismKit Voice 仅支持 Sherpa-ONNX ASR 语音模型".to_string())),
            "comfyui" => (false, Some("ComfyUI 不支持 MLX 文本语言模型".to_string())),
            _ => (false, Some("目标工具不支持 MLX 格式".to_string())),
        },
        ModelHubFormat::Safetensors => match tool_id {
            "ollama" => (true, None),
            "lm_studio" | "llama_cpp" | "jan" => (false, Some("通用 Safetensors 须先转换为 GGUF 或 MLX 才能在该引擎运行".to_string())),
            "prismkit_voice" => (false, Some("PrismKit Voice 仅支持 Sherpa-ONNX ASR 语音模型".to_string())),
            "comfyui" => (false, Some("通用文本 Safetensors 不能部署到 ComfyUI".to_string())),
            "mlx_lm" => (false, Some("mlx-lm 仅支持含 quantization 配置的 MLX Safetensors".to_string())),
            _ => (false, Some("目标工具不支持通用 Transformers Safetensors".to_string())),
        },
        ModelHubFormat::OnnxAsr => match tool_id {
            "prismkit_voice" | "openbot" => (true, None),
            "ollama" => (false, Some("Ollama 不支持 Sherpa-ONNX 语音格式".to_string())),
            "lm_studio" | "llama_cpp" | "jan" | "mlx_lm" => (false, Some("文本 LLM 引擎不支持 ONNX 语音识别模型".to_string())),
            "comfyui" => (false, Some("ComfyUI 不支持语音识别模型".to_string())),
            _ => (false, Some("目标工具不支持 Sherpa-ONNX ASR 语音模型".to_string())),
        },
        ModelHubFormat::OnnxTts => match tool_id {
            "openbot" => (true, None),
            "prismkit_voice" => (false, Some("PrismKit Voice 仅支持 ASR 语音识别，不支持 TTS 合成模型".to_string())),
            _ => (false, Some("该引擎不支持 ONNX-TTS 语音合成模型".to_string())),
        },
        ModelHubFormat::OnnxEmbed => match tool_id {
            "openbot" | "hf_hub" | "magpie" => (true, None),
            "prismkit_voice" => (false, Some("PrismKit Voice 仅支持 ASR 语音识别，不支持 Embedding/Guard ONNX".to_string())),
            _ => (false, Some("该引擎不支持 ONNX Embedding/Guard 模型".to_string())),
        },
        ModelHubFormat::Diffusion => match tool_id {
            "comfyui" => (true, None),
            _ => (false, Some("Diffusion 图像权重仅适用于 ComfyUI".to_string())),
        },
    }
}

fn format_category(format: ModelHubFormat) -> ModelHubCategory {
    match format {
        ModelHubFormat::GgufLlm | ModelHubFormat::GgufVlm | ModelHubFormat::Mlx | ModelHubFormat::Safetensors | ModelHubFormat::OllamaBlob => ModelHubCategory::Llm,
        ModelHubFormat::OnnxEmbed => ModelHubCategory::Embedding,
        ModelHubFormat::OnnxAsr | ModelHubFormat::OnnxTts => ModelHubCategory::Audio,
        ModelHubFormat::Diffusion | ModelHubFormat::ComfyuiGguf | ModelHubFormat::GgufMmproj | ModelHubFormat::Coreml => ModelHubCategory::Vision,
    }
}

fn is_readonly_tool(tool_id: &str) -> bool {
    matches!(tool_id, "openbot" | "hf_hub" | "modelscope" | "magpie")
}

// MARK: - Manager

#[derive(Clone)]
pub struct ModelHubManager {
    paths: AppPaths,
    backend: Option<OllamaBackend>,
    events: Option<broadcast::Sender<DaemonEvent>>,
    trash: Arc<dyn TrashMover>,
    db_lock: Arc<Mutex<()>>,
    use_env_overrides: bool,
    simulated_cross_volume: Arc<AtomicBool>,
    active_download_paths: Arc<Mutex<HashSet<String>>>,
}

impl ModelHubManager {
    pub fn new(
        paths: AppPaths,
        backend: OllamaBackend,
        events: broadcast::Sender<DaemonEvent>,
    ) -> Self {
        let mgr = Self {
            paths,
            backend: Some(backend),
            events: Some(events),
            trash: Arc::new(SystemTrashMover),
            db_lock: Arc::new(Mutex::new(())),
            use_env_overrides: true,
            simulated_cross_volume: Arc::new(AtomicBool::new(false)),
            active_download_paths: Arc::new(Mutex::new(HashSet::new())),
        };
        let _ = mgr.init_db();
        mgr
    }

    pub fn new_standalone(paths: AppPaths) -> Self {
        let mgr = Self {
            paths,
            backend: None,
            events: None,
            trash: Arc::new(SystemTrashMover),
            db_lock: Arc::new(Mutex::new(())),
            use_env_overrides: true,
            simulated_cross_volume: Arc::new(AtomicBool::new(false)),
            active_download_paths: Arc::new(Mutex::new(HashSet::new())),
        };
        let _ = mgr.init_db();
        mgr
    }

    pub fn new_with_trash(paths: AppPaths, trash: Arc<dyn TrashMover>, use_env_overrides: bool) -> Self {
        let mgr = Self {
            paths,
            backend: None,
            events: None,
            trash,
            db_lock: Arc::new(Mutex::new(())),
            use_env_overrides,
            simulated_cross_volume: Arc::new(AtomicBool::new(false)),
            active_download_paths: Arc::new(Mutex::new(HashSet::new())),
        };
        let _ = mgr.init_db();
        mgr
    }

    pub fn set_simulated_cross_volume(&self, enabled: bool) {
        self.simulated_cross_volume.store(enabled, Ordering::SeqCst);
    }

    pub fn set_active_download_paths(&self, paths: HashSet<String>) {
        if let Ok(mut guard) = self.active_download_paths.lock() {
            *guard = paths;
        }
    }

    fn emit(&self, event: DaemonEvent) {
        if let Some(tx) = &self.events {
            let _ = tx.send(event);
        }
    }

    fn open_db(&self) -> Result<Connection> {
        if let Some(parent) = self.paths.model_hub_db_file.parent() {
            let _ = fs::create_dir_all(parent);
            crate::paths::harden_dir_permissions_0700(parent);
        }
        let is_new = !self.paths.model_hub_db_file.exists()
            || fs::metadata(&self.paths.model_hub_db_file)
                .map(|m| m.len() == 0)
                .unwrap_or(true);
        let conn = Connection::open(&self.paths.model_hub_db_file)
            .map_err(|e| CoreError::Runtime(format!("Failed to open model hub DB: {e}")))?;
        crate::paths::harden_file_permissions_0600(&self.paths.model_hub_db_file);
        crate::db::configure_connection(&conn, crate::db::DbProfile::ModelHub, true, is_new)?;
        Ok(conn)
    }

    fn init_db(&self) -> Result<()> {
        let _guard = self.db_lock.lock().unwrap();
        let conn = self.open_db()?;
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS file_fingerprint_cache (
                dev INTEGER NOT NULL,
                ino INTEGER NOT NULL,
                size_bytes INTEGER NOT NULL,
                mtime_ns INTEGER NOT NULL,
                abs_path TEXT NOT NULL,
                quick_blake3 TEXT NOT NULL,
                full_sha256 TEXT,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (dev, ino)
            );
            CREATE TABLE IF NOT EXISTS hub_assets (
                id TEXT PRIMARY KEY,
                json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS hub_deployments (
                id TEXT PRIMARY KEY,
                asset_id TEXT NOT NULL,
                tool_id TEXT NOT NULL,
                target_path TEXT NOT NULL,
                link_kind TEXT NOT NULL,
                managed_by_prism INTEGER NOT NULL,
                state TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS hub_ignored (
                canonical_path TEXT PRIMARY KEY,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS hub_dedupe_plans (
                plan_id TEXT PRIMARY KEY,
                json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            ",
        )
        .map_err(|e| CoreError::Runtime(format!("Failed to initialize model hub DB: {e}")))?;
        Ok(())
    }

    // MARK: - Settings

    pub fn get_settings_sync(&self) -> ModelHubSettings {
        if let Ok(raw) = fs::read_to_string(&self.paths.model_hub_settings_file) {
            if let Ok(settings) = serde_json::from_str::<ModelHubSettings>(&raw) {
                return settings;
            }
        }
        ModelHubSettings::with_default_hub(&self.paths.default_models_hub_dir)
    }

    pub fn patch_settings_sync(&self, patch: ModelHubSettingsPatch) -> Result<ModelHubSettings> {
        let mut settings = self.get_settings_sync();
        if let Some(root) = patch.hub_root_dir {
            let trimmed = root.trim();
            if trimmed.is_empty() {
                return Err(CoreError::InvalidInput("hub_root_dir cannot be empty".to_string()));
            }
            settings.hub_root_dir = expand_tilde(trimmed, &self.paths.home_dir)
                .to_string_lossy()
                .into_owned();
        }
        if let Some(dirs) = patch.custom_scan_dirs {
            settings.custom_scan_dirs = dirs
                .into_iter()
                .filter(|d| !d.path.trim().is_empty())
                .map(|mut d| {
                    d.path = expand_tilde(d.path.trim(), &self.paths.home_dir)
                        .to_string_lossy()
                        .into_owned();
                    d
                })
                .collect();
        }
        if let Some(mode) = patch.default_link_mode {
            settings.default_link_mode = mode;
        }
        if let Some(policy) = patch.offline_volume_policy {
            settings.offline_volume_policy = policy;
        }
        let encoded = serde_json::to_vec_pretty(&settings)?;
        write_owner_only_file(&self.paths.model_hub_settings_file, &encoded)?;
        Ok(settings)
    }

    // MARK: - Discovery Roots

    fn discover_roots(&self, settings: &ModelHubSettings) -> Vec<ScanRoot> {
        let h = &self.paths.home_dir;
        let mut roots = Vec::new();
        let hub_root = PathBuf::from(&settings.hub_root_dir);
        roots.push(ScanRoot {
            tool_id: "central_hub".to_string(),
            path: hub_root,
            readonly: false,
            is_custom: false,
        });

        let ollama_dir = if self.use_env_overrides {
            std::env::var("OLLAMA_MODELS")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    let cfg = RuntimeConfig::load(&self.paths.config_file);
                    cfg.resolved_models_dir()
                })
        } else {
            h.join(".ollama/models")
        };
        roots.push(ScanRoot {
            tool_id: "ollama".to_string(),
            path: ollama_dir,
            readonly: false,
            is_custom: false,
        });

        let openbot_dir = if cfg!(target_os = "macos") {
            h.join("Library/Application Support/OpenBot/runtimes")
        } else if cfg!(target_os = "windows") {
            h.join("AppData/Roaming/OpenBot/runtimes")
        } else {
            h.join(".config/OpenBot/runtimes")
        };
        roots.push(ScanRoot {
            tool_id: "openbot".to_string(),
            path: openbot_dir,
            readonly: true,
            is_custom: false,
        });

        let voice_dir = if cfg!(target_os = "macos") {
            h.join("Library/Application Support/PrismKit/Voice/Models")
        } else {
            h.join(".local/share/PrismKit/Voice/Models")
        };
        roots.push(ScanRoot {
            tool_id: "prismkit_voice".to_string(),
            path: voice_dir,
            readonly: false,
            is_custom: false,
        });

        let hf_dir = if self.use_env_overrides {
            std::env::var("HF_HUB_CACHE")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var("HF_HOME")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| PathBuf::from(s).join("hub"))
                })
                .unwrap_or_else(|| h.join(".cache/huggingface/hub"))
        } else {
            h.join(".cache/huggingface/hub")
        };
        roots.push(ScanRoot {
            tool_id: "hf_hub".to_string(),
            path: hf_dir,
            readonly: true,
            is_custom: false,
        });

        let ms_dir = if self.use_env_overrides {
            std::env::var("MODELSCOPE_CACHE")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var("MS_CACHE_HOME")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| PathBuf::from(s).join("hub"))
                })
                .unwrap_or_else(|| h.join(".cache/modelscope/hub"))
        } else {
            h.join(".cache/modelscope/hub")
        };
        roots.push(ScanRoot {
            tool_id: "modelscope".to_string(),
            path: ms_dir,
            readonly: true,
            is_custom: false,
        });

        let comfy_candidates = [
            h.join("ComfyUI-Installs/ComfyUI/ComfyUI/models"),
            h.join("ComfyUI/models"),
        ];
        for c in comfy_candidates {
            if c.exists() {
                roots.push(ScanRoot {
                    tool_id: "comfyui".to_string(),
                    path: c,
                    readonly: false,
                    is_custom: false,
                });
            }
        }

        for lm in [h.join(".lmstudio/models"), h.join(".cache/lm-studio/models")] {
            if lm.exists() {
                roots.push(ScanRoot {
                    tool_id: "lm_studio".to_string(),
                    path: lm,
                    readonly: false,
                    is_custom: false,
                });
            }
        }

        let llama_dir = if self.use_env_overrides {
            std::env::var("LLAMA_CACHE")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    if cfg!(target_os = "macos") {
                        h.join("Library/Caches/llama.cpp")
                    } else {
                        h.join(".cache/llama.cpp")
                    }
                })
        } else if cfg!(target_os = "macos") {
            h.join("Library/Caches/llama.cpp")
        } else {
            h.join(".cache/llama.cpp")
        };
        if llama_dir.exists() {
            roots.push(ScanRoot {
                tool_id: "llama_cpp".to_string(),
                path: llama_dir,
                readonly: false,
                is_custom: false,
            });
        }

        let jan_dir = if cfg!(target_os = "macos") {
            h.join("Library/Application Support/Jan/data/models")
        } else {
            h.join(".local/share/Jan/data/models")
        };
        if jan_dir.exists() {
            roots.push(ScanRoot {
                tool_id: "jan".to_string(),
                path: jan_dir,
                readonly: false,
                is_custom: false,
            });
        }

        let gpt4all_dir = if cfg!(target_os = "macos") {
            h.join("Library/Application Support/nomic.ai/GPT4All")
        } else {
            h.join(".local/share/nomic.ai/GPT4All")
        };
        if gpt4all_dir.exists() {
            roots.push(ScanRoot {
                tool_id: "gpt4all".to_string(),
                path: gpt4all_dir,
                readonly: false,
                is_custom: false,
            });
        }

        roots.push(ScanRoot {
            tool_id: "magpie".to_string(),
            path: h.join(".cache/magpie"),
            readonly: true,
            is_custom: false,
        });

        for custom in &settings.custom_scan_dirs {
            if custom.enabled {
                roots.push(ScanRoot {
                    tool_id: "custom".to_string(),
                    path: PathBuf::from(&custom.path),
                    readonly: custom.readonly,
                    is_custom: true,
                });
            }
        }

        // Parse read-only ComfyUI extra_model_paths.yaml if present.
        let yaml_candidates = [
            h.join("ComfyUI-Installs/ComfyUI/ComfyUI/extra_model_paths.yaml"),
            h.join("ComfyUI/extra_model_paths.yaml"),
        ];
        for yaml_path in yaml_candidates {
            if yaml_path.is_file() {
                for extra_dir in parse_comfyui_extra_paths_yaml(&yaml_path) {
                    if extra_dir.exists() && !roots.iter().any(|r| r.path == extra_dir) {
                        roots.push(ScanRoot {
                            tool_id: "comfyui".to_string(),
                            path: extra_dir,
                            readonly: true,
                            is_custom: false,
                        });
                    }
                }
            }
        }

        roots
    }

    // MARK: - Scan

    pub fn scan_sync(&self, active_jobs: &[ModelDownloadJob]) -> Result<ModelHubScanSummary> {
        let start = Instant::now();
        let settings = self.get_settings_sync();
        let roots = self.discover_roots(&settings);
        let hardware = probe_hardware(Path::new(&settings.hub_root_dir));
        let active_paths = self.collect_active_download_paths(active_jobs);

        let mut existing_assets = self.load_all_assets_map()?;
        let ignored = self.load_ignored_set()?;
        let deployments = self.load_all_deployments()?;
        let mut deploy_by_asset: HashMap<String, Vec<String>> = HashMap::new();
        for dep in &deployments {
            if dep.state == "active" {
                deploy_by_asset
                    .entry(dep.asset_id.clone())
                    .or_default()
                    .push(dep.tool_id.clone());
            }
        }

        let total_roots = roots.len();
        let mut discovered_managed: Vec<ModelHubAsset> = Vec::new();
        let mut discovered_unmanaged: Vec<ModelHubAsset> = Vec::new();
        let mut partials: Vec<PartialArtifactItem> = Vec::new();
        let mut broken_links: Vec<BrokenLinkItem> = Vec::new();
        let mut global_disk_inodes: HashSet<(u64, u64)> = HashSet::new();
        let mut detected_roots: Vec<DetectedRootInfo> = Vec::new();
        let mut last_emit = Instant::now() - Duration::from_secs(1);
        let mut scanned_ollama_root = false;
        let mut live_ollama_ids: HashSet<String> = HashSet::new();
        let mut live_ollama_names: HashSet<String> = HashSet::new();

        for (idx, root) in roots.iter().enumerate() {
            if !root.path.exists() {
                continue;
            }
            let items = scan_single_root(root, &hardware, &active_paths, &mut partials, &mut broken_links);
            if root.tool_id == "ollama" {
                scanned_ollama_root = true;
                for item in &items {
                    live_ollama_ids.insert(item.id.clone());
                    if let Some(ref name) = item.ollama_model_name {
                        live_ollama_names.insert(name.clone());
                    }
                }
            }
            let root_asset_count = items.len();
            let mut root_logical_bytes = 0u64;
            let mut root_inodes: HashSet<(u64, u64)> = HashSet::new();
            let mut root_disk_bytes = 0u64;
            let subdir_count = fs::read_dir(&root.path)
                .map(|it| {
                    it.flatten()
                        .filter(|e| {
                            let name = e.file_name().to_string_lossy().into_owned();
                            !name.starts_with('.') && e.path().is_dir()
                        })
                        .count()
                })
                .unwrap_or(0);
            let has_manifests_v2 = root.tool_id == "ollama" && root.path.join("manifests-v2").is_dir();

            for mut asset in items {
                root_logical_bytes = root_logical_bytes.saturating_add(asset.logical_size_bytes);
                let path = Path::new(&asset.canonical_path);
                let root_disk = compute_deduped_disk_bytes(path, &mut root_inodes);
                root_disk_bytes = root_disk_bytes.saturating_add(root_disk);
                // Accumulate true disk usage across global (dev, ino)
                let disk_bytes = compute_deduped_disk_bytes(path, &mut global_disk_inodes);
                if disk_bytes > 0 {
                    asset.deduped_disk_bytes = disk_bytes;
                }

                let existing_key = if asset.origin_tool == "ollama" {
                    existing_assets
                        .contains_key(&asset.id)
                        .then(|| asset.id.clone())
                } else {
                    existing_assets
                        .values()
                        .find(|a| a.canonical_path == asset.canonical_path)
                        .map(|a| a.id.clone())
                };

                let is_auto_managed = matches!(
                    root.tool_id.as_str(),
                    "central_hub" | "ollama" | "prismkit_voice"
                );

                if let Some(eid) = existing_key {
                    let prev = existing_assets.get(&eid).unwrap();
                    asset.id = prev.id.clone();
                    asset.enabled = prev.enabled;
                    asset.storage_mode = prev.storage_mode;
                    asset.previously_shared_tools = prev.previously_shared_tools.clone();
                    asset.shared_tools = deploy_by_asset.get(&asset.id).cloned().unwrap_or_default();
                    asset.volume_online = true;
                    if asset.sha256.is_none() {
                        asset.sha256 = prev.sha256.clone();
                    }
                    existing_assets.insert(asset.id.clone(), asset.clone());
                    discovered_managed.push(asset);
                } else if is_auto_managed {
                    asset.storage_mode = ModelHubStorageMode::Managed;
                    asset.shared_tools = deploy_by_asset.get(&asset.id).cloned().unwrap_or_default();
                    asset.volume_online = true;
                    existing_assets.insert(asset.id.clone(), asset.clone());
                    discovered_managed.push(asset);
                } else if !ignored.contains(&asset.canonical_path) {
                    discovered_unmanaged.push(asset);
                }
            }

            detected_roots.push(DetectedRootInfo {
                tool_id: root.tool_id.clone(),
                path: root.path.to_string_lossy().into_owned(),
                readonly: root.readonly,
                asset_count: root_asset_count,
                logical_bytes: root_logical_bytes,
                deduped_disk_bytes: root_disk_bytes,
                subdir_count,
                has_manifests_v2,
            });

            if last_emit.elapsed() >= Duration::from_millis(SSE_THROTTLE_MS) || idx + 1 == total_roots {
                last_emit = Instant::now();
                self.emit(DaemonEvent::HubScanProgress {
                    scanned_roots: idx + 1,
                    total_roots,
                    current_tool: root.tool_id.clone(),
                    discovered_count: discovered_managed.len() + discovered_unmanaged.len(),
                });
            }
        }

        // Self-heal stale Ollama DB rows (e.g. legacy truncated short names or manifests-v2 dir paths).
        // DB records and deployments only — never delete model files on disk.
        if scanned_ollama_root {
            let stale_ollama_ids: Vec<String> = existing_assets
                .iter()
                .filter(|(id, asset)| {
                    if asset.origin_tool != "ollama" {
                        return false;
                    }
                    let name_stale = asset
                        .ollama_model_name
                        .as_deref()
                        .map(|n| !live_ollama_names.contains(n))
                        .unwrap_or(true);
                    let id_stale = !live_ollama_ids.contains(id.as_str());
                    let manifests_dir_stale = is_ollama_manifests_dir_path(&asset.canonical_path);
                    name_stale || id_stale || manifests_dir_stale
                })
                .map(|(id, _)| id.clone())
                .collect();
            for stale_id in stale_ollama_ids {
                existing_assets.remove(&stale_id);
                self.delete_asset_record(&stale_id)?;
            }
        }

        // Detect offline volumes without dropping persisted DB metadata!
        let mut offline_counts: HashMap<String, usize> = HashMap::new();
        for asset in existing_assets.values_mut() {
            let p = Path::new(&asset.canonical_path);
            let exists = p.exists();
            asset.volume_online = exists;
            if !exists {
                let root_key = infer_volume_root(p, &settings);
                *offline_counts.entry(root_key).or_default() += 1;
            }
        }
        for (root_path, affected_assets) in &offline_counts {
            self.emit(DaemonEvent::HubVolumeOffline {
                root_path: root_path.clone(),
                affected_assets: *affected_assets,
            });
        }

        self.save_assets_batch(&existing_assets.values().cloned().collect::<Vec<_>>())?;

        let mut by_tool: BTreeMap<String, usize> = BTreeMap::new();
        let mut logical_total_bytes = 0u64;
        for a in existing_assets.values() {
            *by_tool.entry(a.origin_tool.clone()).or_default() += 1;
            logical_total_bytes = logical_total_bytes.saturating_add(a.logical_size_bytes);
        }
        for a in &discovered_unmanaged {
            *by_tool.entry(a.origin_tool.clone()).or_default() += 1;
            logical_total_bytes = logical_total_bytes.saturating_add(a.logical_size_bytes);
        }

        let elapsed_ms = start.elapsed().as_millis() as u64;
        let deduped_disk_bytes = global_disk_inodes.len().min(usize::MAX).max(0) as u64;
        let _ = deduped_disk_bytes;
        let actual_deduped: u64 = {
            let mut seen = HashSet::new();
            let mut sum = 0u64;
            for a in existing_assets.values().chain(discovered_unmanaged.iter()) {
                if a.volume_online {
                    sum = sum.saturating_add(compute_deduped_disk_bytes(Path::new(&a.canonical_path), &mut seen));
                }
            }
            sum
        };

        // Fast duplicate group count check using Stage-1 quick BLAKE3 (no full SHA-256 on routine scan!)
        let duplicate_groups = self.count_quick_duplicate_candidates(
            &existing_assets.values().cloned().chain(discovered_unmanaged.iter().cloned()).collect::<Vec<_>>(),
        );

        let summary = ModelHubScanSummary {
            managed_count: existing_assets.len(),
            unmanaged_count: discovered_unmanaged.len(),
            logical_total_bytes,
            deduped_disk_bytes: actual_deduped,
            duplicate_groups,
            partial_count: partials.len(),
            offline_volume_count: offline_counts.len(),
            elapsed_ms,
            by_tool,
            detected_roots,
        };

        self.emit(DaemonEvent::HubScanCompleted {
            managed_count: summary.managed_count,
            unmanaged_count: summary.unmanaged_count,
            duplicate_groups: summary.duplicate_groups,
            partial_count: summary.partial_count,
            elapsed_ms: summary.elapsed_ms,
        });

        Ok(summary)
    }

    pub fn list_assets_sync(
        &self,
        category: Option<&str>,
        source_tool: Option<&str>,
        query: Option<&str>,
        enabled: Option<bool>,
    ) -> Result<Vec<ModelHubAsset>> {
        let map = self.load_all_assets_map()?;
        let deployments = self.load_all_deployments()?;
        let settings = self.get_settings_sync();
        let mut deploy_map: HashMap<String, Vec<String>> = HashMap::new();
        for dep in deployments {
            if dep.state == "active" {
                deploy_map.entry(dep.asset_id).or_default().push(dep.tool_id);
            }
        }
        let q = query.map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
        let mut items: Vec<ModelHubAsset> = map
            .into_values()
            .map(|mut a| {
                a.shared_tools = deploy_map.get(&a.id).cloned().unwrap_or_default();
                let exists = Path::new(&a.canonical_path).exists();
                if !exists && settings.offline_volume_policy == "keep_readonly" {
                    a.volume_online = false;
                } else {
                    a.volume_online = exists;
                }
                a
            })
            .filter(|a| {
                if let Some(cat) = category {
                    let c = serde_json::to_value(a.category).ok().and_then(|v| v.as_str().map(str::to_string));
                    if c.as_deref() != Some(cat) {
                        return false;
                    }
                }
                if let Some(src) = source_tool {
                    if a.origin_tool != src && !a.shared_tools.iter().any(|t| t == src) {
                        return false;
                    }
                }
                if let Some(en) = enabled {
                    if a.enabled != en {
                        return false;
                    }
                }
                if let Some(ref qq) = q {
                    let hay = format!(
                        "{} {} {} {}",
                        a.display_name,
                        a.origin_tool,
                        a.source_repo.as_deref().unwrap_or(""),
                        a.quantization.as_deref().unwrap_or("")
                    )
                    .to_lowercase();
                    if !hay.contains(qq) {
                        return false;
                    }
                }
                true
            })
            .collect();
        items.sort_by(|a, b| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()));
        Ok(items)
    }

    pub fn list_unmanaged_sync(&self, active_jobs: &[ModelDownloadJob]) -> Result<Vec<ModelHubAsset>> {
        let settings = self.get_settings_sync();
        let roots = self.discover_roots(&settings);
        let hardware = probe_hardware(Path::new(&settings.hub_root_dir));
        let existing = self.load_all_assets_map()?;
        let existing_paths: HashSet<String> = existing.values().map(|a| a.canonical_path.clone()).collect();
        let ignored = self.load_ignored_set()?;
        let active_paths = self.collect_active_download_paths(active_jobs);
        let mut partials = Vec::new();
        let mut broken = Vec::new();
        let mut unmanaged = Vec::new();
        let mut seen_inodes = HashSet::new();

        for root in &roots {
            if matches!(root.tool_id.as_str(), "central_hub" | "ollama" | "prismkit_voice") {
                continue;
            }
            if !root.path.exists() {
                continue;
            }
            for mut asset in scan_single_root(root, &hardware, &active_paths, &mut partials, &mut broken) {
                if existing_paths.contains(&asset.canonical_path) || ignored.contains(&asset.canonical_path) {
                    continue;
                }
                let disk = compute_deduped_disk_bytes(Path::new(&asset.canonical_path), &mut seen_inodes);
                if disk > 0 {
                    asset.deduped_disk_bytes = disk;
                }
                unmanaged.push(asset);
            }
        }
        unmanaged.sort_by(|a, b| b.logical_size_bytes.cmp(&a.logical_size_bytes));
        Ok(unmanaged)
    }

    pub fn ignore_unmanaged_sync(&self, path: &str) -> Result<()> {
        let _guard = self.db_lock.lock().unwrap();
        let conn = self.open_db()?;
        conn.execute(
            "INSERT OR REPLACE INTO hub_ignored(canonical_path, updated_at) VALUES(?1, ?2)",
            params![path, Utc::now().to_rfc3339()],
        )
        .map_err(|e| CoreError::Runtime(e.to_string()))?;
        Ok(())
    }

    pub fn get_asset_detail_sync(&self, id: &str, active_jobs: &[ModelDownloadJob], running_names: &[String]) -> Result<ModelHubAssetDetail> {
        let mut asset = self.get_asset_by_id(id)?;
        let path = Path::new(&asset.canonical_path);
        asset.volume_online = path.exists();
        if asset.volume_online && asset.sha256.is_none() && path.is_file() {
            if let Ok(sha) = self.get_or_compute_full_sha256(path) {
                asset.sha256 = Some(sha);
                self.save_asset(&asset)?;
            }
        }
        let matrix = self.build_matrix(&asset)?;
        let delete_preview = self.build_delete_preview(&asset, active_jobs, running_names)?;
        Ok(ModelHubAssetDetail {
            asset,
            matrix,
            delete_preview,
        })
    }

    // MARK: - Adopt / Toggle / Matrix / Share / Unshare

    pub fn adopt_sync(&self, req: AdoptRequest) -> Result<AdoptResult> {
        let settings = self.get_settings_sync();
        let hub_root = PathBuf::from(&settings.hub_root_dir);
        let hardware = probe_hardware(&hub_root);
        let mut items = req.items;
        if let Some(p) = req.path {
            items.push(AdoptItemRequest {
                path: p,
                mode: req.mode.clone(),
            });
        }
        if items.is_empty() {
            return Err(CoreError::InvalidInput("No paths provided for adoption".to_string()));
        }

        let mut adopted = Vec::new();
        let mut skipped = Vec::new();
        let mut errors = Vec::new();
        let mut first_fatal: Option<CoreError> = None;

        for item in items {
            let src = PathBuf::from(&item.path);
            if !src.exists() {
                errors.push(format!("Path not found: {}", src.display()));
                continue;
            }
            let tool_id = infer_tool_from_path(&src, &self.paths.home_dir, &settings);
            let is_ro = is_readonly_tool(&tool_id);
            let requested_mode = item
                .mode
                .as_deref()
                .or(req.mode.as_deref())
                .unwrap_or(if is_ro { "readonly_ref" } else { "clone_zero_copy" });

            if is_ro && requested_mode == "move_and_link" {
                let err = CoreError::TargetReadOnly(format!(
                    "{tool_id} is a read-only external source; use readonly_ref or clone_zero_copy"
                ));
                if first_fatal.is_none() {
                    first_fatal = Some(err);
                }
                continue;
            }

            let mut canonical = src.clone();
            let mut storage_mode = ModelHubStorageMode::ReadonlyRef;

            if requested_mode == "clone_zero_copy" || requested_mode == "move_and_link" {
                fs::create_dir_all(&hub_root)?;
                let is_cross = self.is_cross_volume(&src, &hub_root);
                if is_cross && !req.allow_cross_volume_copy {
                    return Err(CoreError::CrossVolumeCopy(format!(
                        "Source {} and hub {} are on different volumes; confirm allow_cross_volume_copy=true",
                        src.display(),
                        hub_root.display()
                    )));
                }
                let fname = src
                    .file_name()
                    .ok_or_else(|| CoreError::InvalidInput("Invalid filename".to_string()))?;
                let dest = hub_root.join(fname);
                if dest != src {
                    if requested_mode == "clone_zero_copy" {
                        if !dest.exists() {
                            if is_cross {
                                copy_path_recursive(&src, &dest)?;
                            } else {
                                clone_or_link_zero_copy(&src, &dest, true)?;
                            }
                        }
                        canonical = dest;
                        storage_mode = ModelHubStorageMode::Managed;
                    } else if requested_mode == "move_and_link" {
                        if is_cross {
                            copy_path_recursive(&src, &dest)?;
                            let _ = self.trash.move_to_trash(&src);
                        } else {
                            fs::rename(&src, &dest)?;
                        }
                        create_symlink_or_junction(&dest, &src)?;
                        canonical = dest;
                        storage_mode = ModelHubStorageMode::Managed;
                    }
                }
            }

            let existing_map = self.load_all_assets_map()?;
            if let Some(existing) = existing_map.values().find(|a| a.canonical_path == canonical.to_string_lossy()) {
                skipped.push(existing.display_name.clone());
                continue;
            }

            let mut asset = build_asset_from_path(&canonical, &tool_id, is_ro, &hardware)
                .ok_or_else(|| CoreError::InvalidInput(format!("Unrecognized model format: {}", canonical.display())))?;
            asset.storage_mode = storage_mode;
            if storage_mode == ModelHubStorageMode::Managed {
                asset.is_readonly_source = false;
            }
            self.save_asset(&asset)?;
            // If adopted from a writable or readonly origin, record origin deployment as passive reference when readonly_ref.
            if storage_mode == ModelHubStorageMode::ReadonlyRef {
                let _ = self.upsert_deployment(&asset.id, &tool_id, &src, "readonly_ref", false);
                asset.shared_tools = vec![tool_id];
            }
            adopted.push(asset);
        }

        if adopted.is_empty() && skipped.is_empty() {
            if let Some(err) = first_fatal {
                return Err(err);
            }
        }
        Ok(AdoptResult {
            adopted,
            skipped,
            errors,
        })
    }

    pub fn toggle_asset_sync(&self, id: &str, enabled: bool) -> Result<ModelHubAsset> {
        let mut asset = self.get_asset_by_id(id)?;
        asset.enabled = enabled;
        if !enabled {
            let deps = self.load_deployments_for_asset(id)?;
            let mut prev = Vec::new();
            for dep in deps {
                if dep.managed_by_prism && dep.state == "active" {
                    prev.push(dep.tool_id.clone());
                    let target = Path::new(&dep.target_path);
                    if target.exists() || fs::symlink_metadata(target).is_ok() {
                        if let Ok(meta) = fs::symlink_metadata(target) {
                            if meta.file_type().is_symlink() || dep.link_kind == "hardlink" || dep.link_kind == "apfs_clone" {
                                let _ = remove_path_any(target);
                            }
                        }
                    }
                    self.remove_deployment(&dep.id)?;
                    self.emit(DaemonEvent::HubShareChanged {
                        asset_id: id.to_string(),
                        tool_id: dep.tool_id,
                        shared: false,
                        link_kind: None,
                    });
                }
            }
            if !prev.is_empty() {
                asset.previously_shared_tools = prev;
            }
        }
        // NEVER delete canonical physical weights on toggle!
        self.save_asset(&asset)?;
        Ok(asset)
    }

    pub fn matrix_sync(&self, id: &str) -> Result<ModelHubMatrixResponse> {
        let asset = self.get_asset_by_id(id)?;
        let entries = self.build_matrix(&asset)?;
        Ok(ModelHubMatrixResponse {
            asset_id: id.to_string(),
            entries,
        })
    }

    fn build_matrix(&self, asset: &ModelHubAsset) -> Result<Vec<ToolShareEntry>> {
        let deps = self.load_deployments_for_asset(&asset.id)?;
        let mut entries = Vec::new();
        for spec in RUNTIME_TOOLS {
            let (compatible, incompatible_reason) = check_format_compatibility(asset.format, spec.id);
            let existing = deps.iter().find(|d| d.tool_id == spec.id && d.state == "active");
            let is_origin = asset.origin_tool == spec.id;
            entries.push(ToolShareEntry {
                tool_id: spec.id.to_string(),
                tool_name: spec.name.to_string(),
                compatible,
                incompatible_reason: if compatible { None } else { incompatible_reason },
                is_readonly_source: spec.readonly,
                shared: existing.is_some() || (is_origin && spec.readonly),
                link_kind: existing
                    .map(|d| d.link_kind.clone())
                    .or_else(|| if is_origin { Some("origin".to_string()) } else { None }),
                target_path: existing
                    .map(|d| d.target_path.clone())
                    .or_else(|| if is_origin { Some(asset.canonical_path.clone()) } else { None }),
            });
        }
        Ok(entries)
    }

    pub async fn share_asset(&self, id: &str, req: ShareRequest) -> Result<ToolShareEntry> {
        let asset = self.get_asset_by_id(id)?;
        let src = PathBuf::from(&asset.canonical_path);
        if !src.exists() {
            return Err(CoreError::VolumeOffline(format!(
                "Source volume offline for {}",
                asset.display_name
            )));
        }
        validate_deployment(asset.format, &req.tool_id)?;

        // Ollama uses native API (/api/blobs + /api/create) — NEVER write symlinks into manifests-v2/!
        if req.tool_id == "ollama" {
            let tag = self.share_to_ollama(&asset, &src).await?;
            self.upsert_deployment(&asset.id, "ollama", Path::new(&tag), ModelHubLinkKind::OllamaRegister.as_str(), true)?;
            self.emit(DaemonEvent::HubShareChanged {
                asset_id: asset.id.clone(),
                tool_id: "ollama".to_string(),
                shared: true,
                link_kind: Some(ModelHubLinkKind::OllamaRegister.as_str().to_string()),
            });
            return Ok(ToolShareEntry {
                tool_id: "ollama".to_string(),
                tool_name: "Ollama".to_string(),
                compatible: true,
                incompatible_reason: None,
                is_readonly_source: false,
                shared: true,
                link_kind: Some(ModelHubLinkKind::OllamaRegister.as_str().to_string()),
                target_path: Some(tag),
            });
        }

        let target_dir = self.target_dir_for_tool(&req.tool_id, &asset)?;
        fs::create_dir_all(&target_dir)?;

        let leaf = src
            .file_name()
            .ok_or_else(|| CoreError::InvalidInput("Invalid source filename".to_string()))?;
        let target_path = target_dir.join(leaf);

        let is_cross = self.is_cross_volume(&src, &target_dir);
        let link_kind = if is_cross {
            if asset.has_external_onnx_data && src.is_dir() && req.allow_cross_volume_copy {
                copy_path_recursive(&src, &target_path)?;
                ModelHubLinkKind::Copy
            } else if !req.allow_cross_volume_copy {
                return Err(CoreError::CrossVolumeCopy(format!(
                    "Sharing {} to {} crosses volumes; confirm allow_cross_volume_copy=true",
                    src.display(),
                    target_dir.display()
                )));
            } else {
                create_symlink_or_junction(&src, &target_path)?
            }
        } else {
            clone_or_link_zero_copy(&src, &target_path, false)?
        };

        self.upsert_deployment(&asset.id, &req.tool_id, &target_path, link_kind.as_str(), true)?;
        self.emit(DaemonEvent::HubShareChanged {
            asset_id: asset.id.clone(),
            tool_id: req.tool_id.clone(),
            shared: true,
            link_kind: Some(link_kind.as_str().to_string()),
        });

        let tool_name = RUNTIME_TOOLS
            .iter()
            .find(|t| t.id == req.tool_id)
            .map(|t| t.name.to_string())
            .unwrap_or_else(|| req.tool_id.clone());

        Ok(ToolShareEntry {
            tool_id: req.tool_id,
            tool_name,
            compatible: true,
            incompatible_reason: None,
            is_readonly_source: false,
            shared: true,
            link_kind: Some(link_kind.as_str().to_string()),
            target_path: Some(target_path.to_string_lossy().into_owned()),
        })
    }

    pub async fn unshare_asset(&self, id: &str, tool_id: &str) -> Result<()> {
        if is_readonly_tool(tool_id) {
            return Err(CoreError::TargetReadOnly(format!(
                "{tool_id} is read-only and cannot be unshared by deleting files"
            )));
        }
        let deps = self.load_deployments_for_asset(id)?;
        let Some(dep) = deps.into_iter().find(|d| d.tool_id == tool_id) else {
            return Ok(());
        };

        if tool_id == "ollama" {
            if let Some(backend) = &self.backend {
                use crate::backend::LocalLLMBackend;
                let _ = backend.delete_model(&dep.target_path).await;
            }
        } else if dep.managed_by_prism {
            let p = Path::new(&dep.target_path);
            if p.exists() || fs::symlink_metadata(p).is_ok() {
                let _ = remove_path_any(p);
            }
        }
        self.remove_deployment(&dep.id)?;
        self.emit(DaemonEvent::HubShareChanged {
            asset_id: id.to_string(),
            tool_id: tool_id.to_string(),
            shared: false,
            link_kind: None,
        });
        Ok(())
    }

    async fn share_to_ollama(&self, asset: &ModelHubAsset, src: &Path) -> Result<String> {
        let Some(backend) = &self.backend else {
            return Err(CoreError::Runtime("Ollama backend unavailable".to_string()));
        };
        if !src.is_file() {
            return Err(CoreError::InvalidInput("Ollama sharing requires a GGUF file".to_string()));
        }
        let sha_hex = self.get_or_compute_full_sha256(src)?;
        let digest = format!("sha256:{sha_hex}");
        let host = backend.host_url().await;
        let host_clean = host.trim_end_matches('/');
        let blob_url = format!("{host_clean}/api/blobs/{digest}");
        let head_ok = backend
            .loopback_client()
            .head(&blob_url)
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false);

        if !head_ok {
            let len = tokio::fs::metadata(src).await?.len();
            let file = tokio::fs::File::open(src).await?;
            let stream = futures_util::stream::unfold(file, |mut f| async move {
                let mut buf = vec![0u8; 256 * 1024];
                match f.read(&mut buf).await {
                    Ok(0) => None,
                    Ok(n) => {
                        buf.truncate(n);
                        Some((Ok::<Vec<u8>, std::io::Error>(buf), f))
                    }
                    Err(e) => Some((Err(e), f)),
                }
            });
            let resp = backend
                .loopback_client()
                .post(&blob_url)
                .header(reqwest::header::CONTENT_LENGTH, len)
                .body(reqwest::Body::wrap_stream(stream))
                .timeout(Duration::from_secs(3600))
                .send()
                .await?;
            if !resp.status().is_success() {
                let status = resp.status().as_u16();
                let text = resp.text().await.unwrap_or_default();
                return Err(CoreError::OllamaApi {
                    status,
                    message: redact_sensitive(&text),
                });
            }
        }

        let clean_name = asset
            .display_name
            .to_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '-' })
            .collect::<String>();
        let tag = format!("prism-{clean_name}:latest");
        let leaf = src
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("model.gguf")
            .to_string();
        let mut files_map = serde_json::Map::new();
        files_map.insert(leaf, Value::String(digest));

        let create_resp = backend
            .loopback_client()
            .post(format!("{host_clean}/api/create"))
            .json(&json!({ "model": tag, "files": Value::Object(files_map), "stream": false }))
            .timeout(Duration::from_secs(600))
            .send()
            .await?;
        if !create_resp.status().is_success() {
            let status = create_resp.status().as_u16();
            let text = create_resp.text().await.unwrap_or_default();
            return Err(CoreError::OllamaApi {
                status,
                message: redact_sensitive(&text),
            });
        }
        // Drain body cleanly.
        let mut s = create_resp.bytes_stream();
        while let Some(_) = s.next().await {}
        Ok(tag)
    }

    // MARK: - Health, Dedupe, Partial Cleanup

    pub fn health_sync(&self, active_jobs: &[ModelDownloadJob]) -> Result<ModelHubHealthResponse> {
        let settings = self.get_settings_sync();
        let roots = self.discover_roots(&settings);
        let hardware = probe_hardware(Path::new(&settings.hub_root_dir));
        let active_paths = self.collect_active_download_paths(active_jobs);

        let mut partials = Vec::new();
        let mut broken_links = Vec::new();
        let mut candidates: Vec<(String, PathBuf, u64, bool)> = Vec::new(); // (tool_id, file, size, is_ro)

        for root in &roots {
            if !root.path.exists() {
                continue;
            }
            let _ = scan_single_root(root, &hardware, &active_paths, &mut partials, &mut broken_links);
            collect_dedupe_candidate_files(root, &mut candidates);
        }

        // Deduplicate partials by path
        let mut seen_partials = HashSet::new();
        partials.retain(|p| seen_partials.insert(p.path.clone()));
        partials.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));

        let total_partial_bytes: u64 = partials.iter().map(|p| p.size_bytes).sum();

        let duplicate_groups = self.compute_duplicate_groups(&candidates)?;
        let total_reclaimable_bytes: u64 = duplicate_groups.iter().map(|g| g.reclaimable_bytes).sum();

        // Offline volumes from persisted DB
        let existing = self.load_all_assets_map()?;
        let mut offline_map: HashMap<String, (usize, String)> = HashMap::new();
        for asset in existing.values() {
            let p = Path::new(&asset.canonical_path);
            if !p.exists() {
                let root_key = infer_volume_root(p, &settings);
                let entry = offline_map.entry(root_key).or_insert((0, asset.origin_tool.clone()));
                entry.0 += 1;
            }
        }
        let offline_volumes: Vec<OfflineVolumeItem> = offline_map
            .into_iter()
            .map(|(root_path, (affected_assets, tool_id))| OfflineVolumeItem {
                root_path,
                affected_assets,
                tool_id,
            })
            .collect();

        Ok(ModelHubHealthResponse {
            duplicate_groups,
            total_reclaimable_bytes,
            partial_artifacts: partials,
            total_partial_bytes,
            broken_links,
            offline_volumes,
            scanned_at: Utc::now().to_rfc3339(),
        })
    }

    pub fn dedupe_preview_sync(&self, active_jobs: &[ModelDownloadJob]) -> Result<DedupePreviewResponse> {
        let health = self.health_sync(active_jobs)?;
        let plan_id = Uuid::new_v4().to_string();
        let created_at = Utc::now().to_rfc3339();
        let preview = DedupePreviewResponse {
            plan_id: plan_id.clone(),
            total_reclaimable_bytes: health.total_reclaimable_bytes,
            groups: health.duplicate_groups,
            created_at: created_at.clone(),
        };
        let encoded = serde_json::to_string(&preview)?;
        let _guard = self.db_lock.lock().unwrap();
        let conn = self.open_db()?;
        conn.execute(
            "INSERT OR REPLACE INTO hub_dedupe_plans(plan_id, json, created_at) VALUES(?1, ?2, ?3)",
            params![plan_id, encoded, created_at],
        )
        .map_err(|e| CoreError::Runtime(e.to_string()))?;
        Ok(preview)
    }

    pub fn dedupe_apply_sync(&self, plan_id: &str) -> Result<DedupeApplyResult> {
        let raw_plan: String = {
            let _guard = self.db_lock.lock().unwrap();
            let conn = self.open_db()?;
            conn.query_row(
                "SELECT json FROM hub_dedupe_plans WHERE plan_id = ?1",
                params![plan_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| CoreError::Runtime(e.to_string()))?
            .ok_or_else(|| CoreError::NotFound(format!("Dedupe plan not found: {plan_id}")))?
        };
        let plan: DedupePreviewResponse = serde_json::from_str(&raw_plan)?;

        let total: usize = plan.groups.iter().map(|g| g.replace_targets.len()).sum();
        let mut completed = 0usize;
        let mut replaced_count = 0usize;
        let mut skipped_count = 0usize;
        let mut freed_bytes = 0u64;
        let mut warnings = Vec::new();
        let mut last_emit = Instant::now() - Duration::from_secs(1);

        for group in &plan.groups {
            let keep = Path::new(&group.keep_canonical_path);
            if !keep.is_file() {
                warnings.push(format!("Keep source missing: {}", keep.display()));
                skipped_count += group.replace_targets.len();
                continue;
            }
            // Stage-2 re-verification before mutating anything.
            let keep_sha = compute_full_sha256_streaming(keep)?;
            if keep_sha != group.sha256 {
                warnings.push(format!("Keep source SHA-256 changed: {}", keep.display()));
                skipped_count += group.replace_targets.len();
                continue;
            }

            for target_str in &group.replace_targets {
                completed += 1;
                let target = Path::new(target_str);
                if !target.is_file() {
                    skipped_count += 1;
                    continue;
                }
                let target_tool = infer_tool_from_path(target, &self.paths.home_dir, &self.get_settings_sync());
                if is_readonly_tool(&target_tool) {
                    warnings.push(format!("Refusing to modify read-only source: {}", target.display()));
                    skipped_count += 1;
                    continue;
                }
                let target_sha = compute_full_sha256_streaming(target)?;
                if target_sha != group.sha256 {
                    warnings.push(format!("Target SHA-256 changed, skipped: {}", target.display()));
                    skipped_count += 1;
                    continue;
                }

                let parent = target.parent().unwrap_or_else(|| Path::new("."));
                let backup_tmp = parent.join(format!(
                    ".{}.prism-dedupe-bak-{}",
                    target.file_name().and_then(|n| n.to_str()).unwrap_or("model"),
                    Uuid::new_v4()
                ));
                let replacement_tmp = parent.join(format!(
                    ".{}.prism-dedupe-new-{}",
                    target.file_name().and_then(|n| n.to_str()).unwrap_or("model"),
                    Uuid::new_v4()
                ));

                // Create zero-copy replacement first; only swap if clone/link succeeds.
                let link_res = if self.is_cross_volume(keep, parent) {
                    create_symlink_or_junction(keep, &replacement_tmp)
                } else {
                    clone_or_link_zero_copy(keep, &replacement_tmp, false)
                };
                if let Err(e) = link_res {
                    let _ = remove_path_any(&replacement_tmp);
                    warnings.push(format!("Failed zero-copy replacement for {}: {e}", target.display()));
                    skipped_count += 1;
                    continue;
                }

                if let Err(e) = fs::rename(target, &backup_tmp) {
                    let _ = remove_path_any(&replacement_tmp);
                    warnings.push(format!("Backup rename failed for {}: {e}", target.display()));
                    skipped_count += 1;
                    continue;
                }
                if let Err(e) = fs::rename(&replacement_tmp, target) {
                    // Rollback immediately!
                    let _ = fs::rename(&backup_tmp, target);
                    let _ = remove_path_any(&replacement_tmp);
                    warnings.push(format!("Atomic swap failed (rolled back) for {}: {e}", target.display()));
                    skipped_count += 1;
                    continue;
                }

                if let Err(e) = self.trash.move_to_trash(&backup_tmp) {
                    warnings.push(format!("Old copy left at {}: {e}", backup_tmp.display()));
                }
                replaced_count += 1;
                freed_bytes = freed_bytes.saturating_add(group.file_size_bytes);

                if last_emit.elapsed() >= Duration::from_millis(SSE_THROTTLE_MS) || completed == total {
                    last_emit = Instant::now();
                    self.emit(DaemonEvent::HubDedupeProgress {
                        plan_id: plan_id.to_string(),
                        completed,
                        total,
                        freed_bytes,
                    });
                }
            }
        }

        Ok(DedupeApplyResult {
            plan_id: plan_id.to_string(),
            replaced_count,
            skipped_count,
            freed_bytes,
            warnings,
        })
    }

    pub fn cleanup_partials_sync(
        &self,
        req: CleanupPartialsRequest,
        active_jobs: &[ModelDownloadJob],
    ) -> Result<CleanupPartialsResult> {
        let health = self.health_sync(active_jobs)?;
        let filter: Option<HashSet<PathBuf>> = if req.paths.is_empty() {
            None
        } else {
            Some(req.paths.into_iter().map(PathBuf::from).collect())
        };

        let mut trashed_paths = Vec::new();
        let mut freed_bytes = 0u64;
        let mut skipped = Vec::new();

        for item in health.partial_artifacts {
            if let Some(ref f) = filter {
                if !f.contains(Path::new(&item.path)) {
                    continue;
                }
            }
            if item.is_active_download {
                skipped.push(format!("active download: {}", item.path));
                continue;
            }
            if item.quiet_window_blocked && !req.ignore_quiet_window {
                skipped.push(format!("within 24h quiet window: {}", item.path));
                continue;
            }
            let p = Path::new(&item.path);
            match self.trash.move_to_trash(p) {
                Ok(_) => {
                    trashed_paths.push(item.path);
                    freed_bytes = freed_bytes.saturating_add(item.size_bytes);
                }
                Err(e) => skipped.push(format!("trash failed ({}): {e}", item.path)),
            }
        }

        Ok(CleanupPartialsResult {
            trashed_paths,
            freed_bytes,
            skipped,
        })
    }

    // MARK: - 5-Step Safe Delete

    fn build_delete_preview(
        &self,
        asset: &ModelHubAsset,
        active_jobs: &[ModelDownloadJob],
        running_names: &[String],
    ) -> Result<ModelHubDeletePreview> {
        let path = Path::new(&asset.canonical_path);
        let deps = self.load_deployments_for_asset(&asset.id)?;
        let nlink = if path.is_file() { file_nlink(path).unwrap_or(1) } else { 1 };
        let uses_ollama_api = asset.origin_tool == "ollama" || asset.ollama_model_name.is_some();
        let active_paths = self.collect_active_download_paths(active_jobs);

        let mut active_reason = None;
        if let Some(ref oname) = asset.ollama_model_name {
            if running_names.iter().any(|r| r == oname) {
                active_reason = Some(format!("模型 {oname} 正在内存运行中，请先卸载（keep_alive: 0）"));
            }
        }
        let asset_norm = asset.canonical_path.replace('\\', "/");
        if active_reason.is_none()
            && (active_paths.contains(&asset.canonical_path)
                || active_paths.iter().any(|ap| ap.replace('\\', "/") == asset_norm))
        {
            active_reason = Some("模型正在下载中，请先取消下载任务".to_string());
        }

        let honest_freed_bytes = if asset.is_readonly_source {
            0
        } else if nlink > 1 {
            0
        } else {
            asset.deduped_disk_bytes.max(asset.logical_size_bytes)
        };

        let freed_hint = if asset.is_readonly_source {
            "外部只读源：仅解除中央库引用，实际释放 0 B（原文件不受影响）".to_string()
        } else if uses_ollama_api {
            "将调用 Ollama DELETE /api/delete 注销模型（不可从废纸篓恢复）".to_string()
        } else if nlink > 1 {
            format!("仍有 {} 处硬链引用，本次仅减少链接，实际释放 0 B", nlink - 1)
        } else {
            format!("将移入废纸篓（预计可释放约 {} B，APFS 克隆取决于是否仍有其他副本）", honest_freed_bytes)
        };

        let confirm_token = compute_confirm_token(&asset.id, &asset.canonical_path);

        Ok(ModelHubDeletePreview {
            asset_id: asset.id.clone(),
            confirm_token,
            nlink,
            deployment_count: deps.len(),
            honest_freed_bytes,
            freed_hint,
            uses_ollama_api,
            is_readonly_source: asset.is_readonly_source,
            is_active_in_use: active_reason.is_some(),
            active_reason,
        })
    }

    pub async fn delete_asset(
        &self,
        id: &str,
        req: DeleteAssetRequest,
        active_jobs: &[ModelDownloadJob],
        running_names: &[String],
    ) -> Result<DeleteAssetResult> {
        let asset = self.get_asset_by_id(id)?;
        if !asset.volume_online && !req.unlink_only {
            return Err(CoreError::VolumeOffline(format!(
                "Volume offline for {}",
                asset.display_name
            )));
        }
        let preview = self.build_delete_preview(&asset, active_jobs, running_names)?;

        // Step 1: Active gate
        if preview.is_active_in_use {
            return Err(CoreError::AssetActiveInUse(
                preview.active_reason.unwrap_or_else(|| "Asset is currently in use".to_string()),
            ));
        }
        // Step 2: Readonly source protection
        if asset.is_readonly_source && !req.unlink_only {
            return Err(CoreError::TargetReadOnly(format!(
                "{} is a read-only external source; pass unlink_only=true to remove hub reference only",
                asset.display_name
            )));
        }
        // Step 3/4: confirm_token validation
        if req.confirm_token.trim().is_empty() || req.confirm_token != preview.confirm_token {
            return Err(CoreError::ConfirmTokenRequired(
                "Missing or mismatched confirm_token; fetch GET /v1/models/hub/assets/{id} first".to_string(),
            ));
        }

        // Step 5: Execute unlink / Ollama API delete / Trash-first delete
        let method = if req.unlink_only || asset.storage_mode == ModelHubStorageMode::ReadonlyRef {
            self.delete_asset_record(id)?;
            "unlink_only".to_string()
        } else if preview.uses_ollama_api {
            let model_name = asset.ollama_model_name.as_deref().unwrap_or(&asset.display_name);
            if let Some(backend) = &self.backend {
                use crate::backend::LocalLLMBackend;
                backend.delete_model(model_name).await?;
            }
            self.delete_asset_record(id)?;
            "ollama_api_delete".to_string()
        } else {
            let p = Path::new(&asset.canonical_path);
            if p.exists() || fs::symlink_metadata(p).is_ok() {
                self.trash.move_to_trash(p)?;
            }
            self.delete_asset_record(id)?;
            "trash".to_string()
        };

        Ok(DeleteAssetResult {
            asset_id: id.to_string(),
            deleted: true,
            method,
            honest_freed_bytes: preview.honest_freed_bytes,
            freed_hint: preview.freed_hint,
        })
    }

    // MARK: - Migration Preview / Apply

    pub fn migrate_preview_sync(&self, target_root: &str) -> Result<HubMigrationPlan> {
        let settings = self.get_settings_sync();
        let src = PathBuf::from(&settings.hub_root_dir);
        let dst = expand_tilde(target_root.trim(), &self.paths.home_dir);
        if dst.as_os_str().is_empty() {
            return Err(CoreError::InvalidInput("target_root cannot be empty".to_string()));
        }
        if dst == src {
            return Err(CoreError::InvalidInput("target_root equals current hub_root_dir".to_string()));
        }

        let mut seen = HashSet::new();
        let total_bytes = if src.exists() {
            compute_deduped_disk_bytes(&src, &mut seen)
        } else {
            0
        };
        let asset_count = self
            .load_all_assets_map()?
            .values()
            .filter(|a| Path::new(&a.canonical_path).starts_with(&src))
            .count();
        let target_free_bytes = probe_available_disk(&dst);
        let source_free_bytes = probe_available_disk(&src);
        let is_cross_volume = self.is_cross_volume(&src, &dst);
        let required = ((total_bytes as f64) * 1.15).ceil() as u64;
        let sufficient_space = target_free_bytes == 0 || target_free_bytes >= required;
        let estimated_seconds = if total_bytes == 0 {
            1
        } else {
            (total_bytes / (250 * 1024 * 1024)).max(1)
        };

        Ok(HubMigrationPlan {
            source_root: src.to_string_lossy().into_owned(),
            target_root: dst.to_string_lossy().into_owned(),
            total_bytes,
            target_free_bytes,
            source_free_bytes,
            is_cross_volume,
            sufficient_space,
            asset_count,
            estimated_seconds,
        })
    }

    pub fn migrate_apply_sync(&self, target_root: &str) -> Result<HubMigrationResult> {
        let plan = self.migrate_preview_sync(target_root)?;
        if !plan.sufficient_space {
            return Err(CoreError::InsufficientDisk {
                required_bytes: ((plan.total_bytes as f64) * 1.15).ceil() as u64,
                available_bytes: plan.target_free_bytes,
            });
        }
        let src = PathBuf::from(&plan.source_root);
        let dst = PathBuf::from(&plan.target_root);
        fs::create_dir_all(&dst)?;

        let mut moved_assets = 0usize;
        let mut verified_bytes = 0u64;
        let mut last_emit = Instant::now() - Duration::from_secs(1);

        if src.exists() {
            let entries: Vec<_> = WalkDir::new(&src)
                .follow_links(false)
                .into_iter()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().is_file())
                .collect();

            for entry in &entries {
                let rel = entry.path().strip_prefix(&src).unwrap_or(entry.path());
                let dst_file = dst.join(rel);
                if let Some(parent) = dst_file.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::copy(entry.path(), &dst_file)?;
                let src_sha = compute_full_sha256_streaming(entry.path())?;
                let dst_sha = compute_full_sha256_streaming(&dst_file)?;
                if src_sha != dst_sha {
                    let _ = fs::remove_file(&dst_file);
                    return Err(CoreError::Runtime(format!(
                        "SHA-256 verification failed during migration for {}",
                        rel.display()
                    )));
                }
                let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                verified_bytes = verified_bytes.saturating_add(sz);
                if last_emit.elapsed() >= Duration::from_millis(SSE_THROTTLE_MS) {
                    last_emit = Instant::now();
                    self.emit(DaemonEvent::HubMigrateProgress {
                        phase: "copy_and_verify".to_string(),
                        completed_bytes: verified_bytes,
                        total_bytes: plan.total_bytes,
                        current_file: Some(rel.to_string_lossy().into_owned()),
                    });
                }
            }
        }

        // Switch settings pointer and update canonical asset paths only after ALL SHA-256 checks succeed.
        self.patch_settings_sync(ModelHubSettingsPatch {
            hub_root_dir: Some(dst.to_string_lossy().into_owned()),
            ..Default::default()
        })?;

        let mut assets = self.load_all_assets_map()?;
        for asset in assets.values_mut() {
            let p = Path::new(&asset.canonical_path);
            if let Ok(rel) = p.strip_prefix(&src) {
                asset.canonical_path = dst.join(rel).to_string_lossy().into_owned();
                asset.volume_online = true;
                moved_assets += 1;
            }
        }
        self.save_assets_batch(&assets.values().cloned().collect::<Vec<_>>())?;

        let trashed_old_root = if src.exists() {
            self.trash
                .move_to_trash(&src)
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
        } else {
            None
        };

        self.emit(DaemonEvent::HubMigrateProgress {
            phase: "completed".to_string(),
            completed_bytes: verified_bytes,
            total_bytes: plan.total_bytes,
            current_file: None,
        });

        Ok(HubMigrationResult {
            new_hub_root: dst.to_string_lossy().into_owned(),
            moved_assets,
            verified_bytes,
            trashed_old_root,
        })
    }

    // MARK: - Internal helpers

    fn collect_active_download_paths(&self, active_jobs: &[ModelDownloadJob]) -> HashSet<String> {
        let mut set = self
            .active_download_paths
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        for job in active_jobs {
            if !job.state.is_terminal() && job.state != DownloadJobState::Paused {
                set.insert(job.id.clone());
                set.insert(job.pull_ref.clone());
            }
        }
        set
    }

    fn target_dir_for_tool(&self, tool_id: &str, asset: &ModelHubAsset) -> Result<PathBuf> {
        let h = &self.paths.home_dir;
        match tool_id {
            "prismkit_voice" => Ok(if cfg!(target_os = "macos") {
                h.join("Library/Application Support/PrismKit/Voice/Models")
            } else {
                h.join(".local/share/PrismKit/Voice/Models")
            }),
            "lm_studio" => Ok(h.join(".lmstudio/models/prism-hub")),
            "llama_cpp" => Ok(if cfg!(target_os = "macos") {
                h.join("Library/Caches/llama.cpp")
            } else {
                h.join(".cache/llama.cpp")
            }),
            "jan" => Ok(if cfg!(target_os = "macos") {
                h.join("Library/Application Support/Jan/data/models/prism-hub")
            } else {
                h.join(".local/share/Jan/data/models/prism-hub")
            }),
            "comfyui" => {
                let role = asset.sub_role.as_deref().unwrap_or("checkpoints");
                let base = if h.join("ComfyUI-Installs/ComfyUI/ComfyUI/models").exists() {
                    h.join("ComfyUI-Installs/ComfyUI/ComfyUI/models")
                } else {
                    h.join("ComfyUI/models")
                };
                Ok(base.join(role))
            }
            "mlx_lm" => Ok(h.join(".cache/huggingface/hub")),
            _ => Err(CoreError::InvalidInput(format!("Unsupported target tool: {tool_id}"))),
        }
    }

    fn is_cross_volume(&self, a: &Path, b: &Path) -> bool {
        if self.simulated_cross_volume.load(Ordering::SeqCst) {
            return true;
        }
        let dev_a = file_device_id(a);
        let target_probe = if b.exists() {
            b.to_path_buf()
        } else {
            b.ancestors().find(|p| p.exists()).unwrap_or(b).to_path_buf()
        };
        let dev_b = file_device_id(&target_probe);
        match (dev_a, dev_b) {
            (Some(da), Some(db)) => da != db,
            _ => false,
        }
    }

    fn get_or_compute_quick_blake3(&self, path: &Path) -> Result<(u64, String)> {
        let meta = fs::metadata(path)?;
        let size = meta.len();
        let (dev, ino, mtime_ns) = file_cache_key(&meta);

        {
            let _guard = self.db_lock.lock().unwrap();
            let conn = self.open_db()?;
            let cached: Option<(u64, i64, String)> = conn
                .query_row(
                    "SELECT size_bytes, mtime_ns, quick_blake3 FROM file_fingerprint_cache WHERE dev = ?1 AND ino = ?2",
                    params![dev as i64, ino as i64],
                    |row| Ok((row.get::<_, i64>(0)? as u64, row.get(1)?, row.get(2)?)),
                )
                .optional()
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            if let Some((csz, cmtime, hash)) = cached {
                if csz == size && cmtime == mtime_ns {
                    return Ok((size, hash));
                }
            }
        }

        let quick = compute_quick_blake3(path, size)?;
        {
            let _guard = self.db_lock.lock().unwrap();
            let conn = self.open_db()?;
            conn.execute(
                "INSERT OR REPLACE INTO file_fingerprint_cache(dev, ino, size_bytes, mtime_ns, abs_path, quick_blake3, full_sha256, updated_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7)",
                params![
                    dev as i64,
                    ino as i64,
                    size as i64,
                    mtime_ns,
                    path.to_string_lossy().into_owned(),
                    quick,
                    Utc::now().to_rfc3339()
                ],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
        }
        Ok((size, quick))
    }

    fn get_or_compute_full_sha256(&self, path: &Path) -> Result<String> {
        let meta = fs::metadata(path)?;
        let size = meta.len();
        let (dev, ino, mtime_ns) = file_cache_key(&meta);

        {
            let _guard = self.db_lock.lock().unwrap();
            let conn = self.open_db()?;
            let cached: Option<(u64, i64, Option<String>)> = conn
                .query_row(
                    "SELECT size_bytes, mtime_ns, full_sha256 FROM file_fingerprint_cache WHERE dev = ?1 AND ino = ?2",
                    params![dev as i64, ino as i64],
                    |row| Ok((row.get::<_, i64>(0)? as u64, row.get(1)?, row.get(2)?)),
                )
                .optional()
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            if let Some((csz, cmtime, Some(sha))) = cached {
                if csz == size && cmtime == mtime_ns {
                    return Ok(sha);
                }
            }
        }

        let quick = compute_quick_blake3(path, size)?;
        let sha = compute_full_sha256_streaming(path)?;
        {
            let _guard = self.db_lock.lock().unwrap();
            let conn = self.open_db()?;
            conn.execute(
                "INSERT OR REPLACE INTO file_fingerprint_cache(dev, ino, size_bytes, mtime_ns, abs_path, quick_blake3, full_sha256, updated_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    dev as i64,
                    ino as i64,
                    size as i64,
                    mtime_ns,
                    path.to_string_lossy().into_owned(),
                    quick,
                    sha,
                    Utc::now().to_rfc3339()
                ],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
        }
        Ok(sha)
    }

    fn count_quick_duplicate_candidates(&self, assets: &[ModelHubAsset]) -> usize {
        let mut by_key: HashMap<(u64, String), HashSet<(u64, u64)>> = HashMap::new();
        for a in assets {
            let p = Path::new(&a.canonical_path);
            if !p.is_file() {
                continue;
            }
            if let Ok(meta) = fs::metadata(p) {
                let (dev, ino, _) = file_cache_key(&meta);
                if let Ok((sz, quick)) = self.get_or_compute_quick_blake3(p) {
                    if sz > 0 {
                        by_key.entry((sz, quick)).or_default().insert((dev, ino));
                    }
                }
            }
        }
        by_key.values().filter(|inodes| inodes.len() >= 2).count()
    }

    fn compute_duplicate_groups(
        &self,
        candidates: &[(String, PathBuf, u64, bool)],
    ) -> Result<Vec<DedupeGroupPreview>> {
        // Stage 1: bucket by (size_bytes, quick_blake3), tracking distinct (dev, ino).
        let mut stage1: HashMap<(u64, String), Vec<(String, PathBuf, u64, bool, (u64, u64))>> =
            HashMap::new();
        let mut seen_paths = HashSet::new();

        for (tool_id, path, sz, is_ro) in candidates {
            if *sz == 0 || !path.is_file() {
                continue;
            }
            let p_str = path.to_string_lossy().into_owned();
            if !seen_paths.insert(p_str) {
                continue;
            }
            let Ok(meta) = fs::metadata(path) else {
                continue;
            };
            let (dev, ino, _) = file_cache_key_for_path(path, &meta);
            let Ok((actual_sz, quick)) = self.get_or_compute_quick_blake3(path) else {
                continue;
            };
            stage1
                .entry((actual_sz, quick))
                .or_default()
                .push((tool_id.clone(), path.clone(), actual_sz, *is_ro, (dev, ino)));
        }

        // Stage 2: only compute full SHA-256 when >= 2 distinct physical inodes collide in Stage 1.
        let mut groups = Vec::new();
        for ((sz, _), items) in stage1 {
            let distinct_inodes: HashSet<(u64, u64)> = items.iter().map(|i| i.4).collect();
            if distinct_inodes.len() < 2 {
                continue;
            }
            let mut by_sha: HashMap<String, Vec<(String, PathBuf, bool, (u64, u64))>> = HashMap::new();
            for (tool_id, path, _, is_ro, inode) in items {
                if let Ok(sha) = self.get_or_compute_full_sha256(&path) {
                    by_sha
                        .entry(sha)
                        .or_default()
                        .push((tool_id, path, is_ro, inode));
                }
            }
            for (sha, mut members) in by_sha {
                let sha_inodes: HashSet<(u64, u64)> = members.iter().map(|m| m.3).collect();
                if sha_inodes.len() < 2 {
                    continue;
                }
                // Force OpenBot / HF / ModelScope / Magpie readonly sources as canonical keep source!
                members.sort_by_key(|(tool, path, is_ro, _)| {
                    let priority = if tool == "openbot" {
                        0
                    } else if tool == "hf_hub" {
                        1
                    } else if *is_ro {
                        2
                    } else if tool == "central_hub" {
                        3
                    } else {
                        4
                    };
                    (priority, path.to_string_lossy().into_owned())
                });

                let keep = &members[0];
                let keep_inode = keep.3;
                let mut seen_replace_inodes = HashSet::new();
                seen_replace_inodes.insert(keep_inode);
                let mut replace_targets = Vec::new();
                let mut warnings = Vec::new();
                for (tool, path, is_ro, inode) in &members[1..] {
                    if *is_ro {
                        warnings.push(format!("保留只读副本（不改写 {tool}）：{}", path.display()));
                        continue;
                    }
                    if seen_replace_inodes.insert(*inode) {
                        replace_targets.push(path.to_string_lossy().into_owned());
                    }
                }
                if replace_targets.is_empty() {
                    continue;
                }
                let reclaimable = sz.saturating_mul(replace_targets.len() as u64);
                let keep_reason = if keep.2 {
                    format!("外部只读源（{}），强制保留为主源", keep.0)
                } else {
                    format!("主源（{}）", keep.0)
                };
                groups.push(DedupeGroupPreview {
                    group_id: Uuid::new_v4().to_string(),
                    sha256: sha,
                    keep_canonical_path: keep.1.to_string_lossy().into_owned(),
                    keep_reason,
                    keep_is_readonly: keep.2,
                    replace_targets,
                    file_size_bytes: sz,
                    reclaimable_bytes: reclaimable,
                    warnings,
                });
            }
        }
        groups.sort_by(|a, b| b.reclaimable_bytes.cmp(&a.reclaimable_bytes));
        Ok(groups)
    }

    // MARK: - SQLite CRUD

    fn load_all_assets_map(&self) -> Result<HashMap<String, ModelHubAsset>> {
        let _guard = self.db_lock.lock().unwrap();
        let conn = self.open_db()?;
        let mut stmt = conn
            .prepare("SELECT id, json FROM hub_assets")
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
        let mut map = HashMap::new();
        for row in rows.flatten() {
            if let Ok(asset) = serde_json::from_str::<ModelHubAsset>(&row.1) {
                map.insert(row.0, asset);
            }
        }
        Ok(map)
    }

    fn get_asset_by_id(&self, id: &str) -> Result<ModelHubAsset> {
        let _guard = self.db_lock.lock().unwrap();
        let conn = self.open_db()?;
        let raw: Option<String> = conn
            .query_row("SELECT json FROM hub_assets WHERE id = ?1", params![id], |row| row.get(0))
            .optional()
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
        match raw {
            Some(s) => Ok(serde_json::from_str(&s)?),
            None => Err(CoreError::NotFound(format!("Model hub asset not found: {id}"))),
        }
    }

    fn save_asset(&self, asset: &ModelHubAsset) -> Result<()> {
        let json = serde_json::to_string(asset)?;
        let _guard = self.db_lock.lock().unwrap();
        let conn = self.open_db()?;
        conn.execute(
            "INSERT OR REPLACE INTO hub_assets(id, json, updated_at) VALUES(?1, ?2, ?3)",
            params![asset.id, json, Utc::now().to_rfc3339()],
        )
        .map_err(|e| CoreError::Runtime(e.to_string()))?;
        Ok(())
    }

    fn save_assets_batch(&self, assets: &[ModelHubAsset]) -> Result<()> {
        let _guard = self.db_lock.lock().unwrap();
        let mut conn = self.open_db()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
        let now = Utc::now().to_rfc3339();
        for asset in assets {
            let json = serde_json::to_string(asset)?;
            tx.execute(
                "INSERT OR REPLACE INTO hub_assets(id, json, updated_at) VALUES(?1, ?2, ?3)",
                params![asset.id, json, now],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
        }
        tx.commit().map_err(|e| CoreError::Runtime(e.to_string()))?;
        Ok(())
    }

    fn delete_asset_record(&self, id: &str) -> Result<()> {
        let _guard = self.db_lock.lock().unwrap();
        let conn = self.open_db()?;
        conn.execute("DELETE FROM hub_deployments WHERE asset_id = ?1", params![id])
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
        conn.execute("DELETE FROM hub_assets WHERE id = ?1", params![id])
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
        Ok(())
    }

    fn load_ignored_set(&self) -> Result<HashSet<String>> {
        let _guard = self.db_lock.lock().unwrap();
        let conn = self.open_db()?;
        let mut stmt = conn
            .prepare("SELECT canonical_path FROM hub_ignored")
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
        Ok(rows.flatten().collect())
    }

    fn load_all_deployments(&self) -> Result<Vec<DeploymentRow>> {
        let _guard = self.db_lock.lock().unwrap();
        let conn = self.open_db()?;
        let mut stmt = conn
            .prepare("SELECT id, asset_id, tool_id, target_path, link_kind, managed_by_prism, state FROM hub_deployments")
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(DeploymentRow {
                    id: row.get(0)?,
                    asset_id: row.get(1)?,
                    tool_id: row.get(2)?,
                    target_path: row.get(3)?,
                    link_kind: row.get(4)?,
                    managed_by_prism: row.get::<_, i64>(5)? != 0,
                    state: row.get(6)?,
                })
            })
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
        Ok(rows.flatten().collect())
    }

    fn load_deployments_for_asset(&self, asset_id: &str) -> Result<Vec<DeploymentRow>> {
        Ok(self
            .load_all_deployments()?
            .into_iter()
            .filter(|d| d.asset_id == asset_id)
            .collect())
    }

    fn upsert_deployment(
        &self,
        asset_id: &str,
        tool_id: &str,
        target_path: &Path,
        link_kind: &str,
        managed_by_prism: bool,
    ) -> Result<()> {
        let dep_id = format!("{asset_id}::{tool_id}");
        let _guard = self.db_lock.lock().unwrap();
        let conn = self.open_db()?;
        conn.execute(
            "INSERT OR REPLACE INTO hub_deployments(id, asset_id, tool_id, target_path, link_kind, managed_by_prism, state, updated_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7)",
            params![
                dep_id,
                asset_id,
                tool_id,
                target_path.to_string_lossy().into_owned(),
                link_kind,
                if managed_by_prism { 1i64 } else { 0i64 },
                Utc::now().to_rfc3339(),
            ],
        )
        .map_err(|e| CoreError::Runtime(e.to_string()))?;
        Ok(())
    }

    fn remove_deployment(&self, dep_id: &str) -> Result<()> {
        let _guard = self.db_lock.lock().unwrap();
        let conn = self.open_db()?;
        conn.execute("DELETE FROM hub_deployments WHERE id = ?1", params![dep_id])
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
        Ok(())
    }
}

struct ScanRoot {
    tool_id: String,
    path: PathBuf,
    readonly: bool,
    is_custom: bool,
}

struct DeploymentRow {
    id: String,
    asset_id: String,
    tool_id: String,
    target_path: String,
    link_kind: String,
    managed_by_prism: bool,
    state: String,
}

// MARK: - Root-Specific Scanners

fn scan_single_root(
    root: &ScanRoot,
    hardware: &crate::hardware::HardwareInfo,
    active_paths: &HashSet<String>,
    partials: &mut Vec<PartialArtifactItem>,
    broken_links: &mut Vec<BrokenLinkItem>,
) -> Vec<ModelHubAsset> {
    let mut assets = Vec::new();
    match root.tool_id.as_str() {
        "ollama" => {
            let offline = scan_ollama_offline_manifests(&root.path);
            for m in offline {
                let path = resolve_ollama_manifest_primary_blob(&root.path, &m.name)
                    .unwrap_or_else(|| root.path.join("manifests-v2"));
                let mut gguf_arch = None;
                let mut quant = m.quantization.clone();
                let mut ctx = m.context_length;
                if path.is_file() && has_gguf_magic(&path) {
                    if let Ok(info) = parse_gguf_header(&path) {
                        gguf_arch = info.architecture;
                        quant = info.quant_label.or(quant);
                        ctx = info.context_length.or(ctx);
                    }
                }
                let est = ((m.size_bytes as f64) * 1.25).ceil() as u64;
                assets.push(ModelHubAsset {
                    id: stable_asset_id("ollama", &m.name),
                    display_name: m.name.clone(),
                    category: ModelHubCategory::Llm,
                    format: ModelHubFormat::OllamaBlob,
                    sub_role: None,
                    architecture: gguf_arch,
                    quantization: quant,
                    size_label: m.parameter_size,
                    context_length: ctx,
                    logical_size_bytes: m.size_bytes,
                    deduped_disk_bytes: m.size_bytes,
                    sha256: None,
                    canonical_path: path.to_string_lossy().into_owned(),
                    storage_mode: ModelHubStorageMode::Managed,
                    is_readonly_source: false,
                    enabled: true,
                    origin_tool: "ollama".to_string(),
                    source_repo: None,
                    revision: None,
                    discovered_at: Utc::now().to_rfc3339(),
                    volume_online: true,
                    shared_tools: Vec::new(),
                    previously_shared_tools: Vec::new(),
                    has_external_onnx_data: false,
                    is_directory: false,
                    memory_fit: Some(evaluate_memory_fit(est, 4096, hardware)),
                    ollama_model_name: Some(m.name),
                });
            }
            // Scan Ollama partial blobs
            let blobs_dir = root.path.join("blobs");
            if let Ok(entries) = fs::read_dir(blobs_dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.contains("-partial") {
                        push_partial_if_applicable(&entry.path(), "ollama", "ollama_partial", active_paths, false, partials);
                    }
                }
            }
        }
        "openbot" => {
            if let Ok(entries) = fs::read_dir(&root.path) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if !p.is_dir() {
                        continue;
                    }
                    if let Some(asset) = build_onnx_dir_asset(&p, "openbot", true, hardware) {
                        assets.push(asset);
                    }
                }
            }
        }
        "hf_hub" => {
            scan_hf_hub_root(&root.path, hardware, active_paths, &mut assets, partials, broken_links);
        }
        "modelscope" => {
            scan_generic_tree(&root.path, "modelscope", true, 4, hardware, active_paths, &mut assets, partials, broken_links);
        }
        "comfyui" => {
            scan_comfyui_root(&root.path, root.readonly, hardware, active_paths, &mut assets, partials, broken_links);
        }
        "magpie" => {
            scan_magpie_root(&root.path, hardware, active_paths, &mut assets, partials, broken_links);
        }
        "prismkit_voice" => {
            if let Ok(entries) = fs::read_dir(&root.path) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        if let Some(asset) = build_onnx_dir_asset(&p, "prismkit_voice", false, hardware) {
                            assets.push(asset);
                        }
                    } else if p.extension().and_then(|e| e.to_str()) == Some("onnx") {
                        if let Some(asset) = build_asset_from_path(&p, "prismkit_voice", false, hardware) {
                            assets.push(asset);
                        }
                    }
                }
            }
        }
        _ => {
            let max_depth = if root.is_custom { 4 } else { 5 };
            scan_generic_tree(&root.path, &root.tool_id, root.readonly, max_depth, hardware, active_paths, &mut assets, partials, broken_links);
        }
    }
    assets
}

fn scan_hf_hub_root(
    root: &Path,
    hardware: &crate::hardware::HardwareInfo,
    active_paths: &HashSet<String>,
    assets: &mut Vec<ModelHubAsset>,
    partials: &mut Vec<PartialArtifactItem>,
    broken_links: &mut Vec<BrokenLinkItem>,
) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if !p.is_dir() || !name.starts_with("models--") {
            continue;
        }
        let repo_id = name
            .trim_start_matches("models--")
            .replace("--", "/");

        let mut logical_size = 0u64;
        let mut seen_inodes = HashSet::new();
        let mut disk_size = 0u64;
        let mut has_onnx = false;
        let mut has_safetensors = false;
        let mut has_gguf = false;
        let mut has_mlx_quant = false;
        let mut has_model_index = false;
        let mut has_onnx_data = false;

        let locks_dir = root.join(".locks").join(&name);
        let has_active_lock = locks_dir.is_dir()
            && fs::read_dir(&locks_dir)
                .map(|it| it.flatten().any(|e| {
                    let fname = e.file_name().to_string_lossy().into_owned();
                    active_paths.contains(&fname) || file_age_secs(&e.path()) < 30
                }))
                .unwrap_or(false);

        // Scan blobs/*.incomplete strictly with follow_links(false)
        let blobs_dir = p.join("blobs");
        if blobs_dir.is_dir() {
            if let Ok(b_entries) = fs::read_dir(&blobs_dir) {
                for b in b_entries.flatten() {
                    let bp = b.path();
                    let bname = b.file_name().to_string_lossy().into_owned();
                    if bname.ends_with(".incomplete") {
                        push_partial_if_applicable(&bp, "hf_hub", "hf_incomplete", active_paths, has_active_lock, partials);
                    }
                }
            }
        }

        // Walk snapshots with follow_links(false); resolve 2-hop .huggingface-shared-blobs symlinks safely.
        let snapshots_dir = p.join("snapshots");
        let walk_target = if snapshots_dir.is_dir() { &snapshots_dir } else { &p };
        for e in WalkDir::new(walk_target).follow_links(false).max_depth(6).into_iter().flatten() {
            let ep = e.path();
            if is_credential_filename(ep) {
                continue;
            }
            let Ok(lmeta) = fs::symlink_metadata(ep) else {
                continue;
            };
            if lmeta.file_type().is_symlink() {
                match resolve_symlink_chain(ep, MAX_SYMLINK_DEPTH) {
                    Some(resolved) => {
                        if let Ok(rmeta) = fs::metadata(&resolved) {
                            if rmeta.is_file() {
                                let sz = rmeta.len();
                                logical_size = logical_size.saturating_add(sz);
                                let (dev, ino, _) = file_cache_key(&rmeta);
                                if seen_inodes.insert((dev, ino)) {
                                    disk_size = disk_size.saturating_add(sz);
                                }
                            }
                        }
                    }
                    None => {
                        let target = fs::read_link(ep)
                            .map(|t| t.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        broken_links.push(BrokenLinkItem {
                            path: ep.to_string_lossy().into_owned(),
                            target,
                            source_tool: "hf_hub".to_string(),
                        });
                    }
                }
            } else if lmeta.is_file() {
                let fname = ep.file_name().and_then(|n| n.to_str()).unwrap_or("").to_lowercase();
                if fname.ends_with(".incomplete") || fname.ends_with(".part") {
                    continue;
                }
                let sz = lmeta.len();
                logical_size = logical_size.saturating_add(sz);
                let (dev, ino, _) = file_cache_key(&lmeta);
                if seen_inodes.insert((dev, ino)) {
                    disk_size = disk_size.saturating_add(sz);
                }
            }

            let fname = ep.file_name().and_then(|n| n.to_str()).unwrap_or("").to_lowercase();
            if fname.ends_with(".onnx") {
                has_onnx = true;
            } else if fname.ends_with(".onnx_data") {
                has_onnx_data = true;
            } else if fname.ends_with(".safetensors") {
                has_safetensors = true;
            } else if fname.ends_with(".gguf") {
                has_gguf = true;
            } else if fname == "model_index.json" {
                has_model_index = true;
            } else if fname == "config.json" {
                let cfg_path = resolve_symlink_chain(ep, MAX_SYMLINK_DEPTH).unwrap_or_else(|| ep.to_path_buf());
                if let Ok(raw) = fs::read_to_string(&cfg_path) {
                    if raw.contains("\"quantization\"") {
                        has_mlx_quant = true;
                    }
                }
            }
        }

        // Fallback to blobs real files if snapshots were empty.
        if logical_size == 0 && blobs_dir.is_dir() {
            for e in WalkDir::new(&blobs_dir).follow_links(false).max_depth(3).into_iter().flatten() {
                let ep = e.path();
                if let Ok(meta) = fs::symlink_metadata(ep) {
                    if meta.is_file() {
                        let fname = ep.file_name().and_then(|n| n.to_str()).unwrap_or("");
                        if fname.ends_with(".incomplete") {
                            continue;
                        }
                        let sz = meta.len();
                        logical_size = logical_size.saturating_add(sz);
                        let (dev, ino, _) = file_cache_key(&meta);
                        if seen_inodes.insert((dev, ino)) {
                            disk_size = disk_size.saturating_add(sz);
                        }
                    }
                }
            }
        }

        if logical_size == 0 {
            continue;
        }

        let format = if has_mlx_quant && has_safetensors {
            ModelHubFormat::Mlx
        } else if has_model_index {
            ModelHubFormat::Diffusion
        } else if has_onnx {
            ModelHubFormat::OnnxEmbed
        } else if has_gguf {
            ModelHubFormat::GgufLlm
        } else {
            ModelHubFormat::Safetensors
        };
        let cat = format_category(format);
        let mem_fit = if cat == ModelHubCategory::Llm {
            Some(evaluate_memory_fit(((logical_size as f64) * 1.25).ceil() as u64, 4096, hardware))
        } else {
            None
        };

        assets.push(ModelHubAsset {
            id: stable_asset_id("hf_hub", &p.to_string_lossy()),
            display_name: repo_id.clone(),
            category: cat,
            format,
            sub_role: None,
            architecture: None,
            quantization: None,
            size_label: None,
            context_length: None,
            logical_size_bytes: logical_size,
            deduped_disk_bytes: disk_size,
            sha256: None,
            canonical_path: p.to_string_lossy().into_owned(),
            storage_mode: ModelHubStorageMode::ReadonlyRef,
            is_readonly_source: true,
            enabled: true,
            origin_tool: "hf_hub".to_string(),
            source_repo: Some(repo_id),
            revision: None,
            discovered_at: Utc::now().to_rfc3339(),
            volume_online: true,
            shared_tools: Vec::new(),
            previously_shared_tools: Vec::new(),
            has_external_onnx_data: has_onnx_data,
            is_directory: true,
            memory_fit: mem_fit,
            ollama_model_name: None,
        });
    }
}

fn scan_comfyui_root(
    root: &Path,
    readonly: bool,
    hardware: &crate::hardware::HardwareInfo,
    active_paths: &HashSet<String>,
    assets: &mut Vec<ModelHubAsset>,
    partials: &mut Vec<PartialArtifactItem>,
    broken_links: &mut Vec<BrokenLinkItem>,
) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let sub = entry.path();
        if !sub.is_dir() {
            continue;
        }
        let sub_name = entry.file_name().to_string_lossy().into_owned().to_lowercase();
        if sub_name.starts_with('.') {
            continue;
        }
        for e in WalkDir::new(&sub).follow_links(false).max_depth(3).into_iter().flatten() {
            let p = e.path();
            if is_credential_filename(p) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(p) else {
                continue;
            };
            if meta.file_type().is_symlink() && !p.exists() {
                broken_links.push(BrokenLinkItem {
                    path: p.to_string_lossy().into_owned(),
                    target: fs::read_link(p).map(|t| t.to_string_lossy().into_owned()).unwrap_or_default(),
                    source_tool: "comfyui".to_string(),
                });
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_lowercase();
            if fname.ends_with(".part") || fname.ends_with(".tmp") || fname.ends_with(".incomplete") {
                push_partial_if_applicable(p, "comfyui", "partial_weight", active_paths, false, partials);
                continue;
            }
            let is_weight = fname.ends_with(".safetensors")
                || fname.ends_with(".ckpt")
                || fname.ends_with(".pt")
                || fname.ends_with(".pth")
                || fname.ends_with(".bin")
                || fname.ends_with(".gguf");
            if !is_weight {
                continue;
            }
            let sz = meta.len();
            let format = if fname.ends_with(".gguf") {
                ModelHubFormat::ComfyuiGguf
            } else {
                ModelHubFormat::Diffusion
            };
            let _ = hardware;
            assets.push(ModelHubAsset {
                id: stable_asset_id("comfyui", &p.to_string_lossy()),
                display_name: p.file_name().unwrap_or_default().to_string_lossy().into_owned(),
                category: ModelHubCategory::Vision,
                format,
                sub_role: Some(sub_name.clone()),
                architecture: None,
                quantization: None,
                size_label: None,
                context_length: None,
                logical_size_bytes: sz,
                deduped_disk_bytes: sz,
                sha256: None,
                canonical_path: p.to_string_lossy().into_owned(),
                storage_mode: ModelHubStorageMode::ReadonlyRef,
                is_readonly_source: readonly,
                enabled: true,
                origin_tool: "comfyui".to_string(),
                source_repo: None,
                revision: None,
                discovered_at: Utc::now().to_rfc3339(),
                volume_online: true,
                shared_tools: Vec::new(),
                previously_shared_tools: Vec::new(),
                has_external_onnx_data: false,
                is_directory: false,
                memory_fit: None,
                ollama_model_name: None,
            });
        }
    }
}

fn scan_magpie_root(
    root: &Path,
    hardware: &crate::hardware::HardwareInfo,
    active_paths: &HashSet<String>,
    assets: &mut Vec<ModelHubAsset>,
    partials: &mut Vec<PartialArtifactItem>,
    broken_links: &mut Vec<BrokenLinkItem>,
) {
    let mut onnx_dirs_seen = HashSet::new();
    for e in WalkDir::new(root)
        .follow_links(false)
        .max_depth(5)
        .into_iter()
        .filter_entry(|ent| !should_skip_dir_name(ent.path()))
        .flatten()
    {
        let p = e.path();
        if is_credential_filename(p) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(p) else {
            continue;
        };
        if meta.file_type().is_symlink() && !p.exists() {
            broken_links.push(BrokenLinkItem {
                path: p.to_string_lossy().into_owned(),
                target: fs::read_link(p).map(|t| t.to_string_lossy().into_owned()).unwrap_or_default(),
                source_tool: "magpie".to_string(),
            });
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_lowercase();
        if fname.ends_with(".part") || fname.ends_with(".onnx_data.part") || fname.ends_with(".tmp") || fname.ends_with(".incomplete") || fname.ends_with(".aria2") {
            let kind = if fname.ends_with(".onnx_data.part") {
                "onnx_data_part"
            } else if fname.ends_with(".aria2") {
                "orphan_aria2"
            } else {
                "partial"
            };
            push_partial_if_applicable(p, "magpie", kind, active_paths, false, partials);
            continue;
        }
        if fname.ends_with(".onnx") {
            if let Some(parent) = p.parent() {
                let pkey = parent.to_string_lossy().into_owned();
                if onnx_dirs_seen.insert(pkey) {
                    if let Some(asset) = build_onnx_dir_asset(parent, "magpie", true, hardware) {
                        assets.push(asset);
                    }
                }
            }
        }
    }
}

fn scan_generic_tree(
    root: &Path,
    tool_id: &str,
    readonly: bool,
    max_depth: usize,
    hardware: &crate::hardware::HardwareInfo,
    active_paths: &HashSet<String>,
    assets: &mut Vec<ModelHubAsset>,
    partials: &mut Vec<PartialArtifactItem>,
    broken_links: &mut Vec<BrokenLinkItem>,
) {
    let mut visited_dirs: HashSet<(u64, u64)> = HashSet::new();
    let mut onnx_dirs_seen = HashSet::new();

    for e in WalkDir::new(root)
        .follow_links(false)
        .max_depth(max_depth)
        .into_iter()
        .filter_entry(|ent| {
            if ent.file_type().is_dir() && should_skip_dir_name(ent.path()) {
                return false;
            }
            if let Ok(meta) = fs::symlink_metadata(ent.path()) {
                if meta.is_dir() {
                    let (dev, ino, _) = file_cache_key(&meta);
                    return visited_dirs.insert((dev, ino));
                }
            }
            true
        })
        .flatten()
    {
        let p = e.path();
        if is_credential_filename(p) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(p) else {
            continue;
        };
        if meta.file_type().is_symlink() && !p.exists() {
            broken_links.push(BrokenLinkItem {
                path: p.to_string_lossy().into_owned(),
                target: fs::read_link(p).map(|t| t.to_string_lossy().into_owned()).unwrap_or_default(),
                source_tool: tool_id.to_string(),
            });
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_lowercase();
        if fname.ends_with(".gguf.part")
            || fname.ends_with(".onnx_data.part")
            || fname.ends_with(".part")
            || fname.ends_with(".incomplete")
            || fname.ends_with(".gguf.tmp")
            || (fname.starts_with("modelfile.") && fname.ends_with(".tmp"))
        {
            push_partial_if_applicable(p, tool_id, "partial", active_paths, false, partials);
            continue;
        }
        if fname.ends_with(".aria2") {
            let target_str = p.to_string_lossy();
            let main_path = Path::new(target_str.trim_end_matches(".aria2"));
            let main_norm = main_path.to_string_lossy().replace('\\', "/");
            if !main_path.exists()
                && !active_paths.iter().any(|ap| ap.replace('\\', "/") == main_norm)
            {
                push_partial_if_applicable(p, tool_id, "orphan_aria2", active_paths, false, partials);
            }
            continue;
        }
        if fname.ends_with(".gguf") {
            if let Some(asset) = build_asset_from_path(p, tool_id, readonly, hardware) {
                assets.push(asset);
            }
        } else if fname.ends_with(".onnx") {
            if let Some(parent) = p.parent() {
                let pkey = parent.to_string_lossy().into_owned();
                if onnx_dirs_seen.insert(pkey) {
                    if let Some(asset) = build_onnx_dir_asset(parent, tool_id, readonly, hardware) {
                        assets.push(asset);
                    }
                }
            }
        }
    }
}

fn build_onnx_dir_asset(
    dir: &Path,
    tool_id: &str,
    readonly: bool,
    hardware: &crate::hardware::HardwareInfo,
) -> Option<ModelHubAsset> {
    let mut has_onnx = false;
    let mut has_tokens = false;
    let mut has_tts = false;
    let mut has_onnx_data = false;
    let mut logical_size = 0u64;
    let mut disk_size = 0u64;
    let mut seen_inodes = HashSet::new();

    for e in WalkDir::new(dir).follow_links(false).max_depth(3).into_iter().flatten() {
        let p = e.path();
        if is_credential_filename(p) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(p) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_lowercase();
        if fname.ends_with(".part") || fname.ends_with(".tmp") || fname.ends_with(".incomplete") {
            continue;
        }
        if fname.ends_with(".onnx") {
            has_onnx = true;
            if fname.contains("vocoder") {
                has_tts = true;
            }
        } else if fname == "tokens.txt" {
            has_tokens = true;
        } else if fname == "tts.json" || fname == "voice.bin" || fname == "voices.bin" {
            has_tts = true;
        } else if fname.ends_with(".onnx_data") {
            has_onnx_data = true;
        }
        let sz = meta.len();
        logical_size = logical_size.saturating_add(sz);
        let (dev, ino, _) = file_cache_key(&meta);
        if seen_inodes.insert((dev, ino)) {
            disk_size = disk_size.saturating_add(sz);
        }
    }

    if !has_onnx {
        return None;
    }
    let format = if has_tts {
        ModelHubFormat::OnnxTts
    } else if has_tokens {
        ModelHubFormat::OnnxAsr
    } else {
        ModelHubFormat::OnnxEmbed
    };
    let sub_role = match format {
        ModelHubFormat::OnnxAsr => Some("ASR".to_string()),
        ModelHubFormat::OnnxTts => Some("TTS".to_string()),
        _ => Some("ONNX".to_string()),
    };
    let _ = hardware;
    let display = dir.file_name().unwrap_or_default().to_string_lossy().into_owned();
    Some(ModelHubAsset {
        id: stable_asset_id(tool_id, &dir.to_string_lossy()),
        display_name: display,
        category: format_category(format),
        format,
        sub_role,
        architecture: None,
        quantization: Some("int8".to_string()).filter(|_| dir.to_string_lossy().to_lowercase().contains("int8")),
        size_label: None,
        context_length: None,
        logical_size_bytes: logical_size,
        deduped_disk_bytes: disk_size,
        sha256: None,
        canonical_path: dir.to_string_lossy().into_owned(),
        storage_mode: if readonly { ModelHubStorageMode::ReadonlyRef } else { ModelHubStorageMode::Managed },
        is_readonly_source: readonly,
        enabled: true,
        origin_tool: tool_id.to_string(),
        source_repo: None,
        revision: None,
        discovered_at: Utc::now().to_rfc3339(),
        volume_online: true,
        shared_tools: Vec::new(),
        previously_shared_tools: Vec::new(),
        has_external_onnx_data: has_onnx_data,
        is_directory: true,
        memory_fit: None,
        ollama_model_name: None,
    })
}

fn build_asset_from_path(
    path: &Path,
    tool_id: &str,
    readonly: bool,
    hardware: &crate::hardware::HardwareInfo,
) -> Option<ModelHubAsset> {
    if path.is_dir() {
        if let Some(onnx) = build_onnx_dir_asset(path, tool_id, readonly, hardware) {
            return Some(onnx);
        }
        return None;
    }
    let meta = fs::metadata(path).ok()?;
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
    let sz = meta.len();

    if ext == "gguf" {
        let header = parse_gguf_header(path).ok();
        let is_mmproj = header.as_ref().map(|h| h.is_mmproj).unwrap_or(false)
            || path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_lowercase().contains("mmproj"))
                .unwrap_or(false);
        let format = if is_mmproj {
            ModelHubFormat::GgufMmproj
        } else {
            ModelHubFormat::GgufLlm
        };
        let display_name = header
            .as_ref()
            .and_then(|h| h.name.clone())
            .unwrap_or_else(|| path.file_name().unwrap_or_default().to_string_lossy().into_owned());
        let est = ((sz as f64) * 1.25).ceil() as u64;
        return Some(ModelHubAsset {
            id: stable_asset_id(tool_id, &path.to_string_lossy()),
            display_name,
            category: format_category(format),
            format,
            sub_role: if is_mmproj { Some("mmproj".to_string()) } else { None },
            architecture: header.as_ref().and_then(|h| h.architecture.clone()),
            quantization: header.as_ref().and_then(|h| h.quant_label.clone()),
            size_label: header.as_ref().and_then(|h| h.size_label.clone()),
            context_length: header.as_ref().and_then(|h| h.context_length),
            logical_size_bytes: sz,
            deduped_disk_bytes: sz,
            sha256: None,
            canonical_path: path.to_string_lossy().into_owned(),
            storage_mode: if readonly { ModelHubStorageMode::ReadonlyRef } else { ModelHubStorageMode::Managed },
            is_readonly_source: readonly,
            enabled: true,
            origin_tool: tool_id.to_string(),
            source_repo: None,
            revision: None,
            discovered_at: Utc::now().to_rfc3339(),
            volume_online: true,
            shared_tools: Vec::new(),
            previously_shared_tools: Vec::new(),
            has_external_onnx_data: false,
            is_directory: false,
            memory_fit: if is_mmproj { None } else { Some(evaluate_memory_fit(est, 4096, hardware)) },
            ollama_model_name: None,
        });
    }
    if ext == "onnx" {
        return build_onnx_dir_asset(path.parent()?, tool_id, readonly, hardware);
    }
    None
}

fn collect_dedupe_candidate_files(root: &ScanRoot, out: &mut Vec<(String, PathBuf, u64, bool)>) {
    if root.tool_id == "ollama" {
        let blobs = root.path.join("blobs");
        if let Ok(entries) = fs::read_dir(blobs) {
            for e in entries.flatten() {
                let p = e.path();
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if meta.is_file() && meta.len() >= 1024 {
                        let name = e.file_name().to_string_lossy().into_owned();
                        if !name.contains("-partial") {
                            out.push(("ollama".to_string(), p, meta.len(), false));
                        }
                    }
                }
            }
        }
        return;
    }

    for e in WalkDir::new(&root.path)
        .follow_links(false)
        .max_depth(5)
        .into_iter()
        .filter_entry(|ent| !should_skip_dir_name(ent.path()))
        .flatten()
    {
        let p = e.path();
        if is_credential_filename(p) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(p) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_lowercase();
        if fname.ends_with(".part") || fname.ends_with(".incomplete") || fname.ends_with(".tmp") || fname.ends_with(".aria2") {
            continue;
        }
        let is_weight = fname.ends_with(".gguf")
            || fname.ends_with(".onnx")
            || fname.ends_with(".onnx_data")
            || fname.ends_with(".safetensors")
            || fname.ends_with(".ckpt")
            || fname.ends_with(".bin");
        if is_weight && meta.len() >= 1024 {
            out.push((root.tool_id.clone(), p.to_path_buf(), meta.len(), root.readonly));
        }
    }
}

fn push_partial_if_applicable(
    path: &Path,
    source_tool: &str,
    kind: &str,
    active_paths: &HashSet<String>,
    parent_locked: bool,
    out: &mut Vec<PartialArtifactItem>,
) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    let age_secs = file_age_secs(path);
    let p_str = path.to_string_lossy().into_owned();
    let p_norm = p_str.replace('\\', "/");
    let is_active = parent_locked
        || active_paths.contains(&p_str)
        || active_paths.iter().any(|ap| {
            let ap_norm = ap.replace('\\', "/");
            !ap_norm.is_empty() && (p_norm == ap_norm || p_norm.contains(&ap_norm))
        });
    let quiet_blocked = age_secs < QUIET_WINDOW_SECS;
    let skip_reason = if is_active {
        Some("正在被活跃下载任务或文件锁占用".to_string())
    } else if quiet_blocked {
        Some("修改时间未满 24 小时静默保护窗口".to_string())
    } else {
        None
    };
    let mod_dt = meta
        .modified()
        .ok()
        .map(|t| chrono::DateTime::<Utc>::from(t).to_rfc3339())
        .unwrap_or_else(|| Utc::now().to_rfc3339());
    out.push(PartialArtifactItem {
        path: p_str,
        source_tool: source_tool.to_string(),
        kind: kind.to_string(),
        size_bytes: meta.len(),
        modified_at: mod_dt,
        age_seconds: age_secs,
        is_active_download: is_active,
        quiet_window_blocked: quiet_blocked,
        skip_reason,
    });
}

// MARK: - Low-level filesystem & hashing helpers

pub fn compute_quick_blake3(path: &Path, size_bytes: u64) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&size_bytes.to_le_bytes());

    if size_bytes <= QUICK_FULL_THRESHOLD {
        let mut buf = Vec::with_capacity(size_bytes as usize);
        file.read_to_end(&mut buf)?;
        hasher.update(&buf);
    } else {
        let mut buf = vec![0u8; QUICK_SAMPLE_BYTES];
        // Head 64 KiB
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut buf)?;
        hasher.update(&buf);

        // Middle 64 KiB
        let mid_off = (size_bytes / 2).saturating_sub((QUICK_SAMPLE_BYTES / 2) as u64);
        file.seek(SeekFrom::Start(mid_off))?;
        file.read_exact(&mut buf)?;
        hasher.update(&buf);

        // Tail 64 KiB
        let tail_off = size_bytes.saturating_sub(QUICK_SAMPLE_BYTES as u64);
        file.seek(SeekFrom::Start(tail_off))?;
        file.read_exact(&mut buf)?;
        hasher.update(&buf);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

pub fn compute_full_sha256_streaming(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn clone_or_link_zero_copy(src: &Path, dst: &Path, _is_adopt: bool) -> Result<ModelHubLinkKind> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    // 1. Prefer CoW reflink (APFS clonefile / Linux FICLONE / Windows ReFS)
    if reflink_copy::reflink(src, dst).is_ok() {
        return Ok(ModelHubLinkKind::ApfsClone);
    }
    // 2. Single-file fallback: read-only 0444 hardlink
    if src.is_file() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(src, fs::Permissions::from_mode(0o444));
        }
        if fs::hard_link(src, dst).is_ok() {
            return Ok(ModelHubLinkKind::Hardlink);
        }
    }
    // 3. Fallback: symlink or Windows Junction
    create_symlink_or_junction(src, dst)
}

fn create_symlink_or_junction(src: &Path, dst: &Path) -> Result<ModelHubLinkKind> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(src, dst)?;
        Ok(ModelHubLinkKind::Symlink)
    }
    #[cfg(windows)]
    {
        if src.is_dir() {
            junction::create(src, dst)
                .map_err(|e| CoreError::Runtime(format!("Junction failed: {e}")))?;
            Ok(ModelHubLinkKind::Junction)
        } else {
            std::os::windows::fs::symlink_file(src, dst)?;
            Ok(ModelHubLinkKind::Symlink)
        }
    }
}

fn copy_path_recursive(src: &Path, dst: &Path) -> Result<()> {
    if src.is_file() {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(src, dst)?;
        return Ok(());
    }
    for e in WalkDir::new(src).follow_links(false).into_iter().flatten() {
        let rel = e.path().strip_prefix(src).unwrap_or(e.path());
        let out = dst.join(rel);
        if e.file_type().is_dir() {
            fs::create_dir_all(&out)?;
        } else if e.file_type().is_file() {
            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(e.path(), &out)?;
        }
    }
    Ok(())
}

fn remove_path_any(path: &Path) -> Result<()> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    if meta.is_dir() && !meta.file_type().is_symlink() {
        fs::remove_dir_all(path)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(())
}

fn compute_deduped_disk_bytes(path: &Path, seen: &mut HashSet<(u64, u64)>) -> u64 {
    if !path.exists() {
        return 0;
    }
    if path.is_file() {
        if let Ok(meta) = fs::metadata(path) {
            let (dev, ino, _) = file_cache_key(&meta);
            if seen.insert((dev, ino)) {
                return meta.len();
            }
        }
        return 0;
    }
    let mut sum = 0u64;
    for e in WalkDir::new(path).follow_links(false).max_depth(6).into_iter().flatten() {
        let ep = e.path();
        if is_credential_filename(ep) {
            continue;
        }
        let target = resolve_symlink_chain(ep, MAX_SYMLINK_DEPTH).unwrap_or_else(|| ep.to_path_buf());
        if let Ok(meta) = fs::metadata(&target) {
            if meta.is_file() {
                let (dev, ino, _) = file_cache_key(&meta);
                if seen.insert((dev, ino)) {
                    sum = sum.saturating_add(meta.len());
                }
            }
        }
    }
    sum
}

fn resolve_symlink_chain(path: &Path, max_depth: usize) -> Option<PathBuf> {
    let mut current = path.to_path_buf();
    for _ in 0..max_depth {
        let meta = fs::symlink_metadata(&current).ok()?;
        if !meta.file_type().is_symlink() {
            return if current.exists() { Some(current) } else { None };
        }
        let link_target = fs::read_link(&current).ok()?;
        current = if link_target.is_absolute() {
            link_target
        } else {
            let parent = current.parent()?;
            let base = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
            base.join(link_target)
        };
    }
    None
}

fn split_ollama_repo_tag(model_name: &str) -> (&str, &str) {
    if let Some((repo, tag)) = model_name.rsplit_once(':') {
        if !repo.is_empty() && !tag.is_empty() && !tag.contains('/') {
            return (repo, tag);
        }
    }
    (model_name, "latest")
}

fn is_ollama_manifests_dir_path(path: &str) -> bool {
    matches!(
        Path::new(path).file_name().and_then(|n| n.to_str()),
        Some("manifests" | "manifests-v2")
    )
}

fn resolve_ollama_manifest_primary_blob(models_root: &Path, model_name: &str) -> Option<PathBuf> {
    let (repo, tag) = split_ollama_repo_tag(model_name);
    let parts: Vec<&str> = repo.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return None;
    }
    let candidates = if parts.len() == 1 {
        vec![format!("registry.ollama.ai/library/{}/{tag}", parts[0])]
    } else {
        let joined = parts.join("/");
        let is_explicit_host = parts[0].contains('.')
            || parts[0].contains(':')
            || parts[0].eq_ignore_ascii_case("localhost");
        if is_explicit_host {
            vec![
                format!("{joined}/{tag}"),
                format!("registry.ollama.ai/{joined}/{tag}"),
            ]
        } else {
            vec![
                format!("registry.ollama.ai/{joined}/{tag}"),
                format!("{joined}/{tag}"),
            ]
        }
    };
    for sub in ["manifests-v2", "manifests"] {
        for rel in &candidates {
            let mpath = models_root.join(sub).join(rel);
            if let Ok(raw) = fs::read(&mpath) {
                if let Ok(val) = serde_json::from_slice::<Value>(&raw) {
                    if let Some(layers) = val.get("layers").and_then(|l| l.as_array()) {
                        let biggest = layers
                            .iter()
                            .max_by_key(|l| l.get("size").and_then(|s| s.as_u64()).unwrap_or(0));
                        if let Some(digest) = biggest
                            .and_then(|l| l.get("digest"))
                            .and_then(|d| d.as_str())
                        {
                            let blob_name = digest.replace(':', "-");
                            let blob_path = models_root.join("blobs").join(blob_name);
                            if blob_path.exists() {
                                return Some(blob_path);
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

fn parse_comfyui_extra_paths_yaml(path: &Path) -> Vec<PathBuf> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut dirs = Vec::new();
    let mut current_base: Option<PathBuf> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim();
            let val = v.trim().trim_matches('"').trim_matches('\'');
            if key == "base_path" && !val.is_empty() {
                let p = PathBuf::from(val);
                if p.exists() {
                    dirs.push(p.clone());
                    current_base = Some(p);
                }
            } else if COMFYUI_MODEL_SUBDIRS.contains(&key) && !val.is_empty() {
                let candidate = Path::new(val);
                let full = if candidate.is_absolute() {
                    candidate.to_path_buf()
                } else if let Some(ref base) = current_base {
                    base.join(candidate)
                } else {
                    continue;
                };
                if full.exists() {
                    dirs.push(full);
                }
            }
        }
    }
    dirs
}

fn should_skip_dir_name(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    matches!(name, "node_modules" | ".git" | ".venv" | "__pycache__" | ".locks")
}

fn is_credential_filename(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    if name == "tokens.txt" || name.starts_with("tokenizer") {
        return false;
    }
    name == "auth.json"
        || name == ".env"
        || name.starts_with(".env.")
        || name.contains("token")
        || name.ends_with(".key")
        || name.ends_with(".pem")
        || name.starts_with("credentials")
        || name.starts_with("secrets")
}

fn expand_tilde(raw: &str, home: &Path) -> PathBuf {
    if raw == "~" {
        return home.to_path_buf();
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        return home.join(rest);
    }
    PathBuf::from(raw)
}

fn infer_tool_from_path(path: &Path, home: &Path, settings: &ModelHubSettings) -> String {
    let s = path.to_string_lossy();
    let hub = &settings.hub_root_dir;
    if !hub.is_empty() && s.starts_with(hub) {
        return "central_hub".to_string();
    }
    if s.contains("/OpenBot/runtimes") || s.contains("\\OpenBot\\runtimes") {
        return "openbot".to_string();
    }
    if s.contains("/.cache/huggingface/hub") || s.contains("huggingface/hub") {
        return "hf_hub".to_string();
    }
    if s.contains("/.cache/modelscope/hub") || s.contains("modelscope/hub") {
        return "modelscope".to_string();
    }
    if s.contains("/.cache/magpie") {
        return "magpie".to_string();
    }
    if s.contains("/.ollama/models") {
        return "ollama".to_string();
    }
    if s.contains("PrismKit/Voice") {
        return "prismkit_voice".to_string();
    }
    if s.contains("ComfyUI") {
        return "comfyui".to_string();
    }
    if s.contains(".lmstudio") || s.contains("lm-studio") {
        return "lm_studio".to_string();
    }
    if s.contains("llama.cpp") {
        return "llama_cpp".to_string();
    }
    if s.contains("/Jan/data/models") {
        return "jan".to_string();
    }
    if s.contains("GPT4All") {
        return "gpt4all".to_string();
    }
    let _ = home;
    "custom".to_string()
}

fn infer_volume_root(path: &Path, settings: &ModelHubSettings) -> String {
    if path.starts_with(&settings.hub_root_dir) {
        return settings.hub_root_dir.clone();
    }
    path.parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

fn stable_asset_id(tool_id: &str, key: &str) -> String {
    let mut h = Sha256::new();
    h.update(tool_id.as_bytes());
    h.update(b"::");
    h.update(key.as_bytes());
    let digest = hex::encode(h.finalize());
    format!("mh_{}", &digest[..16])
}

fn compute_confirm_token(asset_id: &str, canonical_path: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"prism-hub-del-v1:");
    h.update(asset_id.as_bytes());
    h.update(b":");
    h.update(canonical_path.as_bytes());
    hex::encode(h.finalize())[..16].to_string()
}

fn file_age_secs(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    let Ok(modified) = meta.modified() else {
        return 0;
    };
    SystemTime::now()
        .duration_since(modified)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(windows)]
fn win_file_info(path: &Path) -> Option<(u64, u64, u64)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };
    let f = fs::File::open(path).ok()?;
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(f.as_raw_handle() as _, &mut info) } != 0;
    if !ok {
        return None;
    }
    let dev = info.dwVolumeSerialNumber as u64;
    let ino = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
    let nlink = info.nNumberOfLinks as u64;
    Some((dev, ino, nlink))
}

#[cfg(unix)]
fn file_device_id(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).ok().map(|m| m.dev())
}

#[cfg(windows)]
fn file_device_id(path: &Path) -> Option<u64> {
    win_file_info(path).map(|(dev, _, _)| dev)
}

#[cfg(not(any(unix, windows)))]
fn file_device_id(_path: &Path) -> Option<u64> {
    None
}

#[cfg(unix)]
fn file_nlink(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).ok().map(|m| m.nlink())
}

#[cfg(windows)]
fn file_nlink(path: &Path) -> Option<u64> {
    win_file_info(path).map(|(_, _, nlink)| nlink)
}

#[cfg(not(any(unix, windows)))]
fn file_nlink(_path: &Path) -> Option<u64> {
    None
}

fn file_cache_key_for_path(path: &Path, meta: &fs::Metadata) -> (u64, u64, i64) {
    #[cfg(windows)]
    {
        if let Some((dev, ino, _)) = win_file_info(path) {
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as i64)
                .unwrap_or(0);
            return (dev, ino, mtime_ns);
        }
    }
    let _ = path;
    file_cache_key(meta)
}

#[cfg(unix)]
fn file_cache_key(meta: &fs::Metadata) -> (u64, u64, i64) {
    use std::os::unix::fs::MetadataExt;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0);
    (meta.dev(), meta.ino(), mtime_ns)
}

#[cfg(not(unix))]
fn file_cache_key(meta: &fs::Metadata) -> (u64, u64, i64) {
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0);
    (0, meta.len(), mtime_ns)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_hub() -> (tempfile::TempDir, ModelHubManager, Arc<MockTrashMover>) {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_path_buf();
        let paths = AppPaths::from_roots_with_home(
            home.join("cfg"),
            home.join("data"),
            home.join("cache"),
            home.join("run"),
            home,
        );
        paths.ensure_dirs().unwrap();
        let trash = Arc::new(MockTrashMover::new());
        let hub = ModelHubManager::new_with_trash(paths, trash.clone(), false);
        (tmp, hub, trash)
    }

    fn write_bytes_sized(path: &Path, byte: u8, size: usize) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![byte; size]).unwrap();
    }

    fn openbot_runtimes_dir(home: &Path) -> PathBuf {
        if cfg!(target_os = "macos") {
            home.join("Library/Application Support/OpenBot/runtimes")
        } else if cfg!(target_os = "windows") {
            home.join("AppData/Roaming/OpenBot/runtimes")
        } else {
            home.join(".config/OpenBot/runtimes")
        }
    }

    #[test]
    fn discovers_openbot_hf_two_hop_magpie_comfyui_and_skips_credentials() {
        let (tmp, hub, _) = make_test_hub();
        let h = tmp.path();

        // OpenBot ASR & TTS (readonly)
        let ob_asr = openbot_runtimes_dir(h).join("sense-voice-small-int8-2024-07-17");
        write_bytes_sized(&ob_asr.join("model.int8.onnx"), 0x11, 8192);
        fs::write(ob_asr.join("tokens.txt"), "hello\n").unwrap();
        fs::write(ob_asr.join("auth.json"), "{\"secret\":\"should-never-read\"}").unwrap();

        let ob_tts = openbot_runtimes_dir(h).join("supertonic-3-int8");
        write_bytes_sized(&ob_tts.join("vocoder.onnx"), 0x22, 4096);
        fs::write(ob_tts.join("tts.json"), "{}").unwrap();

        // HF Hub with .huggingface-shared-blobs 2-hop symlinks + .incomplete
        let hf_root = h.join(".cache/huggingface/hub");
        let shared_blob = hf_root.join(".huggingface-shared-blobs/ab/deadbeef");
        write_bytes_sized(&shared_blob, 0x33, 5000);
        let model_dir = hf_root.join("models--Qdrant--bge-small-en-v1.5-onnx-Q");
        let blob_link = model_dir.join("blobs/sha123");
        fs::create_dir_all(blob_link.parent().unwrap()).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&shared_blob, &blob_link).unwrap();
        let snap_link = model_dir.join("snapshots/rev1/model.onnx");
        fs::create_dir_all(snap_link.parent().unwrap()).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&blob_link, &snap_link).unwrap();
        write_bytes_sized(&model_dir.join("blobs/partial.incomplete"), 0, 0);

        // Magpie ONNX + .part
        let mg = h.join(".cache/magpie/astrlink-guard/abc123");
        write_bytes_sized(&mg.join("model_int8.onnx"), 0x44, 2048);
        write_bytes_sized(&mg.join("model_int8.onnx_data.part"), 0x55, 6144);

        // ComfyUI LoRA
        write_bytes_sized(&h.join("ComfyUI-Installs/ComfyUI/ComfyUI/models/loras/style.safetensors"), 0x66, 3000);

        let summary = hub.scan_sync(&[]).unwrap();
        let min_expected = if cfg!(unix) { 5 } else { 4 };
        assert!(summary.unmanaged_count >= min_expected, "summary: {summary:?}");

        let unmanaged = hub.list_unmanaged_sync(&[]).unwrap();
        let asr = unmanaged.iter().find(|a| a.display_name.contains("sense-voice")).unwrap();
        assert_eq!(asr.format, ModelHubFormat::OnnxAsr);
        assert!(asr.is_readonly_source);

        let tts = unmanaged.iter().find(|a| a.display_name.contains("supertonic")).unwrap();
        assert_eq!(tts.format, ModelHubFormat::OnnxTts);

        if cfg!(unix) {
            let hf = unmanaged.iter().find(|a| a.origin_tool == "hf_hub").unwrap();
            assert_eq!(hf.format, ModelHubFormat::OnnxEmbed);
            assert_eq!(hf.deduped_disk_bytes, 5000);
        }

        let comfy = unmanaged.iter().find(|a| a.origin_tool == "comfyui").unwrap();
        assert_eq!(comfy.category, ModelHubCategory::Vision);
        assert_eq!(comfy.sub_role.as_deref(), Some("loras"));

        let health = hub.health_sync(&[]).unwrap();
        assert!(health.partial_artifacts.iter().any(|p| p.path.ends_with(".incomplete")));
        assert!(health.partial_artifacts.iter().any(|p| p.path.ends_with("model_int8.onnx_data.part")));
    }

    #[test]
    fn enforces_compatibility_readonly_and_cross_volume_guards() {
        let (tmp, hub, _) = make_test_hub();
        let ob_asr = openbot_runtimes_dir(tmp.path()).join("sense-voice-asr");
        write_bytes_sized(&ob_asr.join("model.onnx"), 0x12, 4096);
        fs::write(ob_asr.join("tokens.txt"), "a\n").unwrap();

        // Format compatibility hard rejections
        assert_eq!(
            validate_deployment(ModelHubFormat::OnnxAsr, "ollama").unwrap_err().code(),
            "ERR_FORMAT_INCOMPATIBLE"
        );
        assert_eq!(
            validate_deployment(ModelHubFormat::Diffusion, "llama_cpp").unwrap_err().code(),
            "ERR_FORMAT_INCOMPATIBLE"
        );
        assert_eq!(
            validate_deployment(ModelHubFormat::OnnxTts, "prismkit_voice").unwrap_err().code(),
            "ERR_FORMAT_INCOMPATIBLE"
        );
        assert_eq!(
            validate_deployment(ModelHubFormat::GgufMmproj, "ollama").unwrap_err().code(),
            "ERR_FORMAT_INCOMPATIBLE"
        );
        assert_eq!(
            validate_deployment(ModelHubFormat::GgufLlm, "openbot").unwrap_err().code(),
            "ERR_TARGET_READONLY"
        );

        // Adopt readonly source via move_and_link is forbidden
        let err = hub
            .adopt_sync(AdoptRequest {
                path: Some(ob_asr.to_string_lossy().into_owned()),
                mode: Some("move_and_link".to_string()),
                ..Default::default()
            })
            .unwrap_err();
        assert_eq!(err.code(), "ERR_TARGET_READONLY");

        // Simulated cross-volume copy returns 409 ERR_CROSS_VOLUME_COPY
        hub.set_simulated_cross_volume(true);
        let err = hub
            .adopt_sync(AdoptRequest {
                path: Some(ob_asr.to_string_lossy().into_owned()),
                mode: Some("clone_zero_copy".to_string()),
                allow_cross_volume_copy: false,
                ..Default::default()
            })
            .unwrap_err();
        assert_eq!(err.code(), "ERR_CROSS_VOLUME_COPY");
        hub.set_simulated_cross_volume(false);

        // Adopt readonly_ref succeeds and toggle never deletes weights
        let res = hub
            .adopt_sync(AdoptRequest {
                path: Some(ob_asr.to_string_lossy().into_owned()),
                mode: Some("readonly_ref".to_string()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(res.adopted.len(), 1);
        let asset_id = res.adopted[0].id.clone();

        hub.toggle_asset_sync(&asset_id, false).unwrap();
        assert!(ob_asr.join("model.onnx").exists());
    }

    #[test]
    fn dedupe_two_stage_keeps_openbot_readonly_source_and_trashes_duplicate() {
        let (tmp, hub, trash) = make_test_hub();
        let ob_file = openbot_runtimes_dir(tmp.path()).join("asr").join("model.onnx");
        let dup_file = tmp.path().join(".lmstudio").join("models").join("asr").join("model.onnx");
        let payload: Vec<u8> = (0..250_000usize).map(|i| (i % 251) as u8).collect();
        fs::create_dir_all(ob_file.parent().unwrap()).unwrap();
        fs::create_dir_all(dup_file.parent().unwrap()).unwrap();
        fs::write(&ob_file, &payload).unwrap();
        fs::write(&dup_file, &payload).unwrap();

        let preview = hub.dedupe_preview_sync(&[]).unwrap();
        assert_eq!(preview.groups.len(), 1);
        assert_eq!(Path::new(&preview.groups[0].keep_canonical_path), ob_file);
        assert!(preview.groups[0].keep_is_readonly);
        assert_eq!(preview.groups[0].replace_targets.len(), 1);
        assert_eq!(Path::new(&preview.groups[0].replace_targets[0]), dup_file);
        assert_eq!(preview.total_reclaimable_bytes, payload.len() as u64);

        let applied = hub.dedupe_apply_sync(&preview.plan_id).unwrap();
        assert_eq!(applied.replaced_count, 1);
        assert!(ob_file.exists());
        assert!(dup_file.exists());
        assert_eq!(trash.trashed_paths().len(), 1);
    }

    #[test]
    fn partial_cleanup_respects_quiet_window_and_active_downloads() {
        let (tmp, hub, trash) = make_test_hub();
        let part = tmp
            .path()
            .join(".cache")
            .join("magpie")
            .join("g")
            .join("model_int8.onnx_data.part");
        write_bytes_sized(&part, 0xaa, 4096);

        // Fresh file (<24h) blocked by quiet window
        let h1 = hub.health_sync(&[]).unwrap();
        let item = h1.partial_artifacts.iter().find(|p| Path::new(&p.path) == part).unwrap();
        assert!(item.quiet_window_blocked);
        let c1 = hub.cleanup_partials_sync(CleanupPartialsRequest::default(), &[]).unwrap();
        assert!(c1.trashed_paths.is_empty());
        assert!(part.exists());

        // Active download hard-blocked even if ignore_quiet_window=true
        hub.set_active_download_paths([part.to_string_lossy().into_owned()].into_iter().collect());
        let c2 = hub
            .cleanup_partials_sync(
                CleanupPartialsRequest {
                    paths: vec![part.to_string_lossy().into_owned()],
                    ignore_quiet_window: true,
                },
                &[],
            )
            .unwrap();
        assert!(c2.trashed_paths.is_empty());
        assert!(part.exists());

        // Once inactive and override allowed -> trashed via TrashMover
        hub.set_active_download_paths(HashSet::new());
        let c3 = hub
            .cleanup_partials_sync(
                CleanupPartialsRequest {
                    paths: vec![part.to_string_lossy().into_owned()],
                    ignore_quiet_window: true,
                },
                &[],
            )
            .unwrap();
        assert_eq!(c3.trashed_paths.len(), 1);
        assert!(!part.exists());
        assert_eq!(trash.trashed_paths().len(), 1);
    }

    #[tokio::test]
    async fn five_step_delete_reports_honest_nlink_and_handles_offline_volume() {
        let (tmp, hub, trash) = make_test_hub();
        let hub_dir = tmp.path().join("cfg").join("models-hub");
        fs::create_dir_all(&hub_dir).unwrap();
        let f1 = hub_dir.join("model.gguf");
        let f2 = tmp.path().join("extra-link.gguf");
        let mut gguf = Vec::new();
        gguf.extend_from_slice(b"GGUF");
        gguf.extend_from_slice(&3u32.to_le_bytes());
        gguf.extend_from_slice(&0u64.to_le_bytes());
        gguf.extend_from_slice(&0u64.to_le_bytes());
        gguf.resize(2048, 0);
        fs::write(&f1, &gguf).unwrap();
        fs::hard_link(&f1, &f2).unwrap();

        hub.scan_sync(&[]).unwrap();
        let assets = hub.list_assets_sync(None, None, None, None).unwrap();
        let asset = assets.iter().find(|a| Path::new(&a.canonical_path) == f1).unwrap();
        let detail = hub.get_asset_detail_sync(&asset.id, &[], &[]).unwrap();
        assert!(detail.delete_preview.nlink >= 2);
        assert_eq!(detail.delete_preview.honest_freed_bytes, 0);
        assert!(detail.delete_preview.freed_hint.contains("0 B"));

        // Wrong token rejected
        let err = hub
            .delete_asset(
                &asset.id,
                DeleteAssetRequest {
                    confirm_token: "wrong".to_string(),
                    unlink_only: false,
                },
                &[],
                &[],
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), "ERR_CONFIRM_TOKEN_REQUIRED");

        // Valid token deletes via TrashMover
        let del = hub
            .delete_asset(
                &asset.id,
                DeleteAssetRequest {
                    confirm_token: detail.delete_preview.confirm_token,
                    unlink_only: false,
                },
                &[],
                &[],
            )
            .await
            .unwrap();
        assert!(del.deleted);
        assert_eq!(trash.trashed_paths().len(), 1);
        assert!(f2.exists());
    }

    #[test]
    fn migration_verifies_sha256_and_offline_volume_preserves_metadata() {
        let (tmp, hub, _) = make_test_hub();
        let hub_dir = tmp.path().join("cfg/models-hub");
        let new_dir = tmp.path().join("ssd-hub");
        fs::create_dir_all(&hub_dir).unwrap();
        let mut gguf = b"GGUF\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec();
        gguf.resize(4096, 0x77);
        fs::write(hub_dir.join("m.gguf"), &gguf).unwrap();

        hub.scan_sync(&[]).unwrap();
        let plan = hub.migrate_preview_sync(&new_dir.to_string_lossy()).unwrap();
        assert_eq!(plan.asset_count, 1);
        assert!(plan.sufficient_space);

        let res = hub.migrate_apply_sync(&new_dir.to_string_lossy()).unwrap();
        assert_eq!(res.moved_assets, 1);
        assert!(new_dir.join("m.gguf").exists());

        // Simulate unplugging SSD -> metadata preserved, volume_online == false
        fs::remove_dir_all(&new_dir).unwrap();
        let listed = hub.list_assets_sync(None, None, None, None).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(!listed[0].volume_online);
    }

    #[test]
    fn resolves_ollama_manifest_primary_blob_across_registries() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let blobs = root.join("blobs");
        fs::create_dir_all(&blobs).unwrap();

        let mut cases = vec![
            ("manifests/registry.ollama.ai/library/qwen3.5/4b", "qwen3.5:4b", "sha256:1111"),
            ("manifests-v2/registry.ollama.ai/alice/custom/q4", "alice/custom:q4", "sha256:2222"),
            ("manifests-v2/hf.co/Org/Repo/Q4_K_M", "hf.co/Org/Repo:Q4_K_M", "sha256:3333"),
        ];
        // NTFS forbids ':' inside directory/file names.
        if cfg!(unix) {
            cases.push((
                "manifests-v2/localhost:5000/team/model/v1",
                "localhost:5000/team/model:v1",
                "sha256:4444",
            ));
        }

        for (rel, model_name, digest) in &cases {
            let blob = blobs.join(digest.replace(':', "-"));
            write_bytes_sized(&blob, 0xaa, 1024);
            let mpath = root.join(rel);
            fs::create_dir_all(mpath.parent().unwrap()).unwrap();
            let json = serde_json::json!({
                "config": {},
                "layers": [{"digest": digest, "size": 1024}]
            });
            fs::write(&mpath, json.to_string()).unwrap();
            assert_eq!(resolve_ollama_manifest_primary_blob(root, model_name), Some(blob));
        }

        // ModelScope multi-layer manifest picks biggest layer (main weights over mmproj).
        let main_blob = blobs.join("sha256-5555");
        let mmproj_blob = blobs.join("sha256-6666");
        write_bytes_sized(&main_blob, 0xbb, 4096);
        write_bytes_sized(&mmproj_blob, 0xcc, 1024);
        let ms_path = root.join("manifests-v2/modelscope.cn/unsloth/Muse-Glimmer-1.5-30B-GGUF/UD-Q4_K_XL");
        fs::create_dir_all(ms_path.parent().unwrap()).unwrap();
        let ms_json = serde_json::json!({
            "config": {},
            "layers": [
                {"digest": "sha256:6666", "size": 1024},
                {"digest": "sha256:5555", "size": 4096}
            ]
        });
        fs::write(&ms_path, ms_json.to_string()).unwrap();
        assert_eq!(
            resolve_ollama_manifest_primary_blob(root, "modelscope.cn/unsloth/Muse-Glimmer-1.5-30B-GGUF:UD-Q4_K_XL"),
            Some(main_blob)
        );
    }

    #[test]
    fn scan_sync_self_heals_stale_ollama_short_names_and_manifests_dir() {
        let (tmp, hub, _) = make_test_hub();
        let ollama_root = tmp.path().join(".ollama/models");
        let blob_digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let blob_path = ollama_root.join("blobs").join(blob_digest.replace(':', "-"));
        write_bytes_sized(&blob_path, 0x42, 4096);

        let ms_manifest = ollama_root.join("manifests-v2/modelscope.cn/unsloth/Muse-Glimmer-1.5-30B-GGUF/UD-Q4_K_XL");
        let hf_manifest = ollama_root.join("manifests-v2/hf.co/Org/SharedBlob/Q4_K_M");
        for m in [&ms_manifest, &hf_manifest] {
            fs::create_dir_all(m.parent().unwrap()).unwrap();
            let json = serde_json::json!({
                "config": {},
                "layers": [{"digest": blob_digest, "size": 4096}]
            });
            fs::write(m, json.to_string()).unwrap();
        }

        let stale_short_id = stable_asset_id("ollama", "Muse-Glimmer-1.5-30B-GGUF:UD-Q4_K_XL");
        let stale_short = ModelHubAsset {
            id: stale_short_id.clone(),
            display_name: "Muse-Glimmer-1.5-30B-GGUF:UD-Q4_K_XL".to_string(),
            category: ModelHubCategory::Llm,
            format: ModelHubFormat::OllamaBlob,
            sub_role: None,
            architecture: None,
            quantization: None,
            size_label: None,
            context_length: None,
            logical_size_bytes: 4096,
            deduped_disk_bytes: 4096,
            sha256: None,
            canonical_path: ollama_root
                .join("ollama:Muse-Glimmer-1.5-30B-GGUF:UD-Q4_K_XL")
                .to_string_lossy()
                .into_owned(),
            storage_mode: ModelHubStorageMode::Managed,
            is_readonly_source: false,
            enabled: true,
            origin_tool: "ollama".to_string(),
            source_repo: None,
            revision: None,
            discovered_at: Utc::now().to_rfc3339(),
            volume_online: false,
            shared_tools: Vec::new(),
            previously_shared_tools: Vec::new(),
            has_external_onnx_data: false,
            is_directory: false,
            memory_fit: None,
            ollama_model_name: Some("Muse-Glimmer-1.5-30B-GGUF:UD-Q4_K_XL".to_string()),
        };

        let stale_dir_id = stable_asset_id("ollama", "legacy:7b");
        let stale_dir = ModelHubAsset {
            id: stale_dir_id.clone(),
            display_name: "legacy:7b".to_string(),
            canonical_path: ollama_root.join("manifests-v2").to_string_lossy().into_owned(),
            ollama_model_name: Some("legacy:7b".to_string()),
            ..stale_short.clone()
        };

        hub.save_assets_batch(&[stale_short, stale_dir]).unwrap();
        hub.upsert_deployment(&stale_short_id, "ollama", Path::new("legacy"), "ollama_register", true)
            .unwrap();

        hub.scan_sync(&[]).unwrap();

        let listed = hub.list_assets_sync(None, Some("ollama"), None, None).unwrap();
        assert!(!listed.iter().any(|a| a.id == stale_short_id));
        assert!(!listed.iter().any(|a| a.id == stale_dir_id));
        assert!(!listed.iter().any(|a| a.ollama_model_name.as_deref() == Some("Muse-Glimmer-1.5-30B-GGUF:UD-Q4_K_XL")));

        let expected_blob = blob_path.to_string_lossy().into_owned();
        let ms = listed
            .iter()
            .find(|a| a.ollama_model_name.as_deref() == Some("modelscope.cn/unsloth/Muse-Glimmer-1.5-30B-GGUF:UD-Q4_K_XL"))
            .unwrap();
        let hf = listed
            .iter()
            .find(|a| a.ollama_model_name.as_deref() == Some("hf.co/Org/SharedBlob:Q4_K_M"))
            .unwrap();
        assert_eq!(ms.canonical_path, expected_blob);
        assert_eq!(hf.canonical_path, expected_blob);
        assert!(ms.volume_online);
        assert!(hf.volume_online);

        // Disk files must remain untouched, stale deployment removed.
        assert!(blob_path.exists());
        assert!(ms_manifest.exists());
        assert!(hf_manifest.exists());
        assert!(hub.load_deployments_for_asset(&stale_short_id).unwrap().is_empty());
    }
}
