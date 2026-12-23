// SPDX-License-Identifier: MIT

use crate::schema::{
    default_halflife_days, escape_fts5_phrase, escape_like_pattern, estimate_tokens,
    split_search_terms, CORE_BUDGET_BYTES, DEFAULT_BLOCK_BYTE_LIMIT, MEMORY_MIGRATIONS,
};
use chrono::Utc;
use prism_ai_core::db::{DbPool, DbProfile};
use prism_ai_core::paths::write_owner_only_file;
use prism_ai_core::redact::{scan_and_redact_dlp, scan_prompt_injection};
use prism_ai_core::sync_contract::{HlcTimestamp, PeerId};
use prism_ai_core::{AppPaths, CoreError, DaemonEvent, Result};
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;
use uhlc::{HLCBuilder, HLC, ID};
use uuid::Uuid;

// MARK: - DTOs

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoreBlock {
    pub id: String,
    pub label: String,
    pub scope_kind: String,
    pub scope_key: String,
    pub content: String,
    pub byte_len: usize,
    pub byte_limit: usize,
    pub user_locked: bool,
    pub priority: i64,
    pub privacy_tag: String,
    pub hlc_ts: String,
    pub origin_peer: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoreBlocksResponse {
    pub blocks: Vec<CoreBlock>,
    pub used_bytes: usize,
    pub budget_bytes: usize,
    pub estimated_tokens: usize,
    pub status: String, // "ok" | "warning" | "exceeded"
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateCoreBlockRequest {
    pub label: String,
    #[serde(default = "default_global")]
    pub scope_kind: String,
    #[serde(default)]
    pub scope_key: String,
    pub content: String,
    #[serde(default = "default_block_limit")]
    pub byte_limit: usize,
    #[serde(default)]
    pub user_locked: bool,
    #[serde(default = "default_priority")]
    pub priority: i64,
    #[serde(default = "default_syncable")]
    pub privacy_tag: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct PatchCoreBlockRequest {
    pub content: Option<String>,
    pub byte_limit: Option<usize>,
    pub user_locked: Option<bool>,
    pub priority: Option<i64>,
    pub privacy_tag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MemoryEntry {
    pub id: String,
    pub title: String,
    pub content: String,
    pub why: String,
    pub normalized_hash: String,
    pub kind: String,
    pub scope_kind: String,
    pub scope_key: String,
    pub tags: Vec<String>,
    pub origin: String,
    pub source_session_id: Option<String>,
    pub confidence: f64,
    pub valid_from: String,
    pub valid_until: Option<String>,
    pub created_at: String,
    pub expired_at: Option<String>,
    pub superseded_by: Option<String>,
    pub access_count: i64,
    pub last_accessed_at: Option<String>,
    pub pinned: bool,
    pub halflife_days: i64,
    pub privacy_tag: String,
    pub hlc_ts: String,
    pub origin_peer: String,
    pub conflict_of: Option<String>,
    pub deleted_at: Option<String>,
    #[serde(default)]
    pub has_conflict: bool,
    #[serde(default)]
    pub has_contradiction: bool,
    #[serde(default)]
    pub score: f64,
    #[serde(default)]
    pub decay_factor: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryLink {
    pub src_id: String,
    pub dst_id: String,
    pub rel_type: String,
    pub created_at: String,
    pub hlc_ts: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MemoryDetail {
    pub entry: MemoryEntry,
    pub links: Vec<MemoryLink>,
    pub evolution_chain: Vec<MemoryEntry>,
    pub conflicts: Vec<MemoryEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MemoryConflictPair {
    pub base: MemoryEntry,
    pub conflict: MemoryEntry,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MemoryQuery {
    pub q: Option<String>,
    pub scope_kind: Option<String>,
    pub scope_key: Option<String>,
    pub kind: Option<String>,
    pub privacy_tag: Option<String>,
    pub as_of: Option<String>,
    #[serde(default)]
    pub include_superseded: bool,
    pub limit: Option<usize>,
    pub active_project: Option<String>,
    pub active_agent: Option<String>,
    pub active_site: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateMemoryRequest {
    pub title: String,
    pub content: String,
    #[serde(default)]
    pub why: String,
    #[serde(default = "default_fact")]
    pub kind: String,
    #[serde(default = "default_global")]
    pub scope_kind: String,
    #[serde(default)]
    pub scope_key: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default = "default_manual")]
    pub origin: String,
    pub source_session_id: Option<String>,
    #[serde(default = "default_confidence")]
    pub confidence: f64,
    #[serde(default)]
    pub pinned: bool,
    pub halflife_days: Option<i64>,
    #[serde(default = "default_syncable")]
    pub privacy_tag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateMemoryResponse {
    pub staged: bool,
    pub entry: Option<MemoryEntry>,
    pub staging_item: Option<StagingItem>,
    pub risk_flags: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SupersedeMemoryRequest {
    pub title: String,
    pub content: String,
    #[serde(default)]
    pub why: String,
    pub kind: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    pub pinned: Option<bool>,
    pub privacy_tag: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct PatchMemoryRequest {
    pub title: Option<String>,
    pub content: Option<String>,
    pub why: Option<String>,
    pub kind: Option<String>,
    pub scope_kind: Option<String>,
    pub scope_key: Option<String>,
    pub tags: Option<Vec<String>>,
    pub pinned: Option<bool>,
    pub privacy_tag: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResolveConflictRequest {
    pub action: String, // "keep_local" | "accept_remote" | "merge_as_supersede"
    pub merged_title: Option<String>,
    pub merged_content: Option<String>,
    pub merged_why: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LinkRequest {
    pub src_id: String,
    pub dst_id: String,
    pub rel_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StagingItem {
    pub staging_id: String,
    pub source_kind: String,
    pub source_ref: String,
    pub proposed_op: String,
    pub target_memory_id: Option<String>,
    pub payload: Value,
    pub risk_flags: Vec<String>,
    pub locked_block_conflict: bool,
    pub clock_drift: bool,
    pub status: String,
    pub created_at: String,
    pub decided_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProposeMemoryRequest {
    #[serde(default = "default_mcp_source")]
    pub source_kind: String,
    #[serde(default)]
    pub source_ref: String,
    #[serde(default = "default_op_add")]
    pub op: String,
    pub target_id: Option<String>,
    pub title: String,
    pub content: String,
    #[serde(default)]
    pub why: String,
    #[serde(default = "default_global")]
    pub scope_kind: String,
    #[serde(default)]
    pub scope_key: String,
    #[serde(default = "default_fact")]
    pub kind: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub clock_drift: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DecideStagingRequest {
    pub action: String, // "approve" | "edit_and_approve" | "reject"
    pub edited_title: Option<String>,
    pub edited_content: Option<String>,
    pub edited_why: Option<String>,
    pub edited_kind: Option<String>,
    pub edited_scope_kind: Option<String>,
    pub edited_scope_key: Option<String>,
    pub edited_tags: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApproveSafeBatchResponse {
    pub approved_count: usize,
    pub skipped_count: usize,
    pub approved_ids: Vec<String>,
    pub skipped_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncBatchSummary {
    pub batch_id: String,
    pub from_peer: String,
    pub applied_at: String,
    pub item_count: usize,
    pub rolled_back_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryLintReport {
    pub contradiction_count: usize,
    pub contradiction_pairs: Vec<(String, String)>,
    pub expired_unsuperseded_count: usize,
    pub duplicate_hash_groups: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DistillJobInfo {
    pub kind: String,
    pub job_key: String,
    pub status: String,
    pub retry_remaining: i64,
    pub last_error: Option<String>,
    pub input_watermark: String,
    pub last_success_watermark: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Phase4HintStatus {
    pub enabled: bool,
    pub detected_embedding_models: Vec<String>,
    pub detected_distill_models: Vec<String>,
    pub note: String,
}

fn default_global() -> String {
    "global".to_string()
}
fn default_block_limit() -> usize {
    DEFAULT_BLOCK_BYTE_LIMIT
}
fn default_priority() -> i64 {
    100
}
fn default_syncable() -> String {
    "syncable".to_string()
}
fn default_fact() -> String {
    "fact".to_string()
}
fn default_manual() -> String {
    "manual".to_string()
}
fn default_mcp_source() -> String {
    "mcp_propose".to_string()
}
fn default_op_add() -> String {
    "add".to_string()
}
fn default_confidence() -> f64 {
    1.0
}

// MARK: - Helpers

pub fn normalize_for_hash(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

pub fn content_hash_hex(text: &str) -> String {
    blake3::hash(normalize_for_hash(text).as_bytes())
        .to_hex()
        .to_string()
}

pub fn compute_decay(pinned: bool, valid_from: &str, halflife_days: i64) -> f64 {
    if pinned {
        return 1.0;
    }
    let hl = halflife_days.max(1) as f64;
    let age_days = chrono::DateTime::parse_from_rfc3339(valid_from)
        .ok()
        .map(|dt| (Utc::now() - dt.with_timezone(&Utc)).num_seconds().max(0) as f64 / 86_400.0)
        .unwrap_or(0.0);
    0.35 + 0.65 * 0.5_f64.powf(age_days / hl)
}

pub fn compute_usage_boost(access_count: i64) -> f64 {
    let cnt = access_count.max(0) as f64;
    1.0 + 0.15 * (1.0 + cnt).ln().min(0.45)
}

pub fn compute_scope_weight(
    scope_kind: &str,
    scope_key: &str,
    active_project: Option<&str>,
    active_agent: Option<&str>,
    active_site: Option<&str>,
) -> f64 {
    match scope_kind {
        "project" if active_project.is_some_and(|p| !p.is_empty() && p == scope_key) => 1.25,
        "agent" if active_agent.is_some_and(|a| !a.is_empty() && a == scope_key) => 1.15,
        "site" if active_site.is_some_and(|s| !s.is_empty() && s == scope_key) => 1.15,
        "global" => 1.00,
        _ => 0.95,
    }
}

pub fn load_or_create_peer_id(paths: &AppPaths) -> PeerId {
    let seed_file = paths.data_dir.join("peer-id.hex");
    if let Ok(raw) = fs::read_to_string(&seed_file) {
        if let Ok(bytes) = hex::decode(raw.trim()) {
            if let Ok(arr) = bytes.try_into() {
                return arr;
            }
        }
    }
    let mut seed = [0u8; 32];
    let u = Uuid::new_v4();
    let u2 = Uuid::new_v4();
    seed[..16].copy_from_slice(u.as_bytes());
    seed[16..].copy_from_slice(u2.as_bytes());
    let derived: PeerId = *blake3::hash(&seed).as_bytes();
    let _ = write_owner_only_file(&seed_file, hex::encode(derived).as_bytes());
    derived
}

fn validate_scope_kind(kind: &str) -> Result<()> {
    match kind {
        "global" | "project" | "agent" | "site" => Ok(()),
        _ => Err(CoreError::InvalidInput(format!("Invalid scope_kind: {kind}"))),
    }
}

fn validate_memory_kind(kind: &str) -> Result<()> {
    match kind {
        "preference" | "decision" | "fact" | "pitfall" | "procedure" | "episode" => Ok(()),
        _ => Err(CoreError::InvalidInput(format!("Invalid memory kind: {kind}"))),
    }
}

fn validate_privacy_tag(tag: &str) -> Result<()> {
    match tag {
        "syncable" | "local_only" => Ok(()),
        _ => Err(CoreError::InvalidInput(format!("Invalid privacy_tag: {tag}"))),
    }
}

fn validate_rel_type(rel: &str) -> Result<()> {
    match rel {
        "supersedes" | "contradicts" | "relates_to" | "derived_from" => Ok(()),
        _ => Err(CoreError::InvalidInput(format!("Invalid rel_type: {rel}"))),
    }
}

fn map_core_block(row: &Row<'_>) -> rusqlite::Result<CoreBlock> {
    let content: String = row.get(4)?;
    let byte_len = content.len();
    Ok(CoreBlock {
        id: row.get(0)?,
        label: row.get(1)?,
        scope_kind: row.get(2)?,
        scope_key: row.get(3)?,
        content,
        byte_len,
        byte_limit: row.get::<_, i64>(5)?.max(0) as usize,
        user_locked: row.get::<_, i64>(6)? != 0,
        priority: row.get(7)?,
        privacy_tag: row.get(8)?,
        hlc_ts: row.get(9)?,
        origin_peer: row.get(10)?,
        updated_at: row.get(11)?,
    })
}

fn map_memory_entry(row: &Row<'_>) -> rusqlite::Result<MemoryEntry> {
    let tags_raw: String = row.get(8)?;
    let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
    let valid_from: String = row.get(12)?;
    let pinned = row.get::<_, i64>(19)? != 0;
    let halflife_days: i64 = row.get(20)?;
    let decay_factor = compute_decay(pinned, &valid_from, halflife_days);
    Ok(MemoryEntry {
        id: row.get(0)?,
        title: row.get(1)?,
        content: row.get(2)?,
        why: row.get(3)?,
        normalized_hash: row.get(4)?,
        kind: row.get(5)?,
        scope_kind: row.get(6)?,
        scope_key: row.get(7)?,
        tags,
        origin: row.get(9)?,
        source_session_id: row.get(10)?,
        confidence: row.get(11)?,
        valid_from,
        valid_until: row.get(13)?,
        created_at: row.get(14)?,
        expired_at: row.get(15)?,
        superseded_by: row.get(16)?,
        access_count: row.get(17)?,
        last_accessed_at: row.get(18)?,
        pinned,
        halflife_days,
        privacy_tag: row.get(21)?,
        hlc_ts: row.get(22)?,
        origin_peer: row.get(23)?,
        conflict_of: row.get(24)?,
        deleted_at: row.get(25)?,
        has_conflict: false,
        has_contradiction: false,
        score: decay_factor,
        decay_factor,
    })
}

const MEMORY_SELECT_COLS: &str = "id, title, content, why, normalized_hash, kind, scope_kind, scope_key, tags_json, \
    origin, source_session_id, confidence, valid_from, valid_until, created_at, expired_at, \
    superseded_by, access_count, last_accessed_at, pinned, halflife_days, privacy_tag, \
    hlc_ts, origin_peer, conflict_of, deleted_at";

fn map_staging_row(row: &Row<'_>) -> rusqlite::Result<StagingItem> {
    let payload_raw: String = row.get(5)?;
    let flags_raw: String = row.get(6)?;
    Ok(StagingItem {
        staging_id: row.get(0)?,
        source_kind: row.get(1)?,
        source_ref: row.get(2)?,
        proposed_op: row.get(3)?,
        target_memory_id: row.get(4)?,
        payload: serde_json::from_str(&payload_raw).unwrap_or(Value::Null),
        risk_flags: serde_json::from_str(&flags_raw).unwrap_or_default(),
        locked_block_conflict: row.get::<_, i64>(7)? != 0,
        clock_drift: row.get::<_, i64>(8)? != 0,
        status: row.get(9)?,
        created_at: row.get(10)?,
        decided_at: row.get(11)?,
    })
}

fn record_audit(tx: &Transaction<'_>, event_kind: &str, category: &str, source: &str) {
    let _ = tx.execute(
        "INSERT INTO memory_audit_log (event_kind, category, source, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![event_kind, category, source, Utc::now().to_rfc3339()],
    );
}

// MARK: - MemoryManager

#[derive(Clone)]
pub struct MemoryManager {
    pool: DbPool,
    hlc: Arc<HLC>,
    pub local_peer_id: PeerId,
    events: Option<broadcast::Sender<DaemonEvent>>,
}

impl MemoryManager {
    pub fn open(
        paths: &AppPaths,
        profile: DbProfile,
        events: Option<broadcast::Sender<DaemonEvent>>,
    ) -> Result<Self> {
        Self::open_with_peer_id(paths, profile, events, None)
    }

    pub fn open_with_peer_id(
        paths: &AppPaths,
        profile: DbProfile,
        events: Option<broadcast::Sender<DaemonEvent>>,
        peer_id_override: Option<PeerId>,
    ) -> Result<Self> {
        let _ = paths.ensure_dirs();
        let peer_id = peer_id_override.unwrap_or_else(|| load_or_create_peer_id(paths));
        let id_bytes: [u8; 16] = peer_id[..16].try_into().unwrap_or([1u8; 16]);
        let hlc_id = ID::try_from(id_bytes.as_slice())
            .unwrap_or_else(|_| ID::from(std::num::NonZeroU128::MIN));
        let hlc = Arc::new(
            HLCBuilder::new()
                .with_id(hlc_id)
                .with_max_delta(Duration::from_secs(300))
                .build(),
        );
        let readers = if matches!(profile, DbProfile::McpDirect) {
            1
        } else {
            3
        };
        let pool = DbPool::open(paths.memory_db_file.clone(), profile, readers, MEMORY_MIGRATIONS)?;
        Ok(Self {
            pool,
            hlc,
            local_peer_id: peer_id,
            events,
        })
    }

    pub fn pool(&self) -> &DbPool {
        &self.pool
    }

    pub fn next_hlc(&self) -> HlcTimestamp {
        let ts = self.hlc.new_timestamp();
        let physical_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        // Extract monotonic low bits from uhlc NTP64 timestamp.
        let logical = (ts.get_time().as_u64() & 0xFFFF_FFFF) as u32;
        HlcTimestamp {
            physical_ms,
            logical,
            peer_id: self.local_peer_id,
        }
    }

    fn emit(&self, ev: DaemonEvent) {
        if let Some(tx) = &self.events {
            let _ = tx.send(ev);
        }
    }

    fn check_dlp_or_block(&self, text: &str, source: &str) -> Result<prism_ai_core::DlpScanResult> {
        let res = scan_and_redact_dlp(text);
        if res.blocked_private_key {
            let src = source.to_string();
            let _ = self.pool.write_tx_sync(move |tx| {
                record_audit(tx, "dlp_blocked", "PRIVATE_KEY", &src);
                Ok(())
            });
            self.emit(DaemonEvent::MemoryDlpBlocked {
                category: "PRIVATE_KEY".to_string(),
                source: source.to_string(),
            });
            return Err(CoreError::PrivateKeyBlocked(
                "Detected PEM/OpenSSH private key; storage and transmission are strictly blocked"
                    .to_string(),
            ));
        }
        Ok(res)
    }

    // MARK: - Tier 0: Core Blocks

    pub fn list_core_blocks_sync(&self) -> Result<CoreBlocksResponse> {
        self.pool.read_sync(|conn| query_core_blocks(conn))
    }

    pub fn create_core_block_sync(&self, req: CreateCoreBlockRequest) -> Result<CoreBlock> {
        validate_scope_kind(&req.scope_kind)?;
        validate_privacy_tag(&req.privacy_tag)?;
        let label = req.label.trim().to_string();
        if label.is_empty() {
            return Err(CoreError::InvalidInput("Core block label cannot be empty".to_string()));
        }
        let dlp = self.check_dlp_or_block(&req.content, "core_block_create")?;
        let content = dlp.sanitized_text;
        let byte_limit = req.byte_limit.clamp(64, CORE_BUDGET_BYTES);
        if content.len() > byte_limit {
            return Err(CoreError::CoreBudgetExceeded(format!(
                "Block content ({} B) exceeds block limit ({byte_limit} B)",
                content.len()
            )));
        }

        let hlc_str = self.next_hlc().to_sortable_string();
        let peer_hex = hex::encode(self.local_peer_id);
        let now = Utc::now().to_rfc3339();
        let id = format!("core:{}:{}:{}", req.scope_kind, req.scope_key.trim(), label);
        let scope_key = req.scope_key.trim().to_string();

        let (block, used) = self.pool.write_tx_sync(move |tx| {
            let current_used: usize = tx
                .query_row(
                    "SELECT COALESCE(SUM(length(CAST(content AS BLOB))), 0) FROM core_blocks WHERE deleted_at IS NULL AND id != ?1",
                    params![id],
                    |r| r.get::<_, i64>(0),
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))? as usize;
            let next_used = current_used + content.len();
            if next_used > CORE_BUDGET_BYTES {
                return Err(CoreError::CoreBudgetExceeded(format!(
                    "Total Core Blocks size ({next_used} B) exceeds hard budget ({CORE_BUDGET_BYTES} B)"
                )));
            }
            tx.execute(
                "INSERT INTO core_blocks
                 (id, label, scope_kind, scope_key, content, byte_limit, user_locked, priority, privacy_tag, hlc_ts, origin_peer, updated_at, deleted_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, NULL)
                 ON CONFLICT(id) DO UPDATE SET
                     content=excluded.content,
                     byte_limit=excluded.byte_limit,
                     user_locked=excluded.user_locked,
                     priority=excluded.priority,
                     privacy_tag=excluded.privacy_tag,
                     hlc_ts=excluded.hlc_ts,
                     origin_peer=excluded.origin_peer,
                     updated_at=excluded.updated_at,
                     deleted_at=NULL",
                params![
                    id,
                    label,
                    req.scope_kind,
                    scope_key,
                    content,
                    byte_limit as i64,
                    req.user_locked as i64,
                    req.priority,
                    req.privacy_tag,
                    hlc_str,
                    peer_hex,
                    now
                ],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;

            let b = tx
                .query_row(
                    "SELECT id, label, scope_kind, scope_key, content, byte_limit, user_locked, priority, privacy_tag, hlc_ts, origin_peer, updated_at
                     FROM core_blocks WHERE id = ?1",
                    params![id],
                    map_core_block,
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok((b, next_used))
        })?;

        self.emit(DaemonEvent::MemoryCoreBudgetChanged {
            used_bytes: used,
            budget_bytes: CORE_BUDGET_BYTES,
        });
        Ok(block)
    }

    pub fn patch_core_block_sync(&self, id: &str, patch: PatchCoreBlockRequest) -> Result<CoreBlock> {
        let sanitized_content = if let Some(ref c) = patch.content {
            Some(self.check_dlp_or_block(c, "core_block_patch")?.sanitized_text)
        } else {
            None
        };
        if let Some(ref tag) = patch.privacy_tag {
            validate_privacy_tag(tag)?;
        }

        let target_id = id.to_string();
        let hlc_str = self.next_hlc().to_sortable_string();
        let peer_hex = hex::encode(self.local_peer_id);
        let now = Utc::now().to_rfc3339();

        let (block, used) = self.pool.write_tx_sync(move |tx| {
            let existing = tx
                .query_row(
                    "SELECT id, label, scope_kind, scope_key, content, byte_limit, user_locked, priority, privacy_tag, hlc_ts, origin_peer, updated_at
                     FROM core_blocks WHERE id = ?1 AND deleted_at IS NULL",
                    params![target_id],
                    map_core_block,
                )
                .optional()
                .map_err(|e| CoreError::Runtime(e.to_string()))?
                .ok_or_else(|| CoreError::NotFound(format!("Core block not found: {target_id}")))?;

            let new_content = sanitized_content.unwrap_or(existing.content);
            let new_limit = patch
                .byte_limit
                .unwrap_or(existing.byte_limit)
                .clamp(64, CORE_BUDGET_BYTES);
            if new_content.len() > new_limit {
                return Err(CoreError::CoreBudgetExceeded(format!(
                    "Block content ({} B) exceeds block limit ({new_limit} B)",
                    new_content.len()
                )));
            }
            let other_bytes: usize = tx
                .query_row(
                    "SELECT COALESCE(SUM(length(CAST(content AS BLOB))), 0) FROM core_blocks WHERE deleted_at IS NULL AND id != ?1",
                    params![target_id],
                    |r| r.get::<_, i64>(0),
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))? as usize;
            let next_used = other_bytes + new_content.len();
            if next_used > CORE_BUDGET_BYTES {
                return Err(CoreError::CoreBudgetExceeded(format!(
                    "Total Core Blocks size ({next_used} B) exceeds hard budget ({CORE_BUDGET_BYTES} B)"
                )));
            }
            let new_locked = patch.user_locked.unwrap_or(existing.user_locked);
            let new_priority = patch.priority.unwrap_or(existing.priority);
            let new_privacy = patch.privacy_tag.unwrap_or(existing.privacy_tag);

            tx.execute(
                "UPDATE core_blocks
                 SET content=?1, byte_limit=?2, user_locked=?3, priority=?4, privacy_tag=?5, hlc_ts=?6, origin_peer=?7, updated_at=?8
                 WHERE id=?9",
                params![
                    new_content,
                    new_limit as i64,
                    new_locked as i64,
                    new_priority,
                    new_privacy,
                    hlc_str,
                    peer_hex,
                    now,
                    target_id
                ],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;

            let b = tx
                .query_row(
                    "SELECT id, label, scope_kind, scope_key, content, byte_limit, user_locked, priority, privacy_tag, hlc_ts, origin_peer, updated_at
                     FROM core_blocks WHERE id = ?1",
                    params![target_id],
                    map_core_block,
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok((b, next_used))
        })?;

        self.emit(DaemonEvent::MemoryCoreBudgetChanged {
            used_bytes: used,
            budget_bytes: CORE_BUDGET_BYTES,
        });
        Ok(block)
    }

    pub fn delete_core_block_sync(&self, id: &str, promote_to_tier1: bool) -> Result<Option<MemoryEntry>> {
        let target_id = id.to_string();
        let now = Utc::now().to_rfc3339();
        let hlc_str = self.next_hlc().to_sortable_string();
        let peer_hex = hex::encode(self.local_peer_id);

        let (promoted, used) = self.pool.write_tx_sync(move |tx| {
            let existing = tx
                .query_row(
                    "SELECT id, label, scope_kind, scope_key, content, byte_limit, user_locked, priority, privacy_tag, hlc_ts, origin_peer, updated_at
                     FROM core_blocks WHERE id = ?1 AND deleted_at IS NULL",
                    params![target_id],
                    map_core_block,
                )
                .optional()
                .map_err(|e| CoreError::Runtime(e.to_string()))?
                .ok_or_else(|| CoreError::NotFound(format!("Core block not found: {target_id}")))?;

            let mut promoted_entry = None;
            if promote_to_tier1 && !existing.content.trim().is_empty() {
                let entry_id = Uuid::new_v4().to_string();
                let hash = content_hash_hex(&existing.content);
                let tags_json = serde_json::to_string(&vec![existing.label.clone()]).unwrap_or_else(|_| "[]".to_string());
                let _ = tx.execute(
                    "INSERT INTO memories
                     (id, title, content, why, normalized_hash, kind, scope_kind, scope_key, tags_json, origin,
                      confidence, valid_from, created_at, pinned, halflife_days, privacy_tag, hlc_ts, origin_peer)
                     VALUES (?1,?2,?3,?4,?5,'fact',?6,?7,?8,'manual',1.0,?9,?9,1,180,?10,?11,?12)",
                    params![
                        entry_id,
                        format!("核心块：{}", existing.label),
                        existing.content,
                        "从 Tier 0 核心记忆块转存",
                        hash,
                        existing.scope_kind,
                        existing.scope_key,
                        tags_json,
                        now,
                        existing.privacy_tag,
                        hlc_str,
                        peer_hex
                    ],
                );
                promoted_entry = tx
                    .query_row(
                        &format!("SELECT {MEMORY_SELECT_COLS} FROM memories WHERE id = ?1"),
                        params![entry_id],
                        map_memory_entry,
                    )
                    .optional()
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
            }

            tx.execute(
                "UPDATE core_blocks SET deleted_at = ?1, hlc_ts = ?2, updated_at = ?1 WHERE id = ?3",
                params![now, hlc_str, target_id],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;

            let used: usize = tx
                .query_row(
                    "SELECT COALESCE(SUM(length(CAST(content AS BLOB))), 0) FROM core_blocks WHERE deleted_at IS NULL",
                    [],
                    |r| r.get::<_, i64>(0),
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))? as usize;
            Ok((promoted_entry, used))
        })?;

        self.emit(DaemonEvent::MemoryCoreBudgetChanged {
            used_bytes: used,
            budget_bytes: CORE_BUDGET_BYTES,
        });
        Ok(promoted)
    }

    pub fn render_core_blocks_markdown(&self, include_why: bool, max_pinned_tier1: usize) -> Result<String> {
        self.pool.read_sync(|conn| {
            let core = query_core_blocks(conn)?;
            let mut out = String::new();
            out.push_str("## 核心记忆（Core Blocks · 由 PrismAI 托管）\n");
            let mut has_any = false;
            for b in core.blocks {
                if b.content.trim().is_empty() {
                    continue;
                }
                has_any = true;
                out.push_str(&format!("\n### {}\n{}\n", b.label, b.content.trim()));
            }
            if max_pinned_tier1 > 0 {
                let mut stmt = conn
                    .prepare(&format!(
                        "SELECT {MEMORY_SELECT_COLS} FROM memories
                         WHERE pinned = 1 AND valid_until IS NULL AND deleted_at IS NULL AND conflict_of IS NULL
                         ORDER BY created_at DESC LIMIT ?1"
                    ))
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                let rows = stmt
                    .query_map(params![max_pinned_tier1 as i64], map_memory_entry)
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                let mut pinned = Vec::new();
                for r in rows.flatten() {
                    pinned.push(r);
                }
                if !pinned.is_empty() {
                    has_any = true;
                    out.push_str("\n### 置顶长期记忆\n");
                    for m in pinned {
                        if include_why && !m.why.trim().is_empty() {
                            out.push_str(&format!(
                                "- **{}**：{}（依据：{}）\n",
                                m.title.trim(),
                                m.content.trim(),
                                m.why.trim()
                            ));
                        } else {
                            out.push_str(&format!("- **{}**：{}\n", m.title.trim(), m.content.trim()));
                        }
                    }
                }
            }
            if !has_any {
                out.push_str("\n- （暂无已填写的核心记忆块）\n");
            }
            Ok(out)
        })
    }

    // MARK: - Tier 1: Bi-Temporal Vault

    pub fn list_entries_sync(&self, query: MemoryQuery) -> Result<Vec<MemoryEntry>> {
        self.pool.read_sync(|conn| query_memories(conn, &query))
    }

    pub fn get_entry_detail_sync(&self, id: &str, bump_access: bool) -> Result<MemoryDetail> {
        let target_id = id.to_string();
        if bump_access {
            let now = Utc::now().to_rfc3339();
            let tid = target_id.clone();
            let _ = self.pool.write_tx_sync(move |tx| {
                tx.execute(
                    "UPDATE memories SET access_count = access_count + 1, last_accessed_at = ?1 WHERE id = ?2",
                    params![now, tid],
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
                Ok(())
            });
        }
        self.pool.read_sync(|conn| {
            let entry = conn
                .query_row(
                    &format!("SELECT {MEMORY_SELECT_COLS} FROM memories WHERE id = ?1"),
                    params![target_id],
                    map_memory_entry,
                )
                .optional()
                .map_err(|e| CoreError::Runtime(e.to_string()))?
                .ok_or_else(|| CoreError::NotFound(format!("Memory not found: {target_id}")))?;

            let mut link_stmt = conn
                .prepare(
                    "SELECT src_id, dst_id, rel_type, created_at, hlc_ts
                     FROM memory_links
                     WHERE (src_id = ?1 OR dst_id = ?1) AND deleted_at IS NULL",
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let links: Vec<MemoryLink> = link_stmt
                .query_map(params![target_id], |r| {
                    Ok(MemoryLink {
                        src_id: r.get(0)?,
                        dst_id: r.get(1)?,
                        rel_type: r.get(2)?,
                        created_at: r.get(3)?,
                        hlc_ts: r.get(4)?,
                    })
                })
                .map_err(|e| CoreError::Runtime(e.to_string()))?
                .flatten()
                .collect();

            // Walk evolution chain both backward (predecessors) and forward (superseded_by).
            let mut visited = HashSet::new();
            let mut chain = Vec::new();
            let mut root = entry.clone();
            for _ in 0..32 {
                let prev: Option<MemoryEntry> = conn
                    .query_row(
                        &format!("SELECT {MEMORY_SELECT_COLS} FROM memories WHERE superseded_by = ?1 LIMIT 1"),
                        params![root.id],
                        map_memory_entry,
                    )
                    .optional()
                    .unwrap_or(None);
                match prev {
                    Some(p) if visited.insert(p.id.clone()) => root = p,
                    _ => break,
                }
            }
            visited.clear();
            let mut cur = Some(root);
            for _ in 0..32 {
                let Some(c) = cur else { break };
                if !visited.insert(c.id.clone()) {
                    break;
                }
                let next_id = c.superseded_by.clone();
                chain.push(c);
                cur = match next_id {
                    Some(nid) => conn
                        .query_row(
                            &format!("SELECT {MEMORY_SELECT_COLS} FROM memories WHERE id = ?1"),
                            params![nid],
                            map_memory_entry,
                        )
                        .optional()
                        .unwrap_or(None),
                    None => None,
                };
            }
            chain.reverse(); // newest first for UI timeline

            let mut c_stmt = conn
                .prepare(&format!(
                    "SELECT {MEMORY_SELECT_COLS} FROM memories WHERE conflict_of = ?1 AND deleted_at IS NULL"
                ))
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let conflicts: Vec<MemoryEntry> = c_stmt
                .query_map(params![entry.id], map_memory_entry)
                .map_err(|e| CoreError::Runtime(e.to_string()))?
                .flatten()
                .collect();

            Ok(MemoryDetail {
                entry,
                links,
                evolution_chain: chain,
                conflicts,
            })
        })
    }

    pub fn create_entry_sync(&self, req: CreateMemoryRequest) -> Result<CreateMemoryResponse> {
        validate_scope_kind(&req.scope_kind)?;
        validate_memory_kind(&req.kind)?;
        validate_privacy_tag(&req.privacy_tag)?;
        let title_dlp = self.check_dlp_or_block(&req.title, "memory_create")?;
        let content_dlp = self.check_dlp_or_block(&req.content, "memory_create")?;
        let why_dlp = self.check_dlp_or_block(&req.why, "memory_create")?;

        let combined_raw = format!("{}\n{}\n{}", req.title, req.content, req.why);
        let mut risk_flags = scan_prompt_injection(&combined_raw);
        for f in title_dlp
            .risk_flags
            .into_iter()
            .chain(content_dlp.risk_flags)
            .chain(why_dlp.risk_flags)
        {
            if !risk_flags.contains(&f) {
                risk_flags.push(f);
            }
        }

        let has_injection = risk_flags.iter().any(|f| {
            matches!(
                f.as_str(),
                "instruction_override" | "invisible_unicode" | "dangerous_shell" | "suspicious_base64"
            )
        });
        if has_injection {
            let staging = self.insert_staging_inner(
                "manual",
                "ui_manual_flagged",
                "add",
                None,
                json!({
                    "title": title_dlp.sanitized_text,
                    "content": content_dlp.sanitized_text,
                    "why": why_dlp.sanitized_text,
                    "kind": req.kind,
                    "scope_kind": req.scope_kind,
                    "scope_key": req.scope_key,
                    "tags": req.tags,
                    "pinned": req.pinned,
                    "privacy_tag": req.privacy_tag,
                }),
                risk_flags.clone(),
                false,
                false,
            )?;
            return Ok(CreateMemoryResponse {
                staged: true,
                entry: None,
                staging_item: Some(staging),
                risk_flags,
            });
        }

        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let hlc_str = self.next_hlc().to_sortable_string();
        let peer_hex = hex::encode(self.local_peer_id);
        let hash = content_hash_hex(&content_dlp.sanitized_text);
        let tags_json = serde_json::to_string(&req.tags).unwrap_or_else(|_| "[]".to_string());
        let halflife = req
            .halflife_days
            .unwrap_or_else(|| default_halflife_days(&req.kind))
            .max(1);
        let origin = match req.origin.as_str() {
            "manual" | "rule" | "mcp_propose" | "llm_distill" | "lan_sync" | "wiki_import" => {
                req.origin
            }
            _ => "manual".to_string(),
        };
        let title_clean = title_dlp.sanitized_text;
        let content_clean = content_dlp.sanitized_text;
        let why_clean = why_dlp.sanitized_text;
        let scope_key = req.scope_key.trim().to_string();

        let entry = self.pool.write_tx_sync(move |tx| {
            // Return existing active record if dedup hash matches within same scope.
            if let Some(existing) = tx
                .query_row(
                    &format!(
                        "SELECT {MEMORY_SELECT_COLS} FROM memories
                         WHERE scope_kind = ?1 AND scope_key = ?2 AND normalized_hash = ?3
                           AND valid_until IS NULL AND deleted_at IS NULL AND conflict_of IS NULL"
                    ),
                    params![req.scope_kind, scope_key, hash],
                    map_memory_entry,
                )
                .optional()
                .map_err(|e| CoreError::Runtime(e.to_string()))?
            {
                return Ok(existing);
            }

            tx.execute(
                "INSERT INTO memories
                 (id, title, content, why, normalized_hash, kind, scope_kind, scope_key, tags_json, origin,
                  source_session_id, confidence, valid_from, created_at, pinned, halflife_days, privacy_tag,
                  hlc_ts, origin_peer)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?13,?14,?15,?16,?17,?18)",
                params![
                    id,
                    title_clean,
                    content_clean,
                    why_clean,
                    hash,
                    req.kind,
                    req.scope_kind,
                    scope_key,
                    tags_json,
                    origin,
                    req.source_session_id,
                    req.confidence.clamp(0.0, 1.0),
                    now,
                    req.pinned as i64,
                    halflife,
                    req.privacy_tag,
                    hlc_str,
                    peer_hex
                ],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;

            tx.query_row(
                &format!("SELECT {MEMORY_SELECT_COLS} FROM memories WHERE id = ?1"),
                params![id],
                map_memory_entry,
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))
        })?;

        Ok(CreateMemoryResponse {
            staged: false,
            entry: Some(entry),
            staging_item: None,
            risk_flags,
        })
    }

    pub fn supersede_entry_sync(
        &self,
        old_id: &str,
        req: SupersedeMemoryRequest,
    ) -> Result<MemoryEntry> {
        let title_dlp = self.check_dlp_or_block(&req.title, "memory_supersede")?;
        let content_dlp = self.check_dlp_or_block(&req.content, "memory_supersede")?;
        let why_dlp = self.check_dlp_or_block(&req.why, "memory_supersede")?;
        if let Some(ref k) = req.kind {
            validate_memory_kind(k)?;
        }
        if let Some(ref p) = req.privacy_tag {
            validate_privacy_tag(p)?;
        }

        let old_id_owned = old_id.to_string();
        let new_id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let hlc_str = self.next_hlc().to_sortable_string();
        let peer_hex = hex::encode(self.local_peer_id);
        let new_hash = content_hash_hex(&content_dlp.sanitized_text);

        self.pool.write_tx_sync(move |tx| {
            let old = tx
                .query_row(
                    &format!("SELECT {MEMORY_SELECT_COLS} FROM memories WHERE id = ?1 AND deleted_at IS NULL"),
                    params![old_id_owned],
                    map_memory_entry,
                )
                .optional()
                .map_err(|e| CoreError::Runtime(e.to_string()))?
                .ok_or_else(|| CoreError::NotFound(format!("Memory not found: {old_id_owned}")))?;

            let kind = req.kind.unwrap_or(old.kind);
            let tags = req.tags.unwrap_or(old.tags);
            let tags_json = serde_json::to_string(&tags).unwrap_or_else(|_| "[]".to_string());
            let pinned = req.pinned.unwrap_or(old.pinned);
            let privacy = req.privacy_tag.unwrap_or(old.privacy_tag);
            let halflife = default_halflife_days(&kind);

            // Invalidate old record first so partial unique index on active dedup won't collide if content matches.
            tx.execute(
                "UPDATE memories SET valid_until = ?1, expired_at = ?1, hlc_ts = ?2 WHERE id = ?3",
                params![now, hlc_str, old_id_owned],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;

            tx.execute(
                "INSERT INTO memories
                 (id, title, content, why, normalized_hash, kind, scope_kind, scope_key, tags_json, origin,
                  confidence, valid_from, created_at, pinned, halflife_days, privacy_tag, hlc_ts, origin_peer)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'manual',1.0,?10,?10,?11,?12,?13,?14,?15)",
                params![
                    new_id,
                    title_dlp.sanitized_text,
                    content_dlp.sanitized_text,
                    why_dlp.sanitized_text,
                    new_hash,
                    kind,
                    old.scope_kind,
                    old.scope_key,
                    tags_json,
                    now,
                    pinned as i64,
                    halflife,
                    privacy,
                    hlc_str,
                    peer_hex
                ],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;

            tx.execute(
                "UPDATE memories SET superseded_by = ?1 WHERE id = ?2",
                params![new_id, old_id_owned],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;

            tx.execute(
                "INSERT OR REPLACE INTO memory_links (src_id, dst_id, rel_type, created_at, hlc_ts, deleted_at)
                 VALUES (?1, ?2, 'supersedes', ?3, ?4, NULL)",
                params![new_id, old_id_owned, now, hlc_str],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;

            tx.query_row(
                &format!("SELECT {MEMORY_SELECT_COLS} FROM memories WHERE id = ?1"),
                params![new_id],
                map_memory_entry,
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))
        })
    }

    pub fn patch_entry_sync(&self, id: &str, patch: PatchMemoryRequest) -> Result<MemoryEntry> {
        let title_opt = match patch.title {
            Some(ref t) => Some(self.check_dlp_or_block(t, "memory_patch")?.sanitized_text),
            None => None,
        };
        let content_opt = match patch.content {
            Some(ref c) => Some(self.check_dlp_or_block(c, "memory_patch")?.sanitized_text),
            None => None,
        };
        let why_opt = match patch.why {
            Some(ref w) => Some(self.check_dlp_or_block(w, "memory_patch")?.sanitized_text),
            None => None,
        };
        if let Some(ref k) = patch.kind {
            validate_memory_kind(k)?;
        }
        if let Some(ref s) = patch.scope_kind {
            validate_scope_kind(s)?;
        }
        if let Some(ref p) = patch.privacy_tag {
            validate_privacy_tag(p)?;
        }

        let target_id = id.to_string();
        let hlc_str = self.next_hlc().to_sortable_string();
        let peer_hex = hex::encode(self.local_peer_id);

        self.pool.write_tx_sync(move |tx| {
            let old = tx
                .query_row(
                    &format!("SELECT {MEMORY_SELECT_COLS} FROM memories WHERE id = ?1 AND deleted_at IS NULL"),
                    params![target_id],
                    map_memory_entry,
                )
                .optional()
                .map_err(|e| CoreError::Runtime(e.to_string()))?
                .ok_or_else(|| CoreError::NotFound(format!("Memory not found: {target_id}")))?;

            let new_title = title_opt.unwrap_or(old.title);
            let new_content = content_opt.unwrap_or(old.content);
            let new_why = why_opt.unwrap_or(old.why);
            let new_hash = content_hash_hex(&new_content);
            let new_kind = patch.kind.unwrap_or(old.kind);
            let new_scope_kind = patch.scope_kind.unwrap_or(old.scope_kind);
            let new_scope_key = patch.scope_key.unwrap_or(old.scope_key);
            let new_tags = patch.tags.unwrap_or(old.tags);
            let tags_json = serde_json::to_string(&new_tags).unwrap_or_else(|_| "[]".to_string());
            let new_pinned = patch.pinned.unwrap_or(old.pinned);
            let new_privacy = patch.privacy_tag.unwrap_or(old.privacy_tag);

            tx.execute(
                "UPDATE memories
                 SET title=?1, content=?2, why=?3, normalized_hash=?4, kind=?5, scope_kind=?6, scope_key=?7,
                     tags_json=?8, pinned=?9, privacy_tag=?10, hlc_ts=?11, origin_peer=?12
                 WHERE id=?13",
                params![
                    new_title,
                    new_content,
                    new_why,
                    new_hash,
                    new_kind,
                    new_scope_kind,
                    new_scope_key,
                    tags_json,
                    new_pinned as i64,
                    new_privacy,
                    hlc_str,
                    peer_hex,
                    target_id
                ],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;

            tx.query_row(
                &format!("SELECT {MEMORY_SELECT_COLS} FROM memories WHERE id = ?1"),
                params![target_id],
                map_memory_entry,
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))
        })
    }

    pub fn delete_entry_sync(&self, id: &str) -> Result<()> {
        let target_id = id.to_string();
        let now = Utc::now().to_rfc3339();
        let hlc_str = self.next_hlc().to_sortable_string();
        self.pool.write_tx_sync(move |tx| {
            let changed = tx
                .execute(
                    "UPDATE memories SET deleted_at = ?1, hlc_ts = ?2 WHERE id = ?3 AND deleted_at IS NULL",
                    params![now, hlc_str, target_id],
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("Memory not found: {target_id}")));
            }
            Ok(())
        })
    }

    // MARK: - Conflicts & Links

    pub fn list_conflicts_sync(&self) -> Result<Vec<MemoryConflictPair>> {
        self.pool.read_sync(|conn| {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT {MEMORY_SELECT_COLS} FROM memories WHERE conflict_of IS NOT NULL AND deleted_at IS NULL ORDER BY created_at DESC"
                ))
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let conflicts: Vec<MemoryEntry> = stmt
                .query_map([], map_memory_entry)
                .map_err(|e| CoreError::Runtime(e.to_string()))?
                .flatten()
                .collect();
            let mut pairs = Vec::new();
            for c in conflicts {
                if let Some(ref base_id) = c.conflict_of {
                    if let Some(base) = conn
                        .query_row(
                            &format!("SELECT {MEMORY_SELECT_COLS} FROM memories WHERE id = ?1"),
                            params![base_id],
                            map_memory_entry,
                        )
                        .optional()
                        .unwrap_or(None)
                    {
                        pairs.push(MemoryConflictPair { base, conflict: c });
                    }
                }
            }
            Ok(pairs)
        })
    }

    pub fn resolve_conflict_sync(
        &self,
        conflict_id: &str,
        req: ResolveConflictRequest,
    ) -> Result<MemoryEntry> {
        let cid = conflict_id.to_string();
        let now = Utc::now().to_rfc3339();
        let hlc_str = self.next_hlc().to_sortable_string();
        let peer_hex = hex::encode(self.local_peer_id);

        let merged_title = req
            .merged_title
            .as_deref()
            .map(|t| self.check_dlp_or_block(t, "conflict_merge"))
            .transpose()?
            .map(|d| d.sanitized_text);
        let merged_content = req
            .merged_content
            .as_deref()
            .map(|c| self.check_dlp_or_block(c, "conflict_merge"))
            .transpose()?
            .map(|d| d.sanitized_text);
        let merged_why = req
            .merged_why
            .as_deref()
            .map(|w| self.check_dlp_or_block(w, "conflict_merge"))
            .transpose()?
            .map(|d| d.sanitized_text);

        self.pool.write_tx_sync(move |tx| {
            let conflict = tx
                .query_row(
                    &format!("SELECT {MEMORY_SELECT_COLS} FROM memories WHERE id = ?1 AND conflict_of IS NOT NULL AND deleted_at IS NULL"),
                    params![cid],
                    map_memory_entry,
                )
                .optional()
                .map_err(|e| CoreError::Runtime(e.to_string()))?
                .ok_or_else(|| CoreError::NotFound(format!("Conflict copy not found: {cid}")))?;

            let base_id = conflict
                .conflict_of
                .clone()
                .ok_or_else(|| CoreError::InvalidInput("Missing conflict_of".to_string()))?;
            let base = tx
                .query_row(
                    &format!("SELECT {MEMORY_SELECT_COLS} FROM memories WHERE id = ?1"),
                    params![base_id],
                    map_memory_entry,
                )
                .optional()
                .map_err(|e| CoreError::Runtime(e.to_string()))?
                .ok_or_else(|| CoreError::NotFound(format!("Base memory not found: {base_id}")))?;

            match req.action.as_str() {
                "keep_local" => {
                    tx.execute(
                        "UPDATE memories SET deleted_at = ?1, hlc_ts = ?2 WHERE id = ?3",
                        params![now, hlc_str, cid],
                    )
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                    Ok(base)
                }
                "accept_remote" => {
                    let mut tag_set: HashSet<String> = base.tags.into_iter().collect();
                    for t in conflict.tags {
                        tag_set.insert(t);
                    }
                    let mut merged_tags: Vec<String> = tag_set.into_iter().collect();
                    merged_tags.sort();
                    let tags_json = serde_json::to_string(&merged_tags).unwrap_or_else(|_| "[]".to_string());
                    let new_hash = content_hash_hex(&conflict.content);
                    tx.execute(
                        "UPDATE memories SET title=?1, content=?2, why=?3, normalized_hash=?4, tags_json=?5, hlc_ts=?6 WHERE id=?7",
                        params![conflict.title, conflict.content, conflict.why, new_hash, tags_json, hlc_str, base_id],
                    )
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                    tx.execute(
                        "UPDATE memories SET deleted_at = ?1, hlc_ts = ?2 WHERE id = ?3",
                        params![now, hlc_str, cid],
                    )
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                    tx.query_row(
                        &format!("SELECT {MEMORY_SELECT_COLS} FROM memories WHERE id = ?1"),
                        params![base_id],
                        map_memory_entry,
                    )
                    .map_err(|e| CoreError::Runtime(e.to_string()))
                }
                "merge_as_supersede" => {
                    let title = merged_title.unwrap_or_else(|| base.title.clone());
                    let content = merged_content.unwrap_or_else(|| {
                        format!("{}\n\n---\n\n{}", base.content.trim(), conflict.content.trim())
                    });
                    let why = merged_why.unwrap_or_else(|| "双机并发冲突合并".to_string());
                    let mut tag_set: HashSet<String> = base.tags.into_iter().collect();
                    for t in conflict.tags {
                        tag_set.insert(t);
                    }
                    let mut merged_tags: Vec<String> = tag_set.into_iter().collect();
                    merged_tags.sort();
                    let tags_json = serde_json::to_string(&merged_tags).unwrap_or_else(|_| "[]".to_string());
                    let new_id = Uuid::new_v4().to_string();
                    let new_hash = content_hash_hex(&content);

                    tx.execute(
                        "UPDATE memories SET valid_until = ?1, expired_at = ?1, hlc_ts = ?2 WHERE id = ?3",
                        params![now, hlc_str, base_id],
                    )
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                    tx.execute(
                        "INSERT INTO memories
                         (id, title, content, why, normalized_hash, kind, scope_kind, scope_key, tags_json, origin,
                          confidence, valid_from, created_at, pinned, halflife_days, privacy_tag, hlc_ts, origin_peer)
                         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'manual',1.0,?10,?10,?11,?12,?13,?14,?15)",
                        params![
                            new_id,
                            title,
                            content,
                            why,
                            new_hash,
                            base.kind,
                            base.scope_kind,
                            base.scope_key,
                            tags_json,
                            now,
                            base.pinned as i64,
                            base.halflife_days,
                            base.privacy_tag,
                            hlc_str,
                            peer_hex
                        ],
                    )
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                    tx.execute(
                        "UPDATE memories SET superseded_by = ?1 WHERE id = ?2",
                        params![new_id, base_id],
                    )
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                    tx.execute(
                        "UPDATE memories SET deleted_at = ?1, hlc_ts = ?2 WHERE id = ?3",
                        params![now, hlc_str, cid],
                    )
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                    tx.execute(
                        "INSERT OR REPLACE INTO memory_links (src_id, dst_id, rel_type, created_at, hlc_ts, deleted_at)
                         VALUES (?1, ?2, 'supersedes', ?3, ?4, NULL)",
                        params![new_id, base_id, now, hlc_str],
                    )
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                    tx.query_row(
                        &format!("SELECT {MEMORY_SELECT_COLS} FROM memories WHERE id = ?1"),
                        params![new_id],
                        map_memory_entry,
                    )
                    .map_err(|e| CoreError::Runtime(e.to_string()))
                }
                other => Err(CoreError::InvalidInput(format!(
                    "Unknown conflict resolution action: {other}"
                ))),
            }
        })
    }

    pub fn create_link_sync(&self, req: LinkRequest) -> Result<MemoryLink> {
        validate_rel_type(&req.rel_type)?;
        let now = Utc::now().to_rfc3339();
        let hlc_str = self.next_hlc().to_sortable_string();
        let link = MemoryLink {
            src_id: req.src_id,
            dst_id: req.dst_id,
            rel_type: req.rel_type,
            created_at: now,
            hlc_ts: hlc_str,
        };
        let cloned = link.clone();
        self.pool.write_tx_sync(move |tx| {
            tx.execute(
                "INSERT OR REPLACE INTO memory_links (src_id, dst_id, rel_type, created_at, hlc_ts, deleted_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
                params![cloned.src_id, cloned.dst_id, cloned.rel_type, cloned.created_at, cloned.hlc_ts],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(())
        })?;
        Ok(link)
    }

    pub fn delete_link_sync(&self, src_id: &str, dst_id: &str, rel_type: &str) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let hlc_str = self.next_hlc().to_sortable_string();
        let s = src_id.to_string();
        let d = dst_id.to_string();
        let r = rel_type.to_string();
        self.pool.write_tx_sync(move |tx| {
            tx.execute(
                "UPDATE memory_links SET deleted_at = ?1, hlc_ts = ?2 WHERE src_id = ?3 AND dst_id = ?4 AND rel_type = ?5",
                params![now, hlc_str, s, d, r],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(())
        })
    }

    // MARK: - Staging Inbox

    pub fn propose_to_staging_sync(&self, req: ProposeMemoryRequest) -> Result<StagingItem> {
        validate_scope_kind(&req.scope_kind)?;
        validate_memory_kind(&req.kind)?;
        let title_dlp = self.check_dlp_or_block(&req.title, &req.source_kind)?;
        let content_dlp = self.check_dlp_or_block(&req.content, &req.source_kind)?;
        let why_dlp = self.check_dlp_or_block(&req.why, &req.source_kind)?;

        let combined = format!("{}\n{}\n{}", req.title, req.content, req.why);
        let mut risk_flags = scan_prompt_injection(&combined);
        for f in title_dlp
            .risk_flags
            .into_iter()
            .chain(content_dlp.risk_flags)
            .chain(why_dlp.risk_flags)
        {
            if !risk_flags.contains(&f) {
                risk_flags.push(f);
            }
        }
        if req.clock_drift && !risk_flags.iter().any(|f| f == "clock_drift") {
            risk_flags.push("clock_drift".to_string());
        }

        let op = match req.op.as_str() {
            "add" | "update" | "supersede" | "update_core_block" => req.op.clone(),
            _ => "add".to_string(),
        };
        let locked_conflict = if op == "update_core_block" {
            let tid = req.target_id.clone().unwrap_or_default();
            self.pool
                .read_sync(|conn| {
                    let locked: Option<i64> = conn
                        .query_row(
                            "SELECT user_locked FROM core_blocks WHERE id = ?1",
                            params![tid],
                            |r| r.get(0),
                        )
                        .optional()
                        .unwrap_or(None);
                    Ok(locked == Some(1))
                })
                .unwrap_or(false)
        } else {
            false
        };
        if locked_conflict && !risk_flags.iter().any(|f| f == "locked_core_block") {
            risk_flags.push("locked_core_block".to_string());
        }

        let source_kind = match req.source_kind.as_str() {
            "mcp_propose" | "llm_distill" | "lan_sync" | "manual" => req.source_kind.as_str(),
            _ => "mcp_propose",
        };
        let payload = json!({
            "title": title_dlp.sanitized_text,
            "content": content_dlp.sanitized_text,
            "why": why_dlp.sanitized_text,
            "kind": req.kind,
            "scope_kind": req.scope_kind,
            "scope_key": req.scope_key.trim(),
            "tags": req.tags,
        });
        self.insert_staging_inner(
            source_kind,
            &req.source_ref,
            &op,
            req.target_id.as_deref(),
            payload,
            risk_flags,
            locked_conflict,
            req.clock_drift,
        )
    }

    /// Mark an entry (or core block) as `local_only` so it is never synced outbound.
    pub fn mark_entry_local_only_sync(&self, id: &str) -> Result<()> {
        let target = id.to_string();
        let hlc = self.next_hlc().to_sortable_string();
        let now = Utc::now().to_rfc3339();
        self.pool.write_tx_sync(move |tx| {
            let m_changed = tx
                .execute(
                    "UPDATE memories SET privacy_tag = 'local_only', hlc_ts = ?1 WHERE id = ?2",
                    params![hlc, target],
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let cb_changed = tx
                .execute(
                    "UPDATE core_blocks SET privacy_tag = 'local_only', hlc_ts = ?1, updated_at = ?2 WHERE id = ?3",
                    params![hlc, now, target],
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            if m_changed == 0 && cb_changed == 0 {
                return Err(CoreError::NotFound(format!("Memory record not found: {target}")));
            }
            Ok(())
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert_staging_inner(
        &self,
        source_kind: &str,
        source_ref: &str,
        proposed_op: &str,
        target_memory_id: Option<&str>,
        payload: Value,
        risk_flags: Vec<String>,
        locked_block_conflict: bool,
        clock_drift: bool,
    ) -> Result<StagingItem> {
        let staging_id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let sk = source_kind.to_string();
        let sr = source_ref.to_string();
        let op = proposed_op.to_string();
        let tid = target_memory_id.map(ToOwned::to_owned);
        let payload_json = serde_json::to_string(&payload)?;
        let flags_json = serde_json::to_string(&risk_flags)?;

        let (item, pending_count, inserted_new) = self.pool.write_tx_sync(move |tx| {
            if sk == "lan_sync" {
                let existing: Option<StagingItem> = tx
                    .query_row(
                        "SELECT staging_id, source_kind, source_ref, proposed_op, target_memory_id, payload_json,
                                risk_flags_json, locked_block_conflict, clock_drift, status, created_at, decided_at
                         FROM memory_staging
                         WHERE status = 'pending' AND source_kind = 'lan_sync'
                           AND target_memory_id IS ?1 AND payload_json = ?2
                         LIMIT 1",
                        params![tid, payload_json],
                        map_staging_row,
                    )
                    .optional()
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                if let Some(dup) = existing {
                    let pending: i64 = tx
                        .query_row(
                            "SELECT COUNT(*) FROM memory_staging WHERE status = 'pending'",
                            [],
                            |r| r.get(0),
                        )
                        .map_err(|e| CoreError::Runtime(e.to_string()))?;
                    return Ok((dup, pending as usize, false));
                }
            }

            tx.execute(
                "INSERT INTO memory_staging
                 (staging_id, source_kind, source_ref, proposed_op, target_memory_id, payload_json,
                  risk_flags_json, locked_block_conflict, clock_drift, status, created_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'pending',?10)",
                params![
                    staging_id,
                    sk,
                    sr,
                    op,
                    tid,
                    payload_json,
                    flags_json,
                    locked_block_conflict as i64,
                    clock_drift as i64,
                    now
                ],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;

            let pending: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM memory_staging WHERE status = 'pending'",
                    [],
                    |r| r.get(0),
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let item = tx
                .query_row(
                    "SELECT staging_id, source_kind, source_ref, proposed_op, target_memory_id, payload_json,
                            risk_flags_json, locked_block_conflict, clock_drift, status, created_at, decided_at
                     FROM memory_staging WHERE staging_id = ?1",
                    params![staging_id],
                    map_staging_row,
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok((item, pending as usize, true))
        })?;

        if inserted_new {
            self.emit(DaemonEvent::MemoryStagingUpdated { pending_count });
        }
        Ok(item)
    }

    pub fn list_staging_sync(&self, source_kind: Option<&str>) -> Result<Vec<StagingItem>> {
        let sk = source_kind.map(ToOwned::to_owned);
        self.pool.read_sync(|conn| {
            let mut items = Vec::new();
            if let Some(filter) = sk {
                let mut stmt = conn
                    .prepare(
                        "SELECT staging_id, source_kind, source_ref, proposed_op, target_memory_id, payload_json,
                                risk_flags_json, locked_block_conflict, clock_drift, status, created_at, decided_at
                         FROM memory_staging WHERE status = 'pending' AND source_kind = ?1 ORDER BY created_at DESC",
                    )
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                for r in stmt
                    .query_map(params![filter], map_staging_row)
                    .map_err(|e| CoreError::Runtime(e.to_string()))?
                    .flatten()
                {
                    items.push(r);
                }
            } else {
                let mut stmt = conn
                    .prepare(
                        "SELECT staging_id, source_kind, source_ref, proposed_op, target_memory_id, payload_json,
                                risk_flags_json, locked_block_conflict, clock_drift, status, created_at, decided_at
                         FROM memory_staging WHERE status = 'pending' ORDER BY created_at DESC",
                    )
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                for r in stmt
                    .query_map([], map_staging_row)
                    .map_err(|e| CoreError::Runtime(e.to_string()))?
                    .flatten()
                {
                    items.push(r);
                }
            }
            Ok(items)
        })
    }

    pub fn decide_staging_sync(
        &self,
        staging_id: &str,
        req: DecideStagingRequest,
    ) -> Result<StagingItem> {
        if let Some(ref t) = req.edited_title {
            self.check_dlp_or_block(t, "staging_edit")?;
        }
        if let Some(ref c) = req.edited_content {
            self.check_dlp_or_block(c, "staging_edit")?;
        }
        if let Some(ref w) = req.edited_why {
            self.check_dlp_or_block(w, "staging_edit")?;
        }

        let sid = staging_id.to_string();
        let now = Utc::now().to_rfc3339();
        let hlc_str = self.next_hlc().to_sortable_string();
        let peer_hex = hex::encode(self.local_peer_id);

        let (item, pending_count) = self.pool.write_tx_sync(move |tx| {
            let st = tx
                .query_row(
                    "SELECT staging_id, source_kind, source_ref, proposed_op, target_memory_id, payload_json,
                            risk_flags_json, locked_block_conflict, clock_drift, status, created_at, decided_at
                     FROM memory_staging WHERE staging_id = ?1",
                    params![sid],
                    map_staging_row,
                )
                .optional()
                .map_err(|e| CoreError::Runtime(e.to_string()))?
                .ok_or_else(|| CoreError::NotFound(format!("Staging item not found: {sid}")))?;

            let new_status = match req.action.as_str() {
                "reject" => {
                    record_audit(tx, "staging_rejected", &st.proposed_op, &st.source_kind);
                    "rejected"
                }
                "approve" | "edit_and_approve" => {
                    let payload = &st.payload;
                    let title = req
                        .edited_title
                        .or_else(|| payload.get("title").and_then(Value::as_str).map(ToOwned::to_owned))
                        .unwrap_or_default();
                    let content = req
                        .edited_content
                        .or_else(|| payload.get("content").and_then(Value::as_str).map(ToOwned::to_owned))
                        .unwrap_or_default();
                    let why = req
                        .edited_why
                        .or_else(|| payload.get("why").and_then(Value::as_str).map(ToOwned::to_owned))
                        .unwrap_or_default();
                    let kind = req
                        .edited_kind
                        .or_else(|| payload.get("kind").and_then(Value::as_str).map(ToOwned::to_owned))
                        .unwrap_or_else(|| "fact".to_string());
                    let scope_kind = req
                        .edited_scope_kind
                        .or_else(|| payload.get("scope_kind").and_then(Value::as_str).map(ToOwned::to_owned))
                        .unwrap_or_else(|| "global".to_string());
                    let scope_key = req
                        .edited_scope_key
                        .or_else(|| payload.get("scope_key").and_then(Value::as_str).map(ToOwned::to_owned))
                        .unwrap_or_default();
                    let tags: Vec<String> = req.edited_tags.unwrap_or_else(|| {
                        payload
                            .get("tags")
                            .and_then(|v| serde_json::from_value(v.clone()).ok())
                            .unwrap_or_default()
                    });
                    let tags_json = serde_json::to_string(&tags).unwrap_or_else(|_| "[]".to_string());

                    if st.proposed_op == "update_core_block" {
                        if let Some(ref block_id) = st.target_memory_id {
                            let other_bytes: usize = tx
                                .query_row(
                                    "SELECT COALESCE(SUM(length(CAST(content AS BLOB))), 0) FROM core_blocks WHERE deleted_at IS NULL AND id != ?1",
                                    params![block_id],
                                    |r| r.get::<_, i64>(0),
                                )
                                .map_err(|e| CoreError::Runtime(e.to_string()))? as usize;
                            if other_bytes + content.len() > CORE_BUDGET_BYTES {
                                return Err(CoreError::CoreBudgetExceeded(
                                    "Approving this block update would exceed 8192 B budget".to_string(),
                                ));
                            }
                            tx.execute(
                                "UPDATE core_blocks SET content = ?1, hlc_ts = ?2, updated_at = ?3 WHERE id = ?4",
                                params![content, hlc_str, now, block_id],
                            )
                            .map_err(|e| CoreError::Runtime(e.to_string()))?;
                        }
                    } else {
                        let new_id = Uuid::new_v4().to_string();
                        let hash = content_hash_hex(&content);
                        let halflife = default_halflife_days(&kind);
                        let origin = match st.source_kind.as_str() {
                            "mcp_propose" | "llm_distill" | "lan_sync" => st.source_kind.as_str(),
                            _ => "manual",
                        };

                        if st.proposed_op == "supersede" || st.proposed_op == "update" {
                            if let Some(ref old_id) = st.target_memory_id {
                                tx.execute(
                                    "UPDATE memories SET valid_until = ?1, expired_at = ?1, hlc_ts = ?2 WHERE id = ?3",
                                    params![now, hlc_str, old_id],
                                )
                                .map_err(|e| CoreError::Runtime(e.to_string()))?;
                            }
                        }
                        tx.execute(
                            "INSERT OR IGNORE INTO memories
                             (id, title, content, why, normalized_hash, kind, scope_kind, scope_key, tags_json, origin,
                              confidence, valid_from, created_at, pinned, halflife_days, privacy_tag, hlc_ts, origin_peer)
                             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,1.0,?11,?11,0,?12,'syncable',?13,?14)",
                            params![
                                new_id,
                                title,
                                content,
                                why,
                                hash,
                                kind,
                                scope_kind,
                                scope_key,
                                tags_json,
                                origin,
                                now,
                                halflife,
                                hlc_str,
                                peer_hex
                            ],
                        )
                        .map_err(|e| CoreError::Runtime(e.to_string()))?;

                        if (st.proposed_op == "supersede" || st.proposed_op == "update")
                            && st.target_memory_id.is_some()
                        {
                            let old_id = st.target_memory_id.clone().unwrap();
                            let _ = tx.execute(
                                "UPDATE memories SET superseded_by = ?1 WHERE id = ?2",
                                params![new_id, old_id],
                            );
                            let _ = tx.execute(
                                "INSERT OR REPLACE INTO memory_links (src_id, dst_id, rel_type, created_at, hlc_ts, deleted_at)
                                 VALUES (?1, ?2, 'supersedes', ?3, ?4, NULL)",
                                params![new_id, old_id, now, hlc_str],
                            );
                        }
                    }
                    "approved"
                }
                other => {
                    return Err(CoreError::InvalidInput(format!(
                        "Unknown staging decision: {other}"
                    )))
                }
            };

            tx.execute(
                "UPDATE memory_staging SET status = ?1, decided_at = ?2 WHERE staging_id = ?3",
                params![new_status, now, sid],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;

            let pending: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM memory_staging WHERE status = 'pending'",
                    [],
                    |r| r.get(0),
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let updated = tx
                .query_row(
                    "SELECT staging_id, source_kind, source_ref, proposed_op, target_memory_id, payload_json,
                            risk_flags_json, locked_block_conflict, clock_drift, status, created_at, decided_at
                     FROM memory_staging WHERE staging_id = ?1",
                    params![sid],
                    map_staging_row,
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok((updated, pending as usize))
        })?;

        self.emit(DaemonEvent::MemoryStagingUpdated { pending_count });
        Ok(item)
    }

    /// HARD RULE: only approves items with ZERO risk flags, NO locked block conflict, and NO clock drift.
    pub fn approve_safe_batch_sync(&self) -> Result<ApproveSafeBatchResponse> {
        let pending = self.list_staging_sync(None)?;
        let mut approved_ids = Vec::new();
        let mut skipped_reasons = Vec::new();

        for item in pending {
            if !item.risk_flags.is_empty() || item.locked_block_conflict || item.clock_drift {
                skipped_reasons.push(format!(
                    "{}: {}",
                    item.staging_id,
                    if !item.risk_flags.is_empty() {
                        item.risk_flags.join(",")
                    } else if item.locked_block_conflict {
                        "locked_core_block".to_string()
                    } else {
                        "clock_drift".to_string()
                    }
                ));
                continue;
            }
            match self.decide_staging_sync(
                &item.staging_id,
                DecideStagingRequest {
                    action: "approve".to_string(),
                    edited_title: None,
                    edited_content: None,
                    edited_why: None,
                    edited_kind: None,
                    edited_scope_kind: None,
                    edited_scope_key: None,
                    edited_tags: None,
                },
            ) {
                Ok(_) => approved_ids.push(item.staging_id),
                Err(e) => skipped_reasons.push(format!("{}: {}", item.staging_id, e)),
            }
        }

        Ok(ApproveSafeBatchResponse {
            approved_count: approved_ids.len(),
            skipped_count: skipped_reasons.len(),
            approved_ids,
            skipped_reasons,
        })
    }

    // MARK: - 30-Day Sync Batch Rollback

    pub fn list_sync_batches_sync(&self) -> Result<Vec<SyncBatchSummary>> {
        self.pool.read_sync(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT batch_id, from_peer, applied_at, item_count, rolled_back_at
                     FROM memory_sync_batches ORDER BY applied_at DESC LIMIT 100",
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let out = stmt
                .query_map([], |r| {
                    Ok(SyncBatchSummary {
                        batch_id: r.get(0)?,
                        from_peer: r.get(1)?,
                        applied_at: r.get(2)?,
                        item_count: r.get::<_, i64>(3)?.max(0) as usize,
                        rolled_back_at: r.get(4)?,
                    })
                })
                .map_err(|e| CoreError::Runtime(e.to_string()))?
                .flatten()
                .collect();
            Ok(out)
        })
    }

    pub fn rollback_sync_batch_sync(&self, batch_id: &str) -> Result<SyncBatchSummary> {
        let bid = batch_id.to_string();
        let now = Utc::now().to_rfc3339();
        let summary = self.pool.write_tx_sync(move |tx| {
            let row: Option<(String, String, String, i64, Option<String>)> = tx
                .query_row(
                    "SELECT from_peer, applied_at, preimage_json, item_count, rolled_back_at
                     FROM memory_sync_batches WHERE batch_id = ?1",
                    params![bid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let (from_peer, applied_at, preimage_json, item_count, rolled_back_at) = row
                .ok_or_else(|| CoreError::NotFound(format!("Sync batch not found: {bid}")))?;
            if rolled_back_at.is_some() {
                return Err(CoreError::Conflict("Batch was already rolled back".to_string()));
            }

            let pre: Value = serde_json::from_str(&preimage_json)
                .map_err(|e| CoreError::Serde(format!("Corrupt preimage: {e}")))?;

            // Remove newly inserted memory rows and restore modified rows.
            if let Some(inserted) = pre.get("inserted_memory_ids").and_then(Value::as_array) {
                for id in inserted.iter().filter_map(Value::as_str) {
                    let _ = tx.execute("DELETE FROM memories WHERE id = ?1", params![id]);
                }
            }
            if let Some(prev_memories) = pre.get("previous_memories").and_then(Value::as_array) {
                for v in prev_memories {
                    if let Ok(m) = serde_json::from_value::<MemoryEntry>(v.clone()) {
                        let tags_json = serde_json::to_string(&m.tags).unwrap_or_else(|_| "[]".to_string());
                        let _ = tx.execute(
                            "INSERT OR REPLACE INTO memories
                             (id, title, content, why, normalized_hash, kind, scope_kind, scope_key, tags_json, origin,
                              source_session_id, confidence, valid_from, valid_until, created_at, expired_at, superseded_by,
                              access_count, last_accessed_at, pinned, halflife_days, privacy_tag, hlc_ts, origin_peer,
                              conflict_of, deleted_at)
                             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26)",
                            params![
                                m.id, m.title, m.content, m.why, m.normalized_hash, m.kind, m.scope_kind,
                                m.scope_key, tags_json, m.origin, m.source_session_id, m.confidence,
                                m.valid_from, m.valid_until, m.created_at, m.expired_at, m.superseded_by,
                                m.access_count, m.last_accessed_at, m.pinned as i64, m.halflife_days,
                                m.privacy_tag, m.hlc_ts, m.origin_peer, m.conflict_of, m.deleted_at
                            ],
                        );
                    }
                }
            }
            if let Some(inserted) = pre.get("inserted_core_block_ids").and_then(Value::as_array) {
                for id in inserted.iter().filter_map(Value::as_str) {
                    let _ = tx.execute("DELETE FROM core_blocks WHERE id = ?1", params![id]);
                }
            }
            if let Some(prev_blocks) = pre.get("previous_core_blocks").and_then(Value::as_array) {
                for v in prev_blocks {
                    if let Ok(b) = serde_json::from_value::<CoreBlock>(v.clone()) {
                        let _ = tx.execute(
                            "INSERT OR REPLACE INTO core_blocks
                             (id, label, scope_kind, scope_key, content, byte_limit, user_locked, priority, privacy_tag, hlc_ts, origin_peer, updated_at, deleted_at)
                             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,NULL)",
                            params![
                                b.id, b.label, b.scope_kind, b.scope_key, b.content, b.byte_limit as i64,
                                b.user_locked as i64, b.priority, b.privacy_tag, b.hlc_ts, b.origin_peer, b.updated_at
                            ],
                        );
                    }
                }
            }

            tx.execute(
                "UPDATE memory_sync_batches SET rolled_back_at = ?1 WHERE batch_id = ?2",
                params![now, bid],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;

            Ok(SyncBatchSummary {
                batch_id: bid,
                from_peer,
                applied_at,
                item_count: item_count.max(0) as usize,
                rolled_back_at: Some(now),
            })
        })?;

        self.emit(DaemonEvent::MemorySyncBatchRolledBack {
            batch_id: summary.batch_id.clone(),
        });
        Ok(summary)
    }

    // MARK: - Phase 4 Reserved Helpers (Read-only hints & lint)

    pub fn lint_memories_sync(&self) -> Result<MemoryLintReport> {
        self.pool.read_sync(|conn| {
            let mut stmt = conn
                .prepare("SELECT src_id, dst_id FROM memory_links WHERE rel_type = 'contradicts' AND deleted_at IS NULL")
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let pairs: Vec<(String, String)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(|e| CoreError::Runtime(e.to_string()))?
                .flatten()
                .collect();

            let expired_unsuperseded: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM memories WHERE valid_until IS NOT NULL AND superseded_by IS NULL AND deleted_at IS NULL",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);

            let dup_groups: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM (SELECT normalized_hash FROM memories WHERE deleted_at IS NULL GROUP BY normalized_hash HAVING COUNT(*) > 1)",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);

            Ok(MemoryLintReport {
                contradiction_count: pairs.len(),
                contradiction_pairs: pairs,
                expired_unsuperseded_count: expired_unsuperseded as usize,
                duplicate_hash_groups: dup_groups as usize,
            })
        })
    }

    pub fn list_distill_jobs_sync(&self) -> Result<Vec<DistillJobInfo>> {
        self.pool.read_sync(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT kind, job_key, status, retry_remaining, last_error, input_watermark, last_success_watermark
                     FROM distill_jobs LIMIT 100",
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let jobs = stmt
                .query_map([], |r| {
                    Ok(DistillJobInfo {
                        kind: r.get(0)?,
                        job_key: r.get(1)?,
                        status: r.get(2)?,
                        retry_remaining: r.get(3)?,
                        last_error: r.get(4)?,
                        input_watermark: r.get(5)?,
                        last_success_watermark: r.get(6)?,
                    })
                })
                .map_err(|e| CoreError::Runtime(e.to_string()))?
                .flatten()
                .collect();
            Ok(jobs)
        })
    }

    pub fn build_phase4_hint(model_names: &[String]) -> Phase4HintStatus {
        let mut embedding_models = Vec::new();
        let mut distill_models = Vec::new();
        for name in model_names {
            let low = name.to_lowercase();
            if low.contains("embed")
                || low.contains("bge-")
                || low.contains("bge:")
                || low.contains("nomic-embed")
                || low.contains("mxbai-embed")
            {
                embedding_models.push(name.clone());
            } else if low.contains("4b")
                || low.contains("7b")
                || low.contains("8b")
                || low.contains("9b")
            {
                distill_models.push(name.clone());
            }
        }
        let note = if !embedding_models.is_empty() || !distill_models.is_empty() {
            "Detected local candidate models in Model Hub. Phase 4 remains OFF by default; no background indexing or distillation runs automatically.".to_string()
        } else {
            "Phase 4 enhancements are OFF by default (no extra dependencies bundled).".to_string()
        };
        Phase4HintStatus {
            enabled: false,
            detected_embedding_models: embedding_models,
            detected_distill_models: distill_models,
            note,
        }
    }
}

fn query_core_blocks(conn: &Connection) -> Result<CoreBlocksResponse> {
    let mut stmt = conn
        .prepare(
            "SELECT id, label, scope_kind, scope_key, content, byte_limit, user_locked, priority, privacy_tag, hlc_ts, origin_peer, updated_at
             FROM core_blocks WHERE deleted_at IS NULL ORDER BY priority ASC, label ASC",
        )
        .map_err(|e| CoreError::Runtime(e.to_string()))?;
    let blocks: Vec<CoreBlock> = stmt
        .query_map([], map_core_block)
        .map_err(|e| CoreError::Runtime(e.to_string()))?
        .flatten()
        .collect();
    let used_bytes: usize = blocks.iter().map(|b| b.byte_len).sum();
    let estimated_tokens = blocks.iter().map(|b| estimate_tokens(&b.content)).sum();
    let status = if used_bytes > CORE_BUDGET_BYTES {
        "exceeded"
    } else if used_bytes * 100 > CORE_BUDGET_BYTES * 75 {
        "warning"
    } else {
        "ok"
    }
    .to_string();
    Ok(CoreBlocksResponse {
        blocks,
        used_bytes,
        budget_bytes: CORE_BUDGET_BYTES,
        estimated_tokens,
        status,
    })
}

fn query_memories(conn: &Connection, query: &MemoryQuery) -> Result<Vec<MemoryEntry>> {
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let mut where_clauses = vec!["m.deleted_at IS NULL".to_string(), "m.conflict_of IS NULL".to_string()];
    let mut params_vec: Vec<rusqlite::types::Value> = Vec::new();

    if let Some(ref as_of) = query.as_of.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        // Accept YYYY-MM-DD (compare end-of-day) or full RFC3339.
        let normalized_as_of = if as_of.len() == 10 {
            format!("{as_of}T23:59:59Z")
        } else {
            as_of.to_string()
        };
        where_clauses.push("m.valid_from <= ?".to_string());
        params_vec.push(rusqlite::types::Value::Text(normalized_as_of.clone()));
        where_clauses.push("(m.valid_until IS NULL OR m.valid_until > ?)".to_string());
        params_vec.push(rusqlite::types::Value::Text(normalized_as_of));
    } else if !query.include_superseded {
        where_clauses.push("m.valid_until IS NULL".to_string());
    }

    if let Some(ref sk) = query.scope_kind.as_deref().filter(|s| !s.is_empty()) {
        where_clauses.push("m.scope_kind = ?".to_string());
        params_vec.push(rusqlite::types::Value::Text(sk.to_string()));
    }
    if let Some(ref key) = query.scope_key.as_deref().filter(|s| !s.is_empty()) {
        where_clauses.push("m.scope_key = ?".to_string());
        params_vec.push(rusqlite::types::Value::Text(key.to_string()));
    }
    if let Some(ref k) = query.kind.as_deref().filter(|s| !s.is_empty()) {
        where_clauses.push("m.kind = ?".to_string());
        params_vec.push(rusqlite::types::Value::Text(k.to_string()));
    }
    if let Some(ref p) = query.privacy_tag.as_deref().filter(|s| !s.is_empty()) {
        where_clauses.push("m.privacy_tag = ?".to_string());
        params_vec.push(rusqlite::types::Value::Text(p.to_string()));
    }

    let q_trimmed = query.q.as_deref().map(str::trim).unwrap_or("");
    let (fts_terms, short_terms) = split_search_terms(q_trimmed);

    let mut join_fts = false;
    if !fts_terms.is_empty() {
        join_fts = true;
        let match_expr = fts_terms
            .iter()
            .map(|t| escape_fts5_phrase(t))
            .collect::<Vec<_>>()
            .join(" AND ");
        where_clauses.push("memories_fts MATCH ?".to_string());
        params_vec.push(rusqlite::types::Value::Text(match_expr));
    }
    for term in &short_terms {
        let pat = escape_like_pattern(term);
        where_clauses.push(
            "(lower(m.title) LIKE lower(?) ESCAPE '\\' OR lower(m.content) LIKE lower(?) ESCAPE '\\' OR lower(m.why) LIKE lower(?) ESCAPE '\\' OR lower(m.tags_json) LIKE lower(?) ESCAPE '\\')"
                .to_string(),
        );
        for _ in 0..4 {
            params_vec.push(rusqlite::types::Value::Text(pat.clone()));
        }
    }

    let cols = MEMORY_SELECT_COLS
        .split(',')
        .map(|c| format!("m.{}", c.trim()))
        .collect::<Vec<_>>()
        .join(", ");
    let from_sql = if join_fts {
        "FROM memories m JOIN memories_fts ON memories_fts.rowid = m.rowid"
    } else {
        "FROM memories m"
    };
    let bm25_expr = if join_fts {
        "bm25(memories_fts)"
    } else {
        "0.0"
    };
    let sql = format!(
        "SELECT {cols}, {bm25_expr} AS bm25_score {from_sql} WHERE {} LIMIT ?",
        where_clauses.join(" AND ")
    );
    params_vec.push(rusqlite::types::Value::Integer((limit * 2) as i64));

    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| CoreError::Runtime(format!("Memory search SQL error: {e}")))?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(params_vec), |r| {
            let mut entry = map_memory_entry(r)?;
            let bm25: f64 = r.get(26).unwrap_or(0.0);
            let relevance = if join_fts {
                1.0 / (1.0 + bm25.abs())
            } else {
                1.0
            };
            let usage = compute_usage_boost(entry.access_count);
            let scope_w = compute_scope_weight(
                &entry.scope_kind,
                &entry.scope_key,
                query.active_project.as_deref(),
                query.active_agent.as_deref(),
                query.active_site.as_deref(),
            );
            entry.score = relevance * entry.decay_factor * usage * scope_w * entry.confidence;
            Ok(entry)
        })
        .map_err(|e| CoreError::Runtime(e.to_string()))?;

    let mut conflict_bases: HashSet<String> = HashSet::new();
    if let Ok(mut c_stmt) = conn.prepare(
        "SELECT DISTINCT conflict_of FROM memories WHERE conflict_of IS NOT NULL AND deleted_at IS NULL",
    ) {
        if let Ok(c_rows) = c_stmt.query_map([], |r| r.get::<_, String>(0)) {
            for b in c_rows.flatten() {
                conflict_bases.insert(b);
            }
        }
    }
    let mut contradiction_ids: HashSet<String> = HashSet::new();
    if let Ok(mut l_stmt) = conn.prepare(
        "SELECT src_id, dst_id FROM memory_links WHERE rel_type = 'contradicts' AND deleted_at IS NULL",
    ) {
        if let Ok(l_rows) = l_stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
            for (s, d) in l_rows.flatten() {
                contradiction_ids.insert(s);
                contradiction_ids.insert(d);
            }
        }
    }

    let mut results = Vec::new();
    for mut e in rows.flatten() {
        e.has_conflict = conflict_bases.contains(&e.id);
        e.has_contradiction = contradiction_ids.contains(&e.id);
        results.push(e);
    }

    results.sort_by(|a, b| {
        b.pinned
            .cmp(&a.pinned)
            .then_with(|| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal))
            .then_with(|| b.created_at.cmp(&a.created_at))
    });
    results.truncate(limit);
    Ok(results)
}
