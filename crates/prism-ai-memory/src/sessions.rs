// SPDX-License-Identifier: MIT

use crate::schema::{
    escape_fts5_phrase, escape_like_pattern, estimate_tokens, split_search_terms,
    DROP_SESSIONS_CACHE_SQL, SESSIONS_MIGRATIONS,
};
use chrono::{DateTime, Duration as ChronoDuration, NaiveDateTime, Utc};
use prism_ai_core::db::{DbPool, DbProfile};
use prism_ai_core::paths::harden_dir_permissions_0700;
use prism_ai_core::redact::scan_and_redact_dlp;
use prism_ai_core::{AppPaths, CoreError, DaemonEvent, Result};
use rusqlite::types::ValueRef;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Instant, UNIX_EPOCH};
use tokio::sync::broadcast;
use uuid::Uuid;
use walkdir::WalkDir;

const MAX_HANDOFF_TOKENS: usize = 1500;
const SSE_THROTTLE_MS: u64 = 200;
const CURSOR_SIG_PREFIX: &str = "v2:";
const MAX_JSONL_LINE_BYTES: usize = 200_000;
const MAX_FTS_BODY_CHARS: usize = 32_000;
const MAX_ANTIGRAVITY_SUMMARY_ROWS: usize = 500;

// MARK: - DTOs

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionSourceInfo {
    pub tool_id: String,
    pub display_name: String,
    pub enabled: bool,
    pub detected: bool,
    pub resolved_path: Option<String>,
    pub export_paths: Vec<String>,
    pub indexed_count: usize,
    pub last_scan_at: Option<String>,
    pub last_error: Option<String>,
    pub is_export_only: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct PatchSessionSourceRequest {
    pub enabled: Option<bool>,
    pub clear_cache_on_disable: Option<bool>,
    pub export_paths: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanSessionsReport {
    pub scanned_tools: usize,
    pub scanned_files: usize,
    pub skipped_blacklisted: usize,
    pub indexed_sessions: usize,
    pub warnings: Vec<String>,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SessionSearchQuery {
    pub q: Option<String>,
    pub tool: Option<String>,
    pub days: Option<i64>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionSearchHit {
    pub session_id: String,
    pub tool_id: String,
    pub title: String,
    pub project: String,
    pub updated_at: String,
    pub message_count: i64,
    pub origin_peer: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionChunkDTO {
    pub chunk_index: i64,
    pub role: String,
    pub content: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionDetail {
    pub session_id: String,
    pub tool_id: String,
    pub external_id: String,
    pub title: String,
    pub project: String,
    pub started_at: String,
    pub updated_at: String,
    pub message_count: i64,
    pub origin_peer: String,
    pub chunks: Vec<SessionChunkDTO>,
    pub total_chars_returned: usize,
    pub has_more: bool,
    pub next_from: Option<i64>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct HandoffRequest {
    #[serde(default = "default_handoff_mode")]
    pub mode: String, // "deterministic" | "ollama_refine"
    #[serde(default = "default_true")]
    pub redact_paths: bool,
}

fn default_handoff_mode() -> String {
    "deterministic".to_string()
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionHandoff {
    pub session_id: String,
    pub goal: String,
    pub decisions: Vec<String>,
    pub modified_files: Vec<String>,
    pub open_todos: Vec<String>,
    pub constraints_and_pitfalls: Vec<String>,
    pub source_session_ref: String,
    pub token_estimate: usize,
    pub mode: String,
    pub markdown: String,
    pub generated_at: String,
}

// MARK: - Security blacklists

pub fn is_openbot_db_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_lowercase();
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    name == "openbot.db"
        || name == "openbot.db-wal"
        || name == "openbot.db-shm"
        || lower.ends_with("/openbot.db")
        || lower.ends_with("\\openbot.db")
}

pub fn is_blacklisted_file(path: &Path) -> bool {
    if is_openbot_db_path(path) {
        return true;
    }
    let Some(name) = path.file_name().map(|s| s.to_string_lossy().to_lowercase()) else {
        return false;
    };
    name == "auth.json"
        || name.contains("oauth")
        || name == "antigravity-oauth-token"
        || name == "openbot-token-imported"
        || name.ends_with(".lock")
        || name == ".env"
        || name.starts_with(".env.")
        || name.ends_with(".pem")
        || name.ends_with(".key")
        || name.starts_with("id_rsa")
        || name.starts_with("id_ed25519")
}

fn redact_text_for_session(raw: &str) -> String {
    let dlp = scan_and_redact_dlp(raw);
    if dlp.blocked_private_key {
        "[BLOCKED_BY_PRISMAI:PRIVATE_KEY]".to_string()
    } else {
        dlp.sanitized_text
    }
}

fn redact_home_paths(text: &str) -> String {
    let mut out = text.to_string();
    if let Ok(re) = regex::Regex::new(r"/Users/[^/\s]+/") {
        out = re.replace_all(&out, "~/").into_owned();
    }
    if let Ok(re) = regex::Regex::new(r"/home/[^/\s]+/") {
        out = re.replace_all(&out, "~/").into_owned();
    }
    if let Ok(re) = regex::Regex::new(r"C:\\Users\\[^\\\s]+\\") {
        out = re.replace_all(&out, "~\\").into_owned();
    }
    out
}

pub(crate) fn codex_source_roots(home: &Path, codex_home_override: Option<&str>) -> Vec<PathBuf> {
    let base = codex_home_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".codex"));
    vec![base.join("sessions"), base.join("archived_sessions")]
}

pub(crate) fn antigravity_source_roots(home: &Path) -> Vec<PathBuf> {
    vec![
        home.join(".gemini/antigravity"),
        home.join(".gemini/antigravity-acp"),
        home.join(".gemini/antigravity-cli"),
        home.join(".gemini/antigravity-cli-acp"),
    ]
}

fn default_source_paths(paths: &AppPaths, tool_id: &str) -> Vec<PathBuf> {
    let home = &paths.home_dir;
    match tool_id {
        "claude" => {
            if let Ok(dir) = std::env::var("CLAUDE_CONFIG_DIR") {
                if !dir.trim().is_empty() {
                    return vec![PathBuf::from(dir).join("projects")];
                }
            }
            vec![home.join(".claude").join("projects")]
        }
        "codex" => {
            let override_dir = std::env::var("CODEX_HOME").ok();
            codex_source_roots(home, override_dir.as_deref())
        }
        "antigravity" => antigravity_source_roots(home),
        "opencode" => {
            if let Ok(db) = std::env::var("OPENCODE_DB") {
                if !db.trim().is_empty() {
                    return vec![PathBuf::from(db)];
                }
            }
            if cfg!(target_os = "windows") {
                vec![
                    home.join(".local/share/opencode/opencode.db"),
                    home.join("AppData/Local/opencode/opencode.db"),
                ]
            } else {
                vec![home.join(".local/share/opencode/opencode.db")]
            }
        }
        "cursor" => {
            if cfg!(target_os = "macos") {
                vec![home.join("Library/Application Support/Cursor/User/globalStorage/state.vscdb")]
            } else if cfg!(target_os = "windows") {
                vec![home.join("AppData/Roaming/Cursor/User/globalStorage/state.vscdb")]
            } else {
                vec![home.join(".config/Cursor/User/globalStorage/state.vscdb")]
            }
        }
        "openbot" => vec![home.join("OpenBot/Shared")],
        _ => Vec::new(),
    }
}

fn file_meta_sig(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some(format!("{}:{mtime}", meta.len()))
}

fn file_signature(path: &Path) -> Option<String> {
    Some(format!("{CURSOR_SIG_PREFIX}{}", file_meta_sig(path)?))
}

fn sqlite_trio_signature(db_path: &Path) -> Option<String> {
    let main_sig = file_meta_sig(db_path)?;
    let wal_path = PathBuf::from(format!("{}-wal", db_path.to_string_lossy()));
    let shm_path = PathBuf::from(format!("{}-shm", db_path.to_string_lossy()));
    let wal_sig = file_meta_sig(&wal_path).unwrap_or_else(|| "none".to_string());
    let shm_sig = file_meta_sig(&shm_path).unwrap_or_else(|| "none".to_string());
    Some(format!("{CURSOR_SIG_PREFIX}sqlite:{main_sig}|{wal_sig}|{shm_sig}"))
}

fn file_mtime_rfc3339(path: &Path) -> Option<String> {
    let modified = fs::metadata(path).ok()?.modified().ok()?;
    Some(DateTime::<Utc>::from(modified).to_rfc3339())
}

fn normalize_epoch_timestamp(v: i64) -> Option<String> {
    if v >= 1_000_000_000_000 {
        DateTime::from_timestamp_millis(v).map(|dt| dt.to_rfc3339())
    } else if v >= 1_000_000_000 {
        DateTime::from_timestamp(v, 0).map(|dt| dt.to_rfc3339())
    } else {
        None
    }
}

pub(crate) fn normalize_timestamp_rfc3339(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc).to_rfc3339());
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 19 && bytes[10] == b' ' {
        let mut fixed = trimmed.to_string();
        fixed.replace_range(10..11, "T");
        if let Ok(dt) = DateTime::parse_from_rfc3339(&fixed) {
            return Some(dt.with_timezone(&Utc).to_rfc3339());
        }
    }
    for fmt in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            return Some(naive.and_utc().to_rfc3339());
        }
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(num) = trimmed.parse::<i64>() {
            return normalize_epoch_timestamp(num);
        }
    }
    None
}

fn normalize_json_timestamp(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => normalize_timestamp_rfc3339(s),
        Value::Number(n) => n.as_i64().and_then(normalize_epoch_timestamp),
        _ => None,
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn extract_project_from_path(raw: &str) -> Option<String> {
    let cleaned = raw.trim().trim_end_matches(['/', '\\']);
    if cleaned.is_empty() {
        return None;
    }
    let name = Path::new(cleaned).file_name()?.to_string_lossy();
    let redacted = redact_text_for_session(&name);
    let trimmed = redacted.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(truncate_chars(trimmed, 80))
    }
}

fn extract_project_from_workspace_uris(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidates: Vec<String> = if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<String>>(trimmed).unwrap_or_default()
    } else {
        trimmed
            .split([',', '\n'])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    };
    for cand in candidates {
        let stripped = cand
            .strip_prefix("file://")
            .unwrap_or(&cand)
            .trim();
        if let Some(proj) = extract_project_from_path(stripped) {
            return Some(proj);
        }
    }
    None
}

fn is_system_wrapper_text(text: &str) -> bool {
    let t = text.trim_start();
    [
        "<environment_context>",
        "<permissions",
        "<user_instructions>",
        "<INSTRUCTIONS>",
        "# AGENTS.md",
        "<turn_aborted>",
        "<command-name>",
        "<local-command-stdout>",
    ]
    .iter()
    .any(|prefix| t.starts_with(prefix))
}

fn first_non_empty_line_title(text: &str, max_chars: usize) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| truncate_chars(line, max_chars))
}

fn infer_session_title(chunks: &[(String, String, Option<String>)], fallback: &str) -> String {
    for (role, content, _) in chunks {
        if role == "user" && !is_system_wrapper_text(content) {
            if let Some(t) = first_non_empty_line_title(content, 64) {
                return t;
            }
        }
    }
    for (_, content, _) in chunks {
        if !is_system_wrapper_text(content) {
            if let Some(t) = first_non_empty_line_title(content, 64) {
                return t;
            }
        }
    }
    fallback.to_string()
}

fn sqlite_table_exists(conn: &Connection, table_name: &str) -> bool {
    conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
        params![table_name],
        |r| r.get::<_, i64>(0),
    )
    .unwrap_or(0)
        > 0
}

fn sqlite_table_columns(conn: &Connection, table_name: &str) -> HashSet<String> {
    let mut cols = HashSet::new();
    let pragma = format!("PRAGMA table_info(\"{}\")", table_name.replace('"', "\"\""));
    if let Ok(mut stmt) = conn.prepare(&pragma) {
        if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) {
            for name in rows.flatten() {
                cols.insert(name);
            }
        }
    }
    cols
}

fn row_opt_string(row: &Row<'_>, idx: usize) -> Option<String> {
    match row.get_ref(idx).ok()? {
        ValueRef::Null => None,
        ValueRef::Text(b) => Some(String::from_utf8_lossy(b).into_owned()),
        ValueRef::Integer(i) => Some(i.to_string()),
        ValueRef::Real(f) => Some(format!("{f}")),
        ValueRef::Blob(_) => None,
    }
}

fn row_opt_timestamp(row: &Row<'_>, idx: usize) -> Option<String> {
    match row.get_ref(idx).ok()? {
        ValueRef::Null => None,
        ValueRef::Text(b) => normalize_timestamp_rfc3339(&String::from_utf8_lossy(b)),
        ValueRef::Integer(i) => normalize_epoch_timestamp(i),
        ValueRef::Real(f) => normalize_epoch_timestamp(f as i64),
        ValueRef::Blob(_) => None,
    }
}

#[derive(Debug, Clone)]
struct AntigravitySummaryRow {
    conv_id: String,
    title: String,
    preview: String,
    project: String,
    step_count: i64,
    updated_at: String,
    fts_user: String,
    fts_agent: String,
}

impl AntigravitySummaryRow {
    fn completeness(&self) -> usize {
        (!self.title.is_empty() as usize) * 4
            + self.preview.len().min(500)
            + ((!self.fts_user.is_empty() || !self.fts_agent.is_empty()) as usize) * 200
            + (!self.project.is_empty() as usize) * 10
            + self.step_count.max(0) as usize
    }

    fn merge_from(&mut self, other: AntigravitySummaryRow) {
        let other_wins = other.updated_at > self.updated_at
            || (other.updated_at == self.updated_at && other.completeness() > self.completeness());
        let max_steps = self.step_count.max(other.step_count);
        if other_wins {
            let old = std::mem::replace(self, other);
            if self.title.is_empty() {
                self.title = old.title;
            }
            if self.preview.is_empty() {
                self.preview = old.preview;
            }
            if self.project.is_empty() {
                self.project = old.project;
            }
            if self.fts_user.is_empty() {
                self.fts_user = old.fts_user;
            }
            if self.fts_agent.is_empty() {
                self.fts_agent = old.fts_agent;
            }
            self.step_count = max_steps;
        } else {
            if self.title.is_empty() {
                self.title = other.title;
            }
            if self.preview.is_empty() {
                self.preview = other.preview;
            }
            if self.project.is_empty() {
                self.project = other.project;
            }
            if self.fts_user.is_empty() {
                self.fts_user = other.fts_user;
            }
            if self.fts_agent.is_empty() {
                self.fts_agent = other.fts_agent;
            }
            self.step_count = max_steps;
        }
    }
}

struct AntigravityTranscriptUpdate {
    conv_id: String,
    path_str: String,
    sig: String,
    final_len: u64,
    reset: bool,
    chunks: Vec<(String, String, Option<String>)>,
    first_ts: Option<String>,
    last_ts: Option<String>,
    mtime_fallback: String,
}

struct JsonlFileUpdate {
    path_str: String,
    sig: String,
    final_len: u64,
    reset: bool,
    title: String,
    project: String,
    started_at: String,
    updated_at: String,
    chunks: Vec<(String, String, Option<String>)>,
}

/// Open an external SQLite DB strictly read-only. If locked or unable to open due to WAL/shm lock,
/// copy the `.sqlite` + `-wal` + `-shm` trio into a `0700` TempDir snapshot and read safely.
pub fn open_external_sqlite_readonly(
    db_path: &Path,
) -> std::result::Result<(Connection, Option<tempfile::TempDir>, bool), String> {
    if is_openbot_db_path(db_path) {
        return Err("Refusing direct access to openbot.db".to_string());
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if let Ok(conn) = Connection::open_with_flags(db_path, flags) {
        let _ = conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 1000;");
        // Verify sqlite_master is readable (catches active exclusive lock immediately).
        if conn
            .query_row("SELECT COUNT(*) FROM sqlite_master;", [], |r| r.get::<_, i64>(0))
            .is_ok()
        {
            return Ok((conn, None, false));
        }
    }

    // Fallback: snapshot trio into 0700 TempDir and drop automatically after reading.
    let temp = tempfile::tempdir().map_err(|e| format!("Snapshot tempdir failed: {e}"))?;
    harden_dir_permissions_0700(temp.path());
    let file_name = db_path
        .file_name()
        .ok_or_else(|| "Invalid SQLite file name".to_string())?;
    let snap_db = temp.path().join(file_name);
    fs::copy(db_path, &snap_db).map_err(|e| format!("Snapshot copy failed: {e}"))?;
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", db_path.to_string_lossy()));
        if sidecar.is_file() {
            let dst = PathBuf::from(format!("{}{suffix}", snap_db.to_string_lossy()));
            let _ = fs::copy(&sidecar, &dst);
        }
    }
    let conn = Connection::open_with_flags(&snap_db, flags)
        .map_err(|e| format!("Snapshot open failed: {e}"))?;
    let _ = conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 1000;");
    Ok((conn, Some(temp), true))
}

// MARK: - SessionsManager

#[derive(Clone)]
pub struct SessionsManager {
    pool: DbPool,
    paths: AppPaths,
    events: Option<broadcast::Sender<DaemonEvent>>,
}

impl SessionsManager {
    pub fn open(
        paths: &AppPaths,
        profile: DbProfile,
        events: Option<broadcast::Sender<DaemonEvent>>,
    ) -> Result<Self> {
        let _ = paths.ensure_dirs();
        let readers = if matches!(profile, DbProfile::McpDirect) {
            1
        } else {
            3
        };
        let pool = DbPool::open(
            paths.sessions_db_file.clone(),
            profile,
            readers,
            SESSIONS_MIGRATIONS,
        )?;
        Ok(Self {
            pool,
            paths: paths.clone(),
            events,
        })
    }

    pub fn pool(&self) -> &DbPool {
        &self.pool
    }

    fn emit(&self, ev: DaemonEvent) {
        if let Some(tx) = &self.events {
            let _ = tx.send(ev);
        }
    }

    pub fn list_sources_sync(&self) -> Result<Vec<SessionSourceInfo>> {
        let paths = self.paths.clone();
        self.pool.read_sync(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT s.tool_id, s.display_name, s.enabled, s.export_paths_json, s.last_scan_at, s.last_error,
                            (SELECT COUNT(*) FROM sessions sess WHERE sess.tool_id = s.tool_id AND sess.deleted_at IS NULL)
                     FROM session_sources s
                     ORDER BY CASE s.tool_id
                        WHEN 'claude' THEN 1 WHEN 'codex' THEN 2 WHEN 'antigravity' THEN 3
                        WHEN 'opencode' THEN 4 WHEN 'cursor' THEN 5 WHEN 'openbot' THEN 6 ELSE 9 END",
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let rows = stmt
                .query_map([], |r| {
                    let tool_id: String = r.get(0)?;
                    let display_name: String = r.get(1)?;
                    let enabled = r.get::<_, i64>(2)? != 0;
                    let export_json: String = r.get(3)?;
                    let export_paths: Vec<String> = serde_json::from_str(&export_json).unwrap_or_default();
                    let last_scan_at: Option<String> = r.get(4)?;
                    let last_error: Option<String> = r.get(5)?;
                    let indexed_count = r.get::<_, i64>(6)?.max(0) as usize;
                    let roots = default_source_paths(&paths, &tool_id);
                    let detected = if tool_id == "openbot" {
                        !export_paths.is_empty()
                    } else {
                        roots.iter().any(|p| p.exists())
                    };
                    let resolved_path = roots
                        .iter()
                        .find(|p| p.exists())
                        .or_else(|| roots.first())
                        .map(|p| p.to_string_lossy().into_owned());
                    Ok(SessionSourceInfo {
                        is_export_only: tool_id == "openbot",
                        resolved_path,
                        tool_id,
                        display_name,
                        enabled,
                        detected,
                        export_paths,
                        indexed_count,
                        last_scan_at,
                        last_error,
                    })
                })
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(rows.flatten().collect())
        })
    }

    pub fn patch_source_sync(
        &self,
        tool_id: &str,
        req: PatchSessionSourceRequest,
    ) -> Result<SessionSourceInfo> {
        let tid = tool_id.trim().to_lowercase();
        if !matches!(
            tid.as_str(),
            "claude" | "codex" | "antigravity" | "opencode" | "cursor" | "openbot"
        ) {
            return Err(CoreError::NotFound(format!("Unknown session source: {tid}")));
        }

        if let Some(ref paths) = req.export_paths {
            for raw in paths {
                let p = PathBuf::from(raw);
                if is_openbot_db_path(&p) {
                    return Err(CoreError::OpenBotReadOnly(
                        "Direct access to openbot.db is strictly forbidden; select exported Markdown/JSON files instead.".to_string(),
                    ));
                }
            }
        }

        let tid_w = tid.clone();
        self.pool.write_tx_sync(move |tx| {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT enabled FROM session_sources WHERE tool_id = ?1",
                    params![tid_w],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            if exists.is_none() {
                return Err(CoreError::NotFound(format!("Source not found: {tid_w}")));
            }
            if let Some(enabled) = req.enabled {
                tx.execute(
                    "UPDATE session_sources SET enabled = ?1 WHERE tool_id = ?2",
                    params![enabled as i64, tid_w],
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
                if !enabled && req.clear_cache_on_disable.unwrap_or(false) {
                    let _ = tx.execute("DELETE FROM sessions WHERE tool_id = ?1", params![tid_w]);
                    let _ = tx.execute(
                        "DELETE FROM session_file_cursors WHERE tool_id = ?1",
                        params![tid_w],
                    );
                }
            }
            if let Some(ref export_paths) = req.export_paths {
                let json = serde_json::to_string(export_paths).unwrap_or_else(|_| "[]".to_string());
                tx.execute(
                    "UPDATE session_sources SET export_paths_json = ?1 WHERE tool_id = ?2",
                    params![json, tid_w],
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            }
            Ok(())
        })?;

        self.list_sources_sync()?
            .into_iter()
            .find(|s| s.tool_id == tid)
            .ok_or_else(|| CoreError::NotFound(format!("Source disappeared: {tid}")))
    }

    pub fn scan_enabled_sources_sync(&self) -> Result<ScanSessionsReport> {
        let start = Instant::now();
        let sources = self.list_sources_sync()?;
        let mut scanned_tools = 0usize;
        let mut scanned_files = 0usize;
        let mut skipped_blacklisted = 0usize;
        let mut indexed_sessions = 0usize;
        let mut warnings = Vec::new();
        let mut last_sse = Instant::now() - std::time::Duration::from_secs(1);

        for src in sources {
            if !src.enabled {
                continue;
            }
            scanned_tools += 1;
            let now = Utc::now().to_rfc3339();
            let tool_res = match src.tool_id.as_str() {
                "claude" => self.scan_jsonl_dirs("claude", default_source_paths(&self.paths, "claude")),
                "codex" => self.scan_jsonl_dirs("codex", default_source_paths(&self.paths, "codex")),
                "antigravity" => self.scan_antigravity(default_source_paths(&self.paths, "antigravity")),
                "opencode" => self.scan_opencode(default_source_paths(&self.paths, "opencode")),
                "cursor" => self.scan_cursor(default_source_paths(&self.paths, "cursor").into_iter().find(|p| p.is_file())),
                "openbot" => self.scan_openbot_exports(&src.export_paths),
                _ => Ok((0, 0, 0, Vec::new())),
            };

            let (files, skipped, indexed, tool_warnings, err_opt) = match tool_res {
                Ok((f, sk, ix, ws)) => (f, sk, ix, ws, None),
                Err(e) => (0, 0, 0, vec![e.to_string()], Some(e.to_string())),
            };

            scanned_files += files;
            skipped_blacklisted += skipped;
            indexed_sessions += indexed;
            for w in tool_warnings {
                self.emit(DaemonEvent::SessionsScanWarning {
                    tool_id: src.tool_id.clone(),
                    message: w.clone(),
                });
                warnings.push(format!("[{}] {w}", src.tool_id));
            }

            let tid = src.tool_id.clone();
            let _ = self.pool.write_tx_sync(move |tx| {
                tx.execute(
                    "UPDATE session_sources SET last_scan_at = ?1, last_error = ?2 WHERE tool_id = ?3",
                    params![now, err_opt, tid],
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
                Ok(())
            });

            if last_sse.elapsed().as_millis() as u64 >= SSE_THROTTLE_MS {
                last_sse = Instant::now();
                self.emit(DaemonEvent::SessionsScanProgress {
                    tool_id: src.tool_id,
                    scanned_files,
                    total_files: scanned_files,
                    indexed_sessions,
                });
            }
        }

        let elapsed_ms = start.elapsed().as_millis() as u64;
        self.emit(DaemonEvent::SessionsScanCompleted {
            scanned_tools,
            total_sessions: indexed_sessions,
            elapsed_ms,
        });
        Ok(ScanSessionsReport {
            scanned_tools,
            scanned_files,
            skipped_blacklisted,
            indexed_sessions,
            warnings,
            elapsed_ms,
        })
    }

    fn load_tool_cursors(&self, tool_id: &str) -> Result<HashMap<String, (String, i64)>> {
        let tid = tool_id.to_string();
        self.pool.read_sync(move |conn| {
            let mut stmt = conn
                .prepare("SELECT file_path, sig, upto FROM session_file_cursors WHERE tool_id = ?1")
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let rows = stmt
                .query_map(params![tid], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let mut map = HashMap::new();
            for row in rows.flatten() {
                map.insert(row.0, (row.1, row.2));
            }
            Ok(map)
        })
    }

    fn scan_jsonl_dirs(
        &self,
        tool_id: &str,
        roots: Vec<PathBuf>,
    ) -> Result<(usize, usize, usize, Vec<String>)> {
        let existing_roots: Vec<PathBuf> = roots.into_iter().filter(|p| p.exists()).collect();
        if existing_roots.is_empty() {
            return Ok((0, 0, 0, Vec::new()));
        }
        let cursors = self.load_tool_cursors(tool_id)?;
        let mut files = 0usize;
        let mut skipped = 0usize;
        let mut seen_paths = HashSet::new();
        let mut updates: Vec<JsonlFileUpdate> = Vec::new();
        let warnings = Vec::new();

        for root in existing_roots {
            for entry in WalkDir::new(&root).follow_links(false).into_iter().flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                if is_blacklisted_file(path) {
                    skipped += 1;
                    continue;
                }
                let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
                if ext != "jsonl" {
                    continue;
                }
                let path_str = path.to_string_lossy().into_owned();
                if !seen_paths.insert(path_str.clone()) {
                    continue;
                }
                files += 1;
                let Some(sig) = file_signature(path) else {
                    continue;
                };
                let file_len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                let mut offset = 0u64;
                if let Some((prev_sig, prev_upto)) = cursors.get(&path_str) {
                    if prev_sig == &sig {
                        continue;
                    }
                    if prev_sig.starts_with(CURSOR_SIG_PREFIX)
                        && *prev_upto > 0
                        && (*prev_upto as u64) <= file_len
                    {
                        offset = *prev_upto as u64;
                    }
                }
                if let Ok(update) = parse_jsonl_file(tool_id, path, path_str, sig, file_len, offset) {
                    updates.push(update);
                }
            }
        }

        if updates.is_empty() {
            return Ok((files, skipped, 0, warnings));
        }

        let mut indexed = 0usize;
        let now = Utc::now().to_rfc3339();
        for batch in updates.chunks(100) {
            let owned_batch: Vec<(String, String, u64, bool, String, String, String, String, Vec<(String, String, Option<String>)>)> = batch
                .iter()
                .map(|u| {
                    (
                        u.path_str.clone(),
                        u.sig.clone(),
                        u.final_len,
                        u.reset,
                        u.title.clone(),
                        u.project.clone(),
                        u.started_at.clone(),
                        u.updated_at.clone(),
                        u.chunks.clone(),
                    )
                })
                .collect();
            let tid_w = tool_id.to_string();
            let now_w = now.clone();
            let batch_indexed = self.pool.write_tx_sync(move |tx| {
                let mut cnt = 0usize;
                for (path_str, sig, final_len, reset, title, project, started_at, updated_at, chunks) in owned_batch {
                    let sid = format!(
                        "{tid_w}:{}",
                        blake3::hash(path_str.as_bytes()).to_hex().chars().take(16).collect::<String>()
                    );
                    tx.execute(
                        "INSERT OR REPLACE INTO session_file_cursors (tool_id, file_path, sig, upto, updated_at)
                         VALUES (?1,?2,?3,?4,?5)",
                        params![tid_w, path_str, sig, final_len as i64, now_w],
                    )
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;

                    let existing_chunks: i64 = tx
                        .query_row(
                            "SELECT COUNT(*) FROM session_chunks WHERE session_id = ?1",
                            params![sid],
                            |r| r.get(0),
                        )
                        .unwrap_or(0);

                    if chunks.is_empty() {
                        if reset && existing_chunks == 0 {
                            let _ = tx.execute("DELETE FROM sessions WHERE id = ?1", params![sid]);
                        } else if !reset && existing_chunks > 0 {
                            let _ = tx.execute(
                                "UPDATE sessions SET updated_at = CASE WHEN ?1 > updated_at THEN ?1 ELSE updated_at END WHERE id = ?2",
                                params![updated_at, sid],
                            );
                        }
                        continue;
                    }

                    if reset {
                        let _ = tx.execute("DELETE FROM session_chunks WHERE session_id = ?1", params![sid]);
                    }
                    let base_idx: i64 = if reset {
                        0
                    } else {
                        tx.query_row(
                            "SELECT COALESCE(MAX(chunk_index), -1) + 1 FROM session_chunks WHERE session_id = ?1",
                            params![sid],
                            |r| r.get(0),
                        )
                        .unwrap_or(0)
                    };
                    let total_count = base_idx + chunks.len() as i64;
                    if reset {
                        tx.execute(
                            "INSERT INTO sessions (id, tool_id, external_id, title, project, started_at, updated_at, message_count)
                             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
                             ON CONFLICT(id) DO UPDATE SET
                               title = excluded.title,
                               project = CASE WHEN excluded.project != '' THEN excluded.project ELSE sessions.project END,
                               started_at = excluded.started_at,
                               updated_at = excluded.updated_at,
                               message_count = excluded.message_count",
                            params![sid, tid_w, path_str, title, project, started_at, updated_at, total_count],
                        )
                        .map_err(|e| CoreError::Runtime(e.to_string()))?;
                    } else {
                        tx.execute(
                            "INSERT INTO sessions (id, tool_id, external_id, title, project, started_at, updated_at, message_count)
                             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
                             ON CONFLICT(id) DO UPDATE SET
                               project = CASE WHEN excluded.project != '' THEN excluded.project ELSE sessions.project END,
                               updated_at = CASE WHEN excluded.updated_at > sessions.updated_at THEN excluded.updated_at ELSE sessions.updated_at END,
                               message_count = excluded.message_count",
                            params![sid, tid_w, path_str, title, project, started_at, updated_at, total_count],
                        )
                        .map_err(|e| CoreError::Runtime(e.to_string()))?;
                    }

                    let session_title: String = tx
                        .query_row("SELECT title FROM sessions WHERE id = ?1", params![sid], |r| r.get(0))
                        .unwrap_or(title);
                    for (i, (role, content, chunk_ts)) in chunks.into_iter().enumerate() {
                        let ts = chunk_ts.unwrap_or_else(|| updated_at.clone());
                        tx.execute(
                            "INSERT OR IGNORE INTO session_chunks (session_id, chunk_index, role, session_title, content, created_at)
                             VALUES (?1,?2,?3,?4,?5,?6)",
                            params![sid, base_idx + i as i64, role, session_title, content, ts],
                        )
                        .map_err(|e| CoreError::Runtime(e.to_string()))?;
                    }
                    cnt += 1;
                }
                Ok(cnt)
            })?;
            indexed += batch_indexed;
        }
        Ok((files, skipped, indexed, warnings))
    }

    fn scan_antigravity(&self, roots: Vec<PathBuf>) -> Result<(usize, usize, usize, Vec<String>)> {
        let existing_roots: Vec<PathBuf> = roots.into_iter().filter(|p| p.exists()).collect();
        if existing_roots.is_empty() {
            return Ok((0, 0, 0, Vec::new()));
        }
        let cursors = self.load_tool_cursors("antigravity")?;
        let mut skipped = 0usize;
        let mut warnings = Vec::new();
        let mut files = 0usize;
        let mut seen_dbs = HashSet::new();
        let mut brain_dirs = HashSet::new();
        let mut merged_summaries: HashMap<String, AntigravitySummaryRow> = HashMap::new();
        let mut db_cursors_to_save: Vec<(String, String)> = Vec::new();

        for root in &existing_roots {
            brain_dirs.insert(root.join("brain"));
            for entry in WalkDir::new(root).max_depth(3).follow_links(false).into_iter().flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                if is_blacklisted_file(p) {
                    skipped += 1;
                    continue;
                }
                if p.file_name().and_then(|n| n.to_str()) != Some("conversation_summaries.db") {
                    continue;
                }
                let db_key = p.to_string_lossy().into_owned();
                if !seen_dbs.insert(db_key.clone()) {
                    continue;
                }
                if let Some(parent) = p.parent() {
                    brain_dirs.insert(parent.join("brain"));
                }
                files += 1;
                let Some(sig) = sqlite_trio_signature(p) else {
                    continue;
                };
                if cursors.get(&db_key).is_some_and(|(prev, _)| prev == &sig) {
                    continue;
                }
                match open_external_sqlite_readonly(p) {
                    Ok((conn, _snap, used_snap)) => {
                        if used_snap {
                            warnings.push("Database locked; read safely via temporary snapshot.".to_string());
                        }
                        let rows = read_antigravity_db_rows(&conn, p);
                        for row in rows {
                            merged_summaries
                                .entry(row.conv_id.clone())
                                .and_modify(|existing| existing.merge_from(row.clone()))
                                .or_insert(row);
                        }
                        db_cursors_to_save.push((db_key, sig));
                    }
                    Err(e) => warnings.push(e),
                }
            }
        }

        let mut transcript_present: HashSet<String> = HashSet::new();
        let mut transcript_updates: Vec<AntigravityTranscriptUpdate> = Vec::new();
        let mut seen_transcripts: HashSet<String> = HashSet::new();

        for brain_dir in brain_dirs {
            if !brain_dir.is_dir() {
                continue;
            }
            let Ok(entries) = fs::read_dir(&brain_dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let child = entry.path();
                if !child.is_dir() {
                    continue;
                }
                let conv_id = entry.file_name().to_string_lossy().into_owned();
                let tpath = child.join(".system_generated/logs/transcript.jsonl");
                if !tpath.is_file() {
                    continue;
                }
                if is_blacklisted_file(&tpath) {
                    skipped += 1;
                    continue;
                }
                let tkey = tpath.to_string_lossy().into_owned();
                if !seen_transcripts.insert(tkey.clone()) {
                    continue;
                }
                transcript_present.insert(conv_id.clone());
                files += 1;
                let Some(sig) = file_signature(&tpath) else {
                    continue;
                };
                let file_len = fs::metadata(&tpath).map(|m| m.len()).unwrap_or(0);
                let mut offset = 0u64;
                if let Some((prev_sig, prev_upto)) = cursors.get(&tkey) {
                    if prev_sig == &sig {
                        continue;
                    }
                    if prev_sig.starts_with(CURSOR_SIG_PREFIX)
                        && *prev_upto > 0
                        && (*prev_upto as u64) <= file_len
                    {
                        offset = *prev_upto as u64;
                    }
                }
                if let Ok(update) = parse_antigravity_transcript(conv_id, &tpath, tkey, sig, file_len, offset) {
                    transcript_updates.push(update);
                }
            }
        }

        if merged_summaries.is_empty() && db_cursors_to_save.is_empty() && transcript_updates.is_empty() {
            return Ok((files, skipped, 0, warnings));
        }

        let now = Utc::now().to_rfc3339();
        let indexed = self.pool.write_tx_sync(move |tx| {
            let mut touched_sessions: HashSet<String> = HashSet::new();
            let mut transcript_has_new_chunks: HashSet<String> = HashSet::new();

            for r in merged_summaries.values() {
                let sid = format!("antigravity:{}", r.conv_id);
                let msg_count = r.step_count.max(0);
                tx.execute(
                    "INSERT INTO sessions (id, tool_id, external_id, title, project, started_at, updated_at, message_count)
                     VALUES (?1,'antigravity',?2,?3,?4,?5,?5,?6)
                     ON CONFLICT(id) DO UPDATE SET
                       title = CASE WHEN excluded.updated_at >= sessions.updated_at AND excluded.title != '' THEN excluded.title ELSE sessions.title END,
                       project = CASE WHEN excluded.project != '' THEN excluded.project ELSE sessions.project END,
                       updated_at = CASE WHEN excluded.updated_at > sessions.updated_at THEN excluded.updated_at ELSE sessions.updated_at END,
                       message_count = MAX(sessions.message_count, excluded.message_count)",
                    params![sid, r.conv_id, r.title, r.project, r.updated_at, msg_count],
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
                touched_sessions.insert(sid);
            }

            for (db_key, sig) in db_cursors_to_save {
                tx.execute(
                    "INSERT OR REPLACE INTO session_file_cursors (tool_id, file_path, sig, upto, updated_at)
                     VALUES ('antigravity',?1,?2,0,?3)",
                    params![db_key, sig, now],
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            }

            for u in transcript_updates {
                tx.execute(
                    "INSERT OR REPLACE INTO session_file_cursors (tool_id, file_path, sig, upto, updated_at)
                     VALUES ('antigravity',?1,?2,?3,?4)",
                    params![u.path_str, u.sig, u.final_len as i64, now],
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;

                if u.chunks.is_empty() {
                    continue;
                }
                let sid = format!("antigravity:{}", u.conv_id);
                let inferred_title = infer_session_title(&u.chunks, &u.conv_id);
                let started_at = u.first_ts.unwrap_or_else(|| u.mtime_fallback.clone());
                let updated_at = u.last_ts.unwrap_or(u.mtime_fallback);

                if u.reset {
                    let _ = tx.execute("DELETE FROM session_chunks WHERE session_id = ?1", params![sid]);
                }
                let base_idx: i64 = if u.reset {
                    0
                } else {
                    tx.query_row(
                        "SELECT COALESCE(MAX(chunk_index), -1) + 1 FROM session_chunks WHERE session_id = ?1",
                        params![sid],
                        |r| r.get(0),
                    )
                    .unwrap_or(0)
                };
                let new_total = base_idx + u.chunks.len() as i64;
                tx.execute(
                    "INSERT INTO sessions (id, tool_id, external_id, title, project, started_at, updated_at, message_count)
                     VALUES (?1,'antigravity',?2,?3,'',?4,?5,?6)
                     ON CONFLICT(id) DO UPDATE SET
                       title = CASE WHEN sessions.title = '' OR sessions.title = sessions.external_id THEN excluded.title ELSE sessions.title END,
                       updated_at = CASE WHEN excluded.updated_at > sessions.updated_at THEN excluded.updated_at ELSE sessions.updated_at END,
                       message_count = MAX(sessions.message_count, excluded.message_count)",
                    params![sid, u.conv_id, inferred_title, started_at, updated_at, new_total],
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;

                let resolved_title: String = tx
                    .query_row("SELECT title FROM sessions WHERE id = ?1", params![sid], |r| r.get(0))
                    .unwrap_or(inferred_title);
                for (i, (role, content, chunk_ts)) in u.chunks.into_iter().enumerate() {
                    let ts = chunk_ts.unwrap_or_else(|| updated_at.clone());
                    tx.execute(
                        "INSERT OR IGNORE INTO session_chunks (session_id, chunk_index, role, session_title, content, created_at)
                         VALUES (?1,?2,?3,?4,?5,?6)",
                        params![sid, base_idx + i as i64, role, resolved_title, content, ts],
                    )
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                }
                transcript_has_new_chunks.insert(u.conv_id);
                touched_sessions.insert(sid);
            }

            for r in merged_summaries.into_values() {
                if transcript_has_new_chunks.contains(&r.conv_id) {
                    continue;
                }
                let sid = format!("antigravity:{}", r.conv_id);
                let existing_count: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM session_chunks WHERE session_id = ?1",
                        params![sid],
                        |row| row.get(0),
                    )
                    .unwrap_or(0);
                if existing_count == 0 || !transcript_present.contains(&r.conv_id) {
                    if !r.fts_user.is_empty() || !r.fts_agent.is_empty() {
                        let _ = tx.execute("DELETE FROM session_chunks WHERE session_id = ?1", params![sid]);
                        let mut idx = 0i64;
                        if !r.fts_user.is_empty() {
                            tx.execute(
                                "INSERT OR IGNORE INTO session_chunks (session_id, chunk_index, role, session_title, content, created_at)
                                 VALUES (?1,?2,'user',?3,?4,?5)",
                                params![sid, idx, r.title, r.fts_user, r.updated_at],
                            )
                            .map_err(|e| CoreError::Runtime(e.to_string()))?;
                            idx += 1;
                        }
                        if !r.fts_agent.is_empty() {
                            tx.execute(
                                "INSERT OR IGNORE INTO session_chunks (session_id, chunk_index, role, session_title, content, created_at)
                                 VALUES (?1,?2,'assistant',?3,?4,?5)",
                                params![sid, idx, r.title, r.fts_agent, r.updated_at],
                            )
                            .map_err(|e| CoreError::Runtime(e.to_string()))?;
                            idx += 1;
                        }
                        let _ = tx.execute(
                            "UPDATE sessions SET message_count = MAX(message_count, ?1) WHERE id = ?2",
                            params![idx, sid],
                        );
                    } else if !r.preview.is_empty() && existing_count == 0 {
                        tx.execute(
                            "INSERT OR IGNORE INTO session_chunks (session_id, chunk_index, role, session_title, content, created_at)
                             VALUES (?1,0,'summary',?2,?3,?4)",
                            params![sid, r.title, r.preview, r.updated_at],
                        )
                        .map_err(|e| CoreError::Runtime(e.to_string()))?;
                        let _ = tx.execute(
                            "UPDATE sessions SET message_count = MAX(message_count, 1) WHERE id = ?1",
                            params![sid],
                        );
                    }
                }
            }

            Ok(touched_sessions.len())
        })?;

        Ok((files, skipped, indexed, warnings))
    }

    fn scan_opencode(&self, roots: Vec<PathBuf>) -> Result<(usize, usize, usize, Vec<String>)> {
        let Some(db_path) = roots.into_iter().find(|p| p.is_file()) else {
            return Ok((0, 0, 0, Vec::new()));
        };
        if is_blacklisted_file(&db_path) {
            return Ok((0, 1, 0, Vec::new()));
        }
        let Some(sig) = sqlite_trio_signature(&db_path) else {
            return Ok((0, 0, 0, Vec::new()));
        };
        let cursors = self.load_tool_cursors("opencode")?;
        let db_key = db_path.to_string_lossy().into_owned();
        if cursors.get(&db_key).is_some_and(|(prev, _)| prev == &sig) {
            return Ok((1, 0, 0, Vec::new()));
        }
        let mut warnings = Vec::new();
        let (conn, _snap, used_snap) = open_external_sqlite_readonly(&db_path).map_err(CoreError::Runtime)?;
        if used_snap {
            warnings.push("OpenCode DB locked; read safely via temporary snapshot.".to_string());
        }
        // Strictly read ONLY session tables; NEVER query credential / env_secret / account tables.
        let cnt = self.import_opencode_tables(&conn, &db_path, &sig)?;
        Ok((1, 0, cnt, warnings))
    }

    fn import_opencode_tables(
        &self,
        ext_conn: &Connection,
        db_path: &Path,
        sig: &str,
    ) -> Result<usize> {
        let has_session_v2 = sqlite_table_exists(ext_conn, "session_v2");
        let table = if has_session_v2 { "session_v2" } else { "session" };
        if !sqlite_table_exists(ext_conn, table) {
            return Ok(0);
        }
        let cols = sqlite_table_columns(ext_conn, table);
        if !cols.contains("id") {
            return Ok(0);
        }
        let title_expr = if cols.contains("title") { "title" } else { "NULL" };
        let dir_expr = if cols.contains("directory") { "directory" } else { "NULL" };
        let created_expr = if cols.contains("time_created") {
            "time_created"
        } else if cols.contains("created_at") {
            "created_at"
        } else {
            "NULL"
        };
        let updated_expr = if cols.contains("time_updated") {
            "time_updated"
        } else if cols.contains("updated_at") {
            "updated_at"
        } else {
            created_expr
        };
        let sql = format!("SELECT id, {title_expr}, {dir_expr}, {created_expr}, {updated_expr} FROM {table} LIMIT 500");
        let Ok(mut stmt) = ext_conn.prepare(&sql) else {
            return Ok(0);
        };
        let mtime_fallback = file_mtime_rfc3339(db_path).unwrap_or_else(|| Utc::now().to_rfc3339());
        let rows: Vec<(String, String, String, String, String)> = stmt
            .query_map([], |r| {
                let id = row_opt_string(r, 0).unwrap_or_default();
                let title = row_opt_string(r, 1).unwrap_or_else(|| "OpenCode Session".to_string());
                let project = row_opt_string(r, 2)
                    .and_then(|d| extract_project_from_path(&d))
                    .unwrap_or_default();
                let started = row_opt_timestamp(r, 3).unwrap_or_else(|| mtime_fallback.clone());
                let updated = row_opt_timestamp(r, 4).unwrap_or_else(|| started.clone());
                Ok((id, title, project, started, updated))
            })
            .map(|it| it.flatten().collect())
            .unwrap_or_default();

        let part_table = if has_session_v2 { "session_part" } else { "part" };
        let has_part_table = sqlite_table_exists(ext_conn, part_table);
        let mut collected: Vec<(String, String, String, String, String, Vec<String>)> = Vec::new();

        for (ext_id, raw_title, project, started_at, updated_at) in rows {
            if ext_id.is_empty() {
                continue;
            }
            let title = redact_text_for_session(&raw_title);
            let mut msg_chunks = Vec::new();
            if has_part_table {
                if let Ok(mut ps) = ext_conn.prepare(&format!("SELECT data FROM {part_table} WHERE session_id = ?1 LIMIT 64")) {
                    if let Ok(pr) = ps.query_map(params![ext_id], |r| r.get::<_, String>(0)) {
                        for raw_data in pr.flatten() {
                            let txt = serde_json::from_str::<Value>(&raw_data)
                                .ok()
                                .and_then(|v| v.get("text").and_then(Value::as_str).map(ToOwned::to_owned))
                                .unwrap_or(raw_data);
                            let cleaned = redact_text_for_session(&txt);
                            if !cleaned.trim().is_empty() {
                                msg_chunks.push(cleaned);
                            }
                        }
                    }
                }
            }
            collected.push((ext_id, title, project, started_at, updated_at, msg_chunks));
        }

        let db_key = db_path.to_string_lossy().into_owned();
        let sig_w = sig.to_string();
        let now = Utc::now().to_rfc3339();
        let count = self.pool.write_tx_sync(move |tx| {
            let mut cnt = 0usize;
            for (ext_id, title, project, started_at, updated_at, msg_chunks) in collected {
                let sid = format!("opencode:{ext_id}");
                tx.execute(
                    "INSERT INTO sessions (id, tool_id, external_id, title, project, started_at, updated_at, message_count)
                     VALUES (?1,'opencode',?2,?3,?4,?5,?6,?7)
                     ON CONFLICT(id) DO UPDATE SET
                       title = excluded.title,
                       project = CASE WHEN excluded.project != '' THEN excluded.project ELSE sessions.project END,
                       updated_at = CASE WHEN excluded.updated_at > sessions.updated_at THEN excluded.updated_at ELSE sessions.updated_at END,
                       message_count = excluded.message_count",
                    params![sid, ext_id, title, project, started_at, updated_at, msg_chunks.len() as i64],
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
                for (i, c) in msg_chunks.into_iter().enumerate() {
                    tx.execute(
                        "INSERT OR IGNORE INTO session_chunks (session_id, chunk_index, role, session_title, content, created_at)
                         VALUES (?1,?2,'message',?3,?4,?5)",
                        params![sid, i as i64, title, c, updated_at],
                    )
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                }
                cnt += 1;
            }
            tx.execute(
                "INSERT OR REPLACE INTO session_file_cursors (tool_id, file_path, sig, upto, updated_at)
                 VALUES ('opencode',?1,?2,0,?3)",
                params![db_key, sig_w, now],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(cnt)
        })?;
        Ok(count)
    }

    fn scan_cursor(&self, db_opt: Option<PathBuf>) -> Result<(usize, usize, usize, Vec<String>)> {
        let mut warnings = Vec::new();
        let mut files = 0usize;
        let mut indexed = 0usize;
        if let Some(db_path) = db_opt.filter(|p| p.is_file()) {
            files += 1;
            match open_external_sqlite_readonly(&db_path) {
                Ok((conn, _snap, used_snap)) => {
                    if used_snap {
                        warnings.push("Cursor state.vscdb locked; read safely via snapshot.".to_string());
                    }
                    if let Ok(mut stmt) = conn.prepare(
                        "SELECT key, value FROM cursorDiskKV WHERE key LIKE 'composerData:%' LIMIT 100",
                    ) {
                        let rows: Vec<(String, String)> = stmt
                            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                            .map(|it| it.flatten().collect())
                            .unwrap_or_default();
                        let now = Utc::now().to_rfc3339();
                        for (k, v) in rows {
                            let cleaned = redact_text_for_session(&v);
                            let sid = format!("cursor:{}", blake3::hash(k.as_bytes()).to_hex().chars().take(16).collect::<String>());
                            let title = k.clone();
                            let now_w = now.clone();
                            let _ = self.pool.write_tx_sync(move |tx| {
                                tx.execute(
                                    "INSERT OR IGNORE INTO sessions (id, tool_id, external_id, title, started_at, updated_at, message_count)
                                     VALUES (?1,'cursor',?2,?3,?4,?4,1)",
                                    params![sid, k, title, now_w],
                                )
                                .map_err(|e| CoreError::Runtime(e.to_string()))?;
                                tx.execute(
                                    "INSERT OR IGNORE INTO session_chunks (session_id, chunk_index, role, session_title, content, created_at)
                                     VALUES (?1,0,'composer',?2,?3,?4)",
                                    params![sid, title, cleaned.chars().take(4000).collect::<String>(), now_w],
                                )
                                .map_err(|e| CoreError::Runtime(e.to_string()))?;
                                Ok(())
                            });
                            indexed += 1;
                        }
                    }
                }
                Err(e) => warnings.push(e),
            }
        }
        Ok((files, 0, indexed, warnings))
    }

    fn scan_openbot_exports(&self, export_paths: &[String]) -> Result<(usize, usize, usize, Vec<String>)> {
        let mut files = 0usize;
        let mut skipped = 0usize;
        let mut indexed = 0usize;
        let mut warnings = Vec::new();
        for raw in export_paths {
            let root = PathBuf::from(raw);
            if is_openbot_db_path(&root) {
                warnings.push("Blocked openbot.db path; only explicit exported files allowed.".to_string());
                skipped += 1;
                continue;
            }
            if !root.exists() {
                continue;
            }
            for entry in WalkDir::new(&root).max_depth(3).follow_links(false).into_iter().flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                if is_blacklisted_file(p) {
                    skipped += 1;
                    continue;
                }
                let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
                if !matches!(ext.as_str(), "md" | "txt" | "json") {
                    continue;
                }
                files += 1;
                let Ok(raw_text) = fs::read_to_string(p) else {
                    continue;
                };
                let cleaned = redact_text_for_session(&raw_text);
                let title = p
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "OpenBot Export".to_string());
                let p_str = p.to_string_lossy().into_owned();
                let sid = format!("openbot:{}", blake3::hash(p_str.as_bytes()).to_hex().chars().take(16).collect::<String>());
                let now = Utc::now().to_rfc3339();
                self.pool.write_tx_sync(move |tx| {
                    tx.execute(
                        "INSERT INTO sessions (id, tool_id, external_id, title, started_at, updated_at, message_count)
                         VALUES (?1,'openbot',?2,?3,?4,?4,1)
                         ON CONFLICT(id) DO UPDATE SET updated_at = excluded.updated_at",
                        params![sid, p_str, title, now],
                    )
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                    tx.execute(
                        "INSERT OR REPLACE INTO session_chunks (session_id, chunk_index, role, session_title, content, created_at)
                         VALUES (?1,0,'export',?2,?3,?4)",
                        params![sid, title, cleaned, now],
                    )
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                    Ok(())
                })?;
                indexed += 1;
            }
        }
        Ok((files, skipped, indexed, warnings))
    }

    pub fn rebuild_cache_sync(&self) -> Result<()> {
        self.pool
            .rebuild_in_place(DROP_SESSIONS_CACHE_SQL, SESSIONS_MIGRATIONS)
    }

    // MARK: - Search & Detail

    pub fn search_sessions_sync(&self, query: SessionSearchQuery) -> Result<Vec<SessionSearchHit>> {
        let limit = query.limit.unwrap_or(50).clamp(1, 200);
        let (parsed_tool, clean_q) = parse_tool_mention(query.q.as_deref().unwrap_or(""));
        let tool_filter = query
            .tool
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase)
            .or(parsed_tool);

        let cutoff = query
            .days
            .filter(|d| *d > 0)
            .map(|d| (Utc::now() - ChronoDuration::days(d)).to_rfc3339());

        self.pool.read_sync(|conn| {
            let (fts_terms, short_terms) = split_search_terms(&clean_q);
            let mut where_clauses = vec!["s.deleted_at IS NULL".to_string()];
            let mut params_vec: Vec<rusqlite::types::Value> = Vec::new();

            if let Some(ref tf) = tool_filter {
                where_clauses.push("s.tool_id = ?".to_string());
                params_vec.push(rusqlite::types::Value::Text(tf.clone()));
            }
            if let Some(ref c) = cutoff {
                where_clauses.push("s.updated_at >= ?".to_string());
                params_vec.push(rusqlite::types::Value::Text(c.clone()));
            }

            if fts_terms.is_empty() && short_terms.is_empty() {
                let sql = format!(
                    "SELECT s.id, s.tool_id, s.title, s.project, s.updated_at, s.message_count, s.origin_peer,
                            COALESCE((SELECT c.content FROM session_chunks c WHERE c.session_id = s.id ORDER BY c.chunk_index ASC LIMIT 1), '')
                     FROM sessions s WHERE {} ORDER BY s.updated_at DESC LIMIT ?",
                    where_clauses.join(" AND ")
                );
                params_vec.push(rusqlite::types::Value::Integer(limit as i64));
                let mut stmt = conn.prepare(&sql).map_err(|e| CoreError::Runtime(e.to_string()))?;
                let rows = stmt
                    .query_map(rusqlite::params_from_iter(params_vec), map_search_hit)
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                return Ok(rows.flatten().collect());
            }

            let mut join_fts = false;
            if !fts_terms.is_empty() {
                join_fts = true;
                let expr = fts_terms
                    .iter()
                    .map(|t| escape_fts5_phrase(t))
                    .collect::<Vec<_>>()
                    .join(" AND ");
                where_clauses.push("sessions_fts MATCH ?".to_string());
                params_vec.push(rusqlite::types::Value::Text(expr));
            }
            for term in &short_terms {
                let pat = escape_like_pattern(term);
                where_clauses.push(
                    "(lower(c.content) LIKE lower(?) ESCAPE '\\' OR lower(s.title) LIKE lower(?) ESCAPE '\\')".to_string(),
                );
                params_vec.push(rusqlite::types::Value::Text(pat.clone()));
                params_vec.push(rusqlite::types::Value::Text(pat));
            }

            let from_sql = if join_fts {
                "FROM session_chunks c JOIN sessions_fts ON sessions_fts.rowid = c.rowid JOIN sessions s ON s.id = c.session_id"
            } else {
                "FROM session_chunks c JOIN sessions s ON s.id = c.session_id"
            };
            let sql = format!(
                "SELECT s.id, s.tool_id, s.title, s.project, s.updated_at, s.message_count, s.origin_peer, c.content
                 {from_sql} WHERE {} ORDER BY s.updated_at DESC LIMIT ?",
                where_clauses.join(" AND ")
            );
            params_vec.push(rusqlite::types::Value::Integer((limit * 3) as i64));
            let mut stmt = conn.prepare(&sql).map_err(|e| CoreError::Runtime(e.to_string()))?;
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for hit in stmt
                .query_map(rusqlite::params_from_iter(params_vec), map_search_hit)
                .map_err(|e| CoreError::Runtime(e.to_string()))?
                .flatten()
            {
                if seen.insert(hit.session_id.clone()) {
                    out.push(hit);
                    if out.len() >= limit {
                        break;
                    }
                }
            }
            Ok(out)
        })
    }

    pub fn get_session_detail_sync(
        &self,
        session_id: &str,
        from_chunk: i64,
        max_chars: usize,
    ) -> Result<SessionDetail> {
        let sid = session_id.to_string();
        let cap = max_chars.clamp(256, 32_000);
        self.pool.read_sync(|conn| {
            let meta: (String, String, String, String, String, String, String, i64, String) = conn
                .query_row(
                    "SELECT id, tool_id, external_id, title, project, started_at, updated_at, message_count, origin_peer
                     FROM sessions WHERE id = ?1 AND deleted_at IS NULL",
                    params![sid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?)),
                )
                .optional()
                .map_err(|e| CoreError::Runtime(e.to_string()))?
                .ok_or_else(|| CoreError::NotFound(format!("Session not found: {sid}")))?;

            let mut stmt = conn
                .prepare(
                    "SELECT chunk_index, role, content, created_at
                     FROM session_chunks WHERE session_id = ?1 AND chunk_index >= ?2 ORDER BY chunk_index ASC",
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let all_chunks: Vec<SessionChunkDTO> = stmt
                .query_map(params![sid, from_chunk.max(0)], |r| {
                    Ok(SessionChunkDTO {
                        chunk_index: r.get(0)?,
                        role: r.get(1)?,
                        content: r.get(2)?,
                        created_at: r.get(3)?,
                    })
                })
                .map_err(|e| CoreError::Runtime(e.to_string()))?
                .flatten()
                .collect();

            let mut selected = Vec::new();
            let mut total_chars = 0usize;
            let mut has_more = false;
            let mut next_from = None;
            for c in all_chunks {
                let len = c.content.chars().count();
                if total_chars > 0 && total_chars + len > cap {
                    has_more = true;
                    next_from = Some(c.chunk_index);
                    break;
                }
                total_chars += len;
                selected.push(c);
            }

            Ok(SessionDetail {
                session_id: meta.0,
                tool_id: meta.1,
                external_id: meta.2,
                title: meta.3,
                project: meta.4,
                started_at: meta.5,
                updated_at: meta.6,
                message_count: meta.7,
                origin_peer: meta.8,
                chunks: selected,
                total_chars_returned: total_chars,
                has_more,
                next_from,
            })
        })
    }

    // MARK: - Deterministic Zero-LLM Context Handoff (<= 1,500 tokens)

    pub fn generate_handoff_sync(
        &self,
        session_id: &str,
        req: HandoffRequest,
    ) -> Result<SessionHandoff> {
        let detail = self.get_session_detail_sync(session_id, 0, 24_000)?;
        let mut decisions = Vec::new();
        let mut modified_files = Vec::new();
        let mut open_todos = Vec::new();
        let mut pitfalls = Vec::new();
        let file_re = regex::Regex::new(r#"(?:^|[\s`'"])([A-Za-z0-9_.\-/]+\.(?:rs|swift|ts|tsx|js|py|json|toml|md|sqlite))"#).ok();

        let goal = detail
            .chunks
            .first()
            .map(|c| c.content.lines().next().unwrap_or(&detail.title).to_string())
            .unwrap_or_else(|| detail.title.clone());

        for chunk in &detail.chunks {
            for line in chunk.content.lines() {
                let t = line.trim();
                if t.is_empty() {
                    continue;
                }
                let low = t.to_lowercase();
                if (low.contains("decid") || t.contains("决定") || t.contains("拍板") || t.contains("选择"))
                    && decisions.len() < 6
                {
                    decisions.push(t.chars().take(180).collect::<String>());
                }
                if (low.contains("todo") || t.contains("待办") || t.contains("下一步") || t.starts_with("- [ ]"))
                    && open_todos.len() < 6
                {
                    open_todos.push(t.chars().take(180).collect::<String>());
                }
                if (low.contains("pitfall") || low.contains("avoid") || t.contains("踩坑") || t.contains("红线") || t.contains("严禁"))
                    && pitfalls.len() < 6
                {
                    pitfalls.push(t.chars().take(180).collect::<String>());
                }
                if let Some(ref re) = file_re {
                    for cap in re.captures_iter(t) {
                        if let Some(m) = cap.get(1) {
                            let f = m.as_str().to_string();
                            if !modified_files.contains(&f) && modified_files.len() < 10 {
                                modified_files.push(f);
                            }
                        }
                    }
                }
            }
        }

        let sanitize_field = |s: &str| -> String {
            let d = redact_text_for_session(s);
            if req.redact_paths {
                redact_home_paths(&d)
            } else {
                d
            }
        };

        let goal = sanitize_field(&goal.chars().take(240).collect::<String>());
        let decisions: Vec<String> = decisions.into_iter().map(|s| sanitize_field(&s)).collect();
        let modified_files: Vec<String> = modified_files.into_iter().map(|s| sanitize_field(&s)).collect();
        let open_todos: Vec<String> = open_todos.into_iter().map(|s| sanitize_field(&s)).collect();
        let pitfalls: Vec<String> = pitfalls.into_iter().map(|s| sanitize_field(&s)).collect();
        let source_ref = format!("{}:{}", detail.tool_id, detail.session_id);

        let mut markdown = format!(
            "# Context Handoff\n\n- **Source**: `{source_ref}`\n- **Goal**: {goal}\n"
        );
        if !decisions.is_empty() {
            markdown.push_str("\n## Decisions\n");
            for d in &decisions {
                markdown.push_str(&format!("- {d}\n"));
            }
        }
        if !modified_files.is_empty() {
            markdown.push_str("\n## Modified Files\n");
            for f in &modified_files {
                markdown.push_str(&format!("- `{f}`\n"));
            }
        }
        if !open_todos.is_empty() {
            markdown.push_str("\n## Open TODOs\n");
            for t in &open_todos {
                markdown.push_str(&format!("- {t}\n"));
            }
        }
        if !pitfalls.is_empty() {
            markdown.push_str("\n## Constraints & Pitfalls\n");
            for p in &pitfalls {
                markdown.push_str(&format!("- {p}\n"));
            }
        }

        // Hard enforce <= 1,500 tokens budget.
        while estimate_tokens(&markdown) > MAX_HANDOFF_TOKENS && markdown.len() > 256 {
            let new_len = (markdown.len() * 4) / 5;
            let mut cut = new_len;
            while !markdown.is_char_boundary(cut) && cut > 0 {
                cut -= 1;
            }
            markdown.truncate(cut);
            markdown.push_str("\n…[truncated]");
        }
        let token_estimate = estimate_tokens(&markdown).min(MAX_HANDOFF_TOKENS);
        let generated_at = Utc::now().to_rfc3339();
        let mode = if req.mode == "ollama_refine" {
            "ollama_refine_fallback_deterministic".to_string()
        } else {
            "deterministic".to_string()
        };

        let handoff = SessionHandoff {
            session_id: detail.session_id.clone(),
            goal,
            decisions,
            modified_files,
            open_todos,
            constraints_and_pitfalls: pitfalls,
            source_session_ref: source_ref,
            token_estimate,
            mode: mode.clone(),
            markdown: markdown.clone(),
            generated_at: generated_at.clone(),
        };
        let json_str = serde_json::to_string(&handoff)?;
        let sid = detail.session_id;
        self.pool.write_tx_sync(move |tx| {
            tx.execute(
                "INSERT OR REPLACE INTO session_handoffs
                 (session_id, handoff_json, markdown, token_estimate, mode, generated_at)
                 VALUES (?1,?2,?3,?4,?5,?6)",
                params![sid, json_str, markdown, token_estimate as i64, mode, generated_at],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(())
        })?;
        Ok(handoff)
    }

    /// Test helper to insert synthetic session data directly into temp DB.
    pub fn insert_synthetic_session_for_test(
        &self,
        tool_id: &str,
        title: &str,
        chunks: Vec<(&str, &str)>,
    ) -> Result<String> {
        let sid = format!("{tool_id}:{}", Uuid::new_v4());
        let now = Utc::now().to_rfc3339();
        let tid = tool_id.to_string();
        let t_str = title.to_string();
        let s_id = sid.clone();
        let owned_chunks: Vec<(String, String)> = chunks
            .into_iter()
            .map(|(r, c)| (r.to_string(), redact_text_for_session(c)))
            .collect();
        self.pool.write_tx_sync(move |tx| {
            tx.execute(
                "INSERT INTO sessions (id, tool_id, external_id, title, started_at, updated_at, message_count)
                 VALUES (?1,?2,?1,?3,?4,?4,?5)",
                params![s_id, tid, t_str, now, owned_chunks.len() as i64],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            for (i, (role, content)) in owned_chunks.into_iter().enumerate() {
                tx.execute(
                    "INSERT INTO session_chunks (session_id, chunk_index, role, session_title, content, created_at)
                     VALUES (?1,?2,?3,?4,?5,?6)",
                    params![s_id, i as i64, role, t_str, content, now],
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            }
            Ok(())
        })?;
        Ok(sid)
    }
}

fn read_antigravity_db_rows(conn: &Connection, db_path: &Path) -> Vec<AntigravitySummaryRow> {
    let mtime_fallback = file_mtime_rfc3339(db_path).unwrap_or_else(|| Utc::now().to_rfc3339());
    if sqlite_table_exists(conn, "conversation_summaries") {
        let cols = sqlite_table_columns(conn, "conversation_summaries");
        if cols.contains("conversation_id") {
            let mut fts_map: HashMap<String, (String, String)> = HashMap::new();
            if sqlite_table_exists(conn, "conversations_fts") {
                let fts_cols = sqlite_table_columns(conn, "conversations_fts");
                if fts_cols.contains("conversation_id")
                    && fts_cols.contains("user_body")
                    && fts_cols.contains("agent_body")
                {
                    if let Ok(mut fts_stmt) =
                        conn.prepare("SELECT conversation_id, user_body, agent_body FROM conversations_fts")
                    {
                        if let Ok(fts_rows) = fts_stmt.query_map([], |r| {
                            Ok((
                                row_opt_string(r, 0).unwrap_or_default(),
                                row_opt_string(r, 1).unwrap_or_default(),
                                row_opt_string(r, 2).unwrap_or_default(),
                            ))
                        }) {
                            for (cid, user_b, agent_b) in fts_rows.flatten() {
                                if cid.is_empty() {
                                    continue;
                                }
                                let u = truncate_chars(&redact_text_for_session(&user_b), MAX_FTS_BODY_CHARS);
                                let a = truncate_chars(&redact_text_for_session(&agent_b), MAX_FTS_BODY_CHARS);
                                fts_map.insert(cid, (u, a));
                            }
                        }
                    }
                }
            }

            let title_expr = if cols.contains("title") { "title" } else { "NULL" };
            let preview_expr = if cols.contains("preview") { "preview" } else { "NULL" };
            let step_expr = if cols.contains("step_count") { "step_count" } else { "0" };
            let modified_expr = if cols.contains("last_modified_time") {
                "last_modified_time"
            } else {
                "NULL"
            };
            let ws_expr = if cols.contains("workspace_uris") { "workspace_uris" } else { "NULL" };
            let source_expr = if cols.contains("source") { "source" } else { "NULL" };
            let proj_expr = if cols.contains("project_id") { "project_id" } else { "NULL" };
            let agent_expr = if cols.contains("agent_name") { "agent_name" } else { "NULL" };
            let order_clause = if cols.contains("last_modified_time") {
                "ORDER BY last_modified_time DESC"
            } else {
                ""
            };
            let sql = format!(
                "SELECT conversation_id, {title_expr}, {preview_expr}, {step_expr}, {modified_expr},
                        {ws_expr}, {source_expr}, {proj_expr}, {agent_expr}
                 FROM conversation_summaries {order_clause} LIMIT {MAX_ANTIGRAVITY_SUMMARY_ROWS}"
            );
            if let Ok(mut stmt) = conn.prepare(&sql) {
                let rows: Vec<AntigravitySummaryRow> = stmt
                    .query_map([], |r| {
                        let conv_id = row_opt_string(r, 0).unwrap_or_default();
                        let raw_title = row_opt_string(r, 1).unwrap_or_default();
                        let raw_preview = row_opt_string(r, 2).unwrap_or_default();
                        let step_count = row_opt_string(r, 3)
                            .and_then(|s| s.parse::<i64>().ok())
                            .unwrap_or(0);
                        let updated_at = row_opt_timestamp(r, 4).unwrap_or_else(|| mtime_fallback.clone());
                        let ws_uris = row_opt_string(r, 5).unwrap_or_default();
                        let source = row_opt_string(r, 6).unwrap_or_default();
                        let project_id = row_opt_string(r, 7).unwrap_or_default();
                        let agent_name = row_opt_string(r, 8).unwrap_or_default();
                        Ok((conv_id, raw_title, raw_preview, step_count, updated_at, ws_uris, source, project_id, agent_name))
                    })
                    .map(|it| {
                        it.flatten()
                            .filter_map(|(conv_id, raw_title, raw_preview, step_count, updated_at, ws_uris, source, project_id, agent_name)| {
                                if conv_id.is_empty() {
                                    return None;
                                }
                                let preview = redact_text_for_session(&raw_preview);
                                let title_clean = redact_text_for_session(&raw_title);
                                let title = if title_clean.trim().is_empty() {
                                    first_non_empty_line_title(&preview, 64).unwrap_or_else(|| conv_id.clone())
                                } else {
                                    truncate_chars(title_clean.trim(), 120)
                                };
                                let project = extract_project_from_workspace_uris(&ws_uris)
                                    .or_else(|| {
                                        let p = redact_text_for_session(&project_id);
                                        (!p.trim().is_empty()).then(|| truncate_chars(p.trim(), 80))
                                    })
                                    .or_else(|| {
                                        let a = redact_text_for_session(&agent_name);
                                        (!a.trim().is_empty()).then(|| truncate_chars(a.trim(), 80))
                                    })
                                    .or_else(|| {
                                        let s = redact_text_for_session(&source);
                                        (!s.trim().is_empty()).then(|| truncate_chars(s.trim(), 80))
                                    })
                                    .unwrap_or_default();
                                let (fts_user, fts_agent) = fts_map.remove(&conv_id).unwrap_or_default();
                                Some(AntigravitySummaryRow {
                                    conv_id,
                                    title,
                                    preview,
                                    project,
                                    step_count,
                                    updated_at,
                                    fts_user,
                                    fts_agent,
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                return rows;
            }
        }
    }

    // Legacy fallback table for backward compatibility with older fixtures.
    if !sqlite_table_exists(conn, "conversations") {
        return Vec::new();
    }
    let Ok(mut stmt) = conn.prepare("SELECT id, title, summary FROM conversations LIMIT 500") else {
        return Vec::new();
    };
    stmt.query_map([], |r| {
        Ok((
            row_opt_string(r, 0).unwrap_or_default(),
            row_opt_string(r, 1).unwrap_or_default(),
            row_opt_string(r, 2).unwrap_or_default(),
        ))
    })
    .map(|it| {
        it.flatten()
            .filter_map(|(conv_id, title_raw, summary_raw)| {
                if conv_id.is_empty() {
                    return None;
                }
                let title = redact_text_for_session(&title_raw);
                let preview = redact_text_for_session(&summary_raw);
                Some(AntigravitySummaryRow {
                    title: if title.trim().is_empty() {
                        first_non_empty_line_title(&preview, 64).unwrap_or_else(|| conv_id.clone())
                    } else {
                        title
                    },
                    conv_id,
                    preview,
                    project: String::new(),
                    step_count: 1,
                    updated_at: mtime_fallback.clone(),
                    fts_user: String::new(),
                    fts_agent: String::new(),
                })
            })
            .collect()
    })
    .unwrap_or_default()
}

fn parse_antigravity_transcript(
    conv_id: String,
    path: &Path,
    path_str: String,
    sig: String,
    final_len: u64,
    offset: u64,
) -> Result<AntigravityTranscriptUpdate> {
    let mut file = File::open(path)?;
    if offset > 0 {
        let _ = file.seek(SeekFrom::Start(offset));
    }
    let reader = BufReader::new(file);
    let mut chunks: Vec<(String, String, Option<String>)> = Vec::new();
    let mut first_ts: Option<String> = None;
    let mut last_ts: Option<String> = None;

    for line in reader.lines().map_while(std::result::Result::ok) {
        if line.len() > MAX_JSONL_LINE_BYTES {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let line_ts = v
            .get("timestamp")
            .or_else(|| v.get("created_at"))
            .or_else(|| v.get("time"))
            .and_then(normalize_json_timestamp);
        if let Some(ref ts) = line_ts {
            if first_ts.as_ref().is_none_or(|prev| ts < prev) {
                first_ts = Some(ts.clone());
            }
            if last_ts.as_ref().is_none_or(|prev| ts > prev) {
                last_ts = Some(ts.clone());
            }
        }
        let kind = v.get("type").and_then(Value::as_str).unwrap_or("");
        let role = match kind {
            "USER_INPUT" => "user",
            "PLANNER_RESPONSE" => "assistant",
            _ => continue,
        };
        let Some(raw_text) = v
            .get("content")
            .or_else(|| v.pointer("/payload/content"))
            .and_then(extract_text_from_json)
        else {
            continue;
        };
        let cleaned = redact_text_for_session(&raw_text);
        if cleaned.trim().is_empty() {
            continue;
        }
        chunks.push((role.to_string(), cleaned, line_ts));
    }

    let mtime_fallback = file_mtime_rfc3339(path).unwrap_or_else(|| Utc::now().to_rfc3339());
    Ok(AntigravityTranscriptUpdate {
        conv_id,
        path_str,
        sig,
        final_len,
        reset: offset == 0,
        chunks,
        first_ts,
        last_ts,
        mtime_fallback,
    })
}

fn parse_jsonl_file(
    tool_id: &str,
    path: &Path,
    path_str: String,
    sig: String,
    final_len: u64,
    offset: u64,
) -> Result<JsonlFileUpdate> {
    let mut file = File::open(path)?;
    if offset > 0 {
        let _ = file.seek(SeekFrom::Start(offset));
    }
    let reader = BufReader::new(file);
    let mut chunks: Vec<(String, String, Option<String>)> = Vec::new();
    let mut project_from_cwd: Option<String> = None;
    let mut first_ts: Option<String> = None;
    let mut last_ts: Option<String> = None;

    for line in reader.lines().map_while(std::result::Result::ok) {
        if line.len() > MAX_JSONL_LINE_BYTES {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let line_ts = v
            .get("timestamp")
            .or_else(|| v.pointer("/payload/timestamp"))
            .or_else(|| v.get("created_at"))
            .and_then(normalize_json_timestamp);
        if let Some(ref ts) = line_ts {
            if first_ts.as_ref().is_none_or(|prev| ts < prev) {
                first_ts = Some(ts.clone());
            }
            if last_ts.as_ref().is_none_or(|prev| ts > prev) {
                last_ts = Some(ts.clone());
            }
        }

        let extracted: Option<(String, String)> = match tool_id {
            "codex" => parse_codex_jsonl_frame(&v, &mut project_from_cwd),
            "claude" => parse_claude_jsonl_frame(&v, &mut project_from_cwd),
            _ => parse_generic_jsonl_frame(&v),
        };
        let Some((role, raw_text)) = extracted else {
            continue;
        };
        if role == "user" && is_system_wrapper_text(&raw_text) {
            continue;
        }
        let cleaned = redact_text_for_session(&raw_text);
        if cleaned.trim().is_empty() {
            continue;
        }
        if tool_id == "codex"
            && chunks
                .iter()
                .rev()
                .take(4)
                .any(|(r, c, _)| r == &role && c.trim() == cleaned.trim())
        {
            continue;
        }
        chunks.push((role, cleaned, line_ts));
    }

    let file_stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "Session".to_string());
    let title = infer_session_title(&chunks, &file_stem);
    let project = match tool_id {
        "codex" => project_from_cwd.unwrap_or_default(),
        _ => project_from_cwd
            .or_else(|| {
                path.parent()
                    .and_then(|p| p.file_name())
                    .map(|s| redact_text_for_session(&s.to_string_lossy()))
            })
            .unwrap_or_default(),
    };
    let fallback_ts = file_mtime_rfc3339(path).unwrap_or_else(|| Utc::now().to_rfc3339());
    let started_at = first_ts.unwrap_or_else(|| fallback_ts.clone());
    let updated_at = last_ts.unwrap_or(fallback_ts);

    Ok(JsonlFileUpdate {
        path_str,
        sig,
        final_len,
        reset: offset == 0,
        title,
        project,
        started_at,
        updated_at,
        chunks,
    })
}

fn parse_codex_jsonl_frame(v: &Value, project_from_cwd: &mut Option<String>) -> Option<(String, String)> {
    let top_type = v.get("type").and_then(Value::as_str).unwrap_or("");
    match top_type {
        "session_meta" => {
            if project_from_cwd.is_none() {
                if let Some(cwd) = v.pointer("/payload/cwd").and_then(Value::as_str) {
                    *project_from_cwd = extract_project_from_path(cwd);
                }
            }
            None
        }
        "response_item" => {
            if v.pointer("/payload/type").and_then(Value::as_str) != Some("message") {
                return None;
            }
            let role = v.pointer("/payload/role").and_then(Value::as_str).unwrap_or("");
            if !matches!(role, "user" | "assistant") {
                return None;
            }
            let text = v.pointer("/payload/content").and_then(extract_text_from_json)?;
            Some((role.to_string(), text))
        }
        "event_msg" => {
            let ev_type = v.pointer("/payload/type").and_then(Value::as_str).unwrap_or("");
            let role = match ev_type {
                "user_message" => "user",
                "agent_message" => "assistant",
                _ => return None,
            };
            let text = v
                .pointer("/payload/message")
                .or_else(|| v.pointer("/payload/text"))
                .or_else(|| v.pointer("/payload/content"))
                .and_then(extract_text_from_json)?;
            Some((role.to_string(), text))
        }
        "token_count"
        | "token_usage_record"
        | "world_state"
        | "turn_context"
        | "function_call"
        | "function_call_output"
        | "additional_tools"
        | "compacted" => None,
        "" => parse_generic_jsonl_frame(v),
        _ => None,
    }
}

fn parse_claude_jsonl_frame(v: &Value, project_from_cwd: &mut Option<String>) -> Option<(String, String)> {
    if project_from_cwd.is_none() {
        if let Some(cwd) = v.get("cwd").and_then(Value::as_str) {
            *project_from_cwd = extract_project_from_path(cwd);
        }
    }
    if v.get("isMeta").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    match v.get("type").and_then(Value::as_str) {
        Some("file-history-snapshot" | "progress" | "system" | "queue-operation") => None,
        Some(top_type @ ("user" | "assistant")) => {
            let role = v
                .pointer("/message/role")
                .and_then(Value::as_str)
                .unwrap_or(top_type);
            let text = v
                .pointer("/message/content")
                .or_else(|| v.get("content"))
                .or_else(|| v.get("text"))
                .and_then(extract_text_from_json)?;
            Some((role.to_string(), text))
        }
        None => parse_generic_jsonl_frame(v),
        Some(_) => None,
    }
}

fn parse_generic_jsonl_frame(v: &Value) -> Option<(String, String)> {
    let role = v
        .get("role")
        .or_else(|| v.get("type"))
        .or_else(|| v.pointer("/message/role"))
        .and_then(Value::as_str)
        .unwrap_or("message")
        .to_string();
    let text = v
        .get("content")
        .or_else(|| v.get("text"))
        .or_else(|| v.pointer("/message/content"))
        .or_else(|| v.pointer("/payload/message"))
        .and_then(extract_text_from_json)?;
    Some((role, text))
}

fn extract_text_from_json(v: &Value) -> Option<String> {
    if let Some(s) = v.as_str() {
        return Some(s.to_string());
    }
    if let Some(arr) = v.as_array() {
        let joined: Vec<String> = arr
            .iter()
            .filter_map(|item| item.get("text").and_then(Value::as_str).map(ToOwned::to_owned))
            .collect();
        if !joined.is_empty() {
            return Some(joined.join("\n"));
        }
    }
    None
}

fn parse_tool_mention(raw: &str) -> (Option<String>, String) {
    let mut tool = None;
    let mut rest = Vec::new();
    for tok in raw.split_whitespace() {
        if let Some(m) = tok.strip_prefix('@') {
            let mapped = match m.to_lowercase().as_str() {
                "claude" => Some("claude"),
                "codex" => Some("codex"),
                "agy" | "antigravity" | "gemini" => Some("antigravity"),
                "opencode" => Some("opencode"),
                "cursor" => Some("cursor"),
                "openbot" => Some("openbot"),
                _ => None,
            };
            if let Some(id) = mapped {
                tool = Some(id.to_string());
                continue;
            }
        }
        rest.push(tok);
    }
    (tool, rest.join(" "))
}

fn map_search_hit(row: &Row<'_>) -> rusqlite::Result<SessionSearchHit> {
    let content: String = row.get(7)?;
    let snippet: String = content.chars().take(160).collect();
    Ok(SessionSearchHit {
        session_id: row.get(0)?,
        tool_id: row.get(1)?,
        title: row.get(2)?,
        project: row.get(3)?,
        updated_at: row.get(4)?,
        message_count: row.get(5)?,
        origin_peer: row.get(6)?,
        snippet,
    })
}
