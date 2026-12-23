// SPDX-License-Identifier: MIT

use prism_ai_core::db::MigrationFn;
use prism_ai_core::{CoreError, Result};
use rusqlite::Transaction;

pub const CORE_BUDGET_BYTES: usize = 8192;
pub const DEFAULT_BLOCK_BYTE_LIMIT: usize = 1536;
pub const TOMBSTONE_RETENTION_DAYS: i64 = 90;
pub const SYNC_BATCH_RETENTION_DAYS: i64 = 30;
pub const HLC_DRIFT_LIMIT_MS: u64 = 300_000; // ±5 minutes

pub static MEMORY_MIGRATIONS: &[(u32, MigrationFn)] = &[(1, migrate_memory_v1)];
pub static SESSIONS_MIGRATIONS: &[(u32, MigrationFn)] = &[(1, migrate_sessions_v1)];

pub const DROP_SESSIONS_CACHE_SQL: &str = "
DROP TRIGGER IF EXISTS sessions_fts_ai;
DROP TRIGGER IF EXISTS sessions_fts_ad;
DROP TRIGGER IF EXISTS sessions_fts_au;
DROP TABLE IF EXISTS sessions_fts;
DROP TABLE IF EXISTS session_handoffs;
DROP TABLE IF EXISTS session_chunks;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS session_file_cursors;
";

fn migrate_memory_v1(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS core_blocks (
            id           TEXT PRIMARY KEY,
            label        TEXT NOT NULL,
            scope_kind   TEXT NOT NULL CHECK(scope_kind IN ('global','project','agent','site')),
            scope_key    TEXT NOT NULL DEFAULT '',
            content      TEXT NOT NULL,
            byte_limit   INTEGER NOT NULL DEFAULT 1536,
            user_locked  INTEGER NOT NULL DEFAULT 0 CHECK(user_locked IN (0,1)),
            priority     INTEGER NOT NULL DEFAULT 100,
            privacy_tag  TEXT NOT NULL DEFAULT 'syncable' CHECK(privacy_tag IN ('syncable','local_only')),
            hlc_ts       TEXT NOT NULL,
            origin_peer  TEXT NOT NULL,
            updated_at   TEXT NOT NULL,
            deleted_at   TEXT,
            UNIQUE(scope_kind, scope_key, label)
        );

        CREATE TABLE IF NOT EXISTS memories (
            id                TEXT PRIMARY KEY,
            title             TEXT NOT NULL,
            content           TEXT NOT NULL,
            why               TEXT NOT NULL DEFAULT '',
            normalized_hash   TEXT NOT NULL,
            kind              TEXT NOT NULL CHECK(kind IN ('preference','decision','fact','pitfall','procedure','episode')),
            scope_kind        TEXT NOT NULL CHECK(scope_kind IN ('global','project','agent','site')),
            scope_key         TEXT NOT NULL DEFAULT '',
            tags_json         TEXT NOT NULL DEFAULT '[]',
            origin            TEXT NOT NULL CHECK(origin IN ('manual','rule','mcp_propose','llm_distill','lan_sync','wiki_import')),
            source_session_id TEXT,
            confidence        REAL NOT NULL DEFAULT 1.0,
            valid_from        TEXT NOT NULL,
            valid_until       TEXT,
            created_at        TEXT NOT NULL,
            expired_at        TEXT,
            superseded_by     TEXT REFERENCES memories(id),
            access_count      INTEGER NOT NULL DEFAULT 0,
            last_accessed_at  TEXT,
            pinned            INTEGER NOT NULL DEFAULT 0 CHECK(pinned IN (0,1)),
            halflife_days     INTEGER NOT NULL DEFAULT 90,
            privacy_tag       TEXT NOT NULL DEFAULT 'syncable' CHECK(privacy_tag IN ('syncable','local_only')),
            hlc_ts            TEXT NOT NULL,
            origin_peer       TEXT NOT NULL,
            conflict_of       TEXT,
            deleted_at        TEXT
        );

        CREATE UNIQUE INDEX IF NOT EXISTS idx_memories_active_dedup
            ON memories(scope_kind, scope_key, normalized_hash)
            WHERE valid_until IS NULL AND deleted_at IS NULL AND conflict_of IS NULL;
        CREATE INDEX IF NOT EXISTS idx_memories_scope_valid
            ON memories(scope_kind, scope_key, valid_until, deleted_at);
        CREATE INDEX IF NOT EXISTS idx_memories_hlc ON memories(hlc_ts);
        CREATE INDEX IF NOT EXISTS idx_memories_conflict ON memories(conflict_of) WHERE conflict_of IS NOT NULL;

        CREATE TABLE IF NOT EXISTS memory_links (
            src_id      TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
            dst_id      TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
            rel_type    TEXT NOT NULL CHECK(rel_type IN ('supersedes','contradicts','relates_to','derived_from')),
            created_at  TEXT NOT NULL,
            hlc_ts      TEXT NOT NULL,
            deleted_at  TEXT,
            PRIMARY KEY(src_id, dst_id, rel_type)
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
            title, content, why, tags_json,
            content='memories', content_rowid='rowid',
            tokenize='trigram case_sensitive 0'
        );

        CREATE TRIGGER IF NOT EXISTS memories_fts_ai AFTER INSERT ON memories BEGIN
            INSERT INTO memories_fts(rowid, title, content, why, tags_json)
            VALUES (new.rowid, new.title, new.content, new.why, new.tags_json);
        END;

        CREATE TRIGGER IF NOT EXISTS memories_fts_ad AFTER DELETE ON memories BEGIN
            INSERT INTO memories_fts(memories_fts, rowid, title, content, why, tags_json)
            VALUES ('delete', old.rowid, old.title, old.content, old.why, old.tags_json);
        END;

        CREATE TRIGGER IF NOT EXISTS memories_fts_au AFTER UPDATE ON memories BEGIN
            INSERT INTO memories_fts(memories_fts, rowid, title, content, why, tags_json)
            VALUES ('delete', old.rowid, old.title, old.content, old.why, old.tags_json);
            INSERT INTO memories_fts(rowid, title, content, why, tags_json)
            VALUES (new.rowid, new.title, new.content, new.why, new.tags_json);
        END;

        CREATE TABLE IF NOT EXISTS memory_staging (
            staging_id            TEXT PRIMARY KEY,
            source_kind           TEXT NOT NULL CHECK(source_kind IN ('mcp_propose','llm_distill','lan_sync','manual')),
            source_ref            TEXT NOT NULL DEFAULT '',
            proposed_op           TEXT NOT NULL CHECK(proposed_op IN ('add','update','supersede','update_core_block')),
            target_memory_id      TEXT,
            payload_json          TEXT NOT NULL,
            risk_flags_json       TEXT NOT NULL DEFAULT '[]',
            locked_block_conflict INTEGER NOT NULL DEFAULT 0 CHECK(locked_block_conflict IN (0,1)),
            clock_drift           INTEGER NOT NULL DEFAULT 0 CHECK(clock_drift IN (0,1)),
            status                TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
            created_at            TEXT NOT NULL,
            decided_at            TEXT
        );

        CREATE TABLE IF NOT EXISTS memory_sync_batches (
            batch_id       TEXT PRIMARY KEY,
            from_peer      TEXT NOT NULL,
            applied_at     TEXT NOT NULL,
            item_count     INTEGER NOT NULL DEFAULT 0,
            preimage_json  TEXT NOT NULL,
            rolled_back_at TEXT
        );

        CREATE TABLE IF NOT EXISTS memory_embeddings (
            memory_id   TEXT PRIMARY KEY REFERENCES memories(id) ON DELETE CASCADE,
            model_id    TEXT NOT NULL,
            dim         INTEGER NOT NULL,
            vec_blob    BLOB NOT NULL,
            updated_at  TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS distill_jobs (
            kind                   TEXT NOT NULL,
            job_key                TEXT NOT NULL,
            status                 TEXT NOT NULL CHECK(status IN ('pending','running','done','failed')),
            worker_id              TEXT,
            lease_until            INTEGER,
            retry_at               INTEGER,
            retry_remaining        INTEGER NOT NULL DEFAULT 3,
            last_error             TEXT,
            input_watermark        TEXT NOT NULL,
            last_success_watermark TEXT,
            PRIMARY KEY(kind, job_key)
        );

        CREATE TABLE IF NOT EXISTS memory_audit_log (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            event_kind TEXT NOT NULL,
            category   TEXT NOT NULL,
            source     TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        ",
    )
    .map_err(|e| CoreError::Runtime(format!("memory.sqlite v1 migration failed: {e}")))?;

    // Seed 4 preset Tier 0 core blocks with empty content.
    let now = chrono::Utc::now().to_rfc3339();
    let initial_hlc = format!("{:016}:{:08}:{}", 0u64, 0u32, "00".repeat(32));
    for (id, label, priority) in [
        ("core:global:user_profile", "user_profile", 10i64),
        ("core:global:devices_env", "devices_env", 20i64),
        ("core:global:active_project", "active_project", 30i64),
        ("core:global:standing_rules", "standing_rules", 40i64),
    ] {
        tx.execute(
            "INSERT OR IGNORE INTO core_blocks
             (id, label, scope_kind, scope_key, content, byte_limit, user_locked, priority, privacy_tag, hlc_ts, origin_peer, updated_at)
             VALUES (?1, ?2, 'global', '', '', ?3, 0, ?4, 'syncable', ?5, ?6, ?7)",
            rusqlite::params![
                id,
                label,
                DEFAULT_BLOCK_BYTE_LIMIT as i64,
                priority,
                initial_hlc,
                "00".repeat(32),
                now
            ],
        )
        .map_err(|e| CoreError::Runtime(format!("Failed seeding core block {label}: {e}")))?;
    }
    Ok(())
}

fn migrate_sessions_v1(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS session_sources (
            tool_id            TEXT PRIMARY KEY,
            display_name       TEXT NOT NULL,
            enabled            INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
            export_paths_json  TEXT NOT NULL DEFAULT '[]',
            last_scan_at       TEXT,
            last_error         TEXT
        );

        CREATE TABLE IF NOT EXISTS session_file_cursors (
            tool_id    TEXT NOT NULL,
            file_path  TEXT NOT NULL,
            sig        TEXT NOT NULL,
            upto       INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL,
            PRIMARY KEY(tool_id, file_path)
        );

        CREATE TABLE IF NOT EXISTS sessions (
            id            TEXT PRIMARY KEY,
            tool_id       TEXT NOT NULL,
            external_id   TEXT NOT NULL,
            title         TEXT NOT NULL,
            project       TEXT NOT NULL DEFAULT '',
            started_at    TEXT NOT NULL,
            updated_at    TEXT NOT NULL,
            message_count INTEGER NOT NULL DEFAULT 0,
            privacy_tag   TEXT NOT NULL DEFAULT 'syncable' CHECK(privacy_tag IN ('syncable','local_only')),
            origin_peer   TEXT NOT NULL DEFAULT '',
            parent_hashes_json TEXT NOT NULL DEFAULT '[]',
            deleted_at    TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_sessions_tool_updated ON sessions(tool_id, updated_at DESC);

        CREATE TABLE IF NOT EXISTS session_chunks (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id    TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
            chunk_index   INTEGER NOT NULL,
            role          TEXT NOT NULL DEFAULT 'message',
            session_title TEXT NOT NULL DEFAULT '',
            content       TEXT NOT NULL,
            created_at    TEXT NOT NULL,
            UNIQUE(session_id, chunk_index)
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS sessions_fts USING fts5(
            session_title, content,
            content='session_chunks', content_rowid='rowid',
            tokenize='trigram case_sensitive 0'
        );

        CREATE TRIGGER IF NOT EXISTS sessions_fts_ai AFTER INSERT ON session_chunks BEGIN
            INSERT INTO sessions_fts(rowid, session_title, content)
            VALUES (new.rowid, new.session_title, new.content);
        END;

        CREATE TRIGGER IF NOT EXISTS sessions_fts_ad AFTER DELETE ON session_chunks BEGIN
            INSERT INTO sessions_fts(sessions_fts, rowid, session_title, content)
            VALUES ('delete', old.rowid, old.session_title, old.content);
        END;

        CREATE TRIGGER IF NOT EXISTS sessions_fts_au AFTER UPDATE ON session_chunks BEGIN
            INSERT INTO sessions_fts(sessions_fts, rowid, session_title, content)
            VALUES ('delete', old.rowid, old.session_title, old.content);
            INSERT INTO sessions_fts(rowid, session_title, content)
            VALUES (new.rowid, new.session_title, new.content);
        END;

        CREATE TABLE IF NOT EXISTS session_handoffs (
            session_id     TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
            handoff_json   TEXT NOT NULL,
            markdown       TEXT NOT NULL,
            token_estimate INTEGER NOT NULL,
            mode           TEXT NOT NULL,
            generated_at   TEXT NOT NULL
        );
        ",
    )
    .map_err(|e| CoreError::Runtime(format!("sessions.sqlite v1 migration failed: {e}")))?;

    // Seed all 6 sources strictly disabled by default (Opt-In).
    for (id, name) in [
        ("claude", "Claude Code"),
        ("codex", "Codex CLI"),
        ("antigravity", "Antigravity / Gemini"),
        ("opencode", "OpenCode"),
        ("cursor", "Cursor"),
        ("openbot", "OpenBot 导出文件"),
    ] {
        tx.execute(
            "INSERT OR IGNORE INTO session_sources (tool_id, display_name, enabled, export_paths_json)
             VALUES (?1, ?2, 0, '[]')",
            rusqlite::params![id, name],
        )
        .map_err(|e| CoreError::Runtime(format!("Failed seeding session source {id}: {e}")))?;
    }
    Ok(())
}

/// Default halflife days per memory kind (aligned with benchmark §3.3).
pub fn default_halflife_days(kind: &str) -> i64 {
    match kind {
        "decision" | "preference" => 180,
        "pitfall" => 120,
        "fact" | "procedure" => 90,
        "episode" => 30,
        _ => 90,
    }
}

/// Estimate tokens conservatively for mixed CJK / English text (~3.5 chars per token, CJK ~1.2 tok/char).
pub fn estimate_tokens(text: &str) -> usize {
    let mut cjk = 0usize;
    let mut other = 0usize;
    for ch in text.chars() {
        let code = ch as u32;
        if (0x4E00..=0x9FFF).contains(&code)
            || (0x3000..=0x303F).contains(&code)
            || (0xFF00..=0xFFEF).contains(&code)
        {
            cjk += 1;
        } else {
            other += 1;
        }
    }
    let est = (cjk as f64 * 1.15) + (other as f64 / 4.0);
    est.ceil() as usize
}

/// Escape an FTS5 trigram query token inside double quotes to prevent syntax injection.
pub fn escape_fts5_phrase(term: &str) -> String {
    format!("\"{}\"", term.replace('"', "\"\""))
}

/// Escape SQL LIKE wildcards when using `ESCAPE '\'`.
pub fn escape_like_pattern(term: &str) -> String {
    let escaped = term
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{escaped}%")
}

/// Split search query into FTS5 `>= 3 char` tokens and `< 3 char` LIKE fallback tokens (`D-SQL-2`).
pub fn split_search_terms(query: &str) -> (Vec<String>, Vec<String>) {
    let mut fts_terms = Vec::new();
    let mut short_terms = Vec::new();
    for raw in query.split_whitespace() {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if t.chars().count() >= 3 {
            fts_terms.push(t.to_string());
        } else {
            short_terms.push(t.to_string());
        }
    }
    (fts_terms, short_terms)
}
