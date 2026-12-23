// SPDX-License-Identifier: MIT

use crate::memory::{content_hash_hex, CoreBlock, MemoryEntry, MemoryManager};
use crate::schema::{HLC_DRIFT_LIMIT_MS, TOMBSTONE_RETENTION_DAYS};
use crate::sessions::SessionsManager;
use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use prism_ai_core::redact::{scan_and_redact_dlp, scan_prompt_injection};
use prism_ai_core::sync_contract::{
    ApplyReport, DomainCursor, DomainId, HlcTimestamp, InboundApplyMode, KeyRange, PeerId,
    RangeFingerprint, ReconcileStrategy, RecordId, RecordOpKind, SchemaCompat, SensitivityTag,
    SyncBatch, SyncDomainAdapter, SyncEnvelope,
};
use prism_ai_core::CoreError;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "entity", rename_all = "snake_case")]
enum MemorySyncPayload {
    CoreBlock {
        block: CoreBlock,
    },
    Memory {
        entry: MemoryEntry,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionSyncPayload {
    session_id: String,
    tool_id: String,
    title: String,
    project: String,
    started_at: String,
    updated_at: String,
    chunks: Vec<(i64, String, String)>,
}

pub struct MemorySyncAdapter {
    manager: MemoryManager,
}

impl MemorySyncAdapter {
    pub fn new(manager: MemoryManager) -> Self {
        Self { manager }
    }

    fn export_all_syncable(&self, cursor: Option<&DomainCursor>, limit: usize) -> anyhow::Result<SyncBatch> {
        let min_hlc = cursor.map(|c| c.last_hlc.to_sortable_string());
        let cutoff_gc = (Utc::now() - ChronoDuration::days(TOMBSTONE_RETENTION_DAYS))
            .timestamp_millis()
            .max(0) as u64;
        let watermark_gc_hlc = Some(HlcTimestamp {
            physical_ms: cutoff_gc,
            logical: 0,
            peer_id: self.manager.local_peer_id,
        });

        let envelopes = self.manager.pool().read_sync(|conn| {
            let mut out = Vec::new();
            // Core blocks (syncable only; NEVER staging or embeddings)
            let mut cb_stmt = conn
                .prepare(
                    "SELECT id, label, scope_kind, scope_key, content, byte_limit, user_locked, priority, privacy_tag, hlc_ts, origin_peer, updated_at, deleted_at
                     FROM core_blocks WHERE privacy_tag = 'syncable' ORDER BY hlc_ts ASC",
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let cb_rows = cb_stmt
                .query_map([], |r| {
                    let content: String = r.get(4)?;
                    let deleted_at: Option<String> = r.get(12)?;
                    Ok((
                        CoreBlock {
                            id: r.get(0)?,
                            label: r.get(1)?,
                            scope_kind: r.get(2)?,
                            scope_key: r.get(3)?,
                            byte_len: content.len(),
                            content,
                            byte_limit: r.get::<_, i64>(5)?.max(0) as usize,
                            user_locked: r.get::<_, i64>(6)? != 0,
                            priority: r.get(7)?,
                            privacy_tag: r.get(8)?,
                            hlc_ts: r.get(9)?,
                            origin_peer: r.get(10)?,
                            updated_at: r.get(11)?,
                        },
                        deleted_at,
                    ))
                })
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            for (block, deleted_at) in cb_rows.flatten() {
                if let Some(ref min) = min_hlc {
                    if &block.hlc_ts <= min {
                        continue;
                    }
                }
                let text_view = format!("{}\n{}", block.label, block.content);
                let hlc = HlcTimestamp::from_sortable_string(&block.hlc_ts).unwrap_or(HlcTimestamp {
                    physical_ms: 0,
                    logical: 0,
                    peer_id: self.manager.local_peer_id,
                });
                let origin_peer = decode_peer_hex(&block.origin_peer, self.manager.local_peer_id);
                let payload = serde_json::to_vec(&MemorySyncPayload::CoreBlock {
                    block: block.clone(),
                })
                .unwrap_or_default();
                let hash = *blake3::hash(&payload).as_bytes();
                out.push(SyncEnvelope {
                    domain: DomainId::Memory,
                    record_id: block.id,
                    schema_version: 1,
                    hlc,
                    origin_peer,
                    parent_hashes: Vec::new(),
                    op_kind: if deleted_at.is_some() {
                        RecordOpKind::Tombstone
                    } else {
                        RecordOpKind::Upsert
                    },
                    content_hash: hash,
                    sensitivity: SensitivityTag::Syncable,
                    sanitable_text_view: text_view,
                    payload,
                });
            }

            // Tier 1 memories (syncable only; includes 90-day tombstones)
            let mut m_stmt = conn
                .prepare(
                    "SELECT id, title, content, why, normalized_hash, kind, scope_kind, scope_key, tags_json,
                            origin, source_session_id, confidence, valid_from, valid_until, created_at, expired_at,
                            superseded_by, access_count, last_accessed_at, pinned, halflife_days, privacy_tag,
                            hlc_ts, origin_peer, conflict_of, deleted_at
                     FROM memories WHERE privacy_tag = 'syncable' AND conflict_of IS NULL ORDER BY hlc_ts ASC",
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let m_rows = m_stmt
                .query_map([], |r| {
                    let tags_raw: String = r.get(8)?;
                    let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
                    Ok(MemoryEntry {
                        id: r.get(0)?,
                        title: r.get(1)?,
                        content: r.get(2)?,
                        why: r.get(3)?,
                        normalized_hash: r.get(4)?,
                        kind: r.get(5)?,
                        scope_kind: r.get(6)?,
                        scope_key: r.get(7)?,
                        tags,
                        origin: r.get(9)?,
                        source_session_id: r.get(10)?,
                        confidence: r.get(11)?,
                        valid_from: r.get(12)?,
                        valid_until: r.get(13)?,
                        created_at: r.get(14)?,
                        expired_at: r.get(15)?,
                        superseded_by: r.get(16)?,
                        access_count: r.get(17)?,
                        last_accessed_at: r.get(18)?,
                        pinned: r.get::<_, i64>(19)? != 0,
                        halflife_days: r.get(20)?,
                        privacy_tag: r.get(21)?,
                        hlc_ts: r.get(22)?,
                        origin_peer: r.get(23)?,
                        conflict_of: r.get(24)?,
                        deleted_at: r.get(25)?,
                        has_conflict: false,
                        has_contradiction: false,
                        score: 1.0,
                        decay_factor: 1.0,
                    })
                })
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            for entry in m_rows.flatten() {
                if let Some(ref min) = min_hlc {
                    if &entry.hlc_ts <= min {
                        continue;
                    }
                }
                let text_view = format!("{}\n{}\n{}", entry.title, entry.content, entry.why);
                let hlc = HlcTimestamp::from_sortable_string(&entry.hlc_ts).unwrap_or(HlcTimestamp {
                    physical_ms: 0,
                    logical: 0,
                    peer_id: self.manager.local_peer_id,
                });
                let origin_peer = decode_peer_hex(&entry.origin_peer, self.manager.local_peer_id);
                let op_kind = if entry.deleted_at.is_some() {
                    RecordOpKind::Tombstone
                } else {
                    RecordOpKind::Upsert
                };
                let payload = serde_json::to_vec(&MemorySyncPayload::Memory {
                    entry: entry.clone(),
                })
                .unwrap_or_default();
                let hash = *blake3::hash(&payload).as_bytes();
                out.push(SyncEnvelope {
                    domain: DomainId::Memory,
                    record_id: entry.id,
                    schema_version: 1,
                    hlc,
                    origin_peer,
                    parent_hashes: Vec::new(),
                    op_kind,
                    content_hash: hash,
                    sensitivity: SensitivityTag::Syncable,
                    sanitable_text_view: text_view,
                    payload,
                });
            }
            out.sort_by_key(|e| e.hlc);
            Ok(out)
        })?;

        let has_more = envelopes.len() > limit;
        let truncated: Vec<SyncEnvelope> = envelopes.into_iter().take(limit).collect();
        let next_cursor = truncated.last().map(|e| DomainCursor {
            last_hlc: e.hlc,
            watermark_gc_hlc,
        });

        Ok(SyncBatch {
            domain: DomainId::Memory,
            envelopes: truncated,
            next_cursor,
            has_more,
        })
    }
}

#[async_trait]
impl SyncDomainAdapter for MemorySyncAdapter {
    fn domain_id(&self) -> DomainId {
        DomainId::Memory
    }

    fn schema_version(&self) -> u16 {
        1
    }

    fn reconcile_strategy(&self) -> ReconcileStrategy {
        ReconcileStrategy::HlcLwwWithTombstone
    }

    async fn range_fingerprint(&self, range: &KeyRange) -> anyhow::Result<RangeFingerprint> {
        let ids = self.list_ids_in_range(range, 100_000).await?;
        let mut xor_hash = [0u8; 32];
        for id in &ids {
            let h = blake3::hash(id.as_bytes());
            for (dst, b) in xor_hash.iter_mut().zip(h.as_bytes().iter()) {
                *dst ^= b;
            }
        }
        Ok(RangeFingerprint {
            item_count: ids.len() as u64,
            xor_hash,
        })
    }

    async fn list_ids_in_range(
        &self,
        range: &KeyRange,
        limit: usize,
    ) -> anyhow::Result<Vec<RecordId>> {
        let start = range.start_inclusive.clone();
        let end = range.end_exclusive.clone();
        let out = self.manager.pool().read_sync(|conn| {
            let mut ids = Vec::new();
            for sql in [
                "SELECT id FROM core_blocks WHERE privacy_tag = 'syncable'",
                "SELECT id FROM memories WHERE privacy_tag = 'syncable' AND conflict_of IS NULL",
            ] {
                if let Ok(mut stmt) = conn.prepare(sql) {
                    if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                        for id in rows.flatten() {
                            if let Some(ref s) = start {
                                if &id < s {
                                    continue;
                                }
                            }
                            if let Some(ref e) = end {
                                if &id >= e {
                                    continue;
                                }
                            }
                            ids.push(id);
                        }
                    }
                }
            }
            ids.sort();
            ids.truncate(limit);
            Ok(ids)
        })?;
        Ok(out)
    }

    async fn export_since(
        &self,
        cursor: Option<&DomainCursor>,
        limit: usize,
    ) -> anyhow::Result<SyncBatch> {
        self.export_all_syncable(cursor, limit)
    }

    async fn export_by_ids(&self, ids: &[RecordId]) -> anyhow::Result<Vec<SyncEnvelope>> {
        let wanted: HashSet<&str> = ids.iter().map(String::as_str).collect();
        let batch = self.export_all_syncable(None, 100_000)?;
        Ok(batch
            .envelopes
            .into_iter()
            .filter(|e| wanted.contains(e.record_id.as_str()))
            .collect())
    }

    fn check_schema_compat(&self, schema_version: u16) -> SchemaCompat {
        if schema_version == 1 {
            SchemaCompat::Supported
        } else if schema_version > 1 {
            SchemaCompat::UnknownForwardCompat
        } else {
            SchemaCompat::RequiresUpgrade
        }
    }

    async fn apply_incoming(
        &self,
        from_peer: &PeerId,
        batch: SyncBatch,
        mode: InboundApplyMode,
    ) -> anyhow::Result<ApplyReport> {
        let mut report = ApplyReport::default();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let peer_hex = hex::encode(from_peer);
        let now_str = Utc::now().to_rfc3339();
        let batch_id = Uuid::new_v4().to_string();

        let mut inserted_memory_ids = Vec::new();
        let mut previous_memories: Vec<MemoryEntry> = Vec::new();
        let mut inserted_core_block_ids = Vec::new();
        let mut previous_core_blocks: Vec<CoreBlock> = Vec::new();

        for env in batch.envelopes {
            if self.check_schema_compat(env.schema_version) != SchemaCompat::Supported {
                report.skipped_incompatible += 1;
                continue;
            }
            if env.sensitivity == SensitivityTag::LocalOnly {
                continue;
            }
            // Outbound/inbound DLP check directly on sanitable_text_view.
            let dlp = scan_and_redact_dlp(&env.sanitable_text_view);
            if dlp.blocked_private_key {
                report.blocked_dlp += 1;
                continue;
            }
            let inj_flags = scan_prompt_injection(&env.sanitable_text_view);
            let drift = env.hlc.physical_ms > now_ms.saturating_add(HLC_DRIFT_LIMIT_MS)
                || now_ms > env.hlc.physical_ms.saturating_add(HLC_DRIFT_LIMIT_MS);
            let force_stage = matches!(mode, InboundApplyMode::StageToInbox)
                || !inj_flags.is_empty()
                || drift;

            let Ok(decoded) = serde_json::from_slice::<MemorySyncPayload>(&env.payload) else {
                report.skipped_incompatible += 1;
                continue;
            };

            match decoded {
                MemorySyncPayload::CoreBlock { block } => {
                    let local_existing = self.manager.pool().read_sync({
                        let id = block.id.clone();
                        move |conn| {
                            conn.query_row(
                                "SELECT id, label, scope_kind, scope_key, content, byte_limit, user_locked, priority, privacy_tag, hlc_ts, origin_peer, updated_at
                                 FROM core_blocks WHERE id = ?1",
                                params![id],
                                |r| {
                                    let content: String = r.get(4)?;
                                    Ok(CoreBlock {
                                        id: r.get(0)?,
                                        label: r.get(1)?,
                                        scope_kind: r.get(2)?,
                                        scope_key: r.get(3)?,
                                        byte_len: content.len(),
                                        content,
                                        byte_limit: r.get::<_, i64>(5)?.max(0) as usize,
                                        user_locked: r.get::<_, i64>(6)? != 0,
                                        priority: r.get(7)?,
                                        privacy_tag: r.get(8)?,
                                        hlc_ts: r.get(9)?,
                                        origin_peer: r.get(10)?,
                                        updated_at: r.get(11)?,
                                    })
                                },
                            )
                            .optional()
                            .map_err(|e| CoreError::Runtime(e.to_string()))
                        }
                    })?;

                    let is_locked = local_existing.as_ref().is_some_and(|b| b.user_locked);
                    if is_locked || force_stage {
                        let mut flags = inj_flags;
                        for f in dlp.risk_flags {
                            if !flags.contains(&f) {
                                flags.push(f);
                            }
                        }
                        if is_locked {
                            flags.push("locked_core_block".to_string());
                        }
                        if drift {
                            flags.push("clock_drift".to_string());
                        }
                        let _ = self.manager.insert_staging_inner(
                            "lan_sync",
                            &peer_hex,
                            "update_core_block",
                            Some(&block.id),
                            json!({
                                "title": format!("Core Block: {}", block.label),
                                "content": scan_and_redact_dlp(&block.content).sanitized_text,
                                "why": "",
                                "kind": "fact",
                                "scope_kind": block.scope_kind,
                                "scope_key": block.scope_key,
                                "tags": [],
                            }),
                            flags,
                            is_locked,
                            drift,
                        )?;
                        report.staged_for_review += 1;
                        continue;
                    }

                    if let Some(prev) = local_existing.clone() {
                        if env.hlc.to_sortable_string() <= prev.hlc_ts {
                            continue;
                        }
                        previous_core_blocks.push(prev);
                    } else {
                        inserted_core_block_ids.push(block.id.clone());
                    }

                    let b = block.clone();
                    let hlc_str = env.hlc.to_sortable_string();
                    let clean_content = scan_and_redact_dlp(&b.content).sanitized_text;
                    let origin = hex::encode(env.origin_peer);
                    self.manager.pool().write_tx_sync(move |tx| {
                        tx.execute(
                            "INSERT OR REPLACE INTO core_blocks
                             (id, label, scope_kind, scope_key, content, byte_limit, user_locked, priority, privacy_tag, hlc_ts, origin_peer, updated_at, deleted_at)
                             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,'syncable',?9,?10,?11,NULL)",
                            params![
                                b.id, b.label, b.scope_kind, b.scope_key, clean_content, b.byte_limit as i64,
                                b.user_locked as i64, b.priority, hlc_str, origin, b.updated_at
                            ],
                        )
                        .map_err(|e| CoreError::Runtime(e.to_string()))?;
                        Ok(())
                    })?;
                    report.applied += 1;
                }
                MemorySyncPayload::Memory { entry } => {
                    if force_stage {
                        let mut flags = inj_flags;
                        for f in dlp.risk_flags {
                            if !flags.contains(&f) {
                                flags.push(f);
                            }
                        }
                        if drift {
                            flags.push("clock_drift".to_string());
                        }
                        let _ = self.manager.insert_staging_inner(
                            "lan_sync",
                            &peer_hex,
                            "add",
                            Some(&entry.id),
                            json!({
                                "title": scan_and_redact_dlp(&entry.title).sanitized_text,
                                "content": scan_and_redact_dlp(&entry.content).sanitized_text,
                                "why": scan_and_redact_dlp(&entry.why).sanitized_text,
                                "kind": entry.kind,
                                "scope_kind": entry.scope_kind,
                                "scope_key": entry.scope_key,
                                "tags": entry.tags,
                            }),
                            flags,
                            false,
                            drift,
                        )?;
                        report.staged_for_review += 1;
                        continue;
                    }

                    let local_existing = self.manager.pool().read_sync({
                        let id = entry.id.clone();
                        move |conn| {
                            conn.query_row(
                                "SELECT id, title, content, why, normalized_hash, kind, scope_kind, scope_key, tags_json,
                                        origin, source_session_id, confidence, valid_from, valid_until, created_at, expired_at,
                                        superseded_by, access_count, last_accessed_at, pinned, halflife_days, privacy_tag,
                                        hlc_ts, origin_peer, conflict_of, deleted_at
                                 FROM memories WHERE id = ?1",
                                params![id],
                                |r| {
                                    let tags_raw: String = r.get(8)?;
                                    let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
                                    Ok(MemoryEntry {
                                        id: r.get(0)?,
                                        title: r.get(1)?,
                                        content: r.get(2)?,
                                        why: r.get(3)?,
                                        normalized_hash: r.get(4)?,
                                        kind: r.get(5)?,
                                        scope_kind: r.get(6)?,
                                        scope_key: r.get(7)?,
                                        tags,
                                        origin: r.get(9)?,
                                        source_session_id: r.get(10)?,
                                        confidence: r.get(11)?,
                                        valid_from: r.get(12)?,
                                        valid_until: r.get(13)?,
                                        created_at: r.get(14)?,
                                        expired_at: r.get(15)?,
                                        superseded_by: r.get(16)?,
                                        access_count: r.get(17)?,
                                        last_accessed_at: r.get(18)?,
                                        pinned: r.get::<_, i64>(19)? != 0,
                                        halflife_days: r.get(20)?,
                                        privacy_tag: r.get(21)?,
                                        hlc_ts: r.get(22)?,
                                        origin_peer: r.get(23)?,
                                        conflict_of: r.get(24)?,
                                        deleted_at: r.get(25)?,
                                        has_conflict: false,
                                        has_contradiction: false,
                                        score: 1.0,
                                        decay_factor: 1.0,
                                    })
                                },
                            )
                            .optional()
                            .map_err(|e| CoreError::Runtime(e.to_string()))
                        }
                    })?;

                    let hlc_str = env.hlc.to_sortable_string();
                    if let Some(prev) = local_existing {
                        // Guard against self-echo or already-seen older/equal HLC in multi-hop meshes.
                        if env.origin_peer == self.manager.local_peer_id && prev.hlc_ts >= hlc_str {
                            continue;
                        }
                        if matches!(env.op_kind, RecordOpKind::Tombstone) {
                            previous_memories.push(prev.clone());
                            let eid = entry.id.clone();
                            let del_ts = entry.deleted_at.unwrap_or_else(|| now_str.clone());
                            self.manager.pool().write_tx_sync(move |tx| {
                                tx.execute(
                                    "UPDATE memories SET deleted_at = ?1, hlc_ts = ?2 WHERE id = ?3",
                                    params![del_ts, hlc_str, eid],
                                )
                                .map_err(|e| CoreError::Runtime(e.to_string()))?;
                                Ok(())
                            })?;
                            report.applied += 1;
                            continue;
                        }

                        // Concurrent body edit by different peer with different hash -> preserve conflict copy!
                        let remote_hash = content_hash_hex(&entry.content);
                        if prev.normalized_hash != remote_hash && prev.origin_peer != hex::encode(env.origin_peer) {
                            let conflict_id = Uuid::new_v4().to_string();
                            inserted_memory_ids.push(conflict_id.clone());
                            let e_clone = entry.clone();
                            let base_id = prev.id.clone();
                            let tags_json = serde_json::to_string(&e_clone.tags).unwrap_or_else(|_| "[]".to_string());
                            let origin = hex::encode(env.origin_peer);
                            self.manager.pool().write_tx_sync(move |tx| {
                                tx.execute(
                                    "INSERT INTO memories
                                     (id, title, content, why, normalized_hash, kind, scope_kind, scope_key, tags_json, origin,
                                      confidence, valid_from, created_at, pinned, halflife_days, privacy_tag, hlc_ts, origin_peer, conflict_of)
                                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'lan_sync',?10,?11,?11,?12,?13,'syncable',?14,?15,?16)",
                                    params![
                                        conflict_id,
                                        scan_and_redact_dlp(&e_clone.title).sanitized_text,
                                        scan_and_redact_dlp(&e_clone.content).sanitized_text,
                                        scan_and_redact_dlp(&e_clone.why).sanitized_text,
                                        remote_hash,
                                        e_clone.kind,
                                        e_clone.scope_kind,
                                        e_clone.scope_key,
                                        tags_json,
                                        e_clone.confidence,
                                        e_clone.valid_from,
                                        e_clone.pinned as i64,
                                        e_clone.halflife_days,
                                        hlc_str,
                                        origin,
                                        base_id
                                    ],
                                )
                                .map_err(|e| CoreError::Runtime(e.to_string()))?;
                                Ok(())
                            })?;
                            report.conflicts_preserved += 1;
                            continue;
                        }

                        // Same hash or same origin: merge tags Add-Wins OR-Set union.
                        let mut union_tags: HashSet<String> = prev.tags.iter().cloned().collect();
                        for t in &entry.tags {
                            union_tags.insert(t.clone());
                        }
                        let mut sorted_tags: Vec<String> = union_tags.into_iter().collect();
                        sorted_tags.sort();
                        let same_origin = prev.origin_peer == hex::encode(env.origin_peer);
                        if same_origin && hlc_str > prev.hlc_ts && prev.normalized_hash != remote_hash {
                            previous_memories.push(prev.clone());
                            let tags_json = serde_json::to_string(&sorted_tags).unwrap_or_else(|_| "[]".to_string());
                            let eid = prev.id.clone();
                            let t_clean = scan_and_redact_dlp(&entry.title).sanitized_text;
                            let c_clean = scan_and_redact_dlp(&entry.content).sanitized_text;
                            let w_clean = scan_and_redact_dlp(&entry.why).sanitized_text;
                            let rh = remote_hash.clone();
                            self.manager.pool().write_tx_sync(move |tx| {
                                tx.execute(
                                    "UPDATE memories SET title = ?1, content = ?2, why = ?3, normalized_hash = ?4, tags_json = ?5, hlc_ts = ?6 WHERE id = ?7",
                                    params![t_clean, c_clean, w_clean, rh, tags_json, hlc_str, eid],
                                )
                                .map_err(|e| CoreError::Runtime(e.to_string()))?;
                                Ok(())
                            })?;
                            report.applied += 1;
                        } else if sorted_tags != prev.tags || hlc_str > prev.hlc_ts {
                            previous_memories.push(prev.clone());
                            let tags_json = serde_json::to_string(&sorted_tags).unwrap_or_else(|_| "[]".to_string());
                            let eid = prev.id.clone();
                            self.manager.pool().write_tx_sync(move |tx| {
                                tx.execute(
                                    "UPDATE memories SET tags_json = ?1, hlc_ts = ?2 WHERE id = ?3",
                                    params![tags_json, hlc_str, eid],
                                )
                                .map_err(|e| CoreError::Runtime(e.to_string()))?;
                                Ok(())
                            })?;
                            report.applied += 1;
                        }
                    } else {
                        let e_clone = entry.clone();
                        let e_id = e_clone.id.clone();
                        let tags_json = serde_json::to_string(&e_clone.tags).unwrap_or_else(|_| "[]".to_string());
                        let origin = hex::encode(env.origin_peer);
                        let changed = self.manager.pool().write_tx_sync(move |tx| {
                            let n = tx.execute(
                                "INSERT OR IGNORE INTO memories
                                 (id, title, content, why, normalized_hash, kind, scope_kind, scope_key, tags_json, origin,
                                  source_session_id, confidence, valid_from, valid_until, created_at, expired_at, superseded_by,
                                  access_count, last_accessed_at, pinned, halflife_days, privacy_tag, hlc_ts, origin_peer, deleted_at)
                                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'lan_sync',?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,'syncable',?21,?22,?23)",
                                params![
                                    e_clone.id,
                                    scan_and_redact_dlp(&e_clone.title).sanitized_text,
                                    scan_and_redact_dlp(&e_clone.content).sanitized_text,
                                    scan_and_redact_dlp(&e_clone.why).sanitized_text,
                                    e_clone.normalized_hash,
                                    e_clone.kind,
                                    e_clone.scope_kind,
                                    e_clone.scope_key,
                                    tags_json,
                                    e_clone.source_session_id,
                                    e_clone.confidence,
                                    e_clone.valid_from,
                                    e_clone.valid_until,
                                    e_clone.created_at,
                                    e_clone.expired_at,
                                    e_clone.superseded_by,
                                    e_clone.access_count,
                                    e_clone.last_accessed_at,
                                    e_clone.pinned as i64,
                                    e_clone.halflife_days,
                                    hlc_str,
                                    origin,
                                    e_clone.deleted_at
                                ],
                            )
                            .map_err(|e| CoreError::Runtime(e.to_string()))?;
                            Ok(n)
                        })?;
                        if changed > 0 {
                            inserted_memory_ids.push(e_id);
                            report.applied += 1;
                        }
                    }
                }
            }
        }

        // Persist 30-day pre-image snapshot for direct merge mutations.
        let total_mut = inserted_memory_ids.len()
            + previous_memories.len()
            + inserted_core_block_ids.len()
            + previous_core_blocks.len();
        if total_mut > 0 {
            let preimage = json!({
                "inserted_memory_ids": inserted_memory_ids,
                "previous_memories": previous_memories,
                "inserted_core_block_ids": inserted_core_block_ids,
                "previous_core_blocks": previous_core_blocks,
            });
            let pre_str = serde_json::to_string(&preimage)?;
            let bid = batch_id.clone();
            let pf = peer_hex.clone();
            let applied_at = now_str.clone();
            self.manager.pool().write_tx_sync(move |tx| {
                tx.execute(
                    "INSERT INTO memory_sync_batches (batch_id, from_peer, applied_at, item_count, preimage_json)
                     VALUES (?1,?2,?3,?4,?5)",
                    params![bid, pf, applied_at, total_mut as i64, pre_str],
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
                Ok(())
            })?;
            report.batch_id = Some(batch_id);
        }

        report.new_cursor = batch.next_cursor;
        Ok(report)
    }

    async fn rollback_batch(&self, batch_id: &str) -> anyhow::Result<()> {
        self.manager.rollback_sync_batch_sync(batch_id)?;
        Ok(())
    }
}

pub struct SessionsSyncAdapter {
    manager: SessionsManager,
    local_peer_id: PeerId,
}

impl SessionsSyncAdapter {
    pub fn new(manager: SessionsManager, local_peer_id: PeerId) -> Self {
        Self {
            manager,
            local_peer_id,
        }
    }
}

#[async_trait]
impl SyncDomainAdapter for SessionsSyncAdapter {
    fn domain_id(&self) -> DomainId {
        DomainId::Sessions
    }

    fn schema_version(&self) -> u16 {
        1
    }

    fn reconcile_strategy(&self) -> ReconcileStrategy {
        ReconcileStrategy::CausalAppendLog
    }

    async fn range_fingerprint(&self, range: &KeyRange) -> anyhow::Result<RangeFingerprint> {
        let ids = self.list_ids_in_range(range, 100_000).await?;
        let mut xor_hash = [0u8; 32];
        for id in &ids {
            let h = blake3::hash(id.as_bytes());
            for (dst, b) in xor_hash.iter_mut().zip(h.as_bytes().iter()) {
                *dst ^= b;
            }
        }
        Ok(RangeFingerprint {
            item_count: ids.len() as u64,
            xor_hash,
        })
    }

    async fn list_ids_in_range(
        &self,
        range: &KeyRange,
        limit: usize,
    ) -> anyhow::Result<Vec<RecordId>> {
        let start = range.start_inclusive.clone();
        let end = range.end_exclusive.clone();
        let out = self.manager.pool().read_sync(|conn| {
            let mut stmt = conn
                .prepare("SELECT id FROM sessions WHERE privacy_tag = 'syncable' AND deleted_at IS NULL ORDER BY id ASC")
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let mut ids = Vec::new();
            for id in stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| CoreError::Runtime(e.to_string()))?
                .flatten()
            {
                if let Some(ref s) = start {
                    if &id < s {
                        continue;
                    }
                }
                if let Some(ref e) = end {
                    if &id >= e {
                        continue;
                    }
                }
                ids.push(id);
                if ids.len() >= limit {
                    break;
                }
            }
            Ok(ids)
        })?;
        Ok(out)
    }

    async fn export_since(
        &self,
        cursor: Option<&DomainCursor>,
        limit: usize,
    ) -> anyhow::Result<SyncBatch> {
        let local_peer = self.local_peer_id;
        let min_hlc = cursor.map(|c| c.last_hlc);
        let mut entries: Vec<(HlcTimestamp, String)> = self.manager.pool().read_sync(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, updated_at, origin_peer FROM sessions
                     WHERE privacy_tag = 'syncable' AND deleted_at IS NULL",
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let mut list = Vec::new();
            for row in rows.flatten() {
                let (id, updated_at, origin_hex) = row;
                let hlc = session_hlc(&id, &updated_at, &origin_hex, local_peer);
                if let Some(min) = min_hlc {
                    if hlc <= min {
                        continue;
                    }
                }
                list.push((hlc, id));
            }
            Ok(list)
        })?;
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let has_more = entries.len() > limit;
        let selected: Vec<(HlcTimestamp, String)> = entries.into_iter().take(limit).collect();
        let ids: Vec<String> = selected.iter().map(|(_, id)| id.clone()).collect();
        let envelopes = self.export_by_ids(&ids).await?;
        let next_cursor = selected.last().map(|(hlc, _)| DomainCursor {
            last_hlc: *hlc,
            watermark_gc_hlc: None,
        });
        Ok(SyncBatch {
            domain: DomainId::Sessions,
            envelopes,
            next_cursor,
            has_more,
        })
    }

    async fn export_by_ids(&self, ids: &[RecordId]) -> anyhow::Result<Vec<SyncEnvelope>> {
        let mut out = Vec::new();
        for id in ids {
            let id_owned = id.clone();
            let row_opt = self.manager.pool().read_sync(move |conn| {
                let s = conn
                    .query_row(
                        "SELECT id, tool_id, title, project, started_at, updated_at, origin_peer
                         FROM sessions WHERE id = ?1 AND privacy_tag = 'syncable' AND deleted_at IS NULL",
                        params![id_owned],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, String>(3)?,
                                r.get::<_, String>(4)?,
                                r.get::<_, String>(5)?,
                                r.get::<_, String>(6)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                let Some((sid, tid, title, proj, started, updated, origin_hex)) = s else {
                    return Ok(None);
                };
                let mut stmt = conn
                    .prepare("SELECT chunk_index, role, content FROM session_chunks WHERE session_id = ?1 ORDER BY chunk_index ASC")
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                let chunks: Vec<(i64, String, String)> = stmt
                    .query_map(params![sid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                    .map_err(|e| CoreError::Runtime(e.to_string()))?
                    .flatten()
                    .collect();
                Ok(Some((
                    SessionSyncPayload {
                        session_id: sid,
                        tool_id: tid,
                        title,
                        project: proj,
                        started_at: started,
                        updated_at: updated,
                        chunks,
                    },
                    origin_hex,
                )))
            })?;
            let Some((p, origin_hex)) = row_opt else { continue };
            let text_view = format!(
                "{}\n{}",
                p.title,
                p.chunks
                    .iter()
                    .map(|(_, _, c)| c.as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
            );
            let payload = serde_json::to_vec(&p)?;
            let hash = *blake3::hash(&payload).as_bytes();
            let origin_peer = decode_peer_hex(&origin_hex, self.local_peer_id);
            let hlc = session_hlc(&p.session_id, &p.updated_at, &origin_hex, self.local_peer_id);
            out.push(SyncEnvelope {
                domain: DomainId::Sessions,
                record_id: p.session_id,
                schema_version: 1,
                hlc,
                origin_peer,
                parent_hashes: Vec::new(),
                op_kind: RecordOpKind::AppendEvent,
                content_hash: hash,
                sensitivity: SensitivityTag::Syncable,
                sanitable_text_view: text_view,
                payload,
            });
        }
        Ok(out)
    }

    fn check_schema_compat(&self, schema_version: u16) -> SchemaCompat {
        if schema_version == 1 {
            SchemaCompat::Supported
        } else if schema_version > 1 {
            SchemaCompat::UnknownForwardCompat
        } else {
            SchemaCompat::RequiresUpgrade
        }
    }

    async fn apply_incoming(
        &self,
        _from_peer: &PeerId,
        batch: SyncBatch,
        _mode: InboundApplyMode,
    ) -> anyhow::Result<ApplyReport> {
        let mut report = ApplyReport::default();
        for env in batch.envelopes {
            if self.check_schema_compat(env.schema_version) != SchemaCompat::Supported {
                report.skipped_incompatible += 1;
                continue;
            }
            if scan_and_redact_dlp(&env.sanitable_text_view).blocked_private_key {
                report.blocked_dlp += 1;
                continue;
            }
            let Ok(p) = serde_json::from_slice::<SessionSyncPayload>(&env.payload) else {
                report.skipped_incompatible += 1;
                continue;
            };
            // Preserve original creator peer_id across multi-hop mesh forwarding.
            let origin_hex = hex::encode(env.origin_peer);
            let now = Utc::now().to_rfc3339();
            let changed = self.manager.pool().write_tx_sync(move |tx| {
                let n = tx.execute(
                    "INSERT OR IGNORE INTO sessions (id, tool_id, external_id, title, project, started_at, updated_at, message_count, privacy_tag, origin_peer)
                     VALUES (?1,?2,?1,?3,?4,?5,?6,?7,'syncable',?8)",
                    params![
                        p.session_id, p.tool_id, scan_and_redact_dlp(&p.title).sanitized_text,
                        p.project, p.started_at, p.updated_at, p.chunks.len() as i64, origin_hex
                    ],
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
                for (idx, role, content) in p.chunks {
                    tx.execute(
                        "INSERT OR IGNORE INTO session_chunks (session_id, chunk_index, role, session_title, content, created_at)
                         VALUES (?1,?2,?3,?4,?5,?6)",
                        params![
                            p.session_id, idx, role, scan_and_redact_dlp(&p.title).sanitized_text,
                            scan_and_redact_dlp(&content).sanitized_text, now
                        ],
                    )
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                }
                Ok(n)
            })?;
            if changed > 0 {
                report.applied += 1;
            }
        }
        report.new_cursor = batch.next_cursor;
        Ok(report)
    }
}

fn session_hlc(session_id: &str, updated_at: &str, origin_hex: &str, fallback_peer: PeerId) -> HlcTimestamp {
    let ms = chrono::DateTime::parse_from_rfc3339(updated_at)
        .ok()
        .map(|dt| dt.timestamp_millis().max(0) as u64)
        .unwrap_or(0);
    let h = blake3::hash(session_id.as_bytes());
    let b = h.as_bytes();
    let logical = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let peer_id = decode_peer_hex(origin_hex, fallback_peer);
    HlcTimestamp {
        physical_ms: ms,
        logical,
        peer_id,
    }
}

fn decode_peer_hex(hex_str: &str, fallback: PeerId) -> PeerId {
    hex::decode(hex_str)
        .ok()
        .and_then(|v| v.try_into().ok())
        .unwrap_or(fallback)
}
