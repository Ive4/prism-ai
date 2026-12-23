// SPDX-License-Identifier: MIT

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

pub type PeerId = [u8; 32]; // blake3(ed25519_public_key)
pub type RecordId = String; // Globally unique stable ID within a domain
pub type ContentHash = [u8; 32]; // blake3(payload)

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainId {
    Memory,
    Sessions,
    Custom(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncDirection {
    Bidirectional,
    PushOnly,
    PullOnly,
    Paused,
}

impl SyncDirection {
    pub fn can_push(self) -> bool {
        matches!(self, Self::Bidirectional | Self::PushOnly)
    }

    pub fn can_pull(self) -> bool {
        matches!(self, Self::Bidirectional | Self::PullOnly)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HlcTimestamp {
    pub physical_ms: u64,
    pub logical: u32,
    pub peer_id: PeerId,
}

impl PartialOrd for HlcTimestamp {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HlcTimestamp {
    fn cmp(&self, other: &Self) -> Ordering {
        self.physical_ms
            .cmp(&other.physical_ms)
            .then_with(|| self.logical.cmp(&other.logical))
            .then_with(|| self.peer_id.cmp(&other.peer_id))
    }
}

impl HlcTimestamp {
    /// Fixed-width lexicographically sortable representation for SQLite TEXT columns.
    pub fn to_sortable_string(&self) -> String {
        format!(
            "{:016}:{:08}:{}",
            self.physical_ms,
            self.logical,
            hex::encode(self.peer_id)
        )
    }

    pub fn from_sortable_string(raw: &str) -> Option<Self> {
        let mut parts = raw.split(':');
        let ms_str = parts.next()?;
        let log_str = parts.next()?;
        let peer_hex = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        let physical_ms = ms_str.parse::<u64>().ok()?;
        let logical = log_str.parse::<u32>().ok()?;
        let decoded = hex::decode(peer_hex).ok()?;
        let peer_id: PeerId = decoded.try_into().ok()?;
        Some(Self {
            physical_ms,
            logical,
            peer_id,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordOpKind {
    Upsert,
    Tombstone,
    AppendEvent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensitivityTag {
    Syncable,
    LocalOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconcileStrategy {
    HlcLwwWithTombstone,
    CausalAppendLog,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncEnvelope {
    pub domain: DomainId,
    pub record_id: RecordId,
    pub schema_version: u16,
    pub hlc: HlcTimestamp,
    pub origin_peer: PeerId,
    pub parent_hashes: Vec<ContentHash>,
    pub op_kind: RecordOpKind,
    pub content_hash: ContentHash,
    pub sensitivity: SensitivityTag,
    /// Converged field: plaintext view scanned directly by outbound DLP & inbound injection gate.
    pub sanitable_text_view: String,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyRange {
    pub start_inclusive: Option<RecordId>,
    pub end_exclusive: Option<RecordId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RangeFingerprint {
    pub item_count: u64,
    pub xor_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainCursor {
    pub last_hlc: HlcTimestamp,
    pub watermark_gc_hlc: Option<HlcTimestamp>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncBatch {
    pub domain: DomainId,
    pub envelopes: Vec<SyncEnvelope>,
    pub next_cursor: Option<DomainCursor>,
    pub has_more: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboundApplyMode {
    DirectMerge,
    StageToInbox,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaCompat {
    Supported,
    RequiresUpgrade,
    UnknownForwardCompat,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApplyReport {
    pub applied: usize,
    pub staged_for_review: usize,
    pub conflicts_preserved: usize,
    pub skipped_incompatible: usize,
    pub blocked_dlp: usize,
    pub new_cursor: Option<DomainCursor>,
    pub batch_id: Option<String>,
}

#[async_trait]
pub trait SyncDomainAdapter: Send + Sync {
    fn domain_id(&self) -> DomainId;
    fn schema_version(&self) -> u16;
    fn reconcile_strategy(&self) -> ReconcileStrategy;

    async fn range_fingerprint(&self, range: &KeyRange) -> anyhow::Result<RangeFingerprint>;

    async fn list_ids_in_range(
        &self,
        range: &KeyRange,
        limit: usize,
    ) -> anyhow::Result<Vec<RecordId>>;

    async fn export_since(
        &self,
        cursor: Option<&DomainCursor>,
        limit: usize,
    ) -> anyhow::Result<SyncBatch>;

    async fn export_by_ids(&self, ids: &[RecordId]) -> anyhow::Result<Vec<SyncEnvelope>>;

    fn check_schema_compat(&self, schema_version: u16) -> SchemaCompat;

    async fn apply_incoming(
        &self,
        from_peer: &PeerId,
        batch: SyncBatch,
        mode: InboundApplyMode,
    ) -> anyhow::Result<ApplyReport>;

    /// Converged optional hook wired to 30-day pre-image rollback (`memory_sync_batches`).
    async fn rollback_batch(&self, _batch_id: &str) -> anyhow::Result<()> {
        anyhow::bail!("rollback_batch not supported for domain {:?}", self.domain_id())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hlc_timestamp_sortable_string_roundtrips_and_orders() {
        let p1 = [1u8; 32];
        let p2 = [2u8; 32];
        let a = HlcTimestamp {
            physical_ms: 1000,
            logical: 1,
            peer_id: p1,
        };
        let b = HlcTimestamp {
            physical_ms: 1000,
            logical: 2,
            peer_id: p1,
        };
        let c = HlcTimestamp {
            physical_ms: 1000,
            logical: 2,
            peer_id: p2,
        };
        assert!(a < b && b < c);
        assert!(a.to_sortable_string() < b.to_sortable_string());
        assert!(b.to_sortable_string() < c.to_sortable_string());
        assert_eq!(HlcTimestamp::from_sortable_string(&c.to_sortable_string()), Some(c));
    }
}
