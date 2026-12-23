// SPDX-License-Identifier: MIT

use crate::direction::{direction_to_api_str, parse_direction_api_str};
use crate::identity::RevocationTombstone;
use chrono::{Duration as ChronoDuration, Utc};
use prism_ai_core::db::{DbPool, DbProfile, MigrationFn};
use prism_ai_core::sync_contract::{DomainCursor, HlcTimestamp, PeerId, SyncDirection};
use prism_ai_core::{AppPaths, CoreError, Result};
use rusqlite::{params, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

fn migrate_v1(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS sync_settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            enabled INTEGER NOT NULL DEFAULT 0,
            device_name TEXT NOT NULL,
            trusted_networks_only INTEGER NOT NULL DEFAULT 1,
            allow_vpn_interfaces INTEGER NOT NULL DEFAULT 0,
            outbound_secret_mode TEXT NOT NULL DEFAULT 'redact',
            inbound_memory_mode TEXT NOT NULL DEFAULT 'staging',
            listen_port INTEGER NOT NULL DEFAULT 0,
            revocation_seq INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS trusted_networks (
            id TEXT PRIMARY KEY,
            label TEXT NOT NULL,
            gateway_mac TEXT NOT NULL,
            gateway_ip TEXT NOT NULL,
            subnet_cidr TEXT NOT NULL,
            interface_kind TEXT NOT NULL,
            fingerprint_hash TEXT NOT NULL UNIQUE,
            trusted_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS trusted_peers (
            peer_id TEXT PRIMARY KEY,
            public_key_hex TEXT NOT NULL,
            device_name TEXT NOT NULL,
            os TEXT NOT NULL,
            last_endpoint TEXT,
            memory_direction TEXT NOT NULL DEFAULT 'bidirectional',
            sessions_direction TEXT NOT NULL DEFAULT 'bidirectional',
            inbound_memory_mode TEXT NOT NULL DEFAULT 'staging',
            remote_memory_direction TEXT,
            remote_sessions_direction TEXT,
            paused_manual INTEGER NOT NULL DEFAULT 0,
            bytes_sent INTEGER NOT NULL DEFAULT 0,
            bytes_received INTEGER NOT NULL DEFAULT 0,
            items_sent INTEGER NOT NULL DEFAULT 0,
            items_received INTEGER NOT NULL DEFAULT 0,
            last_sync_at TEXT,
            paired_at TEXT NOT NULL,
            revoked_by_remote INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS revoked_peers (
            peer_id TEXT PRIMARY KEY,
            revoked_at TEXT NOT NULL,
            reason TEXT NOT NULL,
            tombstone_json TEXT,
            seq INTEGER NOT NULL DEFAULT 0,
            issuer_peer_id TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS peer_domain_cursors (
            peer_id TEXT NOT NULL,
            domain_id TEXT NOT NULL,
            last_hlc TEXT NOT NULL,
            watermark_gc_hlc TEXT,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (peer_id, domain_id)
        );

        CREATE TABLE IF NOT EXISTS sync_audit_log (
            id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            peer_id TEXT,
            peer_name TEXT,
            domain_id TEXT,
            event_kind TEXT NOT NULL,
            rule_categories_json TEXT NOT NULL DEFAULT '[]',
            item_count INTEGER NOT NULL DEFAULT 0,
            bytes_count INTEGER NOT NULL DEFAULT 0,
            batch_id TEXT,
            rollbackable INTEGER NOT NULL DEFAULT 0,
            rolled_back_at TEXT,
            summary_safe TEXT NOT NULL DEFAULT ''
        );

        CREATE INDEX IF NOT EXISTS idx_sync_audit_created ON sync_audit_log(created_at DESC);

        CREATE TABLE IF NOT EXISTS sync_held_items (
            id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            peer_id TEXT NOT NULL,
            domain_id TEXT NOT NULL,
            record_id TEXT NOT NULL,
            rule_categories_json TEXT NOT NULL,
            preview_redacted TEXT NOT NULL,
            redacted_envelope_json TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending'
        );

        CREATE TABLE IF NOT EXISTS seen_envelopes (
            domain_id TEXT NOT NULL,
            record_id TEXT NOT NULL,
            content_hash TEXT NOT NULL,
            origin_peer TEXT NOT NULL,
            hlc_ts TEXT NOT NULL,
            seen_at TEXT NOT NULL,
            PRIMARY KEY (domain_id, record_id, content_hash)
        );",
    )
    .map_err(|e| CoreError::Runtime(format!("sync schema v1 failed: {e}")))?;
    Ok(())
}

fn migrate_v2(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "ALTER TABLE sync_settings ADD COLUMN network_security_mode TEXT NOT NULL DEFAULT 'trusted_or_vpn_only';
         ALTER TABLE sync_settings ADD COLUMN strict_pairing INTEGER NOT NULL DEFAULT 1;
         CREATE TABLE IF NOT EXISTS revocation_issuer_watermarks (
             issuer_peer_id TEXT PRIMARY KEY,
             max_seq INTEGER NOT NULL DEFAULT 0
         );",
    )
    .map_err(|e| CoreError::Runtime(format!("sync schema v2 failed: {e}")))?;
    Ok(())
}

fn migrate_v3(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "DELETE FROM trusted_networks;
         UPDATE sync_settings
            SET trusted_networks_only = 0,
                network_security_mode = 'zero_trust_always',
                strict_pairing = 1
          WHERE id = 1;",
    )
    .map_err(|e| CoreError::Runtime(format!("sync schema v3 failed: {e}")))?;
    Ok(())
}

pub static SYNC_MIGRATIONS: &[(u32, MigrationFn)] = &[
    (1, migrate_v1),
    (2, migrate_v2),
    (3, migrate_v3),
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncSettings {
    pub enabled: bool,
    pub device_name: String,
    pub trusted_networks_only: bool,
    pub allow_vpn_interfaces: bool,
    pub outbound_secret_mode: String, // "hold" (default) | "redact"
    pub inbound_memory_mode: String,  // "staging" (default) | "auto_merge"
    pub network_security_mode: String, // "zero_trust_always"
    pub strict_pairing: bool,
    pub listen_port: u16,
    pub revocation_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedNetworkRecord {
    pub id: String,
    pub label: String,
    pub gateway_mac: String,
    pub gateway_ip: String,
    pub subnet_cidr: String,
    pub interface_kind: String,
    pub fingerprint_hash: String,
    pub trusted_at: String,
    pub last_seen_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedPeerRecord {
    pub peer_id: String,
    pub public_key_hex: String,
    pub device_name: String,
    pub os: String,
    pub last_endpoint: Option<String>,
    pub memory_direction: SyncDirection,
    pub sessions_direction: SyncDirection,
    pub inbound_memory_mode: String, // "staging" | "auto_merge"
    pub remote_memory_direction: Option<SyncDirection>,
    pub remote_sessions_direction: Option<SyncDirection>,
    pub paused_manual: bool,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub items_sent: u64,
    pub items_received: u64,
    pub last_sync_at: Option<String>,
    pub paired_at: String,
    pub revoked_by_remote: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncAuditEntry {
    pub id: String,
    pub created_at: String,
    pub peer_id: Option<String>,
    pub peer_name: Option<String>,
    pub domain_id: Option<String>,
    pub event_kind: String,
    pub rule_categories: Vec<String>,
    pub item_count: usize,
    pub bytes_count: u64,
    pub batch_id: Option<String>,
    pub rollbackable: bool,
    pub rolled_back_at: Option<String>,
    pub summary_safe: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncHeldItem {
    pub id: String,
    pub created_at: String,
    pub peer_id: String,
    pub domain_id: String,
    pub record_id: String,
    pub rule_categories: Vec<String>,
    pub preview_redacted: String,
    pub status: String, // "pending" | "sent_redacted" | "skipped_local_only"
}

#[derive(Debug, Clone)]
pub struct StoredHeldItem {
    pub item: SyncHeldItem,
    pub redacted_envelope_json: String,
}

fn default_device_name() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::process::Command::new("hostname")
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().trim_end_matches(".local").to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| format!("PrismAI-{}", std::env::consts::OS))
}

#[derive(Clone)]
pub struct SyncStore {
    pool: DbPool,
}

impl SyncStore {
    pub fn open(paths: &AppPaths) -> Result<Self> {
        let _ = paths.ensure_dirs();
        let pool = DbPool::open(paths.sync_db_file.clone(), DbProfile::Sync, 3, SYNC_MIGRATIONS)?;
        let default_name = default_device_name();
        let now = Utc::now().to_rfc3339();
        pool.write_tx_sync(move |tx| {
            tx.execute(
                "INSERT OR IGNORE INTO sync_settings
                 (id, enabled, device_name, trusted_networks_only, allow_vpn_interfaces,
                  outbound_secret_mode, inbound_memory_mode, network_security_mode,
                  strict_pairing, listen_port, revocation_seq, updated_at)
                 VALUES (1, 0, ?1, 0, 0, 'hold', 'staging', 'zero_trust_always', 1, 0, 0, ?2)",
                params![default_name, now],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(())
        })?;
        Ok(Self { pool })
    }

    pub fn get_settings(&self) -> Result<SyncSettings> {
        self.pool.read_sync(|conn| {
            conn.query_row(
                "SELECT enabled, device_name, trusted_networks_only, allow_vpn_interfaces,
                        outbound_secret_mode, inbound_memory_mode, network_security_mode,
                        strict_pairing, listen_port, revocation_seq
                 FROM sync_settings WHERE id = 1",
                [],
                |r| {
                    Ok(SyncSettings {
                        enabled: r.get::<_, i64>(0)? != 0,
                        device_name: r.get(1)?,
                        trusted_networks_only: r.get::<_, i64>(2)? != 0,
                        allow_vpn_interfaces: r.get::<_, i64>(3)? != 0,
                        outbound_secret_mode: r.get(4)?,
                        inbound_memory_mode: r.get(5)?,
                        network_security_mode: r.get(6)?,
                        strict_pairing: r.get::<_, i64>(7)? != 0,
                        listen_port: r.get::<_, i64>(8)?.clamp(0, 65535) as u16,
                        revocation_seq: r.get::<_, i64>(9)?.max(0) as u64,
                    })
                },
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))
        })
    }

    pub fn save_settings(&self, s: &SyncSettings) -> Result<()> {
        let sc = s.clone();
        let now = Utc::now().to_rfc3339();
        self.pool.write_tx_sync(move |tx| {
            tx.execute(
                "UPDATE sync_settings SET enabled=?1, device_name=?2, trusted_networks_only=?3,
                 allow_vpn_interfaces=?4, outbound_secret_mode=?5, inbound_memory_mode=?6,
                 network_security_mode=?7, strict_pairing=?8, listen_port=?9,
                 revocation_seq=?10, updated_at=?11 WHERE id = 1",
                params![
                    sc.enabled as i64,
                    sc.device_name,
                    sc.trusted_networks_only as i64,
                    sc.allow_vpn_interfaces as i64,
                    sc.outbound_secret_mode,
                    sc.inbound_memory_mode,
                    sc.network_security_mode,
                    sc.strict_pairing as i64,
                    sc.listen_port as i64,
                    sc.revocation_seq as i64,
                    now
                ],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(())
        })
    }

    /// Monotonic watermark check for `RevocationTombstone.seq` per issuer to reject replays.
    pub fn check_and_advance_revocation_seq(&self, issuer_peer_id: &str, seq: u64) -> Result<bool> {
        if seq == 0 {
            return Ok(false);
        }
        let issuer = issuer_peer_id.to_string();
        self.pool.write_tx_sync(move |tx| {
            let current: i64 = tx
                .query_row(
                    "SELECT max_seq FROM revocation_issuer_watermarks WHERE issuer_peer_id = ?1",
                    params![issuer],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| CoreError::Runtime(e.to_string()))?
                .unwrap_or(0);
            if seq as i64 <= current {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO revocation_issuer_watermarks (issuer_peer_id, max_seq)
                 VALUES (?1, ?2)
                 ON CONFLICT(issuer_peer_id) DO UPDATE SET max_seq = excluded.max_seq",
                params![issuer, seq as i64],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(true)
        })
    }

    pub fn next_revocation_seq(&self) -> Result<u64> {
        self.pool.write_tx_sync(|tx| {
            tx.execute(
                "UPDATE sync_settings SET revocation_seq = revocation_seq + 1 WHERE id = 1",
                [],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let seq: i64 = tx
                .query_row("SELECT revocation_seq FROM sync_settings WHERE id = 1", [], |r| r.get(0))
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(seq.max(1) as u64)
        })
    }

    // MARK: - Trusted Networks

    pub fn list_trusted_networks(&self) -> Result<Vec<TrustedNetworkRecord>> {
        self.pool.read_sync(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, label, gateway_mac, gateway_ip, subnet_cidr, interface_kind,
                            fingerprint_hash, trusted_at, last_seen_at
                     FROM trusted_networks ORDER BY last_seen_at DESC",
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(TrustedNetworkRecord {
                        id: r.get(0)?,
                        label: r.get(1)?,
                        gateway_mac: r.get(2)?,
                        gateway_ip: r.get(3)?,
                        subnet_cidr: r.get(4)?,
                        interface_kind: r.get(5)?,
                        fingerprint_hash: r.get(6)?,
                        trusted_at: r.get(7)?,
                        last_seen_at: r.get(8)?,
                    })
                })
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(rows.flatten().collect())
        })
    }

    pub fn is_network_hash_trusted(&self, fingerprint_hash: &str) -> Result<Option<TrustedNetworkRecord>> {
        let fh = fingerprint_hash.to_string();
        let res = self.pool.read_sync(move |conn| {
            conn.query_row(
                "SELECT id, label, gateway_mac, gateway_ip, subnet_cidr, interface_kind,
                        fingerprint_hash, trusted_at, last_seen_at
                 FROM trusted_networks WHERE fingerprint_hash = ?1",
                params![fh],
                |r| {
                    Ok(TrustedNetworkRecord {
                        id: r.get(0)?,
                        label: r.get(1)?,
                        gateway_mac: r.get(2)?,
                        gateway_ip: r.get(3)?,
                        subnet_cidr: r.get(4)?,
                        interface_kind: r.get(5)?,
                        fingerprint_hash: r.get(6)?,
                        trusted_at: r.get(7)?,
                        last_seen_at: r.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(|e| CoreError::Runtime(e.to_string()))
        })?;
        if let Some(ref rec) = res {
            let id = rec.id.clone();
            let now = Utc::now().to_rfc3339();
            let _ = self.pool.write_tx_sync(move |tx| {
                let _ = tx.execute(
                    "UPDATE trusted_networks SET last_seen_at = ?1 WHERE id = ?2",
                    params![now, id],
                );
                Ok(())
            });
        }
        Ok(res)
    }

    pub fn trust_network(
        &self,
        label: &str,
        gateway_mac: &str,
        gateway_ip: &str,
        subnet_cidr: &str,
        interface_kind: &str,
        fingerprint_hash: &str,
    ) -> Result<TrustedNetworkRecord> {
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let l = label.to_string();
        let gm = gateway_mac.to_string();
        let gi = gateway_ip.to_string();
        let sc = subnet_cidr.to_string();
        let ik = interface_kind.to_string();
        let fh = fingerprint_hash.to_string();
        let now_c = now.clone();
        self.pool.write_tx_sync(move |tx| {
            tx.execute(
                "INSERT INTO trusted_networks
                 (id, label, gateway_mac, gateway_ip, subnet_cidr, interface_kind, fingerprint_hash, trusted_at, last_seen_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?8)
                 ON CONFLICT(fingerprint_hash) DO UPDATE SET label = excluded.label, last_seen_at = excluded.last_seen_at",
                params![id, l, gm, gi, sc, ik, fh, now_c],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            tx.query_row(
                "SELECT id, label, gateway_mac, gateway_ip, subnet_cidr, interface_kind,
                        fingerprint_hash, trusted_at, last_seen_at
                 FROM trusted_networks WHERE fingerprint_hash = ?1",
                params![fh],
                |r| {
                    Ok(TrustedNetworkRecord {
                        id: r.get(0)?,
                        label: r.get(1)?,
                        gateway_mac: r.get(2)?,
                        gateway_ip: r.get(3)?,
                        subnet_cidr: r.get(4)?,
                        interface_kind: r.get(5)?,
                        fingerprint_hash: r.get(6)?,
                        trusted_at: r.get(7)?,
                        last_seen_at: r.get(8)?,
                    })
                },
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))
        })
    }

    pub fn remove_trusted_network(&self, id: &str) -> Result<Option<String>> {
        let target = id.to_string();
        self.pool.write_tx_sync(move |tx| {
            let fh: Option<String> = tx
                .query_row(
                    "SELECT fingerprint_hash FROM trusted_networks WHERE id = ?1",
                    params![target],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            if fh.is_some() {
                tx.execute("DELETE FROM trusted_networks WHERE id = ?1", params![target])
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
            }
            Ok(fh)
        })
    }

    // MARK: - Trusted & Revoked Peers

    pub fn list_peers(&self) -> Result<Vec<TrustedPeerRecord>> {
        self.pool.read_sync(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT peer_id, public_key_hex, device_name, os, last_endpoint,
                            memory_direction, sessions_direction, inbound_memory_mode,
                            remote_memory_direction, remote_sessions_direction, paused_manual,
                            bytes_sent, bytes_received, items_sent, items_received,
                            last_sync_at, paired_at, revoked_by_remote
                     FROM trusted_peers ORDER BY paired_at ASC",
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let rows = stmt
                .query_map([], map_peer_row)
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(rows.flatten().collect())
        })
    }

    pub fn get_peer(&self, peer_id_hex: &str) -> Result<Option<TrustedPeerRecord>> {
        let pid = peer_id_hex.to_string();
        self.pool.read_sync(move |conn| {
            conn.query_row(
                "SELECT peer_id, public_key_hex, device_name, os, last_endpoint,
                        memory_direction, sessions_direction, inbound_memory_mode,
                        remote_memory_direction, remote_sessions_direction, paused_manual,
                        bytes_sent, bytes_received, items_sent, items_received,
                        last_sync_at, paired_at, revoked_by_remote
                 FROM trusted_peers WHERE peer_id = ?1",
                params![pid],
                map_peer_row,
            )
            .optional()
            .map_err(|e| CoreError::Runtime(e.to_string()))
        })
    }

    pub fn upsert_trusted_peer(&self, peer: &TrustedPeerRecord) -> Result<()> {
        let p = peer.clone();
        self.pool.write_tx_sync(move |tx| {
            // Re-pairing clears prior revocation entry for the exact peer id.
            tx.execute("DELETE FROM revoked_peers WHERE peer_id = ?1", params![p.peer_id])
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            tx.execute(
                "INSERT INTO trusted_peers
                 (peer_id, public_key_hex, device_name, os, last_endpoint, memory_direction,
                  sessions_direction, inbound_memory_mode, remote_memory_direction,
                  remote_sessions_direction, paused_manual, bytes_sent, bytes_received,
                  items_sent, items_received, last_sync_at, paired_at, revoked_by_remote)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)
                 ON CONFLICT(peer_id) DO UPDATE SET
                   public_key_hex = excluded.public_key_hex,
                   device_name = excluded.device_name,
                   os = excluded.os,
                   last_endpoint = COALESCE(excluded.last_endpoint, trusted_peers.last_endpoint),
                   memory_direction = excluded.memory_direction,
                   sessions_direction = excluded.sessions_direction,
                   inbound_memory_mode = excluded.inbound_memory_mode,
                   paused_manual = excluded.paused_manual,
                   revoked_by_remote = 0",
                params![
                    p.peer_id,
                    p.public_key_hex,
                    p.device_name,
                    p.os,
                    p.last_endpoint,
                    direction_to_api_str(p.memory_direction),
                    direction_to_api_str(p.sessions_direction),
                    p.inbound_memory_mode,
                    p.remote_memory_direction.map(direction_to_api_str),
                    p.remote_sessions_direction.map(direction_to_api_str),
                    p.paused_manual as i64,
                    p.bytes_sent as i64,
                    p.bytes_received as i64,
                    p.items_sent as i64,
                    p.items_received as i64,
                    p.last_sync_at,
                    p.paired_at,
                    p.revoked_by_remote as i64
                ],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(())
        })
    }

    pub fn update_peer_policy(
        &self,
        peer_id: &str,
        memory_dir: Option<SyncDirection>,
        sessions_dir: Option<SyncDirection>,
        inbound_memory_mode: Option<&str>,
        paused_manual: Option<bool>,
    ) -> Result<TrustedPeerRecord> {
        let mut peer = self
            .get_peer(peer_id)?
            .ok_or_else(|| CoreError::NotFound(format!("Peer not found: {peer_id}")))?;
        if let Some(m) = memory_dir {
            peer.memory_direction = m;
        }
        if let Some(s) = sessions_dir {
            peer.sessions_direction = s;
        }
        if let Some(mode) = inbound_memory_mode {
            peer.inbound_memory_mode = mode.to_string();
        }
        if let Some(pm) = paused_manual {
            peer.paused_manual = pm;
        }
        let p = peer.clone();
        self.pool.write_tx_sync(move |tx| {
            tx.execute(
                "UPDATE trusted_peers SET memory_direction=?1, sessions_direction=?2,
                 inbound_memory_mode=?3, paused_manual=?4 WHERE peer_id=?5",
                params![
                    direction_to_api_str(p.memory_direction),
                    direction_to_api_str(p.sessions_direction),
                    p.inbound_memory_mode,
                    p.paused_manual as i64,
                    p.peer_id
                ],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(())
        })?;
        Ok(peer)
    }

    pub fn update_peer_remote_directions(
        &self,
        peer_id: &str,
        remote_mem: Option<SyncDirection>,
        remote_sess: Option<SyncDirection>,
        endpoint: Option<&str>,
    ) -> Result<()> {
        let pid = peer_id.to_string();
        let rm = remote_mem.map(direction_to_api_str).map(ToOwned::to_owned);
        let rs = remote_sess.map(direction_to_api_str).map(ToOwned::to_owned);
        let ep = endpoint.map(ToOwned::to_owned);
        self.pool.write_tx_sync(move |tx| {
            tx.execute(
                "UPDATE trusted_peers SET
                   remote_memory_direction = COALESCE(?1, remote_memory_direction),
                   remote_sessions_direction = COALESCE(?2, remote_sessions_direction),
                   last_endpoint = COALESCE(?3, last_endpoint)
                 WHERE peer_id = ?4",
                params![rm, rs, ep, pid],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(())
        })
    }

    pub fn record_peer_transfer(
        &self,
        peer_id: &str,
        sent_items: usize,
        sent_bytes: u64,
        recv_items: usize,
        recv_bytes: u64,
    ) -> Result<()> {
        let pid = peer_id.to_string();
        let now = Utc::now().to_rfc3339();
        self.pool.write_tx_sync(move |tx| {
            tx.execute(
                "UPDATE trusted_peers SET
                   items_sent = items_sent + ?1,
                   bytes_sent = bytes_sent + ?2,
                   items_received = items_received + ?3,
                   bytes_received = bytes_received + ?4,
                   last_sync_at = ?5
                 WHERE peer_id = ?6",
                params![
                    sent_items as i64,
                    sent_bytes as i64,
                    recv_items as i64,
                    recv_bytes as i64,
                    now,
                    pid
                ],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(())
        })
    }

    pub fn mark_peer_revoked_by_remote(&self, issuer_peer_id: &str) -> Result<()> {
        let pid = issuer_peer_id.to_string();
        self.pool.write_tx_sync(move |tx| {
            tx.execute(
                "UPDATE trusted_peers SET revoked_by_remote = 1, paused_manual = 1 WHERE peer_id = ?1",
                params![pid],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(())
        })
    }

    pub fn revoke_peer_local(
        &self,
        peer_id: &str,
        reason: &str,
        tombstone: Option<&RevocationTombstone>,
        issuer_peer_id: &str,
        seq: u64,
    ) -> Result<()> {
        let pid = peer_id.to_string();
        let now = Utc::now().to_rfc3339();
        let rsn = reason.to_string();
        let tomb_json = tombstone.and_then(|t| serde_json::to_string(t).ok());
        let issuer = issuer_peer_id.to_string();
        self.pool.write_tx_sync(move |tx| {
            tx.execute("DELETE FROM trusted_peers WHERE peer_id = ?1", params![pid])
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            tx.execute(
                "INSERT OR REPLACE INTO revoked_peers
                 (peer_id, revoked_at, reason, tombstone_json, seq, issuer_peer_id)
                 VALUES (?1,?2,?3,?4,?5,?6)",
                params![pid, now, rsn, tomb_json, seq as i64, issuer],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(())
        })
    }

    pub fn is_peer_revoked(&self, peer_id_hex: &str) -> bool {
        let pid = peer_id_hex.to_string();
        self.pool
            .read_sync(move |conn| {
                let exists: Option<String> = conn
                    .query_row(
                        "SELECT peer_id FROM revoked_peers WHERE peer_id = ?1",
                        params![pid],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                Ok(exists.is_some())
            })
            .unwrap_or(false)
    }

    pub fn is_peer_trusted_and_not_revoked(&self, peer_id_hex: &str) -> bool {
        if self.is_peer_revoked(peer_id_hex) {
            return false;
        }
        self.get_peer(peer_id_hex).ok().flatten().is_some()
    }

    // MARK: - Cursors & Dedupe Seen Table

    pub fn get_cursor(&self, peer_id: &str, domain_id: &str) -> Result<Option<DomainCursor>> {
        let pid = peer_id.to_string();
        let did = domain_id.to_string();
        self.pool.read_sync(move |conn| {
            let row: Option<(String, Option<String>)> = conn
                .query_row(
                    "SELECT last_hlc, watermark_gc_hlc FROM peer_domain_cursors
                     WHERE peer_id = ?1 AND domain_id = ?2",
                    params![pid, did],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(row.and_then(|(last, gc)| {
                let last_hlc = HlcTimestamp::from_sortable_string(&last)?;
                let watermark_gc_hlc = gc.as_deref().and_then(HlcTimestamp::from_sortable_string);
                Some(DomainCursor {
                    last_hlc,
                    watermark_gc_hlc,
                })
            }))
        })
    }

    pub fn set_cursor(&self, peer_id: &str, domain_id: &str, cursor: &DomainCursor) -> Result<()> {
        let pid = peer_id.to_string();
        let did = domain_id.to_string();
        let last = cursor.last_hlc.to_sortable_string();
        let gc = cursor
            .watermark_gc_hlc
            .map(|h| h.to_sortable_string());
        let now = Utc::now().to_rfc3339();
        self.pool.write_tx_sync(move |tx| {
            tx.execute(
                "INSERT OR REPLACE INTO peer_domain_cursors
                 (peer_id, domain_id, last_hlc, watermark_gc_hlc, updated_at)
                 VALUES (?1,?2,?3,?4,?5)",
                params![pid, did, last, gc, now],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(())
        })
    }

    pub fn is_envelope_seen(&self, domain_id: &str, record_id: &str, content_hash_hex: &str) -> bool {
        let d = domain_id.to_string();
        let r = record_id.to_string();
        let h = content_hash_hex.to_string();
        self.pool
            .read_sync(move |conn| {
                let found: Option<String> = conn
                    .query_row(
                        "SELECT record_id FROM seen_envelopes
                         WHERE domain_id = ?1 AND record_id = ?2 AND content_hash = ?3",
                        params![d, r, h],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                Ok(found.is_some())
            })
            .unwrap_or(false)
    }

    pub fn mark_envelope_seen(
        &self,
        domain_id: &str,
        record_id: &str,
        content_hash_hex: &str,
        origin_peer: &PeerId,
        hlc: &HlcTimestamp,
    ) -> Result<()> {
        let d = domain_id.to_string();
        let r = record_id.to_string();
        let h = content_hash_hex.to_string();
        let op = hex::encode(origin_peer);
        let hlc_s = hlc.to_sortable_string();
        let now = Utc::now().to_rfc3339();
        self.pool.write_tx_sync(move |tx| {
            tx.execute(
                "INSERT OR IGNORE INTO seen_envelopes
                 (domain_id, record_id, content_hash, origin_peer, hlc_ts, seen_at)
                 VALUES (?1,?2,?3,?4,?5,?6)",
                params![d, r, h, op, hlc_s, now],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(())
        })
    }

    // MARK: - Zero-Plaintext Audit & Held Items

    #[allow(clippy::too_many_arguments)]
    pub fn append_audit(
        &self,
        peer_id: Option<&str>,
        peer_name: Option<&str>,
        domain_id: Option<&str>,
        event_kind: &str,
        rule_categories: &[String],
        item_count: usize,
        bytes_count: u64,
        batch_id: Option<&str>,
        rollbackable: bool,
        summary_safe: &str,
    ) -> Result<SyncAuditEntry> {
        let id = Uuid::new_v4().to_string();
        let created_at = Utc::now().to_rfc3339();
        let entry = SyncAuditEntry {
            id: id.clone(),
            created_at: created_at.clone(),
            peer_id: peer_id.map(ToOwned::to_owned),
            peer_name: peer_name.map(ToOwned::to_owned),
            domain_id: domain_id.map(ToOwned::to_owned),
            event_kind: event_kind.to_string(),
            rule_categories: rule_categories.to_vec(),
            item_count,
            bytes_count,
            batch_id: batch_id.map(ToOwned::to_owned),
            rollbackable,
            rolled_back_at: None,
            summary_safe: summary_safe.to_string(),
        };
        let e = entry.clone();
        let cats_json = serde_json::to_string(&e.rule_categories).unwrap_or_else(|_| "[]".to_string());
        self.pool.write_tx_sync(move |tx| {
            tx.execute(
                "INSERT INTO sync_audit_log
                 (id, created_at, peer_id, peer_name, domain_id, event_kind, rule_categories_json,
                  item_count, bytes_count, batch_id, rollbackable, rolled_back_at, summary_safe)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,NULL,?12)",
                params![
                    e.id,
                    e.created_at,
                    e.peer_id,
                    e.peer_name,
                    e.domain_id,
                    e.event_kind,
                    cats_json,
                    e.item_count as i64,
                    e.bytes_count as i64,
                    e.batch_id,
                    e.rollbackable as i64,
                    e.summary_safe
                ],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(())
        })?;
        Ok(entry)
    }

    pub fn list_audit(&self, limit: usize) -> Result<Vec<SyncAuditEntry>> {
        let cutoff = (Utc::now() - ChronoDuration::days(30)).to_rfc3339();
        let lim = limit.clamp(1, 500) as i64;
        self.pool.read_sync(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, created_at, peer_id, peer_name, domain_id, event_kind,
                            rule_categories_json, item_count, bytes_count, batch_id,
                            rollbackable, rolled_back_at, summary_safe
                     FROM sync_audit_log
                     WHERE created_at >= ?1
                     ORDER BY created_at DESC LIMIT ?2",
                )
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            let rows = stmt
                .query_map(params![cutoff, lim], |r| {
                    let cats_raw: String = r.get(6)?;
                    Ok(SyncAuditEntry {
                        id: r.get(0)?,
                        created_at: r.get(1)?,
                        peer_id: r.get(2)?,
                        peer_name: r.get(3)?,
                        domain_id: r.get(4)?,
                        event_kind: r.get(5)?,
                        rule_categories: serde_json::from_str(&cats_raw).unwrap_or_default(),
                        item_count: r.get::<_, i64>(7)?.max(0) as usize,
                        bytes_count: r.get::<_, i64>(8)?.max(0) as u64,
                        batch_id: r.get(9)?,
                        rollbackable: r.get::<_, i64>(10)? != 0,
                        rolled_back_at: r.get(11)?,
                        summary_safe: r.get(12)?,
                    })
                })
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(rows.flatten().collect())
        })
    }

    pub fn mark_batch_rolled_back(&self, batch_id: &str) -> Result<Option<String>> {
        let bid = batch_id.to_string();
        let now = Utc::now().to_rfc3339();
        self.pool.write_tx_sync(move |tx| {
            let domain: Option<String> = tx
                .query_row(
                    "SELECT domain_id FROM sync_audit_log WHERE batch_id = ?1 LIMIT 1",
                    params![bid],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            tx.execute(
                "UPDATE sync_audit_log SET rolled_back_at = ?1, rollbackable = 0 WHERE batch_id = ?2",
                params![now, bid],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(domain)
        })
    }

    pub fn insert_held_item(
        &self,
        peer_id: &str,
        domain_id: &str,
        record_id: &str,
        rule_categories: &[String],
        preview_redacted: &str,
        redacted_envelope_json: &str,
    ) -> Result<SyncHeldItem> {
        let id = Uuid::new_v4().to_string();
        let created_at = Utc::now().to_rfc3339();
        let item = SyncHeldItem {
            id: id.clone(),
            created_at: created_at.clone(),
            peer_id: peer_id.to_string(),
            domain_id: domain_id.to_string(),
            record_id: record_id.to_string(),
            rule_categories: rule_categories.to_vec(),
            preview_redacted: preview_redacted.chars().take(180).collect(),
            status: "pending".to_string(),
        };
        let cats_json = serde_json::to_string(&item.rule_categories).unwrap_or_else(|_| "[]".to_string());
        let it = item.clone();
        let env_json = redacted_envelope_json.to_string();
        self.pool.write_tx_sync(move |tx| {
            tx.execute(
                "INSERT INTO sync_held_items
                 (id, created_at, peer_id, domain_id, record_id, rule_categories_json,
                  preview_redacted, redacted_envelope_json, status)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,'pending')",
                params![
                    it.id,
                    it.created_at,
                    it.peer_id,
                    it.domain_id,
                    it.record_id,
                    cats_json,
                    it.preview_redacted,
                    env_json
                ],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(())
        })?;
        Ok(item)
    }

    pub fn list_held_items(&self, pending_only: bool) -> Result<Vec<SyncHeldItem>> {
        self.pool.read_sync(move |conn| {
            let sql = if pending_only {
                "SELECT id, created_at, peer_id, domain_id, record_id, rule_categories_json, preview_redacted, status
                 FROM sync_held_items WHERE status = 'pending' ORDER BY created_at DESC"
            } else {
                "SELECT id, created_at, peer_id, domain_id, record_id, rule_categories_json, preview_redacted, status
                 FROM sync_held_items ORDER BY created_at DESC LIMIT 200"
            };
            let mut stmt = conn.prepare(sql).map_err(|e| CoreError::Runtime(e.to_string()))?;
            let rows = stmt
                .query_map([], |r| {
                    let cats_raw: String = r.get(5)?;
                    Ok(SyncHeldItem {
                        id: r.get(0)?,
                        created_at: r.get(1)?,
                        peer_id: r.get(2)?,
                        domain_id: r.get(3)?,
                        record_id: r.get(4)?,
                        rule_categories: serde_json::from_str(&cats_raw).unwrap_or_default(),
                        preview_redacted: r.get(6)?,
                        status: r.get(7)?,
                    })
                })
                .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(rows.flatten().collect())
        })
    }

    pub fn get_held_item(&self, id: &str) -> Result<Option<StoredHeldItem>> {
        let target = id.to_string();
        self.pool.read_sync(move |conn| {
            conn.query_row(
                "SELECT id, created_at, peer_id, domain_id, record_id, rule_categories_json,
                        preview_redacted, redacted_envelope_json, status
                 FROM sync_held_items WHERE id = ?1",
                params![target],
                |r| {
                    let cats_raw: String = r.get(5)?;
                    Ok(StoredHeldItem {
                        item: SyncHeldItem {
                            id: r.get(0)?,
                            created_at: r.get(1)?,
                            peer_id: r.get(2)?,
                            domain_id: r.get(3)?,
                            record_id: r.get(4)?,
                            rule_categories: serde_json::from_str(&cats_raw).unwrap_or_default(),
                            preview_redacted: r.get(6)?,
                            status: r.get(8)?,
                        },
                        redacted_envelope_json: r.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(|e| CoreError::Runtime(e.to_string()))
        })
    }

    pub fn resolve_held_item_status(&self, id: &str, new_status: &str) -> Result<()> {
        let target = id.to_string();
        let st = new_status.to_string();
        self.pool.write_tx_sync(move |tx| {
            tx.execute(
                "UPDATE sync_held_items SET status = ?1 WHERE id = ?2",
                params![st, target],
            )
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
            Ok(())
        })
    }

    pub fn count_recent_sanitized(&self) -> usize {
        let cutoff = (Utc::now() - ChronoDuration::days(7)).to_rfc3339();
        self.pool
            .read_sync(move |conn| {
                let c: i64 = conn
                    .query_row(
                        "SELECT COALESCE(SUM(item_count), 0) FROM sync_audit_log
                         WHERE created_at >= ?1 AND event_kind IN ('outbound_redacted', 'outbound_blocked', 'outbound_held')",
                        params![cutoff],
                        |r| r.get(0),
                    )
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                Ok(c.max(0) as usize)
            })
            .unwrap_or(0)
    }

    pub fn count_pending_held(&self) -> usize {
        self.pool
            .read_sync(|conn| {
                let c: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM sync_held_items WHERE status = 'pending'",
                        [],
                        |r| r.get(0),
                    )
                    .map_err(|e| CoreError::Runtime(e.to_string()))?;
                Ok(c.max(0) as usize)
            })
            .unwrap_or(0)
    }
}

fn map_peer_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<TrustedPeerRecord> {
    let md: String = r.get(5)?;
    let sd: String = r.get(6)?;
    let rmd: Option<String> = r.get(8)?;
    let rsd: Option<String> = r.get(9)?;
    Ok(TrustedPeerRecord {
        peer_id: r.get(0)?,
        public_key_hex: r.get(1)?,
        device_name: r.get(2)?,
        os: r.get(3)?,
        last_endpoint: r.get(4)?,
        memory_direction: parse_direction_api_str(&md).unwrap_or(SyncDirection::Bidirectional),
        sessions_direction: parse_direction_api_str(&sd).unwrap_or(SyncDirection::Bidirectional),
        inbound_memory_mode: r.get(7)?,
        remote_memory_direction: rmd.as_deref().and_then(parse_direction_api_str),
        remote_sessions_direction: rsd.as_deref().and_then(parse_direction_api_str),
        paused_manual: r.get::<_, i64>(10)? != 0,
        bytes_sent: r.get::<_, i64>(11)?.max(0) as u64,
        bytes_received: r.get::<_, i64>(12)?.max(0) as u64,
        items_sent: r.get::<_, i64>(13)?.max(0) as u64,
        items_received: r.get::<_, i64>(14)?.max(0) as u64,
        last_sync_at: r.get(15)?,
        paired_at: r.get(16)?,
        revoked_by_remote: r.get::<_, i64>(17)? != 0,
    })
}
