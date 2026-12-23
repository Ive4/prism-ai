// SPDX-License-Identifier: MIT

use prism_ai_core::sync_contract::SyncDirection;
use serde::{Deserialize, Serialize};

pub fn direction_to_api_str(dir: SyncDirection) -> &'static str {
    match dir {
        SyncDirection::Bidirectional => "bidirectional",
        SyncDirection::PushOnly => "send_only",
        SyncDirection::PullOnly => "receive_only",
        SyncDirection::Paused => "paused",
    }
}

pub fn parse_direction_api_str(raw: &str) -> Option<SyncDirection> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "bidirectional" | "both" => Some(SyncDirection::Bidirectional),
        "send_only" | "push_only" => Some(SyncDirection::PushOnly),
        "receive_only" | "pull_only" => Some(SyncDirection::PullOnly),
        "paused" => Some(SyncDirection::Paused),
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EffectiveDirectionInfo {
    pub local: String,
    pub remote: Option<String>,
    pub effective: String,
    pub can_push: bool,
    pub can_pull: bool,
    pub restriction_code: Option<String>,
}

/// 4x4 intersection rule: A -> B is allowed iff A.can_push() && B.can_pull().
/// When remote policy is not yet exchanged, only local constraints apply until handshake.
pub fn evaluate_effective_direction(
    local: SyncDirection,
    remote: Option<SyncDirection>,
) -> EffectiveDirectionInfo {
    let can_push = local.can_push() && remote.map_or(true, SyncDirection::can_pull);
    let can_pull = local.can_pull() && remote.map_or(true, SyncDirection::can_push);

    let (effective, restriction_code) = match (local, remote) {
        (SyncDirection::Paused, _) => ("paused", Some("local_paused")),
        (_, Some(SyncDirection::Paused)) => ("paused", Some("remote_paused")),
        (SyncDirection::PushOnly, Some(SyncDirection::PushOnly)) => {
            ("no_flow", Some("both_send_only"))
        }
        (SyncDirection::PullOnly, Some(SyncDirection::PullOnly)) => {
            ("no_flow", Some("both_receive_only"))
        }
        (SyncDirection::Bidirectional, Some(SyncDirection::PushOnly)) => {
            ("receive_only", Some("remote_send_only"))
        }
        (SyncDirection::Bidirectional, Some(SyncDirection::PullOnly)) => {
            ("send_only", Some("remote_receive_only"))
        }
        _ => match (can_push, can_pull) {
            (true, true) => ("bidirectional", None),
            (true, false) => ("send_only", None),
            (false, true) => ("receive_only", None),
            (false, false) => ("no_flow", None),
        },
    };

    EffectiveDirectionInfo {
        local: direction_to_api_str(local).to_string(),
        remote: remote.map(|r| direction_to_api_str(r).to_string()),
        effective: effective.to_string(),
        can_push,
        can_pull,
        restriction_code: restriction_code.map(ToOwned::to_owned),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectionPreset {
    pub memory: SyncDirection,
    pub sessions: SyncDirection,
}

pub fn preset_to_directions(preset: &str) -> DirectionPreset {
    match preset.trim().to_ascii_lowercase().as_str() {
        "memory_only" => DirectionPreset {
            memory: SyncDirection::Bidirectional,
            sessions: SyncDirection::Paused,
        },
        "send_only_backup" | "backup_send_only" => DirectionPreset {
            memory: SyncDirection::PushOnly,
            sessions: SyncDirection::PushOnly,
        },
        _ => DirectionPreset {
            memory: SyncDirection::Bidirectional,
            sessions: SyncDirection::Bidirectional,
        },
    }
}
