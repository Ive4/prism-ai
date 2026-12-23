// SPDX-License-Identifier: MIT

use prism_ai_core::redact::scan_outbound_sync_dlp;
use prism_ai_core::sync_contract::{SensitivityTag, SyncEnvelope};

#[derive(Debug, Clone)]
pub enum OutboundGateOutcome {
    Allow {
        envelope: SyncEnvelope,
        was_redacted: bool,
        rule_categories: Vec<String>,
    },
    SkipLocalOnly,
    HardBlocked {
        rule_categories: Vec<String>,
    },
    HoldForReview {
        rule_categories: Vec<String>,
        preview_redacted: String,
        redacted_envelope: SyncEnvelope,
    },
}

/// Apply the unified Outbound DLP Gate before encrypting & transmitting any envelope.
/// - `SensitivityTag::LocalOnly` -> silently skipped.
/// - PEM / OpenSSH private keys & blacklisted credential file refs -> ALWAYS hard-blocked.
/// - Suspected API keys / tokens / JWT / DB URL passwords / high-entropy secrets:
///   - `secret_mode == "redact"` (default) -> replaced with `[REDACTED_BY_PRISMAI:<TYPE>]`.
///   - `secret_mode == "hold"` (strict) -> held locally for explicit user decision.
pub fn gate_outbound_envelope(mut env: SyncEnvelope, secret_mode: &str) -> OutboundGateOutcome {
    if env.sensitivity == SensitivityTag::LocalOnly {
        return OutboundGateOutcome::SkipLocalOnly;
    }

    // Scan BOTH sanitable_text_view and UTF-8 payload string (defense-in-depth).
    let view_scan = scan_outbound_sync_dlp(&env.sanitable_text_view);
    if view_scan.hard_blocked {
        return OutboundGateOutcome::HardBlocked {
            rule_categories: view_scan.rule_categories,
        };
    }

    let payload_utf8 = std::str::from_utf8(&env.payload).ok().map(ToOwned::to_owned);
    let mut payload_was_redacted = false;
    let mut categories = view_scan.rule_categories;
    let mut sanitized_payload_bytes = env.payload.clone();

    if let Some(ref p_str) = payload_utf8 {
        let p_scan = scan_outbound_sync_dlp(p_str);
        if p_scan.hard_blocked {
            return OutboundGateOutcome::HardBlocked {
                rule_categories: p_scan.rule_categories,
            };
        }
        if p_scan.was_redacted {
            payload_was_redacted = true;
            for c in p_scan.rule_categories {
                if !categories.contains(&c) {
                    categories.push(c);
                }
            }
            sanitized_payload_bytes = p_scan.sanitized_text.into_bytes();
        }
    }

    let was_redacted = view_scan.was_redacted || payload_was_redacted;
    if was_redacted {
        env.sanitable_text_view = view_scan.sanitized_text;
        env.payload = sanitized_payload_bytes;
        env.content_hash = *blake3::hash(&env.payload).as_bytes();
        if secret_mode.eq_ignore_ascii_case("hold") {
            let preview: String = env.sanitable_text_view.chars().take(180).collect();
            return OutboundGateOutcome::HoldForReview {
                rule_categories: categories,
                preview_redacted: preview,
                redacted_envelope: env,
            };
        }
    }

    OutboundGateOutcome::Allow {
        envelope: env,
        was_redacted,
        rule_categories: categories,
    }
}
