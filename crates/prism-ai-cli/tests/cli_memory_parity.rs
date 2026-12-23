// SPDX-License-Identifier: MIT

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

fn run_cli(data_dir: &Path, home_dir: &Path, args: &[&str]) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_prism-ai"));
    cmd.arg("--data-dir")
        .arg(data_dir)
        .arg("--home-dir")
        .arg(home_dir)
        .args(args)
        .env("PRISM_AI_SECRET_BACKEND", "file");
    cmd.output().expect("run prism-ai binary")
}

fn parse_json(out: &std::process::Output) -> Value {
    assert!(
        out.status.success(),
        "command failed: status={:?}\nstdout={}\nstderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("valid json stdout")
}

#[test]
fn cli_memory_and_sessions_mcp_parity() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&home_dir).unwrap();

    // 1. Tier 0 Core Blocks markdown rendering
    let blocks_out = run_cli(&data_dir, &home_dir, &["memory", "blocks", "--markdown"]);
    assert!(blocks_out.status.success());
    let blocks_md = String::from_utf8_lossy(&blocks_out.stdout);
    assert!(blocks_md.contains("## 核心记忆"), "unexpected markdown: {blocks_md}");

    // 2. Seed memories (including long entries to exercise compact/get budgets)
    let long_body = format!("Decision rationale: {}", "architecture ".repeat(700));
    let mut first_id = String::new();
    for i in 0..10 {
        let out = run_cli(
            &data_dir,
            &home_dir,
            &[
                "memory",
                "add",
                &format!("Architecture Note {i}"),
                &long_body,
                "--why",
                "parity test",
                "--kind",
                "decision",
                "--scope",
                "global",
                "--json",
            ],
        );
        let v = parse_json(&out);
        if i == 0 {
            first_id = v["entry"]["id"].as_str().unwrap().to_string();
        }
    }

    // 3. Layer 1 compact search (<= 800 tokens)
    let search_v = parse_json(&run_cli(
        &data_dir,
        &home_dir,
        &["memory", "search", "architecture", "--compact", "--json"],
    ));
    assert_eq!(search_v["budget_tokens"], 800);
    let items = search_v["items"].as_array().unwrap();
    assert!(!items.is_empty());
    assert!(items[0]["one_line_hint"].is_string());
    assert!(items[0]["token_est"].as_u64().unwrap() > 0);

    // 4. Layer 2 timeline (<= 600 tokens)
    let timeline_v = parse_json(&run_cli(
        &data_dir,
        &home_dir,
        &["memory", "timeline", &first_id, "--json"],
    ));
    assert_eq!(timeline_v["anchor_id"], first_id);
    assert_eq!(timeline_v["budget_tokens"], 600);
    assert!(timeline_v["timeline"].is_array());
    assert!(timeline_v["links"].is_array());

    // 5. Layer 3 get with history (<= 1,500 tokens truncation)
    let get_v = parse_json(&run_cli(
        &data_dir,
        &home_dir,
        &["memory", "get", &first_id, "--include-history", "--json"],
    ));
    assert_eq!(get_v["budget_tokens"], 1500);
    assert_eq!(get_v["truncated"], true);
    let got_items = get_v["items"].as_array().unwrap();
    assert_eq!(got_items.len(), 1);
    assert_eq!(got_items[0]["id"], first_id);
    assert_eq!(got_items[0]["why"], "parity test");
    assert!(got_items[0]["history"].is_array());

    // 6. Propose writes ONLY to Staging Inbox, NEVER directly to Vault
    let vault_before = parse_json(&run_cli(&data_dir, &home_dir, &["memory", "vault", "--json"]));
    let before_len = vault_before["entries"].as_array().unwrap().len();

    let prop_v = parse_json(&run_cli(
        &data_dir,
        &home_dir,
        &[
            "memory",
            "propose",
            "Staged CLI Idea",
            "Wait for human review before entering Vault.",
            "--why",
            "safety check",
            "--tag",
            "cli",
            "--json",
        ],
    ));
    assert_eq!(prop_v["status"], "pending_review");
    assert!(prop_v["staging_id"].as_str().is_some());

    let vault_after = parse_json(&run_cli(&data_dir, &home_dir, &["memory", "vault", "--json"]));
    assert_eq!(vault_after["entries"].as_array().unwrap().len(), before_len);
    let inbox_v = parse_json(&run_cli(&data_dir, &home_dir, &["memory", "inbox", "--json"]));
    assert_eq!(inbox_v["items"].as_array().unwrap().len(), 1);

    // 7. PEM private key hard-blocked (pass `--` so clap does not treat `-----` as a flag)
    let pem_out = run_cli(
        &data_dir,
        &home_dir,
        &[
            "memory",
            "propose",
            "Leak",
            "--",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
        ],
    );
    assert!(!pem_out.status.success());
    let pem_err = String::from_utf8_lossy(&pem_out.stderr);
    assert!(
        pem_err.contains("ERR_PRIVATE_KEY_BLOCKED"),
        "expected ERR_PRIVATE_KEY_BLOCKED, got stderr: {pem_err}"
    );

    // 8. Synthetic Codex session: enable -> scan -> search --compact -> handoff -> excerpt
    let codex_dir = home_dir.join(".codex/sessions/2026/12/22");
    fs::create_dir_all(&codex_dir).unwrap();
    let rollout = codex_dir.join("rollout-cli-smoke.jsonl");
    let lines = [
        r#"{"timestamp":"2026-12-22T09:00:00Z","type":"session_meta","payload":{"cwd":"/tmp/demo-app"}}"#,
        r#"{"timestamp":"2026-12-22T09:00:05Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Please verify the deployment pipeline for staging."}]}}"#,
        r#"{"timestamp":"2026-12-22T09:00:10Z","type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Decision: keep deployment checks green and avoid force push. TODO: confirm smoke run."}]}}"#,
    ];
    fs::write(&rollout, lines.join("\n") + "\n").unwrap();

    parse_json(&run_cli(
        &data_dir,
        &home_dir,
        &["sessions", "enable", "codex", "--json"],
    ));
    let scan_v = parse_json(&run_cli(&data_dir, &home_dir, &["sessions", "scan", "--json"]));
    assert!(scan_v["indexed_sessions"].as_u64().unwrap() >= 1);

    let ss_v = parse_json(&run_cli(
        &data_dir,
        &home_dir,
        &["sessions", "search", "deployment", "--compact", "--json"],
    ));
    assert_eq!(ss_v["budget_tokens"], 800);
    let ss_items = ss_v["items"].as_array().unwrap();
    assert!(!ss_items.is_empty());
    let sid = ss_items[0]["session_id"].as_str().unwrap().to_string();

    let handoff_v = parse_json(&run_cli(
        &data_dir,
        &home_dir,
        &["sessions", "handoff", &sid, "--json"],
    ));
    assert!(handoff_v["markdown"].as_str().is_some());
    assert!(handoff_v["token_estimate"].as_u64().unwrap() <= 1500);

    let excerpt_v = parse_json(&run_cli(
        &data_dir,
        &home_dir,
        &["sessions", "excerpt", &sid, "--json"],
    ));
    assert_eq!(excerpt_v["mode"], "excerpt");
    assert_eq!(excerpt_v["budget_tokens"], 1500);
    assert!(excerpt_v["text"].as_str().unwrap().contains("deployment"));
}
