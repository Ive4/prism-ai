// SPDX-License-Identifier: MIT

use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenBotAgentMeta {
    pub agent_id: String,
    pub name: String,
    pub title: Option<String>,
    pub workspace_path: Option<String>,
}

/// Strictly read-only OpenBot MCP server record.
/// SECURITY: NEVER extracts, stores, logs, or returns values from `env_json` or `headers_json`.
/// Only key names are kept.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenBotMcpServer {
    pub mcp_server_id: String,
    pub name: String,
    pub transport: String,
    pub enabled: bool,
    pub command: String,
    pub args: Vec<String>,
    pub env_keys: Vec<String>,
    pub env_passthrough_keys: Vec<String>,
    pub working_directory: String,
    pub url: String,
    pub header_keys: Vec<String>,
    pub position: i64,
}

fn open_read_only(db_path: &Path) -> Option<Connection> {
    if !db_path.is_file() {
        return None;
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(db_path, flags).ok()?;
    let _ = conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 500;");
    Some(conn)
}

pub fn read_openbot_agents(db_path: &Path) -> HashMap<String, OpenBotAgentMeta> {
    let mut result = HashMap::new();
    let Some(conn) = open_read_only(db_path) else {
        return result;
    };
    let Ok(mut stmt) = conn.prepare("SELECT agent_id, agent_json FROM projection_agents") else {
        return result;
    };
    let Ok(rows) = stmt.query_map([], |row| {
        let id: String = row.get(0)?;
        let raw_json: String = row.get(1)?;
        Ok((id, raw_json))
    }) else {
        return result;
    };
    for row in rows.flatten() {
        let (agent_id, raw_json) = row;
        let parsed: Value = serde_json::from_str(&raw_json).unwrap_or(Value::Null);
        let name = parsed
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&agent_id)
            .to_string();
        let title = parsed
            .get("title")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let workspace_path = parsed
            .get("workspacePath")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        result.insert(
            agent_id.clone(),
            OpenBotAgentMeta {
                agent_id,
                name,
                title,
                workspace_path,
            },
        );
    }
    result
}

pub fn read_openbot_mcp_servers(db_path: &Path) -> Vec<OpenBotMcpServer> {
    let Some(conn) = open_read_only(db_path) else {
        return Vec::new();
    };
    let sql = "SELECT mcp_server_id, name, transport, enabled, command, args_json, env_json, \
               env_passthrough_json, working_directory, url, headers_json, position \
               FROM projection_mcp_servers ORDER BY position ASC, name ASC";
    let Ok(mut stmt) = conn.prepare(sql) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, String>(5)?,
            row.get::<_, String>(6)?,
            row.get::<_, String>(7)?,
            row.get::<_, String>(8)?,
            row.get::<_, String>(9)?,
            row.get::<_, String>(10)?,
            row.get::<_, i64>(11)?,
        ))
    }) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in rows.flatten() {
        let (
            mcp_server_id,
            name,
            transport,
            enabled,
            command,
            args_json,
            env_json,
            env_passthrough_json,
            working_directory,
            url,
            headers_json,
            position,
        ) = item;
        let args = parse_string_array(&args_json);
        let env_keys = extract_object_keys_only(&env_json);
        let env_passthrough_keys = parse_string_array(&env_passthrough_json);
        let header_keys = extract_object_keys_only(&headers_json);
        out.push(OpenBotMcpServer {
            mcp_server_id,
            name,
            transport,
            enabled: enabled != 0,
            command,
            args,
            env_keys,
            env_passthrough_keys,
            working_directory,
            url,
            header_keys,
            position,
        });
    }
    out
}

fn parse_string_array(raw: &str) -> Vec<String> {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    val.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn extract_object_keys_only(raw: &str) -> Vec<String> {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let Some(map) = val.as_object() else {
        return Vec::new();
    };
    let mut keys: Vec<String> = map.keys().cloned().collect();
    keys.sort();
    keys
}

pub fn read_openbot_locked_skill_slugs(agent_dir: &Path) -> HashSet<String> {
    let lock_path = agent_dir.join(".openbot").join("skills-lock.json");
    let mut slugs = HashSet::new();
    let Ok(raw) = fs::read_to_string(lock_path) else {
        return slugs;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return slugs;
    };
    if let Some(skills) = val.get("skills").and_then(|v| v.as_object()) {
        for (key, entry) in skills {
            if let Some(slug) = entry.get("slug").and_then(|v| v.as_str()) {
                let s = slug.trim();
                if !s.is_empty() {
                    slugs.insert(s.to_string());
                }
            }
            if let Some(name) = entry.get("name").and_then(|v| v.as_str()) {
                let n = name.trim();
                if !n.is_empty() {
                    slugs.insert(n.to_string());
                }
            }
            if !key.starts_with("local-skill-") && !key.is_empty() {
                slugs.insert(key.clone());
            }
        }
    }
    slugs
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn reads_openbot_db_read_only_and_never_exposes_secret_values() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("openbot.db");
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE projection_agents (
                    agent_id TEXT PRIMARY KEY,
                    thread_id TEXT,
                    model TEXT NOT NULL,
                    updated_at TEXT,
                    sort_order INTEGER NOT NULL,
                    agent_json TEXT NOT NULL,
                    last_event_sequence INTEGER NOT NULL
                );
                CREATE TABLE projection_mcp_servers (
                    mcp_server_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    transport TEXT NOT NULL,
                    enabled INTEGER NOT NULL,
                    command TEXT NOT NULL,
                    args_json TEXT NOT NULL,
                    env_json TEXT NOT NULL,
                    env_passthrough_json TEXT NOT NULL,
                    working_directory TEXT NOT NULL,
                    url TEXT NOT NULL,
                    headers_json TEXT NOT NULL,
                    position INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO projection_agents VALUES (?1, NULL, 'm', NULL, 0, ?2, 1)",
                (
                    "agent-abc",
                    r#"{"name":"Coder","title":"Code & T3","workspacePath":"/tmp/a"}"#,
                ),
            )
            .unwrap();
            conn.execute(
                "INSERT INTO projection_mcp_servers VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                (
                    "mcp-1",
                    "github",
                    "stdio",
                    1i64,
                    "npx",
                    r#"["-y","@mcp/github"]"#,
                    r#"{"GITHUB_TOKEN":"SUPER_SECRET_VALUE_DO_NOT_LEAK"}"#,
                    r#"["PATH"]"#,
                    "",
                    "",
                    r#"{"Authorization":"Bearer ALSO_SECRET"}"#,
                    0i64,
                    "2026-01-01",
                    "2026-01-01",
                ),
            )
            .unwrap();
        }

        let ro = open_read_only(&db).unwrap();
        let write_attempt = ro.execute("DELETE FROM projection_agents", []);
        assert!(write_attempt.is_err(), "connection MUST reject writes");
        drop(ro);

        let agents = read_openbot_agents(&db);
        assert_eq!(agents.get("agent-abc").unwrap().name, "Coder");
        assert_eq!(
            agents.get("agent-abc").unwrap().title.as_deref(),
            Some("Code & T3")
        );

        let servers = read_openbot_mcp_servers(&db);
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].env_keys, vec!["GITHUB_TOKEN".to_string()]);
        assert_eq!(servers[0].header_keys, vec!["Authorization".to_string()]);
        let serialized = serde_json::to_string(&servers).unwrap();
        assert!(!serialized.contains("SUPER_SECRET_VALUE_DO_NOT_LEAK"));
        assert!(!serialized.contains("ALSO_SECRET"));
    }

    #[test]
    fn reads_openbot_locked_skill_slugs() {
        let dir = tempdir().unwrap();
        let lock_dir = dir.path().join(".openbot");
        fs::create_dir_all(&lock_dir).unwrap();
        fs::write(
            lock_dir.join("skills-lock.json"),
            r#"{"version":1,"skills":{"local-skill-1":{"slug":"tapd-dev-pipeline","name":"tapd-dev-pipeline"}}}"#,
        )
        .unwrap();
        let slugs = read_openbot_locked_skill_slugs(dir.path());
        assert!(slugs.contains("tapd-dev-pipeline"));
    }
}
