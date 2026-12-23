// SPDX-License-Identifier: MIT

use crate::error::Result;
use directories::BaseDirs;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub home_dir: PathBuf,
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub run_dir: PathBuf,
    pub model_pulls_dir: PathBuf,
    pub config_file: PathBuf,
    pub daemon_lock_file: PathBuf,
    pub library_state_file: PathBuf,
    pub mcp_registry_file: PathBuf,
    pub mcp_backups_dir: PathBuf,
    pub skills_backups_dir: PathBuf,
    pub download_jobs_file: PathBuf,
    pub aria2_session_file: PathBuf,
    pub aria2_run_conf_file: PathBuf,
    pub aria2_lock_file: PathBuf,
    pub model_hub_db_file: PathBuf,
    pub model_hub_settings_file: PathBuf,
    pub default_models_hub_dir: PathBuf,
    pub memory_db_file: PathBuf,
    pub sessions_db_file: PathBuf,
    pub rule_backups_dir: PathBuf,
    pub sync_db_file: PathBuf,
}

impl AppPaths {
    pub fn discover() -> Self {
        Self::discover_with_overrides(None, None)
    }

    pub fn discover_with_overrides(
        data_dir_override: Option<PathBuf>,
        home_override: Option<PathBuf>,
    ) -> Self {
        let base = BaseDirs::new();
        let env_home = std::env::var_os("PRISM_AI_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let env_data = std::env::var_os("PRISM_AI_DATA_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let env_config = std::env::var_os("PRISM_AI_CONFIG_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);

        let home_dir = home_override
            .or(env_home)
            .or_else(|| base.as_ref().map(|b| b.home_dir().to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));

        if let Some(root) = data_dir_override.or(env_data) {
            let cfg_root = env_config.unwrap_or_else(|| root.join("config"));
            let data_root = root.join("data");
            let cache_root = root.join("cache");
            let run_root = root.join("run");
            return Self::from_roots_with_home(cfg_root, data_root, cache_root, run_root, home_dir);
        }

        let (config_dir, data_dir, cache_dir, run_dir) = if cfg!(target_os = "macos") {
            let app_support = home_dir.join("Library/Application Support/prism-ai");
            let data = app_support.join("data");
            let cache = home_dir.join("Library/Caches/prism-ai");
            let run = app_support.join("run");
            (app_support, data, cache, run)
        } else if cfg!(target_os = "windows") {
            let cfg_root = base
                .as_ref()
                .map(|b| b.config_dir().join("prism-ai"))
                .unwrap_or_else(|| PathBuf::from("prism-ai"));
            let local_root = base
                .as_ref()
                .map(|b| b.data_local_dir().join("prism-ai"))
                .unwrap_or_else(|| PathBuf::from("prism-ai"));
            (
                cfg_root,
                local_root.join("data"),
                local_root.join("cache"),
                local_root.join("run"),
            )
        } else {
            let cfg_root = base
                .as_ref()
                .map(|b| b.config_dir().join("prism-ai"))
                .unwrap_or_else(|| PathBuf::from(".config/prism-ai"));
            let data_root = base
                .as_ref()
                .map(|b| b.data_dir().join("prism-ai"))
                .unwrap_or_else(|| PathBuf::from(".local/share/prism-ai"));
            let cache_root = base
                .as_ref()
                .map(|b| b.cache_dir().join("prism-ai"))
                .unwrap_or_else(|| PathBuf::from(".cache/prism-ai"));
            let run_root = base
                .as_ref()
                .and_then(|b| b.runtime_dir().map(|d| d.join("prism-ai")))
                .unwrap_or_else(|| {
                    #[cfg(unix)]
                    let uid = unsafe { libc::getuid() };
                    #[cfg(not(unix))]
                    let uid = 0u32;
                    std::env::temp_dir().join(format!("prism-ai-{uid}"))
                });
            (cfg_root, data_root, cache_root, run_root)
        };

        Self::from_roots_with_home(config_dir, data_dir, cache_dir, run_dir, home_dir)
    }

    pub fn from_roots(
        config_dir: PathBuf,
        data_dir: PathBuf,
        cache_dir: PathBuf,
        run_dir: PathBuf,
    ) -> Self {
        let home_dir = config_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| config_dir.clone());
        Self::from_roots_with_home(config_dir, data_dir, cache_dir, run_dir, home_dir)
    }

    pub fn from_roots_with_home(
        config_dir: PathBuf,
        data_dir: PathBuf,
        cache_dir: PathBuf,
        run_dir: PathBuf,
        home_dir: PathBuf,
    ) -> Self {
        let model_pulls_dir = cache_dir.join("model-pulls");
        let config_file = config_dir.join("config.toml");
        let daemon_lock_file = run_dir.join("daemon.json");
        let library_state_file = config_dir.join("library-state.json");
        let mcp_registry_file = config_dir.join("mcp-registry.json");
        let mcp_backups_dir = data_dir.join("backups").join("mcp");
        let skills_backups_dir = data_dir.join("backups").join("skills");
        let download_jobs_file = data_dir.join("download-jobs.json");
        let aria2_session_file = data_dir.join("aria2.session");
        let aria2_run_conf_file = run_dir.join("aria2.conf");
        let aria2_lock_file = run_dir.join("aria2.json");
        let model_hub_db_file = data_dir.join("model-hub.sqlite3");
        let model_hub_settings_file = config_dir.join("model-hub.json");
        let default_models_hub_dir = config_dir.join("models-hub");
        let memory_db_file = data_dir.join("memory.sqlite");
        let sessions_db_file = data_dir.join("sessions.sqlite");
        let rule_backups_dir = data_dir.join("backups").join("rules");
        let sync_db_file = data_dir.join("sync.sqlite");
        Self {
            home_dir,
            config_dir,
            data_dir,
            cache_dir,
            run_dir,
            model_pulls_dir,
            config_file,
            daemon_lock_file,
            library_state_file,
            mcp_registry_file,
            mcp_backups_dir,
            skills_backups_dir,
            download_jobs_file,
            aria2_session_file,
            aria2_run_conf_file,
            aria2_lock_file,
            model_hub_db_file,
            model_hub_settings_file,
            default_models_hub_dir,
            memory_db_file,
            sessions_db_file,
            rule_backups_dir,
            sync_db_file,
        }
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        fs::create_dir_all(&self.config_dir)?;
        fs::create_dir_all(&self.data_dir)?;
        fs::create_dir_all(&self.cache_dir)?;
        fs::create_dir_all(&self.run_dir)?;
        fs::create_dir_all(&self.model_pulls_dir)?;
        fs::create_dir_all(&self.mcp_backups_dir)?;
        fs::create_dir_all(&self.skills_backups_dir)?;
        fs::create_dir_all(&self.rule_backups_dir)?;
        harden_dir_permissions_0700(&self.config_dir);
        harden_dir_permissions_0700(&self.data_dir);
        harden_dir_permissions_0700(&self.rule_backups_dir);
        Ok(())
    }

    pub fn default_skills_central_dir(&self) -> PathBuf {
        self.home_dir.join(".agents").join("skills")
    }

    pub fn openbot_db_path(&self) -> PathBuf {
        if cfg!(target_os = "macos") {
            self.home_dir
                .join("Library/Application Support/OpenBot/openbot.db")
        } else if cfg!(target_os = "windows") {
            self.home_dir
                .join("AppData/Roaming/OpenBot/openbot.db")
        } else {
            self.home_dir.join(".config/OpenBot/openbot.db")
        }
    }

    pub fn openbot_agents_dir(&self) -> PathBuf {
        self.home_dir.join("OpenBot").join("Agents")
    }

    pub fn magpie_library_json(&self) -> PathBuf {
        self.home_dir.join(".config/magpie/library.json")
    }

    pub fn magpie_skills_dir(&self) -> PathBuf {
        self.home_dir.join(".config/magpie/library/skills")
    }

    pub fn default_ollama_models_dir() -> PathBuf {
        if let Ok(custom) = std::env::var("OLLAMA_MODELS") {
            let trimmed = custom.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        BaseDirs::new()
            .map(|b| b.home_dir().join(".ollama/models"))
            .unwrap_or_else(|| PathBuf::from(".ollama/models"))
    }
}

pub fn temp_sibling_path(path: &Path) -> PathBuf {
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    path.with_file_name(format!(".{fname}.prism-ai.tmp"))
}

pub fn harden_dir_permissions_0700(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

pub fn harden_file_permissions_0600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

pub fn write_owner_only_file(path: &Path, content: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = temp_sibling_path(path);
    {
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            file.write_all(content)?;
            file.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            fs::write(&tmp, content)?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn cleanup_orphan_part_files(cache_dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(cache_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let is_orphan = name.ends_with(".gguf.part")
            || (name.starts_with("Modelfile.") && name.ends_with(".tmp"))
            || name.ends_with(".gguf.tmp");
        if is_orphan && fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn cleans_orphan_part_and_modelfile_tmp() {
        let dir = tempdir().unwrap();
        let part = dir.path().join("qwen.gguf.part");
        let modelfile = dir.path().join("Modelfile.1234.tmp");
        let keep = dir.path().join("keep.txt");
        fs::write(&part, b"partial").unwrap();
        fs::write(&modelfile, b"FROM foo").unwrap();
        fs::write(&keep, b"ok").unwrap();

        let removed = cleanup_orphan_part_files(dir.path());
        assert_eq!(removed, 2);
        assert!(!part.exists());
        assert!(!modelfile.exists());
        assert!(keep.exists());
    }

    #[cfg(unix)]
    #[test]
    fn writes_owner_only_0600_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let target = dir.path().join("daemon.json");
        write_owner_only_file(&target, b"{\"ok\":true}").unwrap();
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
