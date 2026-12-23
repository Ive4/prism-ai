// SPDX-License-Identifier: MIT

use crate::error::{CoreError, Result};
use crate::skills::SkillSummary;
use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

pub const SKILLS_SH_DEFAULT_BASE: &str = "https://www.skills.sh";
pub const SKILLS_SH_SEARCH_BASE: &str = "https://skills.sh";
pub const GITHUB_API_DEFAULT_BASE: &str = "https://api.github.com";
pub const GITHUB_RAW_DEFAULT_BASE: &str = "https://raw.githubusercontent.com";

const LISTING_CACHE_TTL: Duration = Duration::from_secs(10 * 60);
const UPSTREAM_LISTING_PAGE_SIZE: usize = 200;
const MAX_SUBDIR_FILES: usize = 200;
const MAX_DOWNLOAD_CONCURRENCY: usize = 6;
const USER_AGENT: &str = "prism-ai/0.1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoverSkillItem {
    pub source: String,
    pub skill_id: String,
    pub name: String,
    pub installs: u64,
    pub weekly_installs: Option<u64>,
    pub is_official: bool,
    pub reputation_tier: String, // "official" | "popular" | "standard" | "caution"
    pub skills_sh_url: String,
    pub already_installed: bool,
    pub installed_slug: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoverSkillsResponse {
    pub tab: String,
    pub query: String,
    pub expanded_query: Option<String>,
    pub page: u32,
    pub limit: u32,
    pub total: usize,
    pub has_more: bool,
    pub items: Vec<DiscoverSkillItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InstallRemoteSkillRequest {
    pub source: String,
    pub skill_id: String,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub ref_sha: Option<String>,
    #[serde(default)]
    pub target_agents: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct CheckUpdatesRequest {
    #[serde(default)]
    pub skill_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkillUpdateCheckItem {
    pub skill_id: String,
    pub repo: String,
    pub installed_commit: Option<String>,
    pub latest_commit: Option<String>,
    pub update_available: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckUpdatesResponse {
    pub checked_count: usize,
    pub updates_available_count: usize,
    pub rate_limited: bool,
    pub rate_limit_message: Option<String>,
    pub results: Vec<SkillUpdateCheckItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteCommitEntry {
    pub sha: String,
    pub short_sha: String,
    pub message: String,
    pub author: String,
    pub date: String,
    pub is_current: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkillVersionsResponse {
    pub skill_id: String,
    pub repo: Option<String>,
    pub skill_path: Option<String>,
    pub installed_commit: Option<String>,
    pub has_local_edits: bool,
    pub commits: Vec<RemoteCommitEntry>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SwitchVersionRequest {
    pub target_ref: String,
    #[serde(default)]
    pub force_replace_edits: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct UpdateAllSkillsRequest {
    #[serde(default)]
    pub force_replace_edits: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkillBatchFailure {
    pub id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateAllSkillsResponse {
    pub updated_ids: Vec<String>,
    pub skipped_local_edits: Vec<String>,
    pub failed: Vec<SkillBatchFailure>,
}

#[derive(Debug, Clone)]
pub struct ParsedRawSkill {
    pub source: String,
    pub skill_id: String,
    pub name: String,
    pub installs: u64,
    pub weekly_installs: Option<u64>,
    pub is_official: bool,
}

#[derive(Debug, Clone)]
pub struct ParsedListingPage {
    pub items: Vec<ParsedRawSkill>,
    pub total: usize,
    pub has_more: bool,
}

#[derive(Debug, Deserialize)]
struct RawListingResponse {
    #[serde(default)]
    skills: Vec<RawListingSkill>,
    #[serde(default)]
    total: usize,
    #[serde(default, rename = "hasMore")]
    has_more: bool,
}

#[derive(Debug, Deserialize)]
struct RawListingSkill {
    #[serde(default)]
    source: String,
    #[serde(default, rename = "skillId")]
    skill_id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    installs: u64,
    #[serde(default, rename = "weeklyInstalls")]
    weekly_installs: Option<Vec<u64>>,
    #[serde(default, rename = "isOfficial")]
    is_official: bool,
}

#[derive(Debug, Deserialize)]
struct RawSearchResponse {
    #[serde(default)]
    skills: Vec<RawSearchSkill>,
}

#[derive(Debug, Deserialize)]
struct RawSearchSkill {
    #[serde(default)]
    source: String,
    #[serde(default, rename = "skillId")]
    skill_id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    installs: u64,
    #[serde(default, rename = "isOfficial")]
    is_official: bool,
}

struct CachedListingPage {
    page: ParsedListingPage,
    fetched_at: Instant,
}

fn listing_cache() -> &'static RwLock<HashMap<(String, u32), CachedListingPage>> {
    static CACHE: OnceLock<RwLock<HashMap<(String, u32), CachedListingPage>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

pub fn build_http_client(proxy: Option<&str>, timeout_secs: u64) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(timeout_secs));
    if let Some(p) = proxy.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(req_proxy) = reqwest::Proxy::all(p) {
            builder = builder.proxy(req_proxy);
        }
    }
    builder
        .build()
        .map_err(|e| CoreError::Http(e.to_string()))
}

pub fn reputation_tier(is_official: bool, installs: u64) -> &'static str {
    if is_official {
        "official"
    } else if installs >= 10_000 {
        "popular"
    } else if installs < 100 {
        "caution"
    } else {
        "standard"
    }
}

pub fn expand_skill_search_query(raw: &str) -> (String, Option<String>) {
    let trimmed = raw.trim();
    let mappings: &[(&str, &str)] = &[
        ("翻译", "translate"),
        ("测试", "testing"),
        ("设计", "design"),
        ("审查", "review"),
        ("文档", "docs"),
        ("动画", "animation"),
        ("部署", "deploy"),
        ("调试", "debug"),
        ("安全", "security"),
        ("重构", "refactor"),
    ];
    let mut replaced = Vec::new();
    let mut working = trimmed.to_string();
    for (zh, en) in mappings {
        if working.contains(zh) {
            working = working.replace(zh, &format!(" {en} "));
            replaced.push(*en);
        }
    }
    let normalized = working.split_whitespace().collect::<Vec<_>>().join(" ");
    if replaced.is_empty() {
        (trimmed.to_string(), None)
    } else {
        let final_q = if normalized.is_empty() {
            replaced.join(" ")
        } else {
            normalized
        };
        (final_q.clone(), Some(final_q))
    }
}

pub fn parse_skills_sh_listing(body: &str) -> Result<ParsedListingPage> {
    let parsed: RawListingResponse = serde_json::from_str(body)?;
    let items = parsed
        .skills
        .into_iter()
        .filter(|s| !s.source.trim().is_empty() && !s.skill_id.trim().is_empty())
        .map(|s| {
            let weekly = s.weekly_installs.and_then(|v| v.last().copied());
            let name = if s.name.trim().is_empty() {
                s.skill_id.clone()
            } else {
                s.name
            };
            ParsedRawSkill {
                source: s.source,
                skill_id: s.skill_id,
                name,
                installs: s.installs,
                weekly_installs: weekly,
                is_official: s.is_official,
            }
        })
        .collect::<Vec<_>>();
    let total = if parsed.total == 0 {
        items.len()
    } else {
        parsed.total
    };
    Ok(ParsedListingPage {
        items,
        total,
        has_more: parsed.has_more,
    })
}

pub fn parse_skills_sh_search(body: &str) -> Result<Vec<ParsedRawSkill>> {
    let parsed: RawSearchResponse = serde_json::from_str(body)?;
    Ok(parsed
        .skills
        .into_iter()
        .filter(|s| !s.source.trim().is_empty() && !s.skill_id.trim().is_empty())
        .map(|s| {
            let name = if s.name.trim().is_empty() {
                s.skill_id.clone()
            } else {
                s.name
            };
            ParsedRawSkill {
                source: s.source,
                skill_id: s.skill_id,
                name,
                installs: s.installs,
                weekly_installs: None,
                is_official: s.is_official,
            }
        })
        .collect())
}

fn build_installed_lookup(installed: &[SkillSummary]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for s in installed {
        map.insert(s.id.to_ascii_lowercase(), s.id.clone());
        if let Some(v) = &s.version {
            if let (Some(repo), Some(sp)) = (&v.repo, &v.skill_path) {
                let tail = sp.rsplit('/').next().unwrap_or(sp);
                if !tail.is_empty() {
                    map.insert(
                        format!("{}/{}", repo.to_ascii_lowercase(), tail.to_ascii_lowercase()),
                        s.id.clone(),
                    );
                }
            }
        }
    }
    map
}

fn enrich_item(raw: ParsedRawSkill, installed_lookup: &HashMap<String, String>) -> DiscoverSkillItem {
    let full_key = format!(
        "{}/{}",
        raw.source.to_ascii_lowercase(),
        raw.skill_id.to_ascii_lowercase()
    );
    let installed_slug = installed_lookup
        .get(&full_key)
        .or_else(|| installed_lookup.get(&raw.skill_id.to_ascii_lowercase()))
        .cloned();
    let skills_sh_url = format!(
        "https://skills.sh/{}/{}",
        raw.source.trim_matches('/'),
        raw.skill_id.trim_matches('/')
    );
    DiscoverSkillItem {
        reputation_tier: reputation_tier(raw.is_official, raw.installs).to_string(),
        already_installed: installed_slug.is_some(),
        installed_slug,
        skills_sh_url,
        source: raw.source,
        skill_id: raw.skill_id,
        name: raw.name,
        installs: raw.installs,
        weekly_installs: raw.weekly_installs,
        is_official: raw.is_official,
    }
}

async fn fetch_upstream_listing_page(
    client: &reqwest::Client,
    listing_base: &str,
    tab: &str,
    upstream_page: u32,
    refresh: bool,
) -> Result<ParsedListingPage> {
    let cache_key = (tab.to_string(), upstream_page);
    if !refresh {
        let guard = listing_cache().read().await;
        if let Some(entry) = guard.get(&cache_key) {
            if entry.fetched_at.elapsed() < LISTING_CACHE_TTL {
                return Ok(entry.page.clone());
            }
        }
    }
    let url = format!(
        "{}/api/skills/{tab}/{upstream_page}",
        listing_base.trim_end_matches('/')
    );
    let resp = client.get(&url).send().await?;
    if !resp.status().is_success() {
        return Err(CoreError::Http(format!(
            "skills.sh listing returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    let body = resp.text().await?;
    let page = parse_skills_sh_listing(&body)?;
    {
        let mut guard = listing_cache().write().await;
        guard.insert(
            cache_key,
            CachedListingPage {
                page: page.clone(),
                fetched_at: Instant::now(),
            },
        );
    }
    Ok(page)
}

pub async fn discover_skills(
    tab: &str,
    query: &str,
    page: u32,
    limit: u32,
    refresh: bool,
    proxy: Option<&str>,
    installed: &[SkillSummary],
) -> Result<DiscoverSkillsResponse> {
    discover_skills_with_bases(
        SKILLS_SH_DEFAULT_BASE,
        SKILLS_SH_SEARCH_BASE,
        tab,
        query,
        page,
        limit,
        refresh,
        proxy,
        installed,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn discover_skills_with_bases(
    listing_base: &str,
    search_base: &str,
    tab: &str,
    query: &str,
    page: u32,
    limit: u32,
    refresh: bool,
    proxy: Option<&str>,
    installed: &[SkillSummary],
) -> Result<DiscoverSkillsResponse> {
    let norm_tab = match tab.trim().to_ascii_lowercase().as_str() {
        "trending" => "trending",
        _ => "all-time",
    };
    let clamped_limit = limit.clamp(1, 100);
    let trimmed_q = query.trim();
    let client = build_http_client(proxy, 15)?;
    let lookup = build_installed_lookup(installed);

    if trimmed_q.chars().count() >= 2 {
        let (effective_q, expanded) = expand_skill_search_query(trimmed_q);
        let url = format!(
            "{}/api/search?q={}&limit={clamped_limit}",
            search_base.trim_end_matches('/'),
            urlencoding::encode(&effective_q)
        );
        let resp = client.get(&url).send().await?;
        if !resp.status().is_success() {
            return Err(CoreError::Http(format!(
                "skills.sh search returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        let body = resp.text().await?;
        let raw_items = parse_skills_sh_search(&body)?;
        let total = raw_items.len();
        let items = raw_items
            .into_iter()
            .map(|r| enrich_item(r, &lookup))
            .collect();
        return Ok(DiscoverSkillsResponse {
            tab: norm_tab.to_string(),
            query: trimmed_q.to_string(),
            expanded_query: expanded,
            page: 0,
            limit: clamped_limit,
            total,
            has_more: false,
            items,
        });
    }

    let start = (page as usize) * (clamped_limit as usize);
    let upstream_page = (start / UPSTREAM_LISTING_PAGE_SIZE) as u32;
    let offset = start % UPSTREAM_LISTING_PAGE_SIZE;

    let first = fetch_upstream_listing_page(&client, listing_base, norm_tab, upstream_page, refresh).await?;
    let mut combined = first.items;
    let mut overall_total = first.total;
    let mut upstream_has_more = first.has_more;

    if offset + (clamped_limit as usize) > combined.len() && upstream_has_more {
        let second =
            fetch_upstream_listing_page(&client, listing_base, norm_tab, upstream_page + 1, refresh)
                .await?;
        overall_total = overall_total.max(second.total);
        upstream_has_more = second.has_more;
        combined.extend(second.items);
    }

    let slice_end = (offset + clamped_limit as usize).min(combined.len());
    let page_raw = if offset < combined.len() {
        combined[offset..slice_end].to_vec()
    } else {
        Vec::new()
    };
    let global_end = start + page_raw.len();
    let has_more = slice_end < combined.len() || upstream_has_more || global_end < overall_total;
    let items = page_raw
        .into_iter()
        .map(|r| enrich_item(r, &lookup))
        .collect();

    Ok(DiscoverSkillsResponse {
        tab: norm_tab.to_string(),
        query: trimmed_q.to_string(),
        expanded_query: None,
        page,
        limit: clamped_limit,
        total: overall_total,
        has_more,
        items,
    })
}

pub fn safe_join_relative(root: &Path, rel: &str) -> Result<PathBuf> {
    let normalized = rel.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(CoreError::InvalidInput(format!(
            "Unsafe absolute path in remote skill: {rel}"
        )));
    }
    let mut out = root.to_path_buf();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s == ".git" {
                    return Err(CoreError::InvalidInput(
                        "Skipping .git path in remote skill".to_string(),
                    ));
                }
                out.push(seg);
            }
            Component::CurDir => {}
            _ => {
                return Err(CoreError::InvalidInput(format!(
                    "Unsafe path traversal in remote skill: {rel}"
                )));
            }
        }
    }
    Ok(out)
}

pub fn is_skipped_remote_rel(rel: &str) -> bool {
    let normalized = rel.replace('\\', "/");
    normalized.split('/').any(|seg| {
        seg == ".git" || seg == ".DS_Store" || seg == "__pycache__"
    })
}

pub fn locate_skill_subdir_in_tree(
    blob_paths: &[String],
    skill_id: &str,
    known_skill_path: Option<&str>,
) -> Option<String> {
    let id_lower = skill_id.trim().to_ascii_lowercase();
    let mut candidates = Vec::<String>::new();
    for p in blob_paths {
        let norm = p.replace('\\', "/");
        if is_skipped_remote_rel(&norm) {
            continue;
        }
        if norm.eq_ignore_ascii_case("SKILL.md") {
            candidates.push(String::new());
        } else if let Some(prefix) = norm.strip_suffix("/SKILL.md") {
            candidates.push(prefix.to_string());
        }
    }
    if let Some(known) = known_skill_path.map(|s| s.trim_matches('/')).filter(|s| !s.is_empty()) {
        if candidates.iter().any(|c| c == known) {
            return Some(known.to_string());
        }
    }
    if known_skill_path == Some("") && candidates.iter().any(|c| c.is_empty()) {
        return Some(String::new());
    }

    let preferred = [
        format!("skills/{id_lower}"),
        format!(".agents/skills/{id_lower}"),
        id_lower.clone(),
    ];
    for pref in preferred {
        if let Some(found) = candidates.iter().find(|c| c.to_ascii_lowercase() == pref) {
            return Some(found.clone());
        }
    }

    // Shallowest */{skill_id}
    let suffix = format!("/{id_lower}");
    let mut tail_matches: Vec<&String> = candidates
        .iter()
        .filter(|c| c.to_ascii_lowercase().ends_with(&suffix))
        .collect();
    tail_matches.sort_by_key(|c| c.matches('/').count());
    if let Some(best) = tail_matches.first() {
        return Some((*best).clone());
    }

    if candidates.iter().any(|c| c.is_empty()) {
        return Some(String::new());
    }
    None
}

fn check_github_rate_limit(status: reqwest::StatusCode, headers: &reqwest::header::HeaderMap) -> Result<()> {
    let remaining_zero = headers
        .get("x-ratelimit-remaining")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "0");
    if status.as_u16() == 429 || (status.as_u16() == 403 && remaining_zero) || status.as_u16() == 403 {
        if status.as_u16() == 429 || remaining_zero {
            return Err(CoreError::RateLimited(
                "GitHub API 速率限制（匿名 60 次/小时），请稍后再试。".to_string(),
            ));
        }
    }
    Ok(())
}

fn extract_rate_limit_or_http(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    context: &str,
) -> CoreError {
    let remaining_zero = headers
        .get("x-ratelimit-remaining")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "0");
    if status.as_u16() == 429 || (status.as_u16() == 403 && remaining_zero) {
        CoreError::RateLimited("GitHub API 速率限制（匿名 60 次/小时），请稍后再试。".to_string())
    } else if status.as_u16() == 404 {
        CoreError::NotFound(format!("{context} not found on GitHub"))
    } else {
        CoreError::Http(format!("{context} failed with HTTP {}", status.as_u16()))
    }
}

pub struct FetchedSubdirResult {
    pub resolved_sha: String,
    pub branch: String,
    pub skill_path: String,
    pub file_count: usize,
}

#[allow(clippy::too_many_arguments)]
pub async fn fetch_github_subdir_to_staging(
    api_base: &str,
    raw_base: &str,
    owner: &str,
    repo: &str,
    skill_id: &str,
    known_skill_path: Option<&str>,
    ref_sha: Option<&str>,
    staging_dir: &Path,
    proxy: Option<&str>,
) -> Result<FetchedSubdirResult> {
    let client = build_http_client(proxy, 25)?;
    let api = api_base.trim_end_matches('/');
    let raw = raw_base.trim_end_matches('/');

    // 1. Resolve branch & target commit SHA
    let (branch, resolved_sha) = if let Some(r) = ref_sha.map(str::trim).filter(|s| !s.is_empty()) {
        let url = format!("{api}/repos/{owner}/{repo}/commits/{}", urlencoding::encode(r));
        let resp = client.get(&url).send().await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        check_github_rate_limit(status, &headers)?;
        if !status.is_success() {
            return Err(extract_rate_limit_or_http(
                status,
                &headers,
                &format!("Commit {r} in {owner}/{repo}"),
            ));
        }
        let val: Value = resp.json().await?;
        let sha = val
            .get("sha")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CoreError::Http("GitHub commit response missing sha".to_string()))?
            .to_string();
        (r.to_string(), sha)
    } else {
        let repo_url = format!("{api}/repos/{owner}/{repo}");
        let resp = client.get(&repo_url).send().await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        check_github_rate_limit(status, &headers)?;
        if !status.is_success() {
            return Err(extract_rate_limit_or_http(
                status,
                &headers,
                &format!("Repository {owner}/{repo}"),
            ));
        }
        let repo_val: Value = resp.json().await?;
        let default_branch = repo_val
            .get("default_branch")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("main")
            .to_string();
        let commit_url = format!(
            "{api}/repos/{owner}/{repo}/commits/{}",
            urlencoding::encode(&default_branch)
        );
        let cresp = client.get(&commit_url).send().await?;
        let cstatus = cresp.status();
        let cheaders = cresp.headers().clone();
        check_github_rate_limit(cstatus, &cheaders)?;
        if !cstatus.is_success() {
            return Err(extract_rate_limit_or_http(
                cstatus,
                &cheaders,
                &format!("Branch {default_branch} in {owner}/{repo}"),
            ));
        }
        let cval: Value = cresp.json().await?;
        let sha = cval
            .get("sha")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CoreError::Http("GitHub branch commit missing sha".to_string()))?
            .to_string();
        (default_branch, sha)
    };

    // 2. Fetch recursive tree
    let tree_url = format!("{api}/repos/{owner}/{repo}/git/trees/{resolved_sha}?recursive=1");
    let tresp = client.get(&tree_url).send().await?;
    let tstatus = tresp.status();
    let theaders = tresp.headers().clone();
    check_github_rate_limit(tstatus, &theaders)?;
    if !tstatus.is_success() {
        return Err(extract_rate_limit_or_http(
            tstatus,
            &theaders,
            &format!("Git tree {owner}/{repo}@{resolved_sha}"),
        ));
    }
    let tree_val: Value = tresp.json().await?;
    let blob_paths: Vec<String> = tree_val
        .get("tree")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter(|item| item.get("type").and_then(|t| t.as_str()) == Some("blob"))
                .filter_map(|item| item.get("path").and_then(|p| p.as_str()).map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();

    // 3. Locate skill directory
    let skill_subdir = locate_skill_subdir_in_tree(&blob_paths, skill_id, known_skill_path)
        .ok_or_else(|| {
            CoreError::NotFound(format!(
                "Could not locate SKILL.md for '{skill_id}' in {owner}/{repo}"
            ))
        })?;

    // 4. Collect blobs strictly inside skill_subdir
    let prefix = if skill_subdir.is_empty() {
        String::new()
    } else {
        format!("{skill_subdir}/")
    };
    let mut targets: Vec<(String, String)> = Vec::new();
    let mut seen_rels = HashSet::new();
    for full_path in &blob_paths {
        if is_skipped_remote_rel(full_path) {
            continue;
        }
        let rel = if prefix.is_empty() {
            full_path.as_str()
        } else if let Some(stripped) = full_path.strip_prefix(&prefix) {
            stripped
        } else {
            continue;
        };
        if rel.is_empty() || is_skipped_remote_rel(rel) {
            continue;
        }
        if safe_join_relative(staging_dir, rel).is_err() {
            continue;
        }
        if seen_rels.insert(rel.to_string()) {
            targets.push((full_path.clone(), rel.to_string()));
        }
        if targets.len() >= MAX_SUBDIR_FILES {
            break;
        }
    }
    if targets.is_empty() {
        return Err(CoreError::NotFound(format!(
            "No files found for '{skill_id}' in {owner}/{repo}"
        )));
    }

    fs::create_dir_all(staging_dir)?;

    // 5. Bounded concurrent raw file downloads
    let results = stream::iter(targets.into_iter().map(|(full_path, rel)| {
        let client = client.clone();
        let encoded_path = full_path
            .split('/')
            .map(|seg| urlencoding::encode(seg).into_owned())
            .collect::<Vec<_>>()
            .join("/");
        let url = format!("{raw}/{owner}/{repo}/{resolved_sha}/{encoded_path}");
        let staging = staging_dir.to_path_buf();
        async move {
            let resp = client.get(&url).send().await?;
            if !resp.status().is_success() {
                return Err(CoreError::Http(format!(
                    "Failed to fetch {rel}: HTTP {}",
                    resp.status().as_u16()
                )));
            }
            let bytes = resp.bytes().await?;
            let dst = safe_join_relative(&staging, &rel)?;
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dst, &bytes)?;
            Ok::<(), CoreError>(())
        }
    }))
    .buffer_unordered(MAX_DOWNLOAD_CONCURRENCY)
    .collect::<Vec<_>>()
    .await;

    for r in results {
        r?;
    }

    if !staging_dir.join("SKILL.md").is_file() {
        return Err(CoreError::InvalidInput(format!(
            "Downloaded skill '{skill_id}' is missing SKILL.md"
        )));
    }

    Ok(FetchedSubdirResult {
        resolved_sha,
        branch,
        skill_path: skill_subdir,
        file_count: seen_rels.len(),
    })
}

pub async fn fetch_github_commits(
    api_base: &str,
    owner: &str,
    repo: &str,
    skill_path: Option<&str>,
    per_page: usize,
    installed_commit: Option<&str>,
    proxy: Option<&str>,
) -> Result<Vec<RemoteCommitEntry>> {
    let client = build_http_client(proxy, 15)?;
    let api = api_base.trim_end_matches('/');
    let mut url = format!("{api}/repos/{owner}/{repo}/commits?per_page={per_page}");
    if let Some(p) = skill_path.map(|s| s.trim_matches('/')).filter(|s| !s.is_empty()) {
        url.push_str(&format!("&path={}", urlencoding::encode(p)));
    }
    let resp = client.get(&url).send().await?;
    let status = resp.status();
    let headers = resp.headers().clone();
    check_github_rate_limit(status, &headers)?;
    if !status.is_success() {
        return Err(extract_rate_limit_or_http(
            status,
            &headers,
            &format!("Commits for {owner}/{repo}"),
        ));
    }
    let arr: Vec<Value> = resp.json().await?;
    let mut out = Vec::new();
    for item in arr {
        let sha = item
            .get("sha")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        if sha.is_empty() {
            continue;
        }
        let short_sha: String = sha.chars().take(7).collect();
        let message = item
            .get("commit")
            .and_then(|c| c.get("message"))
            .and_then(|m| m.as_str())
            .unwrap_or_default()
            .lines()
            .next()
            .unwrap_or_default()
            .to_string();
        let author = item
            .get("commit")
            .and_then(|c| c.get("author"))
            .and_then(|a| a.get("name"))
            .and_then(|n| n.as_str())
            .or_else(|| item.get("author").and_then(|a| a.get("login")).and_then(|l| l.as_str()))
            .unwrap_or("unknown")
            .to_string();
        let date = item
            .get("commit")
            .and_then(|c| c.get("author"))
            .and_then(|a| a.get("date"))
            .and_then(|d| d.as_str())
            .unwrap_or_default()
            .to_string();
        let is_current = installed_commit.is_some_and(|cur| {
            !cur.is_empty() && (sha.eq_ignore_ascii_case(cur) || sha.starts_with(cur) || cur.starts_with(&short_sha))
        });
        out.push(RemoteCommitEntry {
            sha,
            short_sha,
            message,
            author,
            date,
            is_current,
        });
    }
    Ok(out)
}

pub async fn fetch_well_known_skill_to_staging(
    host: &str,
    skill_id: &str,
    staging_dir: &Path,
    proxy: Option<&str>,
) -> Result<()> {
    let trimmed = host.trim().trim_end_matches('/');
    let host_clean = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    if host_clean.is_empty()
        || host_clean.contains('/')
        || host_clean.contains("..")
        || host_clean.chars().any(char::is_whitespace)
    {
        return Err(CoreError::InvalidInput(format!(
            "Unsupported remote skill source '{host}'. Expected GitHub owner/repo or well-known domain."
        )));
    }
    let client = build_http_client(proxy, 15)?;
    let url = format!(
        "https://{host_clean}/.well-known/agent-skills/{}/SKILL.md",
        urlencoding::encode(skill_id)
    );
    let resp = client.get(&url).send().await?;
    if !resp.status().is_success() {
        return Err(CoreError::InvalidInput(format!(
            "Could not fetch well-known skill from {url} (HTTP {}). Please install from a GitHub owner/repo source.",
            resp.status().as_u16()
        )));
    }
    let text = resp.text().await?;
    if text.trim().is_empty() {
        return Err(CoreError::InvalidInput(format!(
            "Well-known skill response from {url} was empty"
        )));
    }
    fs::create_dir_all(staging_dir)?;
    fs::write(staging_dir.join("SKILL.md"), text)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parses_skills_sh_listing_with_weekly_installs_array() {
        let raw = r#"{
            "skills": [
                {
                    "source": "vercel-labs/skills",
                    "skillId": "find-skills",
                    "name": "find-skills",
                    "installs": 4897312,
                    "weeklyInstalls": [115285, 110096, 87889],
                    "isOfficial": true
                },
                {
                    "source": "beltsh/superpowers",
                    "skillId": "ai-video-generation",
                    "name": "ai-video-generation",
                    "installs": 25901
                }
            ],
            "total": 9922,
            "hasMore": true,
            "page": 0
        }"#;
        let parsed = parse_skills_sh_listing(raw).unwrap();
        assert_eq!(parsed.total, 9922);
        assert!(parsed.has_more);
        assert_eq!(parsed.items.len(), 2);
        assert_eq!(parsed.items[0].weekly_installs, Some(87889));
        assert!(parsed.items[0].is_official);
        assert_eq!(reputation_tier(true, 4897312), "official");
        assert_eq!(parsed.items[1].weekly_installs, None);
        assert!(!parsed.items[1].is_official);
        assert_eq!(reputation_tier(false, 25901), "popular");
        assert_eq!(reputation_tier(false, 50), "caution");
        assert_eq!(reputation_tier(false, 500), "standard");
    }

    #[test]
    fn parses_skills_sh_search_and_expands_zh_keywords() {
        let raw = r#"{
            "query": "react",
            "searchType": "fuzzy",
            "skills": [
                {"id": "vercel-labs/agent-skills/vercel-react-best-practices", "source": "vercel-labs/agent-skills", "skillId": "vercel-react-best-practices", "name": "vercel-react-best-practices", "installs": 1007978}
            ]
        }"#;
        let items = parse_skills_sh_search(raw).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].source, "vercel-labs/agent-skills");
        assert_eq!(items[0].skill_id, "vercel-react-best-practices");

        assert_eq!(expand_skill_search_query("翻译"), ("translate".to_string(), Some("translate".to_string())));
        assert_eq!(expand_skill_search_query("前端 设计"), ("前端 design".to_string(), Some("前端 design".to_string())));
        assert_eq!(expand_skill_search_query("react"), ("react".to_string(), None));
    }

    #[test]
    fn locates_skill_subdir_and_blocks_traversal() {
        let blobs = vec![
            ".git/config".to_string(),
            "README.md".to_string(),
            "skills/find-skills/SKILL.md".to_string(),
            "skills/find-skills/scripts/helper.sh".to_string(),
            ".agents/skills/other/SKILL.md".to_string(),
        ];
        assert_eq!(
            locate_skill_subdir_in_tree(&blobs, "find-skills", None),
            Some("skills/find-skills".to_string())
        );
        assert_eq!(
            locate_skill_subdir_in_tree(&blobs, "other", None),
            Some(".agents/skills/other".to_string())
        );
        assert_eq!(
            locate_skill_subdir_in_tree(&["SKILL.md".to_string()], "root-skill", None),
            Some(String::new())
        );

        let dir = tempdir().unwrap();
        assert!(safe_join_relative(dir.path(), "../evil").is_err());
        assert!(safe_join_relative(dir.path(), "/etc/passwd").is_err());
        assert!(safe_join_relative(dir.path(), ".git/HEAD").is_err());
        assert!(safe_join_relative(dir.path(), "references/guide.md").is_ok());
    }
}
