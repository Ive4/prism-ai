// SPDX-License-Identifier: MIT

use crate::aria2::{
    detect_proxy_mode, is_rate_limit_error, Aria2AddOptions, Aria2ProxyMode, Aria2RpcClient,
    ResolvedAria2Endpoint,
};
use crate::backend::{LocalLLMBackend, ProgressSender};
use crate::config::{DEFAULT_HF_MIRROR_CN, DEFAULT_HF_OFFICIAL};
use crate::error::{CoreError, Result};
use crate::hardware::{check_disk_space, evaluate_memory_fit, probe_hardware, HardwareInfo};
use crate::paths::{write_owner_only_file, AppPaths};
use crate::redact::{redact_sensitive, strip_url_query_if_signed, url_has_signed_query};
use crate::runtime::OllamaBackend;
use crate::secrets::SystemSecretStore;
use crate::types::{
    DaemonEvent, DownloadFileSpec, DownloadJobState, DownloadMode, LogSource, ModelDownloadJob,
    ModelSearchPage, ModelSortOrder, ModelSource, PullRequest, QuantizationVariant,
    RemoteModelCandidate, RuntimeOwnership,
};
use futures_util::StreamExt;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{broadcast, mpsc, RwLock};
use uuid::Uuid;

const PROGRESS_THROTTLE_INTERVAL: Duration = Duration::from_millis(200); // <= 5 Hz
const OLLAMA_CATALOG_CACHE_TTL: Duration = Duration::from_secs(15 * 60);
const OLLAMA_RECOMMENDED_SLUGS: &[&str] = &[
    "qwen3.5",
    "qwen3",
    "gemma4",
    "gemma3",
    "llama3.3",
    "llama3.2",
    "llama3.1",
    "deepseek-r1",
    "phi4",
    "mistral",
    "nomic-embed-text",
    "bge-m3",
    "hy-mt1.5",
    "translategemma",
];

#[derive(Debug, Clone)]
pub struct SearchModelsOptions<'a> {
    pub source: ModelSource,
    pub query: &'a str,
    pub mirror_url: Option<&'a str>,
    pub proxy: Option<&'a str>,
    pub page: u32,
    pub page_size: u32,
    pub sort: ModelSortOrder,
    pub category: Option<&'a str>,
    pub force_refresh: bool,
}

#[derive(Debug, Clone)]
struct ParsedOllamaEntry {
    repo_id: String,
    title: String,
    summary: String,
    downloads: u64,
    updated_at: Option<String>,
    capabilities: Vec<String>,
    size_tags: Vec<String>,
}

struct CachedOllamaCatalog {
    entries: Vec<ParsedOllamaEntry>,
    fetched_at: Instant,
}

fn ollama_catalog_cache() -> &'static RwLock<HashMap<ModelSortOrder, CachedOllamaCatalog>> {
    static CACHE: OnceLock<RwLock<HashMap<ModelSortOrder, CachedOllamaCatalog>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

struct CatalogSeed {
    repo_id: &'static str,
    title: &'static str,
    author: &'static str,
    summary: &'static str,
    tags: &'static [&'static str],
    variants: &'static [(&'static str, &'static str, u64)], // (quant, pull_ref, size_bytes)
}

const OLLAMA_CURATED: &[CatalogSeed] = &[
    CatalogSeed {
        repo_id: "qwen3.5:0.8b",
        title: "Qwen3.5-0.8B",
        author: "Alibaba Qwen",
        summary: "Ultra-fast lightweight model for instant dictation polish and simple edits.",
        tags: &["fast", "polish", "small"],
        variants: &[("Q4_K_M", "qwen3.5:0.8b", 600_000_000)],
    },
    CatalogSeed {
        repo_id: "qwen3.5:2b",
        title: "Qwen3.5-2B",
        author: "Alibaba Qwen",
        summary: "Balanced tiny model with crisp Chinese/English polish quality.",
        tags: &["fast", "polish", "small"],
        variants: &[("Q4_K_M", "qwen3.5:2b", 1_500_000_000)],
    },
    CatalogSeed {
        repo_id: "qwen3.5:4b",
        title: "Qwen3.5-4B",
        author: "Alibaba Qwen",
        summary: "Sweet-spot multimodal model for translation, structured polish, and summaries.",
        tags: &["recommended", "vision", "sweet-spot", "polish", "translation"],
        variants: &[
            ("Q4_K_M", "qwen3.5:4b", 2_900_000_000),
            ("Q8_0", "qwen3.5:4b-q8_0", 4_400_000_000),
        ],
    },
    CatalogSeed {
        repo_id: "qwen3.5:9b",
        title: "Qwen3.5-9B",
        author: "Alibaba Qwen",
        summary: "High-quality rewriting, terminology-preserving translation, and short code Q&A.",
        tags: &["quality", "translation", "polish"],
        variants: &[("Q4_K_M", "qwen3.5:9b", 5_800_000_000)],
    },
    CatalogSeed {
        repo_id: "qwen3:1.7b",
        title: "Qwen3-1.7B",
        author: "Alibaba Qwen",
        summary: "Low-latency local text rewriting and fast bilingual checks (disable think mode).",
        tags: &["fast", "polish", "small"],
        variants: &[("Q4_K_M", "qwen3:1.7b", 1_400_000_000)],
    },
    CatalogSeed {
        repo_id: "qwen3:4b",
        title: "Qwen3-4B",
        author: "Alibaba Qwen",
        summary: "Reliable 4B general instruct model for daily writing and JSON extraction.",
        tags: &["sweet-spot", "polish"],
        variants: &[("Q4_K_M", "qwen3:4b", 2_500_000_000)],
    },
    CatalogSeed {
        repo_id: "qwen3:8b",
        title: "Qwen3-8B",
        author: "Alibaba Qwen",
        summary: "Strong long-form editing and structured extraction on 16+ GB machines.",
        tags: &["quality", "polish"],
        variants: &[("Q4_K_M", "qwen3:8b", 5_200_000_000)],
    },
    CatalogSeed {
        repo_id: "gemma4:e2b",
        title: "Gemma 4 E2B",
        author: "Google",
        summary: "Compact edge multimodal model suited for quick local comprehension.",
        tags: &["fast", "vision", "small"],
        variants: &[("Q4_K_M", "gemma4:e2b", 1_800_000_000)],
    },
    CatalogSeed {
        repo_id: "gemma4:e4b",
        title: "Gemma 4 E4B",
        author: "Google",
        summary: "Lightweight multimodal general model for text and local image understanding.",
        tags: &["sweet-spot", "vision"],
        variants: &[("Q4_K_M", "gemma4:e4b", 3_000_000_000)],
    },
    CatalogSeed {
        repo_id: "hy-mt1.5:1.8b",
        title: "HY-MT1.5-1.8B",
        author: "Tencent Hunyuan",
        summary: "Dedicated lightweight multilingual translator with solid terminology fidelity.",
        tags: &["translation", "fast", "small"],
        variants: &[("Q4_K_M", "hy-mt1.5:1.8b", 1_200_000_000)],
    },
    CatalogSeed {
        repo_id: "hy-mt1.5:7b",
        title: "HY-MT1.5-7B",
        author: "Tencent Hunyuan",
        summary: "High-accuracy multilingual offline translation specialist.",
        tags: &["translation", "quality"],
        variants: &[("Q4_K_M", "hy-mt1.5:7b", 4_500_000_000)],
    },
    CatalogSeed {
        repo_id: "translategemma:4b",
        title: "TranslateGemma 4B",
        author: "Google",
        summary: "Compact translation-tuned Gemma checkpoint for cross-language text.",
        tags: &["translation", "sweet-spot"],
        variants: &[("Q4_K_M", "translategemma:4b", 2_800_000_000)],
    },
    CatalogSeed {
        repo_id: "bge-m3",
        title: "bge-m3",
        author: "BAAI",
        summary: "Multilingual local embedding model reserved for hybrid search & memory.",
        tags: &["embedding"],
        variants: &[("F16", "bge-m3", 1_200_000_000)],
    },
    CatalogSeed {
        repo_id: "nomic-embed-text",
        title: "nomic-embed-text",
        author: "Nomic AI",
        summary: "Compact English/code local embedding model.",
        tags: &["embedding", "small"],
        variants: &[("F16", "nomic-embed-text", 275_000_000)],
    },
];

pub fn curated_ollama_catalog(query: &str, hardware: &HardwareInfo) -> Vec<RemoteModelCandidate> {
    let q = query.trim().to_lowercase();
    OLLAMA_CURATED
        .iter()
        .filter(|seed| {
            if q.is_empty() {
                return true;
            }
            seed.repo_id.to_lowercase().contains(&q)
                || seed.title.to_lowercase().contains(&q)
                || seed.author.to_lowercase().contains(&q)
                || seed.summary.to_lowercase().contains(&q)
                || seed.tags.iter().any(|t| t.contains(&q))
        })
        .map(|seed| RemoteModelCandidate {
            source: ModelSource::Ollama,
            repo_id: seed.repo_id.to_string(),
            title: seed.title.to_string(),
            author: seed.author.to_string(),
            summary: seed.summary.to_string(),
            downloads: 0,
            updated_at: None,
            tags: seed.tags.iter().map(|s| s.to_string()).collect(),
            variants: seed
                .variants
                .iter()
                .map(|(quant, pull_ref, size)| QuantizationVariant {
                    quant_label: quant.to_string(),
                    pull_ref: pull_ref.to_string(),
                    download_urls: Vec::new(),
                    size_bytes: *size,
                    is_sharded: false,
                    shard_count: 1,
                    context_window: None,
                    files: Vec::new(),
                    companion_files: Vec::new(),
                    memory_fit: evaluate_memory_fit(*size, 4096, hardware),
                })
                .collect(),
        })
        .collect()
}

fn unescape_html(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&nbsp;", " ")
}

pub fn parse_human_count(raw: &str) -> u64 {
    let cleaned = raw.trim().replace(',', "");
    if cleaned.is_empty() {
        return 0;
    }
    let last = cleaned.chars().last().unwrap_or('0');
    let (num_str, mult) = match last.to_ascii_uppercase() {
        'B' => (&cleaned[..cleaned.len() - 1], 1_000_000_000.0),
        'M' => (&cleaned[..cleaned.len() - 1], 1_000_000.0),
        'K' => (&cleaned[..cleaned.len() - 1], 1_000.0),
        _ => (cleaned.as_str(), 1.0),
    };
    let Ok(val) = num_str.trim().parse::<f64>() else {
        return 0;
    };
    if !val.is_finite() || val < 0.0 {
        return 0;
    }
    (val * mult).round() as u64
}

pub fn parse_human_size_bytes(raw: &str) -> Option<u64> {
    static SIZE_RE: OnceLock<Regex> = OnceLock::new();
    let re = SIZE_RE.get_or_init(|| {
        Regex::new(r"(?i)^\s*([0-9]+(?:\.[0-9]+)?)\s*(TB|GB|MB|KB)\s*$").expect("valid size regex")
    });
    let caps = re.captures(raw)?;
    let val: f64 = caps.get(1)?.as_str().parse().ok()?;
    if !val.is_finite() || val < 0.0 {
        return None;
    }
    let unit = caps.get(2)?.as_str().to_ascii_uppercase();
    let mult = match unit.as_str() {
        "TB" => 1024f64.powi(4),
        "GB" => 1024f64.powi(3),
        "MB" => 1024f64.powi(2),
        "KB" => 1024f64,
        _ => return None,
    };
    Some((val * mult).round() as u64)
}

pub fn estimate_ollama_q4_bytes(size_tag: &str, is_embedding: bool) -> u64 {
    static MOE_RE: OnceLock<Regex> = OnceLock::new();
    static B_RE: OnceLock<Regex> = OnceLock::new();
    static M_RE: OnceLock<Regex> = OnceLock::new();

    let lower = size_tag.trim().to_ascii_lowercase();
    let gib = 1024.0 * 1024.0 * 1024.0;
    let mib = 1024.0 * 1024.0;

    let moe_re = MOE_RE
        .get_or_init(|| Regex::new(r"^(\d+(?:\.\d+)?)x(\d+(?:\.\d+)?)b$").expect("valid moe regex"));
    if let Some(caps) = moe_re.captures(&lower) {
        if let (Ok(a), Ok(b)) = (caps[1].parse::<f64>(), caps[2].parse::<f64>()) {
            return (a * b * 0.52 * gib).round() as u64;
        }
    }

    let b_re =
        B_RE.get_or_init(|| Regex::new(r"^[a-z]?(\d+(?:\.\d+)?)b$").expect("valid b regex"));
    if let Some(caps) = b_re.captures(&lower) {
        if let Ok(params_b) = caps[1].parse::<f64>() {
            return ((params_b * 0.62 + 0.15) * gib).round() as u64;
        }
    }

    let m_re =
        M_RE.get_or_init(|| Regex::new(r"^[a-z]?(\d+(?:\.\d+)?)m$").expect("valid m regex"));
    if let Some(caps) = m_re.captures(&lower) {
        if let Ok(params_m) = caps[1].parse::<f64>() {
            return ((params_m * 0.65 + 50.0) * mib).round() as u64;
        }
    }

    if is_embedding {
        500_000_000
    } else {
        2_500_000_000
    }
}

fn parse_ollama_library_entries(html: &str) -> Vec<ParsedOllamaEntry> {
    static LI_RE: OnceLock<Regex> = OnceLock::new();
    static HREF_RE: OnceLock<Regex> = OnceLock::new();
    static TITLE_RE: OnceLock<Regex> = OnceLock::new();
    static SUMMARY_RE: OnceLock<Regex> = OnceLock::new();
    static CAP_RE: OnceLock<Regex> = OnceLock::new();
    static SIZE_RE: OnceLock<Regex> = OnceLock::new();
    static PULLS_RE: OnceLock<Regex> = OnceLock::new();
    static UPDATED_RE: OnceLock<Regex> = OnceLock::new();

    let li_re = LI_RE.get_or_init(|| {
        Regex::new(r#"(?s)<li[^>]*class="[^"]*flex items-baseline[^"]*"[^>]*>(.*?)</li>"#)
            .expect("valid li regex")
    });
    let href_re = HREF_RE.get_or_init(|| {
        Regex::new(r#"href="/library/([^"?#]+)""#).expect("valid href regex")
    });
    let title_re = TITLE_RE.get_or_init(|| {
        Regex::new(r#"<span[^>]*class="[^"]*group-hover:underline[^"]*"[^>]*>([^<]+)</span>"#)
            .expect("valid title regex")
    });
    let summary_re = SUMMARY_RE.get_or_init(|| {
        Regex::new(r#"(?s)<p[^>]*class="[^"]*max-w-lg[^"]*"[^>]*>(.*?)</p>"#)
            .expect("valid summary regex")
    });
    let cap_re = CAP_RE.get_or_init(|| {
        Regex::new(r#"<span[^>]*bg-indigo-50[^>]*>([^<]+)</span>"#).expect("valid cap regex")
    });
    let size_re = SIZE_RE.get_or_init(|| {
        Regex::new(r#"<span[^>]*bg-\[#ddf4ff\][^>]*>([^<]+)</span>"#).expect("valid size regex")
    });
    let pulls_re = PULLS_RE.get_or_init(|| {
        Regex::new(r#"(?i)<span[^>]*>([\d.,]+[KMB]?)</span>\s*<span[^>]*>(?:&nbsp;|\s)*Pulls</span>"#)
            .expect("valid pulls regex")
    });
    let updated_re = UPDATED_RE.get_or_init(|| {
        Regex::new(r#"(?i)Updated(?:&nbsp;|\s)*</span>\s*<span[^>]*>([^<]+)</span>"#)
            .expect("valid updated regex")
    });

    let mut seen = HashSet::new();
    let mut entries = Vec::new();
    for caps in li_re.captures_iter(html) {
        let block = &caps[1];
        let Some(repo_cap) = href_re.captures(block) else {
            continue;
        };
        let repo_id = repo_cap[1].trim().to_string();
        if repo_id.is_empty() || repo_id.contains('/') || !seen.insert(repo_id.clone()) {
            continue;
        }
        let title = title_re
            .captures(block)
            .map(|c| unescape_html(c[1].trim()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| repo_id.clone());
        let summary = summary_re
            .captures(block)
            .map(|c| {
                unescape_html(&c[1])
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        let capabilities: Vec<String> = cap_re
            .captures_iter(block)
            .map(|c| c[1].trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let size_tags: Vec<String> = size_re
            .captures_iter(block)
            .map(|c| c[1].trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && !s.contains("cloud"))
            .collect();
        let downloads = pulls_re
            .captures(block)
            .map(|c| parse_human_count(&c[1]))
            .unwrap_or(0);
        let updated_at = updated_re
            .captures(block)
            .map(|c| unescape_html(c[1].trim()))
            .filter(|s| !s.is_empty());

        entries.push(ParsedOllamaEntry {
            repo_id,
            title,
            summary,
            downloads,
            updated_at,
            capabilities,
            size_tags,
        });
    }
    entries
}

fn materialize_ollama_entry(
    entry: &ParsedOllamaEntry,
    hardware: &HardwareInfo,
) -> RemoteModelCandidate {
    let is_embedding = entry.capabilities.iter().any(|c| c == "embedding");
    let variants: Vec<QuantizationVariant> = if entry.size_tags.is_empty() {
        let est = estimate_ollama_q4_bytes("latest", is_embedding);
        vec![QuantizationVariant {
            quant_label: "latest".to_string(),
            pull_ref: format!("{}:latest", entry.repo_id),
            download_urls: Vec::new(),
            size_bytes: est,
            is_sharded: false,
            shard_count: 1,
            context_window: None,
            files: Vec::new(),
            companion_files: Vec::new(),
            memory_fit: evaluate_memory_fit(est, 4096, hardware),
        }]
    } else {
        entry
            .size_tags
            .iter()
            .map(|size| {
                let est = estimate_ollama_q4_bytes(size, is_embedding);
                QuantizationVariant {
                    quant_label: size.clone(),
                    pull_ref: format!("{}:{size}", entry.repo_id),
                    download_urls: Vec::new(),
                    size_bytes: est,
                    is_sharded: false,
                    shard_count: 1,
                    context_window: None,
                    files: Vec::new(),
                    companion_files: Vec::new(),
                    memory_fit: evaluate_memory_fit(est, 4096, hardware),
                }
            })
            .collect()
    };

    let mut tags = entry.capabilities.clone();
    if !is_embedding && variants.iter().any(|v| v.size_bytes <= 3_400_000_000) {
        tags.push("lightweight".to_string());
    }
    let repo_lower = entry.repo_id.to_ascii_lowercase();
    if entry.downloads >= 5_000_000 || OLLAMA_RECOMMENDED_SLUGS.contains(&repo_lower.as_str()) {
        tags.push("recommended".to_string());
    }

    RemoteModelCandidate {
        source: ModelSource::Ollama,
        repo_id: entry.repo_id.clone(),
        title: entry.title.clone(),
        author: "Ollama Library".to_string(),
        summary: entry.summary.clone(),
        downloads: entry.downloads,
        updated_at: entry.updated_at.clone(),
        tags,
        variants,
    }
}

pub fn parse_ollama_library_html(html: &str, hardware: &HardwareInfo) -> Vec<RemoteModelCandidate> {
    parse_ollama_library_entries(html)
        .iter()
        .map(|entry| materialize_ollama_entry(entry, hardware))
        .collect()
}

pub fn parse_ollama_tags_html(
    repo_id: &str,
    html: &str,
    hardware: &HardwareInfo,
) -> Vec<QuantizationVariant> {
    static HREF_RE: OnceLock<Regex> = OnceLock::new();
    static SIZE_RE: OnceLock<Regex> = OnceLock::new();
    static CTX_RE: OnceLock<Regex> = OnceLock::new();

    let href_re = HREF_RE.get_or_init(|| {
        Regex::new(r#"href="/library/([^"?#]+)""#).expect("valid tag href regex")
    });
    let size_re = SIZE_RE.get_or_init(|| {
        Regex::new(r"(?i)•\s*([0-9]+(?:\.[0-9]+)?\s*(?:TB|GB|MB|KB))\b")
            .expect("valid tag size regex")
    });
    let ctx_re = CTX_RE.get_or_init(|| {
        Regex::new(r"(?i)•\s*([0-9]+(?:\.[0-9]+)?[KMB]?)\s*context\s*window")
            .expect("valid tag ctx regex")
    });

    let base_repo = repo_id
        .trim()
        .split(':')
        .next()
        .unwrap_or(repo_id.trim())
        .to_ascii_lowercase();
    let mut seen = HashSet::new();
    let mut variants = Vec::new();

    for chunk in html.split(r#"<div class="group px-4 py-3">"#).skip(1) {
        let Some(href_cap) = href_re.captures(chunk) else {
            continue;
        };
        let pull_ref = href_cap[1].trim().to_string();
        let ref_lower = pull_ref.to_ascii_lowercase();
        if ref_lower != base_repo && !ref_lower.starts_with(&format!("{base_repo}:")) {
            continue;
        }
        if !seen.insert(pull_ref.clone()) {
            continue;
        }
        let Some(size_cap) = size_re.captures(chunk) else {
            continue;
        };
        let Some(size_bytes) = parse_human_size_bytes(&size_cap[1]) else {
            continue;
        };
        let quant_label = pull_ref
            .split_once(':')
            .map(|(_, tag)| tag.to_string())
            .unwrap_or_else(|| "latest".to_string());
        let context_window = ctx_re
            .captures(chunk)
            .map(|c| c[1].trim().to_ascii_uppercase());

        variants.push(QuantizationVariant {
            quant_label,
            pull_ref,
            download_urls: Vec::new(),
            size_bytes,
            is_sharded: false,
            shard_count: 1,
            context_window,
            files: Vec::new(),
            companion_files: Vec::new(),
            memory_fit: evaluate_memory_fit(size_bytes, 4096, hardware),
        });
    }
    variants
}

fn matches_category(tags: &[String], category: Option<&str>) -> bool {
    let Some(cat) = category
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
    else {
        return true;
    };
    let cat_lower = cat.to_ascii_lowercase();
    tags.iter().any(|t| t.to_ascii_lowercase() == cat_lower)
}

fn normalize_compact(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '-' | '_' | '.' | ':' | '/' | ' ' | '\t'))
        .flat_map(char::to_lowercase)
        .collect()
}

fn expand_query_synonyms(token: &str) -> Vec<&'static str> {
    let lower = token.to_lowercase();
    let mut out = Vec::new();
    match lower.as_str() {
        "千问" | "通义" | "通义千问" | "qwen" => out.extend(["qwen"]),
        "深度求索" | "deepseek" => out.extend(["deepseek"]),
        "混元" | "hunyuan" => out.extend(["hy-mt", "hunyuan"]),
        "翻译" | "translate" | "translation" => out.extend(["translate", "translation", "hy-mt"]),
        "润色" | "写作" | "polish" => out.extend(["polish", "qwen"]),
        "视觉" | "识图" | "多模态" | "vision" => out.extend(["vision"]),
        "代码" | "编程" | "coder" | "code" => out.extend(["coder", "code"]),
        "推理" | "思考" | "thinking" | "reasoning" => out.extend(["thinking", "r1", "reasoning"]),
        "嵌入" | "向量" | "embedding" | "embed" => out.extend(["embedding", "embed", "bge", "nomic"]),
        "轻量" | "小模型" | "lightweight" | "small" => out.extend(["lightweight", "small"]),
        _ => {}
    }
    if out.is_empty() {
        // Partial Chinese keyword matching (e.g. "千问3" or "翻译模型")
        if lower.contains("千问") || lower.contains("通义") {
            out.push("qwen");
        }
        if lower.contains("深度求索") {
            out.push("deepseek");
        }
        if lower.contains("混元") {
            out.extend(["hy-mt", "hunyuan"]);
        }
        if lower.contains("翻译") {
            out.extend(["translate", "translation", "hy-mt"]);
        }
        if lower.contains("润色") || lower.contains("写作") {
            out.extend(["polish", "qwen"]);
        }
        if lower.contains("视觉") || lower.contains("识图") || lower.contains("多模态") {
            out.push("vision");
        }
        if lower.contains("代码") || lower.contains("编程") {
            out.extend(["coder", "code"]);
        }
        if lower.contains("推理") || lower.contains("思考") {
            out.extend(["thinking", "r1", "reasoning"]);
        }
        if lower.contains("嵌入") || lower.contains("向量") {
            out.extend(["embedding", "embed", "bge", "nomic"]);
        }
        if lower.contains("轻量") || lower.contains("小模型") {
            out.extend(["lightweight", "small"]);
        }
    }
    out
}

fn known_typo_canonical(compact: &str) -> Option<&'static str> {
    if compact == "lamma" {
        return Some("llama");
    }
    const KNOWN: &[&str] = &[
        "qwen", "qwen3", "qwen35", "deepseek", "deepseekr1", "llama", "gemma", "mistral",
        "mixtral", "phi4", "hunyuan", "codellama", "embedding", "translate",
    ];
    let max_d = match compact.chars().count() {
        4..=6 => 1,
        7.. => 2,
        _ => return None,
    };
    let mut best: Option<(&'static str, usize)> = None;
    for &target in KNOWN {
        let d = damerau_levenshtein(compact, target);
        if d > 0 && d <= max_d && best.is_none_or(|(_, bd)| d < bd) {
            best = Some((target, d));
        }
    }
    best.map(|(t, _)| t)
}

pub fn expand_remote_query(query: &str) -> String {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut out_tokens = Vec::new();
    for raw_tok in trimmed.split_whitespace() {
        let syns = expand_query_synonyms(raw_tok);
        let has_non_ascii = !raw_tok.is_ascii();
        if !syns.is_empty() && has_non_ascii {
            out_tokens.push(syns[0].to_string());
            continue;
        }
        let compact = normalize_compact(raw_tok);
        if let Some(fixed) = known_typo_canonical(&compact) {
            out_tokens.push(fixed.to_string());
        } else {
            out_tokens.push(raw_tok.to_string());
        }
    }
    out_tokens.join(" ")
}

fn is_subsequence(needle: &str, haystack: &str) -> bool {
    let mut it = haystack.chars();
    for nc in needle.chars() {
        if !it.any(|hc| hc == nc) {
            return false;
        }
    }
    !needle.is_empty()
}

fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    let n = ac.len();
    let m = bc.len();
    if n == 0 {
        return m;
    }
    if m == 0 {
        return n;
    }
    let mut d = vec![vec![0usize; m + 1]; n + 1];
    for i in 0..=n {
        d[i][0] = i;
    }
    for j in 0..=m {
        d[0][j] = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(ac[i - 1] != bc[j - 1]);
            let mut val = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && ac[i - 1] == bc[j - 2] && ac[i - 2] == bc[j - 1] {
                val = val.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = val;
        }
    }
    d[n][m]
}

fn score_single_token(item: &RemoteModelCandidate, token: &str) -> Option<i32> {
    let tok_l = token.to_lowercase();
    let tok_compact = normalize_compact(&tok_l);
    if tok_compact.is_empty() {
        return Some(0);
    }

    let repo_l = item.repo_id.to_lowercase();
    let title_l = item.title.to_lowercase();
    let author_l = item.author.to_lowercase();
    let summary_l = item.summary.to_lowercase();
    let repo_c = normalize_compact(&repo_l);
    let title_c = normalize_compact(&title_l);
    let author_c = normalize_compact(&author_l);
    let summary_c = normalize_compact(&summary_l);
    let tags_l: Vec<String> = item.tags.iter().map(|t| t.to_lowercase()).collect();
    let variant_refs_c: Vec<String> = item
        .variants
        .iter()
        .flat_map(|v| [normalize_compact(&v.pull_ref), normalize_compact(&v.quant_label)])
        .collect();

    let mut best: Option<i32> = None;
    let bump = |best_ref: &mut Option<i32>, score: i32| {
        if best_ref.is_none_or(|b| score > b) {
            *best_ref = Some(score);
        }
    };

    // 1. Exact / prefix matches (highest priority)
    if repo_l == tok_l || title_l == tok_l || repo_c == tok_compact || title_c == tok_compact {
        bump(&mut best, 1000);
    } else if repo_l.starts_with(&tok_l)
        || title_l.starts_with(&tok_l)
        || repo_c.starts_with(&tok_compact)
        || title_c.starts_with(&tok_compact)
    {
        bump(&mut best, 880);
    } else if repo_l.contains(&tok_l) || title_l.contains(&tok_l) {
        bump(&mut best, 780);
    } else if repo_c.contains(&tok_compact)
        || title_c.contains(&tok_compact)
        || variant_refs_c.iter().any(|v| v.contains(&tok_compact))
    {
        // 2. Separator-stripped normalized substring (qwen35 -> qwen3.5, deepseekr1 -> deepseek-r1)
        bump(&mut best, 720);
    } else if tags_l.iter().any(|t| t == &tok_l || normalize_compact(t) == tok_compact) {
        bump(&mut best, 660);
    } else if tags_l.iter().any(|t| t.contains(&tok_l)) || author_c.contains(&tok_compact) {
        bump(&mut best, 600);
    } else if summary_l.contains(&tok_l) || summary_c.contains(&tok_compact) {
        bump(&mut best, 480);
    }

    // 3. Synonym & Chinese alias expansion
    let syns = expand_query_synonyms(&tok_l);
    if !syns.is_empty() {
        for syn in &syns {
            let syn_c = normalize_compact(syn);
            if repo_c.starts_with(&syn_c) || title_c.starts_with(&syn_c) {
                bump(&mut best, 560);
            } else if repo_c.contains(&syn_c) || title_c.contains(&syn_c) {
                bump(&mut best, 500);
            } else if tags_l.iter().any(|t| t.contains(syn)) {
                bump(&mut best, 470);
            } else if summary_l.contains(syn) {
                bump(&mut best, 420);
            }
        }
        // Extract trailing version digit when user searches e.g. "千问3"
        let digits: String = tok_l.chars().filter(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty() {
            if let Some(cur) = best {
                if repo_c.contains(&digits) || title_c.contains(&digits) {
                    bump(&mut best, cur + 120);
                }
            }
        }
    }

    // 4. Subsequence / acronym match (qw3 -> qwen3, dsr1 -> deepseek-r1, q35 -> qwen3.5)
    let tok_len = tok_compact.chars().count();
    if tok_compact.is_ascii() && (2..=12).contains(&tok_len) {
        if is_subsequence(&tok_compact, &repo_c) || is_subsequence(&tok_compact, &title_c) {
            bump(&mut best, 540 - (tok_len as i32));
        }
        for vr in &variant_refs_c {
            if is_subsequence(&tok_compact, vr) {
                bump(&mut best, 520 - (tok_len as i32));
            }
        }
    }

    // 5. Damerau-Levenshtein typo tolerance (len 4-6 -> 1 edit, len >= 7 -> 2 edits)
    // Plus known typo canonicalization (e.g. "lamma" -> "llama").
    if let Some(fixed) = known_typo_canonical(&tok_compact) {
        if repo_c.contains(fixed) || title_c.contains(fixed) {
            bump(&mut best, 440);
        }
    }
    let max_dist = match tok_len {
        4..=6 => 1,
        7.. => 2,
        _ => 0,
    };
    if max_dist > 0 && tok_compact.is_ascii() {
        let mut word_candidates: Vec<String> = Vec::new();
        word_candidates.push(repo_c.clone());
        word_candidates.push(title_c.clone());
        for piece in repo_l
            .split(|c: char| matches!(c, '-' | '_' | '.' | ':' | '/' | ' '))
            .chain(title_l.split(|c: char| matches!(c, '-' | '_' | '.' | ':' | '/' | ' ')))
        {
            let pc = normalize_compact(piece);
            if pc.len() >= 3 {
                word_candidates.push(pc);
            }
        }
        for cand in word_candidates {
            let cand_len = cand.chars().count();
            if cand_len.abs_diff(tok_len) <= max_dist {
                let dist = damerau_levenshtein(&tok_compact, &cand);
                if dist > 0 && dist <= max_dist {
                    bump(&mut best, 460 - (dist as i32 * 50));
                }
            } else if cand_len > tok_len {
                let prefix: String = cand.chars().take(tok_len).collect();
                let dist = damerau_levenshtein(&tok_compact, &prefix);
                if dist > 0 && dist <= max_dist {
                    bump(&mut best, 430 - (dist as i32 * 50));
                }
            }
        }
    }

    best
}

pub fn fuzzy_match_score(candidate: &RemoteModelCandidate, query: &str) -> Option<i32> {
    let tokens: Vec<&str> = query
        .split_whitespace()
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.is_empty() {
        return Some(0);
    }
    let mut total = 0i32;
    for tok in tokens {
        let sc = score_single_token(candidate, tok)?;
        total += sc;
    }
    Some(total)
}

fn paginate_vec(
    mut filtered: Vec<RemoteModelCandidate>,
    page: u32,
    page_size: u32,
    is_fallback: bool,
) -> ModelSearchPage {
    let safe_page = page.max(1);
    let safe_size = page_size.clamp(1, 500);
    let total_count = filtered.len() as u64;
    let start = ((safe_page - 1) as usize).saturating_mul(safe_size as usize);
    let end = start.saturating_add(safe_size as usize).min(filtered.len());
    let items = if start >= filtered.len() {
        Vec::new()
    } else {
        filtered.drain(start..end).collect()
    };
    ModelSearchPage {
        items,
        total_count,
        page: safe_page,
        page_size: safe_size,
        has_more: end < total_count as usize,
        is_fallback,
    }
}

async fn load_ollama_library_entries(
    sort: ModelSortOrder,
    proxy: Option<&str>,
    force_refresh: bool,
) -> Option<Vec<ParsedOllamaEntry>> {
    if !force_refresh {
        let guard = ollama_catalog_cache().read().await;
        if let Some(cached) = guard.get(&sort) {
            if cached.fetched_at.elapsed() < OLLAMA_CATALOG_CACHE_TTL {
                return Some(cached.entries.clone());
            }
        }
    }

    let url = match sort {
        ModelSortOrder::Popular => "https://ollama.com/library",
        ModelSortOrder::Newest => "https://ollama.com/library?sort=newest",
    };
    let client = build_remote_http_client(proxy);
    let resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let html = resp.text().await.ok()?;
    let entries = parse_ollama_library_entries(&html);
    if entries.is_empty() {
        return None;
    }
    let mut guard = ollama_catalog_cache().write().await;
    guard.insert(
        sort,
        CachedOllamaCatalog {
            entries: entries.clone(),
            fetched_at: Instant::now(),
        },
    );
    Some(entries)
}

pub fn validate_ollama_pull_ref(raw: &str) -> Result<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._\-/]*(:[A-Za-z0-9._\-]+)?$").expect("valid ref regex")
    });
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 200 || trimmed.contains("..") || !re.is_match(trimmed)
    {
        return Err(CoreError::InvalidInput(format!(
            "Invalid model reference: {trimmed}"
        )));
    }
    Ok(trimmed.to_string())
}

pub fn normalize_hf_mirror(raw: Option<&str>) -> String {
    let trimmed = raw.unwrap_or("").trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return DEFAULT_HF_OFFICIAL.to_string();
    }
    if trimmed.eq_ignore_ascii_case("hf-mirror")
        || trimmed.eq_ignore_ascii_case("hf-mirror.com")
    {
        return DEFAULT_HF_MIRROR_CN.to_string();
    }
    if trimmed.starts_with("https://")
        || trimmed.starts_with("http://127.0.0.1")
        || trimmed.starts_with("http://localhost")
    {
        trimmed.to_string()
    } else if !trimmed.contains("://") {
        format!("https://{trimmed}")
    } else {
        DEFAULT_HF_OFFICIAL.to_string()
    }
}

pub fn extract_quant_label(filename: &str) -> Option<String> {
    static QUANT_RE: OnceLock<Regex> = OnceLock::new();
    let re = QUANT_RE.get_or_init(|| {
        Regex::new(r"(?i)((?:UD-)?(?:IQ[1-4]_(?:XXS|XS|S|M|NL|BN)|TQ[12]_0|Q[2-8]_(?:K_(?:XL|XXS|XS|S|M|L)|K|0|1)|MXFP4(?:_MOE)?)|BF16|FP16|F16|F32)")
            .expect("valid quant regex")
    });
    re.find(filename)
        .map(|m| m.as_str().to_ascii_uppercase())
}

fn shard_base_stem(filename: &str) -> (String, bool) {
    static SHARD_RE: OnceLock<Regex> = OnceLock::new();
    let re = SHARD_RE.get_or_init(|| {
        Regex::new(r"(?i)-(\d{5})-of-(\d{5})\.gguf$").expect("valid shard regex")
    });
    if re.is_match(filename) {
        (re.replace(filename, ".gguf").into_owned(), true)
    } else {
        (filename.to_string(), false)
    }
}

#[derive(Debug, Clone)]
pub struct RemoteGgufFile {
    pub path: String,
    pub size_bytes: u64,
    pub download_url: String,
    pub fallback_url: Option<String>,
    pub sha256: Option<String>,
}

fn normalize_sha256_hex(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    let stripped = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    let clean = stripped.trim_matches('"').to_ascii_lowercase();
    if clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(clean)
    } else {
        None
    }
}

fn pick_best_mmproj(companions: &[RemoteGgufFile]) -> Option<DownloadFileSpec> {
    if companions.is_empty() {
        return None;
    }
    let rank = |p: &str| -> u8 {
        let upper = p.to_ascii_uppercase();
        if upper.contains("F16") || upper.contains("BF16") {
            0
        } else if upper.contains("Q8_0") {
            1
        } else {
            2
        }
    };
    let best = companions
        .iter()
        .min_by_key(|f| (rank(&f.path), f.size_bytes))?;
    Some(DownloadFileSpec {
        path: best.path.clone(),
        download_url: best.download_url.clone(),
        fallback_url: best.fallback_url.clone(),
        size_bytes: best.size_bytes,
        sha256: best.sha256.clone(),
        is_companion: true,
    })
}

pub fn parse_gguf_variants(
    source: ModelSource,
    repo_id: &str,
    files: &[RemoteGgufFile],
    hardware: &HardwareInfo,
) -> Vec<QuantizationVariant> {
    let mut grouped: BTreeMap<String, (Vec<DownloadFileSpec>, bool, usize)> = BTreeMap::new();
    let mut mmproj_files: Vec<RemoteGgufFile> = Vec::new();
    for file in files {
        let lower = file.path.to_lowercase();
        if !lower.ends_with(".gguf") {
            continue;
        }
        if lower.contains("mmproj") {
            mmproj_files.push(file.clone());
            continue;
        }
        let filename = file.path.rsplit('/').next().unwrap_or(&file.path);
        let (stem, is_sharded) = shard_base_stem(filename);
        let quant = extract_quant_label(&stem).unwrap_or_else(|| "GGUF".to_string());
        let entry = grouped
            .entry(quant)
            .or_insert_with(|| (Vec::new(), false, 0));
        entry.0.push(DownloadFileSpec {
            path: file.path.clone(),
            download_url: file.download_url.clone(),
            fallback_url: file.fallback_url.clone(),
            size_bytes: file.size_bytes,
            sha256: file.sha256.clone(),
            is_companion: false,
        });
        entry.1 |= is_sharded;
        entry.2 += 1;
    }

    let chosen_companion = pick_best_mmproj(&mmproj_files);
    let prefix = match source {
        ModelSource::Huggingface => "hf.co",
        ModelSource::Modelscope => "modelscope.cn",
        _ => "",
    };

    let mut variants: Vec<QuantizationVariant> = grouped
        .into_iter()
        .map(|(quant_label, (mut shard_specs, is_sharded, shard_count))| {
            shard_specs.sort_by(|a, b| a.path.cmp(&b.path));
            let download_urls: Vec<String> =
                shard_specs.iter().map(|s| s.download_url.clone()).collect();
            let mut all_files = shard_specs;
            let mut companion_files = Vec::new();
            if let Some(comp) = chosen_companion.clone() {
                all_files.push(comp.clone());
                companion_files.push(comp);
            }
            let total_size_bytes: u64 = all_files
                .iter()
                .fold(0u64, |acc, f| acc.saturating_add(f.size_bytes));
            let pull_ref = if prefix.is_empty() {
                format!("{repo_id}:{quant_label}")
            } else {
                format!("{prefix}/{repo_id}:{quant_label}")
            };
            QuantizationVariant {
                quant_label,
                pull_ref,
                download_urls,
                size_bytes: total_size_bytes,
                is_sharded: is_sharded || shard_count > 1,
                shard_count,
                context_window: None,
                files: all_files,
                companion_files,
                memory_fit: evaluate_memory_fit(total_size_bytes, 4096, hardware),
            }
        })
        .collect();

    // Put Q4_K_M / UD-Q4_K_XL first when present, then sort by size ascending.
    variants.sort_by(|a, b| {
        let rank = |q: &str| match q {
            "Q4_K_M" => 0,
            "UD-Q4_K_XL" => 1,
            "Q5_K_M" => 2,
            "Q6_K" => 3,
            "Q8_0" => 4,
            "IQ4_XS" => 5,
            _ => 6,
        };
        rank(&a.quant_label)
            .cmp(&rank(&b.quant_label))
            .then_with(|| a.size_bytes.cmp(&b.size_bytes))
    });
    variants
}

pub fn parse_hf_tree_json(
    repo_id: &str,
    base_url: &str,
    raw: &Value,
    hardware: &HardwareInfo,
) -> Vec<QuantizationVariant> {
    let Some(arr) = raw.as_array() else {
        return Vec::new();
    };
    let clean_base = base_url.trim_end_matches('/');
    let files: Vec<RemoteGgufFile> = arr
        .iter()
        .filter_map(|item| {
            if item.get("type").and_then(|v| v.as_str()) != Some("file") {
                return None;
            }
            let path = item.get("path").and_then(|v| v.as_str())?;
            if path.contains("..") || !path.to_lowercase().ends_with(".gguf") {
                return None;
            }
            let size_bytes = item
                .get("lfs")
                .and_then(|l| l.get("size"))
                .and_then(|v| v.as_u64())
                .or_else(|| item.get("size").and_then(|v| v.as_u64()))
                .unwrap_or(0);
            let encoded = path
                .split('/')
                .map(|seg| urlencoding::encode(seg).into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let download_url = format!("{clean_base}/{repo_id}/resolve/main/{encoded}");
            let fallback_url = if !clean_base.eq_ignore_ascii_case(DEFAULT_HF_OFFICIAL) {
                Some(format!("{DEFAULT_HF_OFFICIAL}/{repo_id}/resolve/main/{encoded}"))
            } else {
                None
            };
            let sha256 = normalize_sha256_hex(
                item.get("lfs")
                    .and_then(|l| l.get("oid"))
                    .and_then(|v| v.as_str()),
            );
            Some(RemoteGgufFile {
                path: path.to_string(),
                size_bytes,
                download_url,
                fallback_url,
                sha256,
            })
        })
        .collect();
    parse_gguf_variants(ModelSource::Huggingface, repo_id, &files, hardware)
}

pub fn parse_modelscope_files_json(
    repo_id: &str,
    raw: &Value,
    hardware: &HardwareInfo,
) -> Vec<QuantizationVariant> {
    let items = raw
        .get("Data")
        .and_then(|d| d.get("Files"))
        .and_then(|v| v.as_array())
        .or_else(|| raw.get("Data").and_then(|v| v.as_array()))
        .or_else(|| raw.as_array());
    let Some(arr) = items else {
        return Vec::new();
    };
    let files: Vec<RemoteGgufFile> = arr
        .iter()
        .filter_map(|item| {
            let kind = item
                .get("Type")
                .or_else(|| item.get("type"))
                .and_then(|v| v.as_str())
                .unwrap_or("blob");
            if kind.eq_ignore_ascii_case("tree") {
                return None;
            }
            let path = item
                .get("Path")
                .or_else(|| item.get("path"))
                .or_else(|| item.get("Name"))
                .and_then(|v| v.as_str())?;
            if path.contains("..") || !path.to_lowercase().ends_with(".gguf") {
                return None;
            }
            let size_bytes = item
                .get("Size")
                .or_else(|| item.get("size"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let encoded = path
                .split('/')
                .map(|seg| urlencoding::encode(seg).into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let download_url =
                format!("https://modelscope.cn/models/{repo_id}/resolve/master/{encoded}");
            let sha256 = normalize_sha256_hex(
                item.get("Sha256")
                    .or_else(|| item.get("sha256"))
                    .and_then(|v| v.as_str()),
            );
            Some(RemoteGgufFile {
                path: path.to_string(),
                size_bytes,
                download_url,
                fallback_url: None,
                sha256,
            })
        })
        .collect();
    parse_gguf_variants(ModelSource::Modelscope, repo_id, &files, hardware)
}

pub fn build_remote_http_client(proxy: Option<&str>) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .user_agent("prism-ai/0.1")
        .redirect(reqwest::redirect::Policy::limited(10))
        .timeout(Duration::from_secs(20));
    if let Some(p) = proxy.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(parsed) = reqwest::Proxy::all(p) {
            builder = builder.proxy(parsed);
        }
    }
    builder.build().expect("build remote http client")
}

pub fn build_hf_search_url(
    base_url: &str,
    query: &str,
    sort: ModelSortOrder,
    fetch_limit: usize,
) -> String {
    let clean_base = base_url.trim_end_matches('/');
    let hf_sort = match sort {
        ModelSortOrder::Popular => "downloads",
        ModelSortOrder::Newest => "lastModified",
    };
    let trimmed = query.trim();
    if trimmed.is_empty() {
        format!("{clean_base}/api/models?filter=gguf&sort={hf_sort}&direction=-1&limit={fetch_limit}")
    } else {
        format!(
            "{clean_base}/api/models?search={}&filter=gguf&sort={hf_sort}&direction=-1&limit={fetch_limit}",
            urlencoding::encode(trimmed)
        )
    }
}

pub fn parse_hf_search_json(raw: &Value) -> Vec<RemoteModelCandidate> {
    let Some(items) = raw.as_array() else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let repo_id = item.get("id").and_then(|v| v.as_str())?;
            let (author, title) = repo_id
                .split_once('/')
                .map(|(a, t)| (a.to_string(), t.to_string()))
                .unwrap_or_else(|| ("".to_string(), repo_id.to_string()));
            let downloads = item.get("downloads").and_then(|v| v.as_u64()).unwrap_or(0);
            let updated_at = item
                .get("lastModified")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            let tags = item
                .get("tags")
                .and_then(|v| v.as_array())
                .map(|t| {
                    t.iter()
                        .filter_map(|x| x.as_str().map(ToString::to_string))
                        .take(8)
                        .collect()
                })
                .unwrap_or_default();
            Some(RemoteModelCandidate {
                source: ModelSource::Huggingface,
                repo_id: repo_id.to_string(),
                title,
                author,
                summary: format!("hf.co/{repo_id}"),
                downloads,
                updated_at,
                tags,
                variants: Vec::new(),
            })
        })
        .collect()
}

pub async fn search_models(
    source: ModelSource,
    query: &str,
    mirror_url: Option<&str>,
    proxy: Option<&str>,
    hardware: &HardwareInfo,
) -> Result<Vec<RemoteModelCandidate>> {
    let opts = SearchModelsOptions {
        source,
        query,
        mirror_url,
        proxy,
        page: 1,
        page_size: 30,
        sort: ModelSortOrder::Popular,
        category: None,
        force_refresh: false,
    };
    Ok(search_models_page(&opts, hardware).await?.items)
}

pub async fn search_models_page(
    opts: &SearchModelsOptions<'_>,
    hardware: &HardwareInfo,
) -> Result<ModelSearchPage> {
    let page = opts.page.max(1);
    let page_size = opts.page_size.clamp(1, 500);
    let trimmed_q = opts.query.trim();

    match opts.source {
        ModelSource::Ollama | ModelSource::Local => {
            if let Some(entries) =
                load_ollama_library_entries(opts.sort, opts.proxy, opts.force_refresh).await
            {
                let mut candidates: Vec<(i32, RemoteModelCandidate)> = entries
                    .iter()
                    .map(|e| materialize_ollama_entry(e, hardware))
                    .filter(|item| matches_category(&item.tags, opts.category))
                    .filter_map(|item| {
                        let score = if trimmed_q.is_empty() {
                            0
                        } else {
                            fuzzy_match_score(&item, trimmed_q)?
                        };
                        Some((score, item))
                    })
                    .collect();
                if !trimmed_q.is_empty() {
                    candidates.sort_by(|a, b| {
                        b.0.cmp(&a.0)
                            .then_with(|| b.1.downloads.cmp(&a.1.downloads))
                    });
                }
                let filtered: Vec<RemoteModelCandidate> =
                    candidates.into_iter().map(|(_, c)| c).collect();
                return Ok(paginate_vec(filtered, page, page_size, false));
            }

            let mut candidates: Vec<(i32, RemoteModelCandidate)> =
                curated_ollama_catalog("", hardware)
                    .into_iter()
                    .map(|mut item| {
                        if !item.tags.iter().any(|t| t == "embedding")
                            && item.variants.iter().any(|v| v.size_bytes <= 3_400_000_000)
                            && !item.tags.iter().any(|t| t == "lightweight")
                        {
                            item.tags.push("lightweight".to_string());
                        }
                        item
                    })
                    .filter(|item| matches_category(&item.tags, opts.category))
                    .filter_map(|item| {
                        let score = if trimmed_q.is_empty() {
                            0
                        } else {
                            fuzzy_match_score(&item, trimmed_q)?
                        };
                        Some((score, item))
                    })
                    .collect();
            if !trimmed_q.is_empty() {
                candidates.sort_by(|a, b| {
                    b.0.cmp(&a.0)
                        .then_with(|| b.1.downloads.cmp(&a.1.downloads))
                });
            }
            let fallback_all: Vec<RemoteModelCandidate> =
                candidates.into_iter().map(|(_, c)| c).collect();
            Ok(paginate_vec(fallback_all, page, page_size, true))
        }
        ModelSource::Huggingface => {
            let base = normalize_hf_mirror(opts.mirror_url);
            let client = build_remote_http_client(opts.proxy);
            let start = ((page - 1) as usize).saturating_mul(page_size as usize);
            let fetch_limit = start.saturating_add(page_size as usize).saturating_add(1).min(501);
            let expanded_q = expand_remote_query(trimmed_q);
            let url = build_hf_search_url(&base, &expanded_q, opts.sort, fetch_limit);
            let resp = client.get(&url).send().await?;
            if !resp.status().is_success() {
                return Err(CoreError::Http(format!(
                    "Hugging Face search returned HTTP {}",
                    resp.status().as_u16()
                )));
            }
            let arr: Value = resp.json().await?;
            let mut all = parse_hf_search_json(&arr);
            if !trimmed_q.is_empty() {
                all.sort_by(|a, b| {
                    let sa = fuzzy_match_score(a, trimmed_q).unwrap_or(-1);
                    let sb = fuzzy_match_score(b, trimmed_q).unwrap_or(-1);
                    sb.cmp(&sa).then_with(|| b.downloads.cmp(&a.downloads))
                });
            }
            let end = start.saturating_add(page_size as usize).min(all.len());
            let has_more = all.len() > start.saturating_add(page_size as usize) && end < 500;
            let total_count = if has_more { end as u64 } else { all.len() as u64 };
            let items = if start >= all.len() {
                Vec::new()
            } else {
                all.drain(start..end).collect()
            };
            Ok(ModelSearchPage {
                items,
                total_count,
                page,
                page_size,
                has_more,
                is_fallback: false,
            })
        }
        ModelSource::Modelscope => {
            let client = build_remote_http_client(opts.proxy);
            let sort_by = match opts.sort {
                ModelSortOrder::Popular => "Default",
                ModelSortOrder::Newest => "GmtModified",
            };
            let expanded_q = expand_remote_query(trimmed_q);
            let name_query = if expanded_q.is_empty() {
                "GGUF"
            } else {
                expanded_q.as_str()
            };
            let body = json!({
                "PageSize": page_size.min(100),
                "PageNumber": page,
                "SortBy": sort_by,
                "Target": "",
                "SingleCriterion": [],
                "Name": name_query,
            });
            let resp = client
                .put("https://modelscope.cn/api/v1/dolphin/models")
                .json(&body)
                .send()
                .await;
            if let Ok(r) = resp {
                if r.status().is_success() {
                    if let Ok(root) = r.json::<Value>().await {
                        if let Some((mut items, total_count)) = parse_modelscope_dolphin_json(&root)
                        {
                            if !trimmed_q.is_empty() {
                                items.sort_by(|a, b| {
                                    let sa = fuzzy_match_score(a, trimmed_q).unwrap_or(-1);
                                    let sb = fuzzy_match_score(b, trimmed_q).unwrap_or(-1);
                                    sb.cmp(&sa).then_with(|| b.downloads.cmp(&a.downloads))
                                });
                            }
                            let has_more = (page as u64).saturating_mul(page_size.min(100) as u64)
                                < total_count
                                && !items.is_empty();
                            return Ok(ModelSearchPage {
                                items,
                                total_count,
                                page,
                                page_size: page_size.min(100),
                                has_more,
                                is_fallback: false,
                            });
                        }
                    }
                }
            }
            // Fallback curated ModelScope GGUF entries ONLY on network/API failure.
            let mut fallback = curated_modelscope_fallback("", hardware);
            if !trimmed_q.is_empty() {
                fallback.retain(|item| fuzzy_match_score(item, trimmed_q).is_some());
                fallback.sort_by(|a, b| {
                    let sa = fuzzy_match_score(a, trimmed_q).unwrap_or(-1);
                    let sb = fuzzy_match_score(b, trimmed_q).unwrap_or(-1);
                    sb.cmp(&sa).then_with(|| b.downloads.cmp(&a.downloads))
                });
            }
            Ok(paginate_vec(fallback, page, page_size, true))
        }
    }
}

pub fn parse_modelscope_dolphin_json(root: &Value) -> Option<(Vec<RemoteModelCandidate>, u64)> {
    let code_ok = root
        .get("Code")
        .and_then(|v| v.as_i64())
        .map(|c| c == 200)
        .unwrap_or(true);
    let model_node = root.get("Data").and_then(|d| d.get("Model"));
    let models_arr = model_node
        .and_then(|m| m.get("Models"))
        .and_then(|v| v.as_array())
        .or_else(|| {
            root.get("Data")
                .and_then(|d| d.get("Models"))
                .and_then(|v| v.as_array())
        });
    if !code_ok && models_arr.is_none() {
        return None;
    }
    let items_raw = models_arr?;
    let total_count = model_node
        .and_then(|m| m.get("TotalCount"))
        .and_then(|v| v.as_u64())
        .unwrap_or(items_raw.len() as u64);

    let items: Vec<RemoteModelCandidate> = items_raw
        .iter()
        .filter_map(|item| {
            let name = item
                .get("Name")
                .or_else(|| item.get("name"))
                .and_then(|v| v.as_str())?;
            let owner = item
                .get("Path")
                .or_else(|| item.get("Organization").and_then(|o| o.get("Name")))
                .or_else(|| item.get("Owner"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let repo_id = if name.contains('/') {
                name.to_string()
            } else if !owner.is_empty() {
                format!("{owner}/{name}")
            } else {
                return None;
            };
            let title = item
                .get("ChineseName")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    item.get("DisplayName")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.trim().is_empty())
                })
                .unwrap_or(name)
                .to_string();
            let downloads = item
                .get("Downloads")
                .or_else(|| item.get("downloads"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let summary = item
                .get("Description")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("")
                .to_string();
            let updated_at = item
                .get("LastUpdatedTime")
                .and_then(|v| v.as_i64())
                .filter(|&ts| ts > 0)
                .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0))
                .map(|dt| dt.format("%Y-%m-%d").to_string());
            let mut tags: Vec<String> = item
                .get("Tags")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(ToString::to_string))
                        .take(8)
                        .collect()
                })
                .unwrap_or_default();
            if tags.is_empty() {
                tags.push("modelscope".to_string());
            }
            Some(RemoteModelCandidate {
                source: ModelSource::Modelscope,
                repo_id: repo_id.clone(),
                title,
                author: owner.to_string(),
                summary: if summary.is_empty() {
                    format!("modelscope.cn/{repo_id}")
                } else {
                    summary
                },
                downloads,
                updated_at,
                tags,
                variants: Vec::new(),
            })
        })
        .collect();
    Some((items, total_count))
}

fn curated_modelscope_fallback(query: &str, hardware: &HardwareInfo) -> Vec<RemoteModelCandidate> {
    let seeds = [
        ("Qwen/Qwen3-4B-GGUF", "Qwen3-4B GGUF (ModelScope)", "Qwen", 2_500_000_000u64, "Q4_K_M"),
        ("Qwen/Qwen3-8B-GGUF", "Qwen3-8B GGUF (ModelScope)", "Qwen", 5_200_000_000u64, "Q4_K_M"),
        ("Qwen/Qwen3-1.7B-GGUF", "Qwen3-1.7B GGUF (ModelScope)", "Qwen", 1_400_000_000u64, "Q4_K_M"),
    ];
    let q = query.trim().to_lowercase();
    seeds
        .iter()
        .filter(|(id, title, _, _, _)| {
            q.is_empty() || id.to_lowercase().contains(&q) || title.to_lowercase().contains(&q)
        })
        .map(|(repo_id, title, author, size, quant)| RemoteModelCandidate {
            source: ModelSource::Modelscope,
            repo_id: repo_id.to_string(),
            title: title.to_string(),
            author: author.to_string(),
            summary: format!("modelscope.cn/{repo_id}:{quant}"),
            downloads: 0,
            updated_at: None,
            tags: vec!["gguf".to_string(), "direct-cn".to_string()],
            variants: vec![QuantizationVariant {
                quant_label: quant.to_string(),
                pull_ref: format!("modelscope.cn/{repo_id}:{quant}"),
                download_urls: Vec::new(),
                size_bytes: *size,
                is_sharded: false,
                shard_count: 1,
                context_window: None,
                files: Vec::new(),
                companion_files: Vec::new(),
                memory_fit: evaluate_memory_fit(*size, 4096, hardware),
            }],
        })
        .collect()
}

pub async fn fetch_variants(
    source: ModelSource,
    repo_id: &str,
    mirror_url: Option<&str>,
    proxy: Option<&str>,
    hardware: &HardwareInfo,
) -> Result<Vec<QuantizationVariant>> {
    let trimmed = repo_id.trim();
    if trimmed.is_empty() || trimmed.contains("..") {
        return Err(CoreError::InvalidInput("Invalid repository ID".to_string()));
    }
    match source {
        ModelSource::Ollama | ModelSource::Local => {
            let base_repo = trimmed.split(':').next().unwrap_or(trimmed).trim();
            let validated = validate_ollama_pull_ref(base_repo)?;
            let client = build_remote_http_client(proxy);
            let url = format!("https://ollama.com/library/{validated}/tags");
            if let Ok(resp) = client.get(&url).send().await {
                if resp.status().is_success() {
                    if let Ok(html) = resp.text().await {
                        let parsed = parse_ollama_tags_html(&validated, &html, hardware);
                        if !parsed.is_empty() {
                            return Ok(parsed);
                        }
                    }
                }
            }
            Ok(curated_ollama_catalog(&validated, hardware)
                .into_iter()
                .find(|c| {
                    c.repo_id
                        .split(':')
                        .next()
                        .unwrap_or(&c.repo_id)
                        .eq_ignore_ascii_case(&validated)
                })
                .map(|c| c.variants)
                .unwrap_or_default())
        }
        ModelSource::Huggingface => {
            let base = normalize_hf_mirror(mirror_url);
            let client = build_remote_http_client(proxy);
            let url = format!("{base}/api/models/{trimmed}/tree/main?recursive=true");
            let resp = client.get(&url).send().await?;
            if !resp.status().is_success() {
                return Err(CoreError::Http(format!(
                    "Hugging Face tree API returned HTTP {}",
                    resp.status().as_u16()
                )));
            }
            let raw: Value = resp.json().await?;
            Ok(parse_hf_tree_json(trimmed, &base, &raw, hardware))
        }
        ModelSource::Modelscope => {
            let client = build_remote_http_client(proxy);
            let url = format!(
                "https://modelscope.cn/api/v1/models/{trimmed}/repo/files?Recursive=True"
            );
            let resp = client.get(&url).send().await?;
            if !resp.status().is_success() {
                return Err(CoreError::Http(format!(
                    "ModelScope files API returned HTTP {}",
                    resp.status().as_u16()
                )));
            }
            let raw: Value = resp.json().await?;
            Ok(parse_modelscope_files_json(trimmed, &raw, hardware))
        }
    }
}

pub async fn pull_ollama_native(
    backend: &OllamaBackend,
    pull_ref: &str,
    tx: ProgressSender,
) -> Result<()> {
    let validated = validate_ollama_pull_ref(pull_ref)?;
    let host = backend.host_url().await;
    let url = format!("{}/api/pull", host.trim_end_matches('/'));
    let resp = backend
        .loopback_client()
        .post(&url)
        .json(&json!({ "name": validated, "stream": true }))
        .timeout(Duration::from_secs(3600))
        .send()
        .await?;

    if !resp.status().is_success() {
        return Err(CoreError::OllamaApi {
            status: resp.status().as_u16(),
            message: resp.text().await.unwrap_or_default(),
        });
    }

    let mut stream = resp.bytes_stream();
    let mut line_buf = Vec::<u8>::new();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res?;
        line_buf.extend_from_slice(&chunk);
        while let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = line_buf.drain(..=pos).collect();
            let text = std::str::from_utf8(&line).unwrap_or("").trim();
            if text.is_empty() {
                continue;
            }
            let Ok(obj) = serde_json::from_str::<Value>(text) else {
                continue;
            };
            if let Some(err) = obj.get("error").and_then(|v| v.as_str()) {
                return Err(CoreError::OllamaApi {
                    status: 500,
                    message: err.to_string(),
                });
            }
            let status = obj
                .get("status")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            let completed = obj.get("completed").and_then(|v| v.as_u64()).unwrap_or(0);
            let total = obj.get("total").and_then(|v| v.as_u64()).unwrap_or(0);
            let _ = tx.send((completed, total, status)).await;
        }
    }
    Ok(())
}

pub struct ProgressThrottler {
    interval: Duration,
    last_emit: Option<Instant>,
}

impl ProgressThrottler {
    pub fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_emit: None,
        }
    }

    pub fn should_emit(&mut self, now: Instant, force: bool) -> bool {
        if force {
            self.last_emit = Some(now);
            return true;
        }
        match self.last_emit {
            None => {
                self.last_emit = Some(now);
                true
            }
            Some(prev) if now.duration_since(prev) >= self.interval => {
                self.last_emit = Some(now);
                true
            }
            Some(_) => false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedJobRecord {
    job: ModelDownloadJob,
    request: PullRequest,
    #[serde(default)]
    aria2_gids: Vec<String>,
}

struct JobEntry {
    job: ModelDownloadJob,
    request: PullRequest,
    aria2_gids: Vec<String>,
    cancel_flag: Arc<AtomicBool>,
    delete_partial: Arc<AtomicBool>,
    exec_lock: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Debug, Clone)]
struct ResolvedDirectURL {
    final_url: String,
    is_signed: bool,
    linked_etag_sha256: Option<String>,
    linked_size: Option<u64>,
}

fn sanitize_pull_request_for_storage(req: &PullRequest) -> PullRequest {
    let mut copy = req.clone();
    copy.download_urls = copy
        .download_urls
        .into_iter()
        .map(|u| strip_url_query_if_signed(&u))
        .collect();
    copy.files = copy
        .files
        .into_iter()
        .map(|mut f| {
            f.download_url = strip_url_query_if_signed(&f.download_url);
            f.fallback_url = f.fallback_url.map(|u| strip_url_query_if_signed(&u));
            f
        })
        .collect();
    copy
}

fn load_hf_token_from_secret_store() -> Option<String> {
    let store = SystemSecretStore::from_env();
    for (account, key) in [("huggingface", "HF_TOKEN"), ("hf", "token")] {
        if let Ok(Some(val)) = store.get(account, key) {
            let t = val.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    std::env::var("HF_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn sanitize_staging_filename(path_or_url: &str, idx: usize) -> String {
    let leaf = path_or_url
        .split('?')
        .next()
        .unwrap_or(path_or_url)
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("model.gguf");
    let safe: String = leaf
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if safe.is_empty() || safe == "." || safe == ".." {
        format!("{idx}_model.gguf")
    } else {
        format!("{idx}_{safe}")
    }
}

fn is_allowed_download_url(raw: &str) -> bool {
    raw.starts_with("https://")
        || raw.starts_with("http://127.0.0.1")
        || raw.starts_with("http://localhost")
}

fn url_host(raw: &str) -> Option<String> {
    let without_scheme = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))?;
    let host_port = without_scheme.split('/').next()?;
    let host = host_port.rsplit_once('@').map(|(_, h)| h).unwrap_or(host_port);
    let pure = host.split(':').next()?;
    Some(pure.to_ascii_lowercase())
}

async fn resolve_direct_download_url(
    url: &str,
    proxy: Option<&str>,
    hf_token: Option<&str>,
) -> Result<ResolvedDirectURL> {
    if !is_allowed_download_url(url) {
        return Err(CoreError::InvalidInput(
            "Only HTTPS download URLs (or loopback test URLs) are allowed".to_string(),
        ));
    }
    let mut builder = reqwest::Client::builder()
        .user_agent("prism-ai/0.1")
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20));
    if let Some(p) = proxy.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(parsed) = reqwest::Proxy::all(p) {
            builder = builder.proxy(parsed);
        }
    }
    let client = builder
        .build()
        .map_err(|e| CoreError::Http(redact_sensitive(&e.to_string())))?;

    let initial_host = url_host(url);
    let is_hf_like = initial_host
        .as_deref()
        .map(|h| h.ends_with("huggingface.co") || h.ends_with("hf-mirror.com"))
        .unwrap_or(false);
    let had_token = hf_token.is_some() && is_hf_like;

    let mut current = url.to_string();
    let mut linked_etag_sha256: Option<String> = None;
    let mut linked_size: Option<u64> = None;

    for _hop in 0..5 {
        let same_origin_for_auth = had_token && url_host(&current) == initial_host;
        let mut head_req = client.head(&current);
        if same_origin_for_auth {
            if let Some(tok) = hf_token {
                head_req = head_req.bearer_auth(tok);
            }
        }
        let resp = match head_req.send().await {
            Ok(r) if matches!(r.status().as_u16(), 400 | 405 | 501) => {
                let mut get_req = client.get(&current).header(reqwest::header::RANGE, "bytes=0-0");
                if same_origin_for_auth {
                    if let Some(tok) = hf_token {
                        get_req = get_req.bearer_auth(tok);
                    }
                }
                get_req.send().await?
            }
            Ok(r) => r,
            Err(_) => {
                let is_signed = url_has_signed_query(&current) || had_token;
                return Ok(ResolvedDirectURL {
                    final_url: current,
                    is_signed,
                    linked_etag_sha256,
                    linked_size,
                });
            }
        };

        if let Some(etag) = resp.headers().get("x-linked-etag").and_then(|v| v.to_str().ok()) {
            if let Some(hex) = normalize_sha256_hex(Some(etag)) {
                linked_etag_sha256 = Some(hex);
            }
        }
        if let Some(sz) = resp
            .headers()
            .get("x-linked-size")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
        {
            linked_size = Some(sz);
        }

        let status = resp.status();
        if status.is_redirection() {
            let Some(loc) = resp.headers().get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok()) else {
                break;
            };
            let next_url = if loc.starts_with("http://") || loc.starts_with("https://") {
                loc.to_string()
            } else if let Ok(base) = reqwest::Url::parse(&current) {
                base.join(loc).map(|u| u.to_string()).unwrap_or_else(|_| loc.to_string())
            } else {
                loc.to_string()
            };
            // Strictly reject HTTPS -> HTTP downgrade redirect (except loopback tests).
            if current.starts_with("https://") && next_url.starts_with("http://") && !is_allowed_download_url(&next_url) {
                return Err(CoreError::InvalidInput(
                    "Refused HTTPS to HTTP downgrade redirect during download resolution".to_string(),
                ));
            }
            current = next_url;
            continue;
        }

        if linked_size.is_none() {
            if let Some(cl) = resp
                .headers()
                .get(reqwest::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
            {
                if status.as_u16() == 200 {
                    linked_size = Some(cl);
                }
            }
        }
        break;
    }

    let is_signed = url_has_signed_query(&current) || had_token;
    Ok(ResolvedDirectURL {
        final_url: current,
        is_signed,
        linked_etag_sha256,
        linked_size,
    })
}

async fn compute_file_sha256(path: &Path) -> Result<String> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn compute_estimated_total_bytes(
    files: &[DownloadFileSpec],
    estimated_bytes: Option<u64>,
) -> Option<u64> {
    let files_sum: u64 = files
        .iter()
        .fold(0u64, |acc, f| acc.saturating_add(f.size_bytes));
    let all_files_known = !files.is_empty() && files.iter().all(|f| f.size_bytes > 0);
    if all_files_known {
        return Some(files_sum);
    }
    let est = estimated_bytes.filter(|&b| b > 0);
    match (files_sum > 0, est) {
        (true, Some(e)) => Some(files_sum.max(e)),
        (true, None) => Some(files_sum),
        (false, Some(e)) => Some(e),
        (false, None) => None,
    }
}

fn parse_content_range_total(header_val: &str) -> Option<u64> {
    let (_, total_part) = header_val.rsplit_once('/')?;
    let trimmed = total_part.trim();
    if trimmed == "*" {
        return None;
    }
    trimmed.parse::<u64>().ok().filter(|&n| n > 0)
}

async fn try_reuse_complete_staged_file(
    final_path: &Path,
    aria2_ctrl: &Path,
    part_path: &Path,
    expected_size: u64,
) -> Option<u64> {
    if !final_path.exists() || aria2_ctrl.exists() {
        return None;
    }
    let meta = tokio::fs::metadata(final_path).await.ok()?;
    if !meta.is_file() || meta.len() == 0 {
        return None;
    }
    let len = meta.len();
    if expected_size == 0 || len == expected_size {
        let _ = tokio::fs::remove_file(part_path).await;
        Some(len)
    } else {
        None
    }
}

fn dir_files_bytes(dir: &Path, persisted_completed_bytes: u64) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    // base_name -> (final_len, part_len, has_aria2)
    let mut grouped: BTreeMap<String, (Option<u64>, Option<u64>, bool)> = BTreeMap::new();
    for e in entries.flatten() {
        let p = e.path();
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(base) = name.strip_suffix(".aria2") {
            grouped.entry(base.to_string()).or_default().2 = true;
        } else if let Some(base) = name.strip_suffix(".part") {
            if let Ok(meta) = std::fs::metadata(&p) {
                if meta.is_file() {
                    grouped.entry(base.to_string()).or_default().1 = Some(meta.len());
                }
            }
        } else if let Ok(meta) = std::fs::metadata(&p) {
            if meta.is_file() {
                grouped.entry(name.to_string()).or_default().0 = Some(meta.len());
            }
        }
    }
    grouped
        .into_values()
        .fold(0u64, |acc, (final_len, part_len, has_aria2)| {
            let entry_bytes = match (final_len, part_len, has_aria2) {
                (Some(len), _, false) => len,
                (Some(len), _, true) => {
                    if persisted_completed_bytes > 0 {
                        0
                    } else {
                        len
                    }
                }
                (None, Some(len), _) => len,
                (None, None, _) => 0,
            };
            acc.saturating_add(entry_bytes)
        })
}

fn load_persisted_jobs(paths: &AppPaths) -> BTreeMap<String, JobEntry> {
    let mut map = BTreeMap::new();
    let Ok(raw) = std::fs::read_to_string(&paths.download_jobs_file) else {
        return map;
    };
    let Ok(records) = serde_json::from_str::<Vec<PersistedJobRecord>>(&raw) else {
        return map;
    };
    let mut changed = false;
    for mut rec in records {
        let files_sum: u64 = rec
            .request
            .files
            .iter()
            .fold(0u64, |acc, f| acc.saturating_add(f.size_bytes));
        if files_sum > rec.job.total_bytes {
            rec.job.total_bytes = files_sum;
            changed = true;
        }
        if files_sum > 0 && rec.request.estimated_bytes.unwrap_or(0) < files_sum {
            rec.request.estimated_bytes = Some(files_sum);
            changed = true;
        }
        if rec.job.state == DownloadJobState::Completed && rec.job.total_bytes > 0 {
            let target = rec.job.total_bytes.max(rec.job.completed_bytes);
            if rec.job.total_bytes != target || rec.job.completed_bytes != target {
                rec.job.total_bytes = target;
                rec.job.completed_bytes = target;
                changed = true;
            }
        }
        if !rec.job.state.is_terminal() && rec.job.state != DownloadJobState::Paused {
            // D1: Reconcile interrupted active jobs to Paused after restart.
            rec.job.state = DownloadJobState::Paused;
            rec.job.bytes_per_sec = 0.0;
            rec.job.eta_seconds = None;
            rec.job.resumable = Some(true);
            rec.job.status_text = Some("Paused after restart (resumable)".to_string());
            changed = true;
        }
        let staging = paths.model_pulls_dir.join(&rec.job.id);
        if staging.exists() {
            let on_disk = dir_files_bytes(&staging, rec.job.completed_bytes);
            if on_disk > rec.job.completed_bytes {
                rec.job.completed_bytes = on_disk;
                changed = true;
            }
        }
        if rec.job.total_bytes > 0 && rec.job.completed_bytes > rec.job.total_bytes {
            rec.job.completed_bytes = rec.job.total_bytes;
            changed = true;
        }
        rec.request = sanitize_pull_request_for_storage(&rec.request);
        let id = rec.job.id.clone();
        map.insert(
            id,
            JobEntry {
                job: rec.job,
                request: rec.request,
                aria2_gids: rec.aria2_gids,
                cancel_flag: Arc::new(AtomicBool::new(false)),
                delete_partial: Arc::new(AtomicBool::new(false)),
                exec_lock: Arc::new(tokio::sync::Mutex::new(())),
            },
        );
    }
    if changed {
        let records: Vec<PersistedJobRecord> = map
            .values()
            .map(|e| PersistedJobRecord {
                job: e.job.clone(),
                request: sanitize_pull_request_for_storage(&e.request),
                aria2_gids: e.aria2_gids.clone(),
            })
            .collect();
        if let Ok(encoded) = serde_json::to_vec_pretty(&records) {
            let _ = write_owner_only_file(&paths.download_jobs_file, &encoded);
        }
    }
    map
}

#[derive(Clone)]
pub struct DownloadManager {
    backend: OllamaBackend,
    aria2: Aria2RpcClient,
    events: broadcast::Sender<DaemonEvent>,
    jobs: Arc<RwLock<BTreeMap<String, JobEntry>>>,
}

impl DownloadManager {
    pub fn new(
        backend: OllamaBackend,
        aria2: Aria2RpcClient,
        events: broadcast::Sender<DaemonEvent>,
    ) -> Self {
        let loaded = load_persisted_jobs(&backend.paths);
        Self {
            backend,
            aria2,
            events,
            jobs: Arc::new(RwLock::new(loaded)),
        }
    }

    pub async fn list_jobs(&self) -> Vec<ModelDownloadJob> {
        self.jobs
            .read()
            .await
            .values()
            .map(|e| e.job.clone())
            .collect()
    }

    async fn persist_jobs(&self) {
        let records: Vec<PersistedJobRecord> = {
            let guard = self.jobs.read().await;
            guard
                .values()
                .map(|e| PersistedJobRecord {
                    job: e.job.clone(),
                    request: sanitize_pull_request_for_storage(&e.request),
                    aria2_gids: e.aria2_gids.clone(),
                })
                .collect()
        };
        if let Ok(encoded) = serde_json::to_vec_pretty(&records) {
            let _ = write_owner_only_file(&self.backend.paths.download_jobs_file, &encoded);
        }
    }

    pub async fn enqueue_pull(&self, req: PullRequest) -> Result<ModelDownloadJob> {
        let has_direct_files = !req.files.is_empty() || !req.download_urls.is_empty();
        let validated_ref = if !has_direct_files {
            validate_ollama_pull_ref(&req.pull_ref)?
        } else {
            req.pull_ref.trim().to_string()
        };

        let models_dir = self.backend.config.read().await.resolved_models_dir();
        let hw = probe_hardware(&models_dir);
        let computed_est = compute_estimated_total_bytes(&req.files, req.estimated_bytes);
        if let Some(est) = computed_est {
            check_disk_space(est, hw.available_disk_bytes)?;
        }

        // D3: Ollama official stays native /api/pull; HF (official & mirror) and ModelScope direct files use aria2/reqwest + /api/blobs + /api/create.
        let mode = req.mode.unwrap_or_else(|| {
            if has_direct_files
                && matches!(req.source, ModelSource::Huggingface | ModelSource::Modelscope)
            {
                DownloadMode::MirrorDirectImport
            } else {
                DownloadMode::OllamaNative
            }
        });

        let file_count = if !req.files.is_empty() {
            Some(req.files.len())
        } else if !req.download_urls.is_empty() {
            Some(req.download_urls.len())
        } else {
            None
        };

        let id = Uuid::new_v4().to_string();
        let job = ModelDownloadJob {
            id: id.clone(),
            pull_ref: validated_ref.clone(),
            source: req.source,
            mode,
            state: DownloadJobState::Queued,
            status_text: Some("Queued".to_string()),
            completed_bytes: 0,
            total_bytes: computed_est.unwrap_or(0),
            bytes_per_sec: 0.0,
            eta_seconds: None,
            error_message: None,
            engine: Some(match mode {
                DownloadMode::OllamaNative => "ollama_native".to_string(),
                DownloadMode::MirrorDirectImport => "pending".to_string(),
            }),
            connections: None,
            resumable: Some(mode == DownloadMode::MirrorDirectImport),
            error_code: None,
            aria2_gid: None,
            bitfield: None,
            num_pieces: None,
            file_count,
            current_file_index: file_count.map(|_| 0),
        };
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let delete_partial = Arc::new(AtomicBool::new(false));
        let exec_lock = Arc::new(tokio::sync::Mutex::new(()));

        self.jobs.write().await.insert(
            id.clone(),
            JobEntry {
                job: job.clone(),
                request: sanitize_pull_request_for_storage(&req),
                aria2_gids: Vec::new(),
                cancel_flag: cancel_flag.clone(),
                delete_partial: delete_partial.clone(),
                exec_lock: exec_lock.clone(),
            },
        );
        self.persist_jobs().await;
        let _ = self.events.send(DaemonEvent::DownloadJob(job.clone()));

        let manager = self.clone();
        let job_id = id.clone();
        tokio::spawn(async move {
            manager
                .run_job(
                    job_id,
                    req,
                    validated_ref,
                    mode,
                    cancel_flag,
                    delete_partial,
                    exec_lock,
                )
                .await;
        });

        Ok(job)
    }

    pub async fn resume_job(&self, id: &str) -> Result<ModelDownloadJob> {
        let (req, validated_ref, mode, cancel_flag, delete_partial, exec_lock, snap) = {
            let mut guard = self.jobs.write().await;
            let entry = guard
                .get_mut(id)
                .ok_or_else(|| CoreError::NotFound(format!("Download job {id} not found")))?;
            if matches!(
                entry.job.state,
                DownloadJobState::Queued
                    | DownloadJobState::Pulling
                    | DownloadJobState::Verifying
                    | DownloadJobState::Importing
                    | DownloadJobState::Completed
            ) {
                return Err(CoreError::InvalidInput(format!(
                    "Download job {id} cannot be resumed from state {:?}",
                    entry.job.state
                )));
            }
            entry.cancel_flag = Arc::new(AtomicBool::new(false));
            entry.delete_partial = Arc::new(AtomicBool::new(false));
            entry.job.state = DownloadJobState::Queued;
            entry.job.status_text = Some("Resuming…".to_string());
            entry.job.error_message = None;
            entry.job.error_code = None;
            entry.job.bytes_per_sec = 0.0;
            entry.job.eta_seconds = None;
            (
                entry.request.clone(),
                entry.job.pull_ref.clone(),
                entry.job.mode,
                entry.cancel_flag.clone(),
                entry.delete_partial.clone(),
                entry.exec_lock.clone(),
                entry.job.clone(),
            )
        };
        self.persist_jobs().await;
        let _ = self.events.send(DaemonEvent::DownloadJob(snap.clone()));

        let manager = self.clone();
        let job_id = id.to_string();
        tokio::spawn(async move {
            manager
                .run_job(
                    job_id,
                    req,
                    validated_ref,
                    mode,
                    cancel_flag,
                    delete_partial,
                    exec_lock,
                )
                .await;
        });
        Ok(snap)
    }

    pub async fn cancel_job(&self, id: &str, delete_partial: bool) -> Result<ModelDownloadJob> {
        let snap = {
            let mut guard = self.jobs.write().await;
            let entry = guard
                .get_mut(id)
                .ok_or_else(|| CoreError::NotFound(format!("Download job {id} not found")))?;
            entry.cancel_flag.store(true, Ordering::SeqCst);
            entry.delete_partial.store(delete_partial, Ordering::SeqCst);
            if !entry.job.state.is_terminal() {
                entry.job.state = if delete_partial {
                    DownloadJobState::Cancelled
                } else {
                    DownloadJobState::Paused
                };
                entry.job.bytes_per_sec = 0.0;
                entry.job.eta_seconds = None;
                entry.job.status_text = Some(if delete_partial {
                    "Cancelled".to_string()
                } else {
                    "Paused (resumable)".to_string()
                });
            }
            entry.job.clone()
        };
        if delete_partial {
            let staging = self.backend.paths.model_pulls_dir.join(id);
            let _ = tokio::fs::remove_dir_all(&staging).await;
        }
        self.persist_jobs().await;
        let _ = self.events.send(DaemonEvent::DownloadJob(snap.clone()));
        Ok(snap)
    }

    async fn update_job(&self, id: &str, f: impl FnOnce(&mut ModelDownloadJob)) -> Option<ModelDownloadJob> {
        let mut guard = self.jobs.write().await;
        let entry = guard.get_mut(id)?;
        f(&mut entry.job);
        Some(entry.job.clone())
    }

    async fn is_current_run(&self, id: &str, cancel_flag: &Arc<AtomicBool>) -> bool {
        let guard = self.jobs.read().await;
        guard
            .get(id)
            .map(|e| Arc::ptr_eq(&e.cancel_flag, cancel_flag))
            .unwrap_or(false)
    }

    async fn clear_aria2_gid_record(&self, id: &str, gid: &str) {
        let mut guard = self.jobs.write().await;
        if let Some(entry) = guard.get_mut(id) {
            entry.aria2_gids.retain(|g| g != gid);
            if entry.job.aria2_gid.as_deref() == Some(gid) {
                entry.job.aria2_gid = entry.aria2_gids.last().cloned();
            }
        }
    }

    async fn remove_aria2_gid(&self, id: &str, ep: &ResolvedAria2Endpoint, gid: &str) {
        let _ = self.aria2.force_remove(&ep.rpc_url, &ep.secret, gid).await;
        let _ = self
            .aria2
            .remove_download_result(&ep.rpc_url, &ep.secret, gid)
            .await;
        self.clear_aria2_gid_record(id, gid).await;
    }

    async fn cleanup_stale_aria2_gids(&self, id: &str, ep: &ResolvedAria2Endpoint) {
        let drained: Vec<String> = {
            let mut guard = self.jobs.write().await;
            let Some(entry) = guard.get_mut(id) else {
                return;
            };
            entry.job.aria2_gid = None;
            std::mem::take(&mut entry.aria2_gids)
        };
        for gid in drained {
            let _ = self.aria2.force_remove(&ep.rpc_url, &ep.secret, &gid).await;
            let _ = self
                .aria2
                .remove_download_result(&ep.rpc_url, &ep.secret, &gid)
                .await;
        }
    }

    async fn record_aria2_gid(&self, id: &str, gid: &str) {
        let mut guard = self.jobs.write().await;
        if let Some(entry) = guard.get_mut(id) {
            if !entry.aria2_gids.iter().any(|g| g == gid) {
                entry.aria2_gids.push(gid.to_string());
            }
            entry.job.aria2_gid = Some(gid.to_string());
        }
    }

    async fn ensure_ollama_ready_for_job(
        &self,
        id: &str,
        cancel_flag: &AtomicBool,
    ) -> Result<()> {
        if cancel_flag.load(Ordering::SeqCst) {
            return Err(CoreError::Cancelled);
        }
        let status = self.backend.detect_status().await;
        match status.ownership {
            RuntimeOwnership::Managed | RuntimeOwnership::Attached => Ok(()),
            RuntimeOwnership::NotInstalled => Err(CoreError::NotInstalled),
            RuntimeOwnership::Starting => {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
                while tokio::time::Instant::now() < deadline {
                    if cancel_flag.load(Ordering::SeqCst) {
                        return Err(CoreError::Cancelled);
                    }
                    let st = self.backend.detect_status().await;
                    if matches!(st.ownership, RuntimeOwnership::Managed | RuntimeOwnership::Attached) {
                        return Ok(());
                    }
                    if matches!(st.ownership, RuntimeOwnership::Error | RuntimeOwnership::NotInstalled) {
                        return Err(CoreError::Runtime(
                            st.error_message
                                .unwrap_or_else(|| "Ollama startup failed".to_string()),
                        ));
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                Err(CoreError::Runtime("Timed out waiting for Ollama startup".to_string()))
            }
            RuntimeOwnership::Stopped | RuntimeOwnership::Error => {
                if let Some(j) = self
                    .update_job(id, |job| {
                        job.state = DownloadJobState::Pulling;
                        job.status_text = Some("正在启动 Ollama 服务…".to_string());
                    })
                    .await
                {
                    let _ = self.events.send(DaemonEvent::DownloadJob(j));
                }
                let cfg = self.backend.config.read().await.clone();
                self.backend.start_managed_impl(&cfg).await?;
                Ok(())
            }
        }
    }

    async fn run_job(
        self,
        id: String,
        req: PullRequest,
        validated_ref: String,
        mode: DownloadMode,
        cancel_flag: Arc<AtomicBool>,
        delete_partial: Arc<AtomicBool>,
        exec_lock: Arc<tokio::sync::Mutex<()>>,
    ) {
        let _exec_guard = exec_lock.lock().await;
        if cancel_flag.load(Ordering::SeqCst) || !self.is_current_run(&id, &cancel_flag).await {
            return;
        }

        let _ = self
            .update_job(&id, |j| {
                j.state = DownloadJobState::Pulling;
                j.status_text = Some("Connecting…".to_string());
            })
            .await
            .map(|j| self.events.send(DaemonEvent::DownloadJob(j)));

        let result: Result<Option<u64>> = match mode {
            DownloadMode::OllamaNative => match self.ensure_ollama_ready_for_job(&id, &cancel_flag).await {
                Ok(()) => self
                    .execute_ollama_native(&id, &validated_ref, cancel_flag.clone())
                    .await
                    .map(|()| None),
                Err(e) => Err(e),
            },
            DownloadMode::MirrorDirectImport => self
                .execute_mirror_direct(
                    &id,
                    &req,
                    &validated_ref,
                    cancel_flag.clone(),
                    delete_partial.clone(),
                )
                .await
                .map(Some),
        };

        match result {
            Ok(actual_aggregate) => {
                let updated = {
                    let mut guard = self.jobs.write().await;
                    if let Some(entry) = guard.get_mut(&id) {
                        if !Arc::ptr_eq(&entry.cancel_flag, &cancel_flag) {
                            None
                        } else {
                            let job = &mut entry.job;
                            job.state = DownloadJobState::Completed;
                            job.status_text = Some("Completed".to_string());
                            let final_total = match actual_aggregate.filter(|&b| b > 0) {
                                Some(agg) => agg.max(job.total_bytes),
                                None => job.total_bytes.max(job.completed_bytes),
                            };
                            if final_total > 0 {
                                job.total_bytes = final_total;
                                job.completed_bytes = final_total;
                            }
                            job.bytes_per_sec = 0.0;
                            job.eta_seconds = Some(0);
                            job.connections = None;
                            job.error_code = None;
                            entry.aria2_gids.clear();
                            job.aria2_gid = None;
                            Some(job.clone())
                        }
                    } else {
                        None
                    }
                };
                if let Some(j) = updated {
                    let _ = self.events.send(DaemonEvent::DownloadJob(j));
                    self.persist_jobs().await;
                    let _ = self.events.send(DaemonEvent::InstalledModelsChanged);
                }
            }
            Err(CoreError::Cancelled) => {
                if !self.is_current_run(&id, &cancel_flag).await {
                    return;
                }
                let del = delete_partial.load(Ordering::SeqCst);
                if del {
                    let staging = self.backend.paths.model_pulls_dir.join(&id);
                    let _ = tokio::fs::remove_dir_all(&staging).await;
                }
                if let Some(j) = self
                    .update_job(&id, |job| {
                        job.state = if del {
                            DownloadJobState::Cancelled
                        } else {
                            DownloadJobState::Paused
                        };
                        job.bytes_per_sec = 0.0;
                        job.eta_seconds = None;
                        job.connections = None;
                        job.status_text = Some(if del {
                            "Cancelled".to_string()
                        } else {
                            "Paused (resumable)".to_string()
                        });
                    })
                    .await
                {
                    let _ = self.events.send(DaemonEvent::DownloadJob(j));
                }
                self.persist_jobs().await;
            }
            Err(err) => {
                if !self.is_current_run(&id, &cancel_flag).await {
                    return;
                }
                let code = err.code().to_string();
                let msg = redact_sensitive(&err.to_string());
                self.backend
                    .append_log(LogSource::Core, "error", &format!("Pull failed ({validated_ref}): {msg}"))
                    .await;
                if let Some(j) = self
                    .update_job(&id, |job| {
                        job.state = DownloadJobState::Failed;
                        job.bytes_per_sec = 0.0;
                        job.eta_seconds = None;
                        job.connections = None;
                        job.error_code = Some(code);
                        job.error_message = Some(msg.clone());
                        job.status_text = Some("Failed".to_string());
                    })
                    .await
                {
                    let _ = self.events.send(DaemonEvent::DownloadJob(j));
                }
                self.persist_jobs().await;
            }
        }
    }

    async fn execute_ollama_native(
        &self,
        id: &str,
        pull_ref: &str,
        cancel_flag: Arc<AtomicBool>,
    ) -> Result<()> {
        let (tx, mut rx) = mpsc::channel::<(u64, u64, Option<String>)>(64);
        let backend = self.backend.clone();
        let ref_owned = pull_ref.to_string();
        let pull_task = tokio::spawn(async move {
            pull_ollama_native(&backend, &ref_owned, tx).await
        });

        let mut throttler = ProgressThrottler::new(PROGRESS_THROTTLE_INTERVAL);
        let started = Instant::now();
        let mut last_bytes = 0u64;
        let mut last_time = started;
        let mut ema_bps = 0.0f64;

        while let Some((completed, total, status)) = rx.recv().await {
            if cancel_flag.load(Ordering::SeqCst) {
                pull_task.abort();
                return Err(CoreError::Cancelled);
            }
            let now = Instant::now();
            let dt = now.duration_since(last_time).as_secs_f64();
            if dt >= 0.15 && completed >= last_bytes {
                let inst = (completed - last_bytes) as f64 / dt;
                ema_bps = if ema_bps <= 0.0 {
                    inst
                } else {
                    ema_bps * 0.7 + inst * 0.3
                };
                last_bytes = completed;
                last_time = now;
            }
            let is_verifying = status
                .as_deref()
                .map(|s| s.to_lowercase().contains("verify"))
                .unwrap_or(false);
            if throttler.should_emit(now, is_verifying) {
                let eta = if total > completed && ema_bps > 1.0 {
                    Some(((total - completed) as f64 / ema_bps).ceil() as u64)
                } else {
                    None
                };
                if let Some(j) = self
                    .update_job(id, |job| {
                        job.engine = Some("ollama_native".to_string());
                        job.state = if is_verifying {
                            DownloadJobState::Verifying
                        } else {
                            DownloadJobState::Pulling
                        };
                        if total > 0 {
                            job.total_bytes = total;
                        }
                        if completed > 0 {
                            job.completed_bytes = completed;
                        }
                        job.bytes_per_sec = ema_bps;
                        job.eta_seconds = eta;
                        if let Some(s) = status {
                            job.status_text = Some(s);
                        }
                    })
                    .await
                {
                    let _ = self.events.send(DaemonEvent::DownloadJob(j));
                }
            }
        }

        if cancel_flag.load(Ordering::SeqCst) {
            return Err(CoreError::Cancelled);
        }
        pull_task.await.map_err(|_| CoreError::Cancelled)?
    }

    async fn download_file_via_aria2(
        &self,
        id: &str,
        ep: &ResolvedAria2Endpoint,
        uris: &[String],
        staging_dir: &Path,
        filename: &str,
        expected_sha256: Option<&str>,
        is_official_hf: bool,
        is_signed: bool,
        idx: usize,
        total_files: usize,
        aggregate_bytes: u64,
        total_hint: u64,
        base_max_conn: u8,
        cancel_flag: &AtomicBool,
        delete_partial: &AtomicBool,
    ) -> Result<u64> {
        let mut max_conn = base_max_conn.clamp(1, 16);
        let min_split = if is_official_hf { "10M" } else { "8M" };
        let backoffs = [5u64, 15, 45];
        let mut throttler = ProgressThrottler::new(PROGRESS_THROTTLE_INTERVAL);

        for attempt in 0..=backoffs.len() {
            if cancel_flag.load(Ordering::SeqCst) {
                return Err(CoreError::Cancelled);
            }
            self.cleanup_stale_aria2_gids(id, ep).await;
            let opts = Aria2AddOptions {
                dir: staging_dir.to_path_buf(),
                out: filename.to_string(),
                split: max_conn,
                max_connection_per_server: max_conn,
                min_split_size: min_split.to_string(),
                checksum_sha256: expected_sha256.map(ToString::to_string),
                http_proxy: ep.proxy_url.clone(),
                continue_download: true,
                allow_overwrite: true,
                auto_file_renaming: false,
                pause: false,
            };
            let gid = self.aria2.add_uri(&ep.rpc_url, &ep.secret, uris, &opts).await?;
            self.record_aria2_gid(id, &gid).await;
            self.persist_jobs().await;

            loop {
                if cancel_flag.load(Ordering::SeqCst) {
                    if delete_partial.load(Ordering::SeqCst) {
                        self.remove_aria2_gid(id, ep, &gid).await;
                        let _ = tokio::fs::remove_file(staging_dir.join(filename)).await;
                        let _ = tokio::fs::remove_file(staging_dir.join(format!("{filename}.aria2"))).await;
                        let _ = tokio::fs::remove_file(staging_dir.join(format!("{filename}.part"))).await;
                    } else if is_signed {
                        // Signed URLs must NEVER persist in aria2.session; remove queue entry while keeping data + .aria2.
                        self.remove_aria2_gid(id, ep, &gid).await;
                    } else {
                        let _ = self.aria2.pause(&ep.rpc_url, &ep.secret, &gid).await;
                        let _ = self.aria2.save_session(&ep.rpc_url, &ep.secret).await;
                    }
                    return Err(CoreError::Cancelled);
                }

                let st = match self.aria2.tell_status(&ep.rpc_url, &ep.secret, &gid).await {
                    Ok(s) => s,
                    Err(e) => {
                        self.remove_aria2_gid(id, ep, &gid).await;
                        return Err(e);
                    }
                };
                let now = Instant::now();
                if throttler.should_emit(now, st.status == "complete" || st.status == "error") {
                    let done = aggregate_bytes.saturating_add(st.completed_length);
                    let bps = st.download_speed as f64;
                    let target_total = total_hint
                        .max(aggregate_bytes.saturating_add(st.total_length.max(st.completed_length)));
                    if let Some(j) = self
                        .update_job(id, |job| {
                            job.state = DownloadJobState::Pulling;
                            job.engine = Some("aria2".to_string());
                            job.resumable = Some(true);
                            job.connections = Some(st.connections);
                            job.bitfield = st.bitfield.clone();
                            job.num_pieces = (st.num_pieces > 0).then_some(st.num_pieces);
                            job.current_file_index = Some(idx);
                            job.completed_bytes = done;
                            if target_total > 0 {
                                job.total_bytes = job.total_bytes.max(target_total);
                            }
                            let effective_total = job.total_bytes.max(target_total);
                            job.bytes_per_sec = bps;
                            job.eta_seconds = if effective_total > done && bps > 1.0 {
                                Some(((effective_total - done) as f64 / bps).ceil() as u64)
                            } else {
                                None
                            };
                            job.status_text = Some(format!(
                                "aria2 ×{} · shard {}/{}",
                                st.connections.max(1),
                                idx + 1,
                                total_files
                            ));
                        })
                        .await
                    {
                        let _ = self.events.send(DaemonEvent::DownloadJob(j));
                    }
                }

                match st.status.as_str() {
                    "complete" => {
                        if is_signed {
                            let _ = self.aria2.remove_download_result(&ep.rpc_url, &ep.secret, &gid).await;
                        }
                        self.clear_aria2_gid_record(id, &gid).await;
                        let _ = tokio::fs::remove_file(staging_dir.join(format!("{filename}.part"))).await;
                        let _ = tokio::fs::remove_file(staging_dir.join(format!("{filename}.aria2"))).await;
                        let on_disk = tokio::fs::metadata(staging_dir.join(filename))
                            .await
                            .map(|m| m.len())
                            .unwrap_or(st.total_length);
                        return Ok(on_disk);
                    }
                    "error" => {
                        self.remove_aria2_gid(id, ep, &gid).await;
                        if is_rate_limit_error(&st) && attempt < backoffs.len() {
                            max_conn = max_conn.min(4);
                            let wait = backoffs[attempt];
                            if let Some(j) = self
                                .update_job(id, |job| {
                                    job.status_text = Some(format!(
                                        "HTTP 429 rate limited; backing off {wait}s (x{max_conn})…"
                                    ));
                                })
                                .await
                            {
                                let _ = self.events.send(DaemonEvent::DownloadJob(j));
                            }
                            let deadline = tokio::time::Instant::now() + Duration::from_secs(wait);
                            while tokio::time::Instant::now() < deadline {
                                if cancel_flag.load(Ordering::SeqCst) {
                                    return Err(CoreError::Cancelled);
                                }
                                tokio::time::sleep(Duration::from_millis(200)).await;
                            }
                            break;
                        }
                        return Err(CoreError::Http(
                            st.error_message
                                .unwrap_or_else(|| format!("aria2 error {}", st.error_code.unwrap_or_default())),
                        ));
                    }
                    "removed" => {
                        self.clear_aria2_gid_record(id, &gid).await;
                        return Err(CoreError::Cancelled);
                    }
                    _ => {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            }
        }

        Err(CoreError::RateLimited(
            "Download hit repeated HTTP 429 rate limits; configure an HF token or retry later".to_string(),
        ))
    }

    async fn download_file_via_reqwest(
        &self,
        id: &str,
        url: &str,
        staging_dir: &Path,
        filename: &str,
        proxy: Option<&str>,
        idx: usize,
        total_files: usize,
        aggregate_bytes: u64,
        total_hint: u64,
        cancel_flag: &AtomicBool,
        delete_partial: &AtomicBool,
    ) -> Result<u64> {
        if cancel_flag.load(Ordering::SeqCst) {
            return Err(CoreError::Cancelled);
        }
        let client = build_remote_http_client(proxy);
        let final_path = staging_dir.join(filename);
        let part_path = staging_dir.join(format!("{filename}.part"));
        let existing_len = tokio::fs::metadata(&part_path)
            .await
            .map(|m| m.len())
            .unwrap_or(0);

        let mut http_req = client.get(url).timeout(Duration::from_secs(3600));
        if existing_len > 0 {
            http_req = http_req.header(reqwest::header::RANGE, format!("bytes={existing_len}-"));
        }
        let resp = http_req.send().await?;
        if cancel_flag.load(Ordering::SeqCst) {
            return Err(CoreError::Cancelled);
        }
        let status = resp.status().as_u16();
        if status != 200 && status != 206 && status != 416 {
            return Err(CoreError::Http(format!("Download returned HTTP {status}")));
        }
        let content_len = resp
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&n| n > 0);
        let content_range_total = resp
            .headers()
            .get(reqwest::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_content_range_total);
        let append = status == 206 && existing_len > 0;
        let start_offset = if append || status == 416 {
            existing_len
        } else {
            0
        };
        let mut file_bytes = start_offset;
        let actual_file_total = if status == 206 {
            content_range_total
                .or_else(|| content_len.map(|cl| start_offset.saturating_add(cl)))
                .unwrap_or(0)
        } else if status == 200 {
            content_len.unwrap_or(0)
        } else {
            content_range_total.unwrap_or(existing_len)
        };
        let mut throttler = ProgressThrottler::new(PROGRESS_THROTTLE_INTERVAL);
        let started = Instant::now();

        if status != 416 {
            let mut file = if append {
                tokio::fs::OpenOptions::new()
                    .write(true)
                    .append(true)
                    .open(&part_path)
                    .await?
            } else {
                tokio::fs::File::create(&part_path).await?
            };
            let mut stream = resp.bytes_stream();
            while let Some(chunk_res) = stream.next().await {
                if cancel_flag.load(Ordering::SeqCst) {
                    drop(file);
                    if delete_partial.load(Ordering::SeqCst) {
                        let _ = tokio::fs::remove_file(&part_path).await;
                    }
                    return Err(CoreError::Cancelled);
                }
                let chunk = chunk_res?;
                file.write_all(&chunk).await?;
                file_bytes = file_bytes.saturating_add(chunk.len() as u64);
                let now = Instant::now();
                if throttler.should_emit(now, false) {
                    let done = aggregate_bytes.saturating_add(file_bytes);
                    let target_total = total_hint
                        .max(aggregate_bytes.saturating_add(actual_file_total.max(file_bytes)));
                    let elapsed = now.duration_since(started).as_secs_f64().max(0.05);
                    let session_written = file_bytes.saturating_sub(start_offset);
                    let bps = session_written as f64 / elapsed;
                    if let Some(j) = self
                        .update_job(id, |job| {
                            job.state = DownloadJobState::Pulling;
                            job.engine = Some("reqwest".to_string());
                            job.connections = Some(1);
                            job.resumable = Some(true);
                            job.current_file_index = Some(idx);
                            job.completed_bytes = done;
                            if target_total > 0 {
                                job.total_bytes = job.total_bytes.max(target_total);
                            }
                            let effective_total = job.total_bytes.max(target_total);
                            job.bytes_per_sec = bps;
                            job.eta_seconds = if effective_total > done && bps > 1.0 {
                                Some(((effective_total - done) as f64 / bps).ceil() as u64)
                            } else {
                                None
                            };
                            job.status_text = Some(format!(
                                "Downloading shard {}/{}",
                                idx + 1,
                                total_files
                            ));
                        })
                        .await
                    {
                        let _ = self.events.send(DaemonEvent::DownloadJob(j));
                    }
                }
            }
            file.flush().await?;
        }
        tokio::fs::rename(&part_path, &final_path).await?;
        let _ = tokio::fs::remove_file(staging_dir.join(format!("{filename}.aria2"))).await;
        let done = aggregate_bytes.saturating_add(file_bytes);
        let target_total =
            total_hint.max(aggregate_bytes.saturating_add(actual_file_total.max(file_bytes)));
        let elapsed = Instant::now().duration_since(started).as_secs_f64().max(0.05);
        let session_written = file_bytes.saturating_sub(start_offset);
        let bps = session_written as f64 / elapsed;
        if let Some(j) = self
            .update_job(id, |job| {
                job.state = DownloadJobState::Pulling;
                job.engine = Some("reqwest".to_string());
                job.connections = Some(1);
                job.resumable = Some(true);
                job.current_file_index = Some(idx);
                job.completed_bytes = done;
                if target_total > 0 {
                    job.total_bytes = job.total_bytes.max(target_total);
                }
                let effective_total = job.total_bytes.max(target_total);
                job.bytes_per_sec = bps;
                job.eta_seconds = if effective_total > done && bps > 1.0 {
                    Some(((effective_total - done) as f64 / bps).ceil() as u64)
                } else {
                    None
                };
                job.status_text = Some(format!("Downloading shard {}/{}", idx + 1, total_files));
            })
            .await
        {
            let _ = self.events.send(DaemonEvent::DownloadJob(j));
        }
        Ok(file_bytes)
    }

    async fn execute_mirror_direct(
        &self,
        id: &str,
        req: &PullRequest,
        pull_ref: &str,
        cancel_flag: Arc<AtomicBool>,
        delete_partial: Arc<AtomicBool>,
    ) -> Result<u64> {
        let file_specs: Vec<DownloadFileSpec> = if !req.files.is_empty() {
            req.files.clone()
        } else if !req.download_urls.is_empty() {
            req.download_urls
                .iter()
                .map(|u| DownloadFileSpec {
                    path: u.rsplit('/').next().unwrap_or("model.gguf").to_string(),
                    download_url: u.clone(),
                    fallback_url: None,
                    size_bytes: 0,
                    sha256: None,
                    is_companion: false,
                })
                .collect()
        } else {
            return Err(CoreError::InvalidInput(
                "Direct model import requires files or download_urls".to_string(),
            ));
        };

        let cfg = self.backend.config.read().await.clone();
        let (proxy_mode, http_proxy) = detect_proxy_mode(&cfg);
        let aria2_ep = self.aria2.resolve_active_endpoint(&cfg).await;
        if proxy_mode == Aria2ProxyMode::Socks5Only {
            let _ = self.events.send(DaemonEvent::Warning {
                message: "SOCKS5-only proxy detected; falling back to native reqwest download".to_string(),
            });
        }

        let hf_token = load_hf_token_from_secret_store();
        let staging_dir = self.backend.paths.model_pulls_dir.join(id);
        tokio::fs::create_dir_all(&staging_dir).await?;

        let mut known_file_sizes: Vec<u64> = file_specs.iter().map(|f| f.size_bytes).collect();
        let mut total_hint =
            compute_estimated_total_bytes(&file_specs, req.estimated_bytes).unwrap_or(0);
        if total_hint > 0 {
            let _ = self
                .update_job(id, |job| {
                    job.total_bytes = job.total_bytes.max(total_hint);
                })
                .await;
        }
        let mut aggregate_bytes = 0u64;
        let mut staged_items: Vec<(String, PathBuf, Option<String>)> = Vec::new();

        for (idx, spec) in file_specs.iter().enumerate() {
            if cancel_flag.load(Ordering::SeqCst) {
                return Err(CoreError::Cancelled);
            }
            let safe_name = sanitize_staging_filename(&spec.path, idx);
            let final_path = staging_dir.join(&safe_name);
            let aria2_ctrl = staging_dir.join(format!("{safe_name}.aria2"));
            let part_path = staging_dir.join(format!("{safe_name}.part"));

            // Reuse complete staged file if no .aria2 control marker remains.
            if let Some(len) =
                try_reuse_complete_staged_file(&final_path, &aria2_ctrl, &part_path, spec.size_bytes)
                    .await
            {
                known_file_sizes[idx] = known_file_sizes[idx].max(len);
                let known_sum: u64 = known_file_sizes
                    .iter()
                    .fold(0u64, |acc, &sz| acc.saturating_add(sz));
                total_hint = total_hint.max(known_sum);
                aggregate_bytes = aggregate_bytes.saturating_add(len);
                if let Some(j) = self
                    .update_job(id, |job| {
                        job.completed_bytes = job.completed_bytes.max(aggregate_bytes);
                        if total_hint > 0 {
                            job.total_bytes = job.total_bytes.max(total_hint).max(aggregate_bytes);
                        }
                    })
                    .await
                {
                    let _ = self.events.send(DaemonEvent::DownloadJob(j));
                }
                staged_items.push((safe_name, final_path, spec.sha256.clone()));
                continue;
            }

            let resolved_primary =
                resolve_direct_download_url(&spec.download_url, http_proxy.as_deref(), hf_token.as_deref())
                    .await?;
            if cancel_flag.load(Ordering::SeqCst) {
                return Err(CoreError::Cancelled);
            }
            if let Some(linked_size) = resolved_primary.linked_size.filter(|&s| s > 0) {
                known_file_sizes[idx] = linked_size;
                let known_sum: u64 = known_file_sizes
                    .iter()
                    .fold(0u64, |acc, &sz| acc.saturating_add(sz));
                let next_hint = total_hint.max(known_sum);
                if next_hint > total_hint {
                    total_hint = next_hint;
                    if let Some(j) = self
                        .update_job(id, |job| {
                            job.total_bytes = job.total_bytes.max(total_hint);
                        })
                        .await
                    {
                        let _ = self.events.send(DaemonEvent::DownloadJob(j));
                    }
                }
            }
            let expected_file_size = resolved_primary
                .linked_size
                .filter(|&s| s > 0)
                .unwrap_or(spec.size_bytes);
            let expected_sha = spec
                .sha256
                .clone()
                .or(resolved_primary.linked_etag_sha256.clone());
            let mut uris = vec![resolved_primary.final_url.clone()];
            let mut is_signed = resolved_primary.is_signed;

            if let Some(fb) = spec.fallback_url.as_deref() {
                if let Ok(resolved_fb) =
                    resolve_direct_download_url(fb, http_proxy.as_deref(), hf_token.as_deref()).await
                {
                    let size_ok = match (resolved_primary.linked_size, resolved_fb.linked_size) {
                        (Some(a), Some(b)) => a == b,
                        _ => true,
                    };
                    let sha_ok = match (
                        resolved_primary.linked_etag_sha256.as_deref(),
                        resolved_fb.linked_etag_sha256.as_deref(),
                    ) {
                        (Some(a), Some(b)) => a == b,
                        _ => true,
                    };
                    if size_ok && sha_ok && resolved_fb.final_url != resolved_primary.final_url {
                        uris.push(resolved_fb.final_url);
                        is_signed |= resolved_fb.is_signed;
                    }
                }
                if cancel_flag.load(Ordering::SeqCst) {
                    return Err(CoreError::Cancelled);
                }
            }

            let is_official_hf = spec.download_url.contains("huggingface.co");
            let file_bytes = if let Some(ref ep) = aria2_ep {
                match self
                    .download_file_via_aria2(
                        id,
                        ep,
                        &uris,
                        &staging_dir,
                        &safe_name,
                        expected_sha.as_deref(),
                        is_official_hf,
                        is_signed,
                        idx,
                        file_specs.len(),
                        aggregate_bytes,
                        total_hint,
                        cfg.aria2_max_connections,
                        &cancel_flag,
                        &delete_partial,
                    )
                    .await
                {
                    Ok(n) => n,
                    Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
                    Err(CoreError::RateLimited(msg)) => return Err(CoreError::RateLimited(msg)),
                    Err(_) => {
                        if cancel_flag.load(Ordering::SeqCst) {
                            return Err(CoreError::Cancelled);
                        }
                        self.cleanup_stale_aria2_gids(id, ep).await;
                        if let Some(len) = try_reuse_complete_staged_file(
                            &final_path,
                            &aria2_ctrl,
                            &part_path,
                            expected_file_size,
                        )
                        .await
                        {
                            len
                        } else {
                            let _ = tokio::fs::remove_file(&aria2_ctrl).await;
                            let _ = tokio::fs::remove_file(&final_path).await;
                            if cancel_flag.load(Ordering::SeqCst) {
                                return Err(CoreError::Cancelled);
                            }
                            // Seamless fallback to native reqwest Range streaming on aria2 RPC failure.
                            self.download_file_via_reqwest(
                                id,
                                &uris[0],
                                &staging_dir,
                                &safe_name,
                                http_proxy.as_deref(),
                                idx,
                                file_specs.len(),
                                aggregate_bytes,
                                total_hint,
                                &cancel_flag,
                                &delete_partial,
                            )
                            .await?
                        }
                    }
                }
            } else {
                if cancel_flag.load(Ordering::SeqCst) {
                    return Err(CoreError::Cancelled);
                }
                if aria2_ctrl.exists() {
                    let _ = tokio::fs::remove_file(&aria2_ctrl).await;
                    let _ = tokio::fs::remove_file(&final_path).await;
                }
                self.download_file_via_reqwest(
                    id,
                    &uris[0],
                    &staging_dir,
                    &safe_name,
                    http_proxy.as_deref(),
                    idx,
                    file_specs.len(),
                    aggregate_bytes,
                    total_hint,
                    &cancel_flag,
                    &delete_partial,
                )
                .await?
            };

            let _ = tokio::fs::remove_file(&part_path).await;
            let _ = tokio::fs::remove_file(&aria2_ctrl).await;
            aggregate_bytes = aggregate_bytes.saturating_add(file_bytes);
            known_file_sizes[idx] = known_file_sizes[idx].max(file_bytes);
            let known_sum: u64 = known_file_sizes
                .iter()
                .fold(0u64, |acc, &sz| acc.saturating_add(sz));
            total_hint = total_hint.max(known_sum).max(aggregate_bytes);
            if let Some(j) = self
                .update_job(id, |job| {
                    job.completed_bytes = job.completed_bytes.max(aggregate_bytes);
                    job.total_bytes = job.total_bytes.max(total_hint).max(aggregate_bytes);
                })
                .await
            {
                let _ = self.events.send(DaemonEvent::DownloadJob(j));
            }
            staged_items.push((safe_name, final_path, expected_sha));
        }

        // Verify SHA-256 of every downloaded shard/companion file.
        if let Some(j) = self
            .update_job(id, |job| {
                job.state = DownloadJobState::Verifying;
                job.status_text = Some("Verifying SHA-256 checksums…".to_string());
                job.bytes_per_sec = 0.0;
                job.eta_seconds = None;
                job.connections = None;
            })
            .await
        {
            let _ = self.events.send(DaemonEvent::DownloadJob(j));
        }

        let mut verified_items: Vec<(String, PathBuf, String)> = Vec::with_capacity(staged_items.len());
        for (name, path, expected_sha) in staged_items {
            if cancel_flag.load(Ordering::SeqCst) {
                return Err(CoreError::Cancelled);
            }
            let actual_sha = compute_file_sha256(&path).await?;
            if let Some(exp) = expected_sha.as_deref() {
                if !actual_sha.eq_ignore_ascii_case(exp) {
                    let _ = tokio::fs::remove_file(&path).await;
                    return Err(CoreError::Runtime(format!(
                        "checksum_mismatch: SHA-256 mismatch for {name}"
                    )));
                }
            }
            verified_items.push((name, path, actual_sha));
        }

        // Stream blobs directly to Ollama API (DELETE staging shard immediately after upload succeeds).
        self.ensure_ollama_ready_for_job(id, &cancel_flag).await?;

        if let Some(j) = self
            .update_job(id, |job| {
                job.state = DownloadJobState::Importing;
                job.status_text = Some("Registering model with Ollama…".to_string());
                job.bytes_per_sec = 0.0;
                job.eta_seconds = None;
            })
            .await
        {
            let _ = self.events.send(DaemonEvent::DownloadJob(j));
        }

        let host = self.backend.host_url().await;
        let host_clean = host.trim_end_matches('/');
        let mut files_map = serde_json::Map::new();

        for (name, path, sha_hex) in verified_items {
            if cancel_flag.load(Ordering::SeqCst) {
                return Err(CoreError::Cancelled);
            }
            let digest = format!("sha256:{sha_hex}");
            let blob_url = format!("{host_clean}/api/blobs/{digest}");
            let head_resp = self.backend.loopback_client().head(&blob_url).send().await;
            let already_exists = head_resp
                .map(|r| r.status().is_success())
                .unwrap_or(false);

            if !already_exists {
                let len = tokio::fs::metadata(&path).await?.len();
                let file = tokio::fs::File::open(&path).await?;
                let stream = futures_util::stream::unfold(file, |mut f| async move {
                    let mut buf = vec![0u8; 256 * 1024];
                    match f.read(&mut buf).await {
                        Ok(0) => None,
                        Ok(n) => {
                            buf.truncate(n);
                            Some((Ok::<Vec<u8>, std::io::Error>(buf), f))
                        }
                        Err(e) => Some((Err(e), f)),
                    }
                });
                let body = reqwest::Body::wrap_stream(stream);
                let resp = self
                    .backend
                    .loopback_client()
                    .post(&blob_url)
                    .header(reqwest::header::CONTENT_LENGTH, len)
                    .body(body)
                    .timeout(Duration::from_secs(3600))
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    let status = resp.status().as_u16();
                    let text = resp.text().await.unwrap_or_default();
                    return Err(CoreError::OllamaApi {
                        status,
                        message: format!("Blob upload failed for {name}: {}", redact_sensitive(&text)),
                    });
                }
            }

            // Delete staging file immediately after Ollama confirms the blob exists.
            let _ = tokio::fs::remove_file(&path).await;
            // Use clean original leaf name when registering in Ollama files map.
            let display_key = name
                .split_once('_')
                .map(|(_, rest)| rest.to_string())
                .unwrap_or(name);
            files_map.insert(display_key, Value::String(digest));
        }

        let local_tag = req
            .local_tag
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(pull_ref);
        let validated_tag = validate_ollama_pull_ref(local_tag)?;
        let create_url = format!("{host_clean}/api/create");
        let create_resp = self
            .backend
            .loopback_client()
            .post(&create_url)
            .json(&json!({
                "model": validated_tag,
                "files": Value::Object(files_map),
                "stream": true,
            }))
            .timeout(Duration::from_secs(600))
            .send()
            .await?;

        if !create_resp.status().is_success() {
            let status = create_resp.status().as_u16();
            let text = create_resp.text().await.unwrap_or_default();
            return Err(CoreError::OllamaApi {
                status,
                message: format!("ollama /api/create failed: {}", redact_sensitive(&text)),
            });
        }

        let mut line_buf = Vec::<u8>::new();
        let mut create_stream = create_resp.bytes_stream();
        while let Some(chunk_res) = create_stream.next().await {
            let chunk = chunk_res?;
            line_buf.extend_from_slice(&chunk);
            while let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = line_buf.drain(..=pos).collect();
                let text = std::str::from_utf8(&line).unwrap_or("").trim();
                if text.is_empty() {
                    continue;
                }
                if let Ok(obj) = serde_json::from_str::<Value>(text) {
                    if let Some(err) = obj.get("error").and_then(|v| v.as_str()) {
                        return Err(CoreError::OllamaApi {
                            status: 500,
                            message: redact_sensitive(err),
                        });
                    }
                    if let Some(st) = obj.get("status").and_then(|v| v.as_str()) {
                        if let Some(j) = self
                            .update_job(id, |job| job.status_text = Some(st.to_string()))
                            .await
                        {
                            let _ = self.events.send(DaemonEvent::DownloadJob(j));
                        }
                    }
                }
            }
        }

        let _ = tokio::fs::remove_dir_all(&staging_dir).await;
        Ok(aggregate_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_hw() -> HardwareInfo {
        let gib = 1024u64 * 1024 * 1024;
        HardwareInfo {
            total_memory_bytes: 48 * gib,
            safe_memory_budget_bytes: (48.0 * 0.70 * gib as f64) as u64,
            available_disk_bytes: 200 * gib,
            is_apple_silicon: true,
            memory_label: "48 GB Unified Memory".to_string(),
        }
    }

    #[test]
    fn validates_ollama_pull_refs_without_shell_injection() {
        assert!(validate_ollama_pull_ref("qwen3.5:4b").is_ok());
        assert!(validate_ollama_pull_ref("hf.co/Qwen/Qwen3-4B-GGUF:Q4_K_M").is_ok());
        assert!(validate_ollama_pull_ref("modelscope.cn/Qwen/Qwen3-4B-GGUF:Q4_K_M").is_ok());
        assert!(validate_ollama_pull_ref("qwen;rm -rf /").is_err());
        assert!(validate_ollama_pull_ref("../etc/passwd").is_err());
        assert!(validate_ollama_pull_ref("").is_err());
    }

    #[test]
    fn normalizes_hf_mirror_urls() {
        assert_eq!(normalize_hf_mirror(None), DEFAULT_HF_OFFICIAL);
        assert_eq!(normalize_hf_mirror(Some("hf-mirror")), DEFAULT_HF_MIRROR_CN);
        assert_eq!(normalize_hf_mirror(Some("hf-mirror.com/")), DEFAULT_HF_MIRROR_CN);
        assert_eq!(
            normalize_hf_mirror(Some("https://mirror.example.com/")),
            "https://mirror.example.com"
        );
    }

    #[test]
    fn merges_sharded_gguf_files_and_extracts_quants() {
        let hw = test_hw();
        let oid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let raw = json!([
            { "type": "file", "path": "Qwen3-8B-Q4_K_M-00001-of-00002.gguf", "lfs": { "size": 2_500_000_000u64, "oid": oid } },
            { "type": "file", "path": "Qwen3-8B-Q4_K_M-00002-of-00002.gguf", "lfs": { "size": 2_700_000_000u64 } },
            { "type": "file", "path": "Qwen3-8B-Q8_0.gguf", "size": 8_500_000_000u64 },
            { "type": "file", "path": "Qwen3-8B-IQ4_XS.gguf", "size": 4_600_000_000u64 },
            { "type": "file", "path": "mmproj-model-q8_0.gguf", "size": 400_000_000u64 },
            { "type": "file", "path": "mmproj-model-f16.gguf", "size": 600_000_000u64 },
            { "type": "file", "path": "README.md", "size": 1000u64 }
        ]);
        let variants = parse_hf_tree_json("Qwen/Qwen3-8B-GGUF", DEFAULT_HF_MIRROR_CN, &raw, &hw);
        assert_eq!(variants.len(), 3);
        let q4 = &variants[0];
        assert_eq!(q4.quant_label, "Q4_K_M");
        assert!(q4.is_sharded);
        assert_eq!(q4.shard_count, 2);
        // Total includes both shards (2.5G + 2.7G) + selected mmproj-model-f16.gguf (0.6G) = 5.8G
        let expected_sum = q4
            .files
            .iter()
            .fold(0u64, |acc, f| acc.saturating_add(f.size_bytes));
        assert_eq!(expected_sum, 5_800_000_000);
        assert_eq!(q4.size_bytes, 5_800_000_000);
        assert_eq!(q4.size_bytes, expected_sum);
        assert_eq!(
            q4.memory_fit.estimated_peak_bytes,
            evaluate_memory_fit(5_800_000_000, 4096, &hw).estimated_peak_bytes
        );
        assert_eq!(q4.pull_ref, "hf.co/Qwen/Qwen3-8B-GGUF:Q4_K_M");
        assert!(q4.download_urls[0].starts_with("https://hf-mirror.com/"));
        assert_eq!(q4.files[0].sha256.as_deref(), Some(oid));
        assert!(q4.files[0].fallback_url.as_deref().unwrap().starts_with("https://huggingface.co/"));
        // Best mmproj selected (F16 preferred over Q8_0)
        assert_eq!(q4.companion_files.len(), 1);
        assert_eq!(q4.companion_files[0].path, "mmproj-model-f16.gguf");
        assert_eq!(q4.files.len(), 3);

        // Shared estimate helper: known files override undersized request estimate
        assert_eq!(
            compute_estimated_total_bytes(&q4.files, Some(5_200_000_000)),
            Some(5_800_000_000)
        );
        let mut partial = q4.files.clone();
        partial[2].size_bytes = 0;
        assert_eq!(
            compute_estimated_total_bytes(&partial, Some(6_000_000_000)),
            Some(6_000_000_000)
        );
        assert_eq!(
            compute_estimated_total_bytes(&partial, Some(1_000_000_000)),
            Some(5_200_000_000)
        );
        assert_eq!(
            compute_estimated_total_bytes(&[], Some(42)),
            Some(42)
        );
    }

    #[test]
    fn persisted_jobs_reconcile_to_paused_and_strip_signed_queries() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = crate::paths::AppPaths::from_roots(
            tmp.path().join("cfg"),
            tmp.path().join("data"),
            tmp.path().join("cache"),
            tmp.path().join("run"),
        );
        let _ = paths.ensure_dirs();
        let staging = paths.model_pulls_dir.join("job-1");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(staging.join("0_model.gguf"), vec![0u8; 4096]).unwrap();
        std::fs::write(staging.join("0_model.gguf.aria2"), vec![0u8; 64]).unwrap();

        let persisted = vec![PersistedJobRecord {
            job: ModelDownloadJob {
                id: "job-1".to_string(),
                pull_ref: "hf.co/Test/Model:Q4_K_M".to_string(),
                source: ModelSource::Huggingface,
                mode: DownloadMode::MirrorDirectImport,
                state: DownloadJobState::Pulling,
                status_text: Some("Downloading".to_string()),
                completed_bytes: 0,
                total_bytes: 8192,
                bytes_per_sec: 100.0,
                eta_seconds: Some(80),
                error_message: None,
                engine: Some("aria2".to_string()),
                connections: Some(8),
                resumable: Some(true),
                error_code: None,
                aria2_gid: Some("abcd".to_string()),
                bitfield: None,
                num_pieces: None,
                file_count: Some(1),
                current_file_index: Some(0),
            },
            request: PullRequest {
                pull_ref: "hf.co/Test/Model:Q4_K_M".to_string(),
                source: ModelSource::Huggingface,
                mode: Some(DownloadMode::MirrorDirectImport),
                estimated_bytes: Some(8192),
                download_urls: vec!["https://cdn.example/m.gguf?X-Amz-Signature=secret999&token=abc".to_string()],
                files: Vec::new(),
                repo_id: Some("Test/Model".to_string()),
                mirror_url: None,
                local_tag: None,
            },
            aria2_gids: vec!["abcd".to_string()],
        }];
        std::fs::write(
            &paths.download_jobs_file,
            serde_json::to_vec_pretty(&persisted).unwrap(),
        )
        .unwrap();

        let loaded = load_persisted_jobs(&paths);
        let entry = loaded.get("job-1").expect("job-1 loaded");
        assert_eq!(entry.job.state, DownloadJobState::Paused);
        assert_eq!(entry.job.completed_bytes, 4096);
        assert_eq!(entry.job.bytes_per_sec, 0.0);
        let disk_raw = std::fs::read_to_string(&paths.download_jobs_file).unwrap();
        assert!(!disk_raw.contains("secret999"));
        assert!(!disk_raw.contains("X-Amz-Signature"));
    }

    #[test]
    fn parses_modelscope_files_and_refs() {
        let hw = test_hw();
        let raw = json!({
            "Data": {
                "Files": [
                    { "Type": "blob", "Path": "qwen3-4b-q4_k_m.gguf", "Size": 2_500_000_000u64 },
                    { "Type": "tree", "Path": "subdir", "Size": 0 }
                ]
            }
        });
        let variants = parse_modelscope_files_json("Qwen/Qwen3-4B-GGUF", &raw, &hw);
        assert_eq!(variants.len(), 1);
        assert_eq!(variants[0].pull_ref, "modelscope.cn/Qwen/Qwen3-4B-GGUF:Q4_K_M");
        assert_eq!(variants[0].size_bytes, 2_500_000_000);
    }

    #[test]
    fn throttles_progress_events_at_5hz_max() {
        let mut t = ProgressThrottler::new(PROGRESS_THROTTLE_INTERVAL);
        let base = Instant::now();
        assert!(t.should_emit(base, false));
        assert!(!t.should_emit(base + Duration::from_millis(50), false));
        assert!(!t.should_emit(base + Duration::from_millis(199), false));
        assert!(t.should_emit(base + Duration::from_millis(200), false));
        assert!(t.should_emit(base + Duration::from_millis(210), true));
    }

    #[test]
    fn parses_ollama_library_html_with_variants_and_tags() {
        let hw = test_hw();
        let html = r#"
        <ul>
          <li class="flex items-baseline border-b border-neutral-200 py-6">
            <a href="/library/llama3.1" class="group w-full space-y-5">
              <div title="llama3.1" class="flex flex-col">
                <h2><div class="flex"><span class="group-hover:underline truncate">llama3.1</span></div></h2>
                <p class="max-w-lg break-words text-neutral-800">Llama 3.1 from Meta &amp; partners.</p>
              </div>
              <div class="flex flex-col">
                <div class="flex flex-wrap">
                  <span class="rounded-md bg-indigo-50 px-2">tools</span>
                  <span class="rounded-md bg-[#ddf4ff] px-2">8b</span>
                  <span class="rounded-md bg-[#ddf4ff] px-2">70b</span>
                </div>
                <p class="flex">
                  <span><span>122M</span><span>&nbsp;Pulls</span></span>
                  <span><span>Updated&nbsp;</span><span>2 years ago</span></span>
                </p>
              </div>
            </a>
          </li>
          <li class="flex items-baseline border-b border-neutral-200 py-6">
            <a href="/library/nomic-embed-text" class="group w-full">
              <div title="nomic-embed-text">
                <h2><span class="group-hover:underline truncate">nomic-embed-text</span></h2>
                <p class="max-w-lg">High-performing embedding model.</p>
              </div>
              <div>
                <span class="rounded-md bg-indigo-50 px-2">embedding</span>
                <p><span><span>101.5M</span><span>&nbsp;Pulls</span></span></p>
              </div>
            </a>
          </li>
          <li class="flex items-baseline border-b border-neutral-200 py-6">
            <a href="/library/mixtral" class="group w-full">
              <div title="mixtral">
                <h2><span class="group-hover:underline truncate">mixtral</span></h2>
                <p class="max-w-lg">Mixture of experts.</p>
              </div>
              <div>
                <span class="rounded-md bg-[#ddf4ff] px-2">8x7b</span>
                <span class="rounded-md bg-[#ddf4ff] px-2">cloud</span>
                <p><span><span>523.4K</span><span>&nbsp;Pulls</span></span></p>
              </div>
            </a>
          </li>
        </ul>"#;

        let models = parse_ollama_library_html(html, &hw);
        assert_eq!(models.len(), 3);

        assert_eq!(models[0].repo_id, "llama3.1");
        assert_eq!(models[0].summary, "Llama 3.1 from Meta & partners.");
        assert_eq!(models[0].downloads, 122_000_000);
        assert_eq!(models[0].updated_at.as_deref(), Some("2 years ago"));
        assert!(models[0].tags.contains(&"tools".to_string()));
        assert!(models[0].tags.contains(&"recommended".to_string()));
        assert_eq!(models[0].variants.len(), 2);
        assert_eq!(models[0].variants[0].pull_ref, "llama3.1:8b");
        assert_eq!(models[0].variants[1].pull_ref, "llama3.1:70b");

        assert_eq!(models[1].repo_id, "nomic-embed-text");
        assert_eq!(models[1].downloads, 101_500_000);
        assert!(models[1].tags.contains(&"embedding".to_string()));
        assert_eq!(models[1].variants.len(), 1);
        assert_eq!(models[1].variants[0].pull_ref, "nomic-embed-text:latest");

        assert_eq!(models[2].repo_id, "mixtral");
        assert_eq!(models[2].downloads, 523_400);
        assert_eq!(models[2].variants.len(), 1); // cloud skipped
        assert_eq!(models[2].variants[0].quant_label, "8x7b");
    }

    #[test]
    fn parses_ollama_tags_html_with_exact_sizes_and_context() {
        let hw = test_hw();
        let html = r#"
        <div class="group px-4 py-3">
          <a href="/library/qwen3:latest">qwen3:latest</a>
          <span>500a1f067a9f • 5.2GB • 40K context window • Text input</span>
          <a href="/library/qwen3:latest">qwen3:latest</a>
        </div>
        <div class="group px-4 py-3">
          <a href="/library/qwen3:4b">qwen3:4b</a>
          <span>abc123 • 2.5GB • 256K context window • Text input</span>
        </div>
        <div class="group px-4 py-3">
          <a href="/library/qwen3:0.6b">qwen3:0.6b</a>
          <span>7df6b6 • 523MB • 40K context window • Text input</span>
        </div>
        <div class="group px-4 py-3">
          <a href="/library/qwen3:cloud">qwen3:cloud</a>
          <span>cloud • - • 128K context window</span>
        </div>"#;

        let variants = parse_ollama_tags_html("qwen3", html, &hw);
        assert_eq!(variants.len(), 3);
        assert_eq!(variants[0].pull_ref, "qwen3:latest");
        assert_eq!(variants[0].context_window.as_deref(), Some("40K"));
        assert_eq!(variants[1].pull_ref, "qwen3:4b");
        assert_eq!(variants[1].quant_label, "4b");
        assert_eq!(variants[1].context_window.as_deref(), Some("256K"));
        assert!(variants[1].size_bytes > 2_600_000_000);
        assert_eq!(variants[2].quant_label, "0.6b");
        assert!(variants[2].size_bytes > 500_000_000 && variants[2].size_bytes < 600_000_000);
    }

    #[test]
    fn parses_modelscope_dolphin_json_and_subdirectory_ggufs() {
        let root = json!({
            "Code": 200,
            "Data": {
                "Model": {
                    "TotalCount": 21885,
                    "Models": [
                        {
                            "Path": "unsloth",
                            "Name": "Qwen4-35B-A3B-GGUF",
                            "ChineseName": "",
                            "DisplayName": null,
                            "Downloads": 3883896,
                            "Description": "",
                            "Tags": ["unsloth", "qwen", "gguf"],
                            "LastUpdatedTime": 1796820272
                        },
                        {
                            "Path": "Qwen",
                            "Name": "Qwen3-4B-GGUF",
                            "ChineseName": "通义千问3 4B",
                            "Downloads": 12000,
                            "Description": "Compact Chinese/English GGUF",
                            "Tags": ["qwen3", "gguf"]
                        }
                    ]
                }
            }
        });
        let (items, total) = parse_modelscope_dolphin_json(&root).unwrap();
        assert_eq!(total, 21885);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].repo_id, "unsloth/Qwen4-35B-A3B-GGUF");
        assert_eq!(items[0].downloads, 3883896);
        assert_eq!(items[0].summary, "modelscope.cn/unsloth/Qwen4-35B-A3B-GGUF");
        assert!(items[0].updated_at.is_some());
        assert_eq!(items[1].title, "通义千问3 4B");

        let hw = test_hw();
        let files_root = json!({
            "Data": {
                "Files": [
                    { "Type": "tree", "Path": "BF16", "Size": 0 },
                    { "Type": "blob", "Path": "BF16/Qwen4-35B-A3B-BF16-00001-of-00002.gguf", "Size": 10_000_000_000u64 },
                    { "Type": "blob", "Path": "BF16/Qwen4-35B-A3B-BF16-00002-of-00002.gguf", "Size": 12_000_000_000u64 },
                    { "Type": "blob", "Path": "UD-Q4_K_XL/Qwen4-35B-A3B-UD-Q4_K_XL.gguf", "Size": 20_000_000_000u64 }
                ]
            }
        });
        let variants = parse_modelscope_files_json("unsloth/Qwen4-35B-A3B-GGUF", &files_root, &hw);
        assert_eq!(variants.len(), 2);
        assert_eq!(variants[0].quant_label, "UD-Q4_K_XL");
        assert_eq!(variants[1].quant_label, "BF16");
        assert!(variants[1].is_sharded);
        assert_eq!(variants[1].shard_count, 2);
        assert_eq!(variants[1].size_bytes, 22_000_000_000);
    }

    #[test]
    fn builds_hf_empty_query_url_without_qwen3_lock_and_paginates() {
        let popular_url = build_hf_search_url("https://huggingface.co/", "", ModelSortOrder::Popular, 31);
        assert_eq!(
            popular_url,
            "https://huggingface.co/api/models?filter=gguf&sort=downloads&direction=-1&limit=31"
        );
        assert!(!popular_url.contains("search="));
        assert!(!popular_url.contains("qwen3"));

        let newest_q = build_hf_search_url("https://hf-mirror.com", "deepseek", ModelSortOrder::Newest, 61);
        assert_eq!(
            newest_q,
            "https://hf-mirror.com/api/models?search=deepseek&filter=gguf&sort=lastModified&direction=-1&limit=61"
        );

        let raw = json!([
            { "id": "unsloth/Qwen4-35B-A3B-GGUF", "downloads": 500000, "lastModified": "2026-12-20T00:00:00Z", "tags": ["gguf"] },
            { "id": "bartowski/Llama-3.3-70B-GGUF", "downloads": 300000, "tags": ["gguf"] }
        ]);
        let parsed = parse_hf_search_json(&raw);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].author, "unsloth");
        assert_eq!(parsed[1].title, "Llama-3.3-70B-GGUF");

        let page1 = paginate_vec(parsed, 1, 1, false);
        assert_eq!(page1.total_count, 2);
        assert_eq!(page1.items.len(), 1);
        assert!(page1.has_more);
    }

    #[test]
    fn fuzzy_match_covers_normalization_acronyms_typos_and_chinese_aliases() {
        let mk = |repo: &str, title: &str, summary: &str, tags: &[&str]| RemoteModelCandidate {
            source: ModelSource::Ollama,
            repo_id: repo.to_string(),
            title: title.to_string(),
            author: "Ollama Library".to_string(),
            summary: summary.to_string(),
            downloads: 1000,
            updated_at: None,
            tags: tags.iter().map(|s| s.to_string()).collect(),
            variants: Vec::new(),
        };

        let qwen35 = mk("qwen3.5", "Qwen3.5", "Multimodal model for polish", &["vision", "tools"]);
        let qwen3 = mk("qwen3", "Qwen3", "Alibaba Qwen3 general model", &["tools", "thinking"]);
        let deepseek_r1 = mk("deepseek-r1", "DeepSeek-R1", "Open reasoning model", &["thinking"]);
        let llama32 = mk("llama3.2", "Llama 3.2", "Meta Llama 3.2 model", &["tools"]);
        let hy_mt = mk("hy-mt1.5", "HY-MT1.5", "Tencent multilingual translation", &["translation"]);

        assert!(fuzzy_match_score(&qwen35, "qwen35").is_some());
        assert!(fuzzy_match_score(&qwen3, "qw3").is_some());
        assert!(fuzzy_match_score(&deepseek_r1, "dsr1").is_some());
        assert!(fuzzy_match_score(&deepseek_r1, "deepsek").is_some());
        assert!(fuzzy_match_score(&llama32, "lamma").is_some());
        assert!(fuzzy_match_score(&qwen35, "千问").is_some());
        assert!(fuzzy_match_score(&hy_mt, "翻译").is_some());
        assert!(fuzzy_match_score(&qwen35, "视觉").is_some());
        assert!(fuzzy_match_score(&llama32, "视觉").is_none());

        // Exact prefix ranks above typo match
        assert!(
            fuzzy_match_score(&deepseek_r1, "deepseek").unwrap()
                > fuzzy_match_score(&deepseek_r1, "deepsek").unwrap()
        );
        assert_eq!(expand_remote_query("千问"), "qwen");
        assert_eq!(expand_remote_query("deepsek"), "deepseek");
    }

    fn make_test_manager(
        tmp: &Path,
        ollama_host: String,
    ) -> (
        AppPaths,
        Arc<RwLock<crate::RuntimeConfig>>,
        DownloadManager,
        broadcast::Receiver<DaemonEvent>,
    ) {
        let paths = AppPaths::from_roots(
            tmp.join("cfg"),
            tmp.join("data"),
            tmp.join("cache"),
            tmp.join("run"),
        );
        let _ = paths.ensure_dirs();
        let mut cfg = crate::RuntimeConfig::default();
        cfg.host_url = ollama_host;
        cfg.aria2_enabled = false;
        let cfg_arc = Arc::new(RwLock::new(cfg));
        let (events, rx) = broadcast::channel(128);
        let backend = OllamaBackend::new(paths.clone(), cfg_arc.clone(), events.clone());
        let aria2 = Aria2RpcClient::new(paths.clone());
        let manager = DownloadManager::new(backend, aria2, events);
        (paths, cfg_arc, manager, rx)
    }

    #[test]
    fn load_persisted_jobs_dedups_part_files_protects_sparse_aria2_and_heals_completed_total() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_roots(
            tmp.path().join("cfg"),
            tmp.path().join("data"),
            tmp.path().join("cache"),
            tmp.path().join("run"),
        );
        let _ = paths.ensure_dirs();

        // Case B staging: finished 0_main.gguf + finished 1_mmproj.gguf (no .aria2) + stale 1_mmproj.gguf.part
        let st_b = paths.model_pulls_dir.join("job-dedup");
        std::fs::create_dir_all(&st_b).unwrap();
        std::fs::write(st_b.join("0_main.gguf"), vec![1u8; 10_000]).unwrap();
        std::fs::write(st_b.join("1_mmproj.gguf"), vec![2u8; 4_000]).unwrap();
        std::fs::write(st_b.join("1_mmproj.gguf.part"), vec![3u8; 2_500]).unwrap();

        // Case C staging: sparse aria2 file with persisted completed_bytes > 0
        let st_c = paths.model_pulls_dir.join("job-sparse");
        std::fs::create_dir_all(&st_c).unwrap();
        std::fs::write(st_c.join("0_model.gguf"), vec![0u8; 10_000]).unwrap();
        std::fs::write(st_c.join("0_model.gguf.aria2"), vec![0u8; 64]).unwrap();

        let main_sz = 15_686_273_120u64;
        let mmproj_sz = 3_852_786_720u64;
        let real_total = main_sz + mmproj_sz; // 19_539_059_840

        let records = vec![
            // Case A: Muse-Glimmer completed record with undersized total_bytes
            PersistedJobRecord {
                job: ModelDownloadJob {
                    id: "job-heal".to_string(),
                    pull_ref: "modelscope.cn/unsloth/Muse-Glimmer-1.5-30B-GGUF:UD-Q4_K_XL".to_string(),
                    source: ModelSource::Modelscope,
                    mode: DownloadMode::MirrorDirectImport,
                    state: DownloadJobState::Completed,
                    status_text: Some("Completed".to_string()),
                    completed_bytes: main_sz,
                    total_bytes: main_sz,
                    bytes_per_sec: 0.0,
                    eta_seconds: Some(0),
                    error_message: None,
                    engine: Some("reqwest".to_string()),
                    connections: None,
                    resumable: Some(true),
                    error_code: None,
                    aria2_gid: None,
                    bitfield: None,
                    num_pieces: None,
                    file_count: Some(2),
                    current_file_index: Some(1),
                },
                request: PullRequest {
                    pull_ref: "modelscope.cn/unsloth/Muse-Glimmer-1.5-30B-GGUF:UD-Q4_K_XL".to_string(),
                    source: ModelSource::Modelscope,
                    mode: Some(DownloadMode::MirrorDirectImport),
                    estimated_bytes: Some(main_sz),
                    download_urls: vec!["https://example.com/main.gguf".to_string()],
                    files: vec![
                        DownloadFileSpec {
                            path: "main.gguf".to_string(),
                            download_url: "https://example.com/main.gguf".to_string(),
                            fallback_url: None,
                            size_bytes: main_sz,
                            sha256: None,
                            is_companion: false,
                        },
                        DownloadFileSpec {
                            path: "mmproj.gguf".to_string(),
                            download_url: "https://example.com/mmproj.gguf".to_string(),
                            fallback_url: None,
                            size_bytes: mmproj_sz,
                            sha256: None,
                            is_companion: true,
                        },
                    ],
                    repo_id: None,
                    mirror_url: None,
                    local_tag: None,
                },
                aria2_gids: Vec::new(),
            },
            // Case B: Dedup X + X.part
            PersistedJobRecord {
                job: ModelDownloadJob {
                    id: "job-dedup".to_string(),
                    pull_ref: "hf.co/Test/Dedup:Q4_K_M".to_string(),
                    source: ModelSource::Huggingface,
                    mode: DownloadMode::MirrorDirectImport,
                    state: DownloadJobState::Paused,
                    status_text: None,
                    completed_bytes: 0,
                    total_bytes: 20_000,
                    bytes_per_sec: 0.0,
                    eta_seconds: None,
                    error_message: None,
                    engine: Some("reqwest".to_string()),
                    connections: None,
                    resumable: Some(true),
                    error_code: None,
                    aria2_gid: None,
                    bitfield: None,
                    num_pieces: None,
                    file_count: Some(2),
                    current_file_index: Some(1),
                },
                request: PullRequest {
                    pull_ref: "hf.co/Test/Dedup:Q4_K_M".to_string(),
                    source: ModelSource::Huggingface,
                    mode: Some(DownloadMode::MirrorDirectImport),
                    estimated_bytes: Some(20_000),
                    download_urls: Vec::new(),
                    files: Vec::new(),
                    repo_id: None,
                    mirror_url: None,
                    local_tag: None,
                },
                aria2_gids: Vec::new(),
            },
            // Case C: Sparse aria2 protection
            PersistedJobRecord {
                job: ModelDownloadJob {
                    id: "job-sparse".to_string(),
                    pull_ref: "hf.co/Test/Sparse:Q4_K_M".to_string(),
                    source: ModelSource::Huggingface,
                    mode: DownloadMode::MirrorDirectImport,
                    state: DownloadJobState::Pulling,
                    status_text: None,
                    completed_bytes: 2_000,
                    total_bytes: 12_000,
                    bytes_per_sec: 0.0,
                    eta_seconds: None,
                    error_message: None,
                    engine: Some("aria2".to_string()),
                    connections: None,
                    resumable: Some(true),
                    error_code: None,
                    aria2_gid: None,
                    bitfield: None,
                    num_pieces: None,
                    file_count: Some(1),
                    current_file_index: Some(0),
                },
                request: PullRequest {
                    pull_ref: "hf.co/Test/Sparse:Q4_K_M".to_string(),
                    source: ModelSource::Huggingface,
                    mode: Some(DownloadMode::MirrorDirectImport),
                    estimated_bytes: Some(12_000),
                    download_urls: Vec::new(),
                    files: Vec::new(),
                    repo_id: None,
                    mirror_url: None,
                    local_tag: None,
                },
                aria2_gids: Vec::new(),
            },
            // Case D: Clamp completed_bytes <= total_bytes when no files metadata exists
            PersistedJobRecord {
                job: ModelDownloadJob {
                    id: "job-clamp".to_string(),
                    pull_ref: "hf.co/Test/Clamp:Q4_K_M".to_string(),
                    source: ModelSource::Huggingface,
                    mode: DownloadMode::MirrorDirectImport,
                    state: DownloadJobState::Paused,
                    status_text: None,
                    completed_bytes: 9_000,
                    total_bytes: 5_000,
                    bytes_per_sec: 0.0,
                    eta_seconds: None,
                    error_message: None,
                    engine: Some("reqwest".to_string()),
                    connections: None,
                    resumable: Some(true),
                    error_code: None,
                    aria2_gid: None,
                    bitfield: None,
                    num_pieces: None,
                    file_count: Some(1),
                    current_file_index: Some(0),
                },
                request: PullRequest {
                    pull_ref: "hf.co/Test/Clamp:Q4_K_M".to_string(),
                    source: ModelSource::Huggingface,
                    mode: Some(DownloadMode::MirrorDirectImport),
                    estimated_bytes: Some(5_000),
                    download_urls: Vec::new(),
                    files: Vec::new(),
                    repo_id: None,
                    mirror_url: None,
                    local_tag: None,
                },
                aria2_gids: Vec::new(),
            },
        ];
        std::fs::write(
            &paths.download_jobs_file,
            serde_json::to_vec_pretty(&records).unwrap(),
        )
        .unwrap();

        let loaded = load_persisted_jobs(&paths);
        let heal = loaded.get("job-heal").unwrap();
        assert_eq!(heal.job.total_bytes, real_total);
        assert_eq!(heal.job.completed_bytes, real_total);
        assert_eq!(heal.request.estimated_bytes, Some(real_total));

        let dedup = loaded.get("job-dedup").unwrap();
        assert_eq!(dedup.job.completed_bytes, 14_000);

        let sparse = loaded.get("job-sparse").unwrap();
        assert_eq!(sparse.job.state, DownloadJobState::Paused);
        assert_eq!(sparse.job.completed_bytes, 2_000);

        let clamp = loaded.get("job-clamp").unwrap();
        assert_eq!(clamp.job.completed_bytes, 5_000);

        let persisted_after = std::fs::read_to_string(&paths.download_jobs_file).unwrap();
        assert!(persisted_after.contains(&real_total.to_string()));
    }

    #[tokio::test]
    async fn reqwest_fallback_syncs_total_from_headers_and_computes_session_resume_speed() {
        assert_eq!(parse_content_range_total("bytes 100-199/500"), Some(500));
        assert_eq!(parse_content_range_total("bytes */500"), Some(500));
        assert_eq!(parse_content_range_total("bytes 0-10/*"), None);
        assert_eq!(parse_content_range_total("invalid"), None);

        let existing_len = 256 * 1024usize;
        let tail_len = 1024usize;
        let full_len = existing_len + tail_len;
        let full_data: Vec<u8> = (0..full_len).map(|i| (i % 251) as u8).collect();
        let data_for_srv = Arc::new(full_data.clone());

        let app = axum::Router::new().route(
            "/blob.gguf",
            axum::routing::get({
                let data_for_srv = data_for_srv.clone();
                move |headers: axum::http::HeaderMap| {
                    let data = data_for_srv.clone();
                    async move {
                        if let Some(range) = headers.get(axum::http::header::RANGE).and_then(|v| v.to_str().ok()) {
                            let start = range
                                .strip_prefix("bytes=")
                                .and_then(|r| r.split('-').next())
                                .and_then(|s| s.parse::<usize>().ok())
                                .unwrap_or(0);
                            let slice = data[start..].to_vec();
                            let half = slice.len() / 2;
                            let first = slice[..half].to_vec();
                            let second = slice[half..].to_vec();
                            let total = data.len();
                            let stream = futures_util::stream::unfold(
                                (0u8, first, second),
                                |(step, a, b)| async move {
                                    match step {
                                        0 => Some((Ok::<Vec<u8>, std::io::Error>(a), (1, Vec::new(), b))),
                                        1 => {
                                            tokio::time::sleep(Duration::from_millis(220)).await;
                                            Some((Ok::<Vec<u8>, std::io::Error>(b), (2, Vec::new(), Vec::new())))
                                        }
                                        _ => None,
                                    }
                                },
                            );
                            let content_range = format!("bytes {start}-{}/{total}", total - 1);
                            axum::response::Response::builder()
                                .status(206)
                                .header(axum::http::header::CONTENT_RANGE, content_range)
                                .header(axum::http::header::CONTENT_LENGTH, slice.len().to_string())
                                .body(axum::body::Body::from_stream(stream))
                                .unwrap()
                        } else {
                            axum::response::Response::builder()
                                .status(200)
                                .header(axum::http::header::CONTENT_LENGTH, data.len().to_string())
                                .body(axum::body::Body::from(data.as_ref().clone()))
                                .unwrap()
                        }
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let tmp = tempfile::tempdir().unwrap();
        let (paths, _cfg, manager, mut rx) = make_test_manager(tmp.path(), "http://127.0.0.1:1".to_string());
        let staging = paths.model_pulls_dir.join("req-test");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(staging.join("1_mmproj.gguf.part"), &full_data[..existing_len]).unwrap();

        let job_id = "req-test".to_string();
        manager.jobs.write().await.insert(
            job_id.clone(),
            JobEntry {
                job: ModelDownloadJob {
                    id: job_id.clone(),
                    pull_ref: "hf.co/Test/Resume:Q4_K_M".to_string(),
                    source: ModelSource::Huggingface,
                    mode: DownloadMode::MirrorDirectImport,
                    state: DownloadJobState::Pulling,
                    status_text: None,
                    completed_bytes: 0,
                    total_bytes: 100_000,
                    bytes_per_sec: 0.0,
                    eta_seconds: None,
                    error_message: None,
                    engine: Some("reqwest".to_string()),
                    connections: None,
                    resumable: Some(true),
                    error_code: None,
                    aria2_gid: None,
                    bitfield: None,
                    num_pieces: None,
                    file_count: Some(2),
                    current_file_index: Some(1),
                },
                request: PullRequest {
                    pull_ref: "hf.co/Test/Resume:Q4_K_M".to_string(),
                    source: ModelSource::Huggingface,
                    mode: Some(DownloadMode::MirrorDirectImport),
                    estimated_bytes: Some(100_000),
                    download_urls: Vec::new(),
                    files: Vec::new(),
                    repo_id: None,
                    mirror_url: None,
                    local_tag: None,
                },
                aria2_gids: Vec::new(),
                cancel_flag: Arc::new(AtomicBool::new(false)),
                delete_partial: Arc::new(AtomicBool::new(false)),
                exec_lock: Arc::new(tokio::sync::Mutex::new(())),
            },
        );

        let aggregate_bytes = 500_000u64;
        let cancel_flag = AtomicBool::new(false);
        let delete_partial = AtomicBool::new(false);
        let got = manager
            .download_file_via_reqwest(
                &job_id,
                &format!("http://{addr}/blob.gguf"),
                &staging,
                "1_mmproj.gguf",
                None,
                1,
                2,
                aggregate_bytes,
                100_000,
                &cancel_flag,
                &delete_partial,
            )
            .await
            .unwrap();
        assert_eq!(got, full_len as u64);

        let expected_total = aggregate_bytes + full_len as u64;
        let mut saw_event = false;
        let mut max_bps = 0.0f64;
        while let Ok(evt) = rx.try_recv() {
            if let DaemonEvent::DownloadJob(j) = evt {
                if j.id == job_id {
                    saw_event = true;
                    assert!(j.total_bytes >= j.completed_bytes, "total {} < done {}", j.total_bytes, j.completed_bytes);
                    assert_eq!(j.total_bytes, expected_total);
                    if j.bytes_per_sec > max_bps {
                        max_bps = j.bytes_per_sec;
                    }
                }
            }
        }
        assert!(saw_event);
        // Session wrote only 1024 B over >= 0.22s (~4.6 KB/s); inflated total/elapsed would be > 1 MB/s.
        assert!(max_bps < 50_000.0, "expected session-only resume speed, got {max_bps}");

        let final_job = manager.jobs.read().await.get(&job_id).unwrap().job.clone();
        assert_eq!(final_job.total_bytes, expected_total);
        assert_eq!(final_job.completed_bytes, expected_total);

        srv.abort();
    }

    #[tokio::test]
    async fn pause_resume_serializes_job_execution_and_fallback_reuses_complete_file_without_redownload() {
        use std::sync::atomic::AtomicUsize;

        // Shared mock Ollama backend
        let ollama_app = axum::Router::new()
            .route("/api/version", axum::routing::get(|| async { axum::Json(json!({ "version": "0.40.0" })) }))
            .route("/api/blobs/{digest}", axum::routing::head(|| async { axum::http::StatusCode::OK }))
            .route("/api/create", axum::routing::post(|| async { "{\"status\":\"success\"}\n" }));
        let ollama_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ollama_addr = ollama_listener.local_addr().unwrap();
        let ollama_srv = tokio::spawn(async move {
            let _ = axum::serve(ollama_listener, ollama_app).await;
        });

        // Subtest A: Pause/resume serializes run_job and keeps real aggregate total
        struct ActiveGuard(Arc<AtomicUsize>);
        impl Drop for ActiveGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let active_dl = Arc::new(AtomicUsize::new(0));
        let max_concurrent_dl = Arc::new(AtomicUsize::new(0));
        let main_req_count = Arc::new(AtomicUsize::new(0));
        let main_bytes = Arc::new(vec![0x41u8; 4096]);
        let mmproj_bytes = Arc::new(vec![0x42u8; 2048]);
        let first_started = Arc::new(tokio::sync::Notify::new());
        let release_first = Arc::new(tokio::sync::Notify::new());

        let file_app = axum::Router::new()
            .route(
                "/main.gguf",
                axum::routing::head({
                    let len = main_bytes.len();
                    move || async move {
                        axum::response::Response::builder()
                            .status(200)
                            .header(axum::http::header::CONTENT_LENGTH, len.to_string())
                            .body(axum::body::Body::empty())
                            .unwrap()
                    }
                })
                .get({
                    let active_dl = active_dl.clone();
                    let max_concurrent_dl = max_concurrent_dl.clone();
                    let main_req_count = main_req_count.clone();
                    let main_bytes = main_bytes.clone();
                    let first_started = first_started.clone();
                    let release_first = release_first.clone();
                    move || {
                        let active_dl = active_dl.clone();
                        let max_concurrent_dl = max_concurrent_dl.clone();
                        let main_req_count = main_req_count.clone();
                        let main_bytes = main_bytes.clone();
                        let first_started = first_started.clone();
                        let release_first = release_first.clone();
                        async move {
                            let req_num = main_req_count.fetch_add(1, Ordering::SeqCst) + 1;
                            let cur = active_dl.fetch_add(1, Ordering::SeqCst) + 1;
                            max_concurrent_dl.fetch_max(cur, Ordering::SeqCst);
                            let guard = ActiveGuard(active_dl);
                            if req_num == 1 {
                                first_started.notify_waiters();
                                release_first.notified().await;
                            }
                            let half = main_bytes.len() / 2;
                            let a = main_bytes[..half].to_vec();
                            let b = main_bytes[half..].to_vec();
                            let stream = futures_util::stream::unfold(
                                (0u8, a, b, guard),
                                |(step, x, y, g)| async move {
                                    match step {
                                        0 => Some((Ok::<Vec<u8>, std::io::Error>(x), (1, Vec::new(), y, g))),
                                        1 => Some((Ok::<Vec<u8>, std::io::Error>(y), (2, Vec::new(), Vec::new(), g))),
                                        _ => None,
                                    }
                                },
                            );
                            axum::response::Response::builder()
                                .status(200)
                                .header(axum::http::header::CONTENT_LENGTH, main_bytes.len().to_string())
                                .body(axum::body::Body::from_stream(stream))
                                .unwrap()
                        }
                    }
                }),
            )
            .route(
                "/mmproj.gguf",
                axum::routing::head({
                    let len = mmproj_bytes.len();
                    move || async move {
                        axum::response::Response::builder()
                            .status(200)
                            .header(axum::http::header::CONTENT_LENGTH, len.to_string())
                            .body(axum::body::Body::empty())
                            .unwrap()
                    }
                })
                .get({
                    let mmproj_bytes = mmproj_bytes.clone();
                    move || {
                        let body = mmproj_bytes.as_ref().clone();
                        async move {
                            axum::response::Response::builder()
                                .status(200)
                                .header(axum::http::header::CONTENT_LENGTH, body.len().to_string())
                                .body(axum::body::Body::from(body))
                                .unwrap()
                        }
                    }
                }),
            );
        let file_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let file_addr = file_listener.local_addr().unwrap();
        let file_srv = tokio::spawn(async move {
            let _ = axum::serve(file_listener, file_app).await;
        });

        let tmp_a = tempfile::tempdir().unwrap();
        let (_paths_a, _cfg_a, manager_a, _rx_a) =
            make_test_manager(tmp_a.path(), format!("http://{ollama_addr}"));
        let job = manager_a
            .enqueue_pull(PullRequest {
                pull_ref: "modelscope.cn/test/Serial:Q4_K_M".to_string(),
                source: ModelSource::Modelscope,
                mode: Some(DownloadMode::MirrorDirectImport),
                // Intentionally undersized estimate (< 6144) with unknown companion size_bytes=0
                estimated_bytes: Some(4096),
                download_urls: Vec::new(),
                files: vec![
                    DownloadFileSpec {
                        path: "main.gguf".to_string(),
                        download_url: format!("http://{file_addr}/main.gguf"),
                        fallback_url: None,
                        size_bytes: 4096,
                        sha256: None,
                        is_companion: false,
                    },
                    DownloadFileSpec {
                        path: "mmproj.gguf".to_string(),
                        download_url: format!("http://{file_addr}/mmproj.gguf"),
                        fallback_url: None,
                        size_bytes: 0,
                        sha256: None,
                        is_companion: true,
                    },
                ],
                repo_id: None,
                mirror_url: None,
                local_tag: Some("test-serial:q4".to_string()),
            })
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(3), first_started.notified())
            .await
            .unwrap();
        manager_a.cancel_job(&job.id, false).await.unwrap();
        manager_a.resume_job(&job.id).await.unwrap();
        // While run 1 is still held inside /main.gguf, run 2 MUST wait on exec_lock.
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(main_req_count.load(Ordering::SeqCst), 1);
        assert_eq!(active_dl.load(Ordering::SeqCst), 1);
        release_first.notify_waiters();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let cur = manager_a.jobs.read().await.get(&job.id).unwrap().job.clone();
            if cur.state == DownloadJobState::Completed {
                assert_eq!(cur.total_bytes, 6144);
                assert_eq!(cur.completed_bytes, 6144);
                break;
            }
            if cur.state == DownloadJobState::Failed {
                panic!("job failed unexpectedly: {:?}", cur.error_message);
            }
            assert!(tokio::time::Instant::now() < deadline, "timed out waiting for job, state={:?}", cur.state);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(max_concurrent_dl.load(Ordering::SeqCst), 1);

        // Subtest B & C: aria2 RPC error fallback reuses complete file (0 GETs) and cleans incomplete .aria2 (1 GET)
        let clip_bytes = vec![0x55u8; 1024];
        let partial_bytes = vec![0x66u8; 1024];
        let clip_gets = Arc::new(AtomicUsize::new(0));
        let partial_gets = Arc::new(AtomicUsize::new(0));
        let fb_file_app = axum::Router::new()
            .route(
                "/files/clip.gguf",
                axum::routing::head(|| async {
                    axum::response::Response::builder()
                        .status(200)
                        .header(axum::http::header::CONTENT_LENGTH, "1024")
                        .body(axum::body::Body::empty())
                        .unwrap()
                })
                .get({
                    let clip_gets = clip_gets.clone();
                    let clip_bytes = clip_bytes.clone();
                    move || {
                        clip_gets.fetch_add(1, Ordering::SeqCst);
                        let body = clip_bytes.clone();
                        async move {
                            axum::response::Response::builder()
                                .status(200)
                                .header(axum::http::header::CONTENT_LENGTH, body.len().to_string())
                                .body(axum::body::Body::from(body))
                                .unwrap()
                        }
                    }
                }),
            )
            .route(
                "/files/partial.gguf",
                axum::routing::head(|| async {
                    axum::response::Response::builder()
                        .status(200)
                        .header(axum::http::header::CONTENT_LENGTH, "1024")
                        .body(axum::body::Body::empty())
                        .unwrap()
                })
                .get({
                    let partial_gets = partial_gets.clone();
                    let partial_bytes = partial_bytes.clone();
                    move || {
                        partial_gets.fetch_add(1, Ordering::SeqCst);
                        let body = partial_bytes.clone();
                        async move {
                            axum::response::Response::builder()
                                .status(200)
                                .header(axum::http::header::CONTENT_LENGTH, body.len().to_string())
                                .body(axum::body::Body::from(body))
                                .unwrap()
                        }
                    }
                }),
            );
        let fb_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = fb_listener.local_addr().unwrap();
        let fb_srv = tokio::spawn(async move {
            let _ = axum::serve(fb_listener, fb_file_app).await;
        });

        let rpc_calls = Arc::new(tokio::sync::Mutex::new(Vec::<(String, String)>::new()));
        let aria2_app = axum::Router::new().route(
            "/jsonrpc",
            axum::routing::post({
                let rpc_calls = rpc_calls.clone();
                let clip_bytes = clip_bytes.clone();
                move |axum::Json(body): axum::Json<Value>| {
                    let rpc_calls = rpc_calls.clone();
                    let clip_bytes = clip_bytes.clone();
                    async move {
                        let method = body["method"].as_str().unwrap_or("").to_string();
                        match method.as_str() {
                            "aria2.getVersion" => axum::Json(json!({ "result": { "version": "1.37.0" } })),
                            "aria2.getGlobalStat" => axum::Json(json!({
                                "result": { "numActive": "0", "numWaiting": "0", "numStopped": "0", "downloadSpeed": "0" }
                            })),
                            "aria2.addUri" => {
                                let opts = &body["params"][2];
                                let dir = PathBuf::from(opts["dir"].as_str().unwrap_or(""));
                                let out = opts["out"].as_str().unwrap_or("");
                                if out == "0_clip.gguf" {
                                    // Simulate complete file landed + stray .part before tellStatus fails.
                                    let _ = std::fs::write(dir.join(out), &clip_bytes);
                                    let _ = std::fs::write(dir.join(format!("{out}.part")), vec![0u8; 128]);
                                    axum::Json(json!({ "result": "gid-new-1" }))
                                } else {
                                    // Simulate incomplete sparse file + .aria2 control file.
                                    let _ = std::fs::write(dir.join(out), vec![0u8; 512]);
                                    let _ = std::fs::write(dir.join(format!("{out}.aria2")), vec![0u8; 32]);
                                    axum::Json(json!({ "result": "gid-new-2" }))
                                }
                            }
                            "aria2.tellStatus" => axum::Json(json!({
                                "error": { "code": 1, "message": "transient rpc failure" }
                            })),
                            "aria2.forceRemove" | "aria2.removeDownloadResult" => {
                                let gid = body["params"][1].as_str().unwrap_or("").to_string();
                                rpc_calls.lock().await.push((method, gid));
                                axum::Json(json!({ "result": "OK" }))
                            }
                            _ => axum::Json(json!({ "result": "OK" })),
                        }
                    }
                }
            }),
        );
        let aria2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let aria2_addr = aria2_listener.local_addr().unwrap();
        let aria2_srv = tokio::spawn(async move {
            let _ = axum::serve(aria2_listener, aria2_app).await;
        });

        let tmp_b = tempfile::tempdir().unwrap();
        let (paths_b, cfg_b, manager_b, _rx_b) =
            make_test_manager(tmp_b.path(), format!("http://{ollama_addr}"));
        {
            let mut c = cfg_b.write().await;
            c.aria2_enabled = true;
            let _ = manager_b
                .aria2
                .attach_host(
                    crate::aria2::Aria2AttachRequest {
                        rpc_url: format!("http://{aria2_addr}/jsonrpc"),
                        secret: "unit-test-secret".to_string(),
                        owner: Some("test".to_string()),
                        pid: Some(123),
                    },
                    &c,
                )
                .await
                .unwrap();
        }

        // Subtest B: complete file reused without reqwest GET
        let job_b_id = "job-fb-reuse".to_string();
        let req_b = PullRequest {
            pull_ref: "hf.co/Test/Reuse:Q4_K_M".to_string(),
            source: ModelSource::Huggingface,
            mode: Some(DownloadMode::MirrorDirectImport),
            estimated_bytes: Some(1024),
            download_urls: Vec::new(),
            files: vec![DownloadFileSpec {
                path: "clip.gguf".to_string(),
                download_url: format!("http://{fb_addr}/files/clip.gguf"),
                fallback_url: None,
                size_bytes: 1024,
                sha256: None,
                is_companion: false,
            }],
            repo_id: None,
            mirror_url: None,
            local_tag: Some("test-reuse:q4".to_string()),
        };
        manager_b.jobs.write().await.insert(
            job_b_id.clone(),
            JobEntry {
                job: ModelDownloadJob {
                    id: job_b_id.clone(),
                    pull_ref: req_b.pull_ref.clone(),
                    source: ModelSource::Huggingface,
                    mode: DownloadMode::MirrorDirectImport,
                    state: DownloadJobState::Pulling,
                    status_text: None,
                    completed_bytes: 0,
                    total_bytes: 1024,
                    bytes_per_sec: 0.0,
                    eta_seconds: None,
                    error_message: None,
                    engine: Some("aria2".to_string()),
                    connections: None,
                    resumable: Some(true),
                    error_code: None,
                    aria2_gid: Some("gid-stale-0".to_string()),
                    bitfield: None,
                    num_pieces: None,
                    file_count: Some(1),
                    current_file_index: Some(0),
                },
                request: req_b.clone(),
                aria2_gids: vec!["gid-stale-0".to_string()],
                cancel_flag: Arc::new(AtomicBool::new(false)),
                delete_partial: Arc::new(AtomicBool::new(false)),
                exec_lock: Arc::new(tokio::sync::Mutex::new(())),
            },
        );
        let agg_b = manager_b
            .execute_mirror_direct(
                &job_b_id,
                &req_b,
                &req_b.pull_ref,
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
            )
            .await
            .unwrap();
        assert_eq!(agg_b, 1024);
        assert_eq!(clip_gets.load(Ordering::SeqCst), 0);
        assert!(!paths_b.model_pulls_dir.join(&job_b_id).join("0_clip.gguf.part").exists());
        assert!(manager_b.jobs.read().await.get(&job_b_id).unwrap().aria2_gids.is_empty());
        {
            let calls = rpc_calls.lock().await;
            assert!(calls.contains(&("aria2.forceRemove".to_string(), "gid-stale-0".to_string())));
            assert!(calls.contains(&("aria2.removeDownloadResult".to_string(), "gid-stale-0".to_string())));
            assert!(calls.contains(&("aria2.forceRemove".to_string(), "gid-new-1".to_string())));
            assert!(calls.contains(&("aria2.removeDownloadResult".to_string(), "gid-new-1".to_string())));
        }

        // Subtest C: incomplete file with .aria2 cleans control file and falls back to reqwest (GET == 1)
        let job_c_id = "job-fb-partial".to_string();
        let req_c = PullRequest {
            pull_ref: "hf.co/Test/Partial:Q4_K_M".to_string(),
            source: ModelSource::Huggingface,
            mode: Some(DownloadMode::MirrorDirectImport),
            estimated_bytes: Some(1024),
            download_urls: Vec::new(),
            files: vec![DownloadFileSpec {
                path: "partial.gguf".to_string(),
                download_url: format!("http://{fb_addr}/files/partial.gguf"),
                fallback_url: None,
                size_bytes: 1024,
                sha256: None,
                is_companion: false,
            }],
            repo_id: None,
            mirror_url: None,
            local_tag: Some("test-partial:q4".to_string()),
        };
        manager_b.jobs.write().await.insert(
            job_c_id.clone(),
            JobEntry {
                job: ModelDownloadJob {
                    id: job_c_id.clone(),
                    pull_ref: req_c.pull_ref.clone(),
                    source: ModelSource::Huggingface,
                    mode: DownloadMode::MirrorDirectImport,
                    state: DownloadJobState::Pulling,
                    status_text: None,
                    completed_bytes: 0,
                    total_bytes: 1024,
                    bytes_per_sec: 0.0,
                    eta_seconds: None,
                    error_message: None,
                    engine: Some("aria2".to_string()),
                    connections: None,
                    resumable: Some(true),
                    error_code: None,
                    aria2_gid: None,
                    bitfield: None,
                    num_pieces: None,
                    file_count: Some(1),
                    current_file_index: Some(0),
                },
                request: req_c.clone(),
                aria2_gids: Vec::new(),
                cancel_flag: Arc::new(AtomicBool::new(false)),
                delete_partial: Arc::new(AtomicBool::new(false)),
                exec_lock: Arc::new(tokio::sync::Mutex::new(())),
            },
        );
        let agg_c = manager_b
            .execute_mirror_direct(
                &job_c_id,
                &req_c,
                &req_c.pull_ref,
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
            )
            .await
            .unwrap();
        assert_eq!(agg_c, 1024);
        assert_eq!(partial_gets.load(Ordering::SeqCst), 1);
        assert!(manager_b.jobs.read().await.get(&job_c_id).unwrap().aria2_gids.is_empty());

        aria2_srv.abort();
        fb_srv.abort();
        file_srv.abort();
        ollama_srv.abort();
    }
}
