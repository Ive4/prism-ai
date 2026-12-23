// SPDX-License-Identifier: MIT

use crate::error::{CoreError, Result};
use crate::runtime::{infer_model_source, OllamaBackend};
use crate::types::{
    BenchmarkResult, InstalledModel, ModelShowInfo, QuickTestRequest, QuickTestStreamEvent,
    RunningModelState,
};
use futures_util::StreamExt;
use serde_json::{json, Value};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

pub async fn list_installed(backend: &OllamaBackend) -> Result<Vec<InstalledModel>> {
    let host = backend.host_url().await;
    let url = format!("{}/api/tags", host.trim_end_matches('/'));
    let resp = backend
        .loopback_client()
        .get(&url)
        .timeout(Duration::from_secs(10))
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(CoreError::OllamaApi {
            status: resp.status().as_u16(),
            message: resp.text().await.unwrap_or_default(),
        });
    }
    let root: Value = resp.json().await?;
    Ok(parse_tags_json(&root))
}

pub fn parse_tags_json(root: &Value) -> Vec<InstalledModel> {
    let Some(items) = root.get("models").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let name = item.get("name").and_then(|v| v.as_str())?;
            if name.is_empty() {
                return None;
            }
            let size_bytes = item.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            let modified_at = item
                .get("modified_at")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            let details = item.get("details");
            let parameter_size = details
                .and_then(|d| d.get("parameter_size"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            let quantization = details
                .and_then(|d| d.get("quantization_level"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            let family = details
                .and_then(|d| d.get("family"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            let mut capabilities = Vec::new();
            if let Some(caps) = item.get("capabilities").and_then(|v| v.as_array()) {
                for c in caps {
                    if let Some(s) = c.as_str() {
                        capabilities.push(s.to_string());
                    }
                }
            }
            let source = infer_model_source(name);
            Some(InstalledModel {
                id: name.to_string(),
                name: name.to_string(),
                source,
                size_bytes,
                parameter_size,
                quantization,
                family,
                context_length: None,
                capabilities,
                modified_at,
                offline_read_only: false,
            })
        })
        .collect()
}

pub async fn list_running(backend: &OllamaBackend) -> Result<Vec<RunningModelState>> {
    let host = backend.host_url().await;
    let url = format!("{}/api/ps", host.trim_end_matches('/'));
    let resp = backend
        .loopback_client()
        .get(&url)
        .timeout(Duration::from_secs(5))
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(CoreError::OllamaApi {
            status: resp.status().as_u16(),
            message: resp.text().await.unwrap_or_default(),
        });
    }
    let root: Value = resp.json().await?;
    Ok(parse_ps_json(&root))
}

pub fn parse_ps_json(root: &Value) -> Vec<RunningModelState> {
    let Some(items) = root.get("models").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let name = item.get("name").and_then(|v| v.as_str())?;
            if name.is_empty() {
                return None;
            }
            let size_bytes = item.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            let size_vram_bytes = item.get("size_vram").and_then(|v| v.as_u64()).unwrap_or(0);
            let context_length = item.get("context_length").and_then(|v| v.as_u64());
            let expires_at = item
                .get("expires_at")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            Some(RunningModelState {
                name: name.to_string(),
                size_bytes,
                size_vram_bytes,
                context_length,
                expires_at,
            })
        })
        .collect()
}

pub async fn show_model(backend: &OllamaBackend, name: &str) -> Result<ModelShowInfo> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidInput("Model name is required".to_string()));
    }
    let host = backend.host_url().await;
    let url = format!("{}/api/show", host.trim_end_matches('/'));
    let resp = backend
        .loopback_client()
        .post(&url)
        .json(&json!({ "name": trimmed }))
        .timeout(Duration::from_secs(10))
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(CoreError::OllamaApi {
            status: resp.status().as_u16(),
            message: resp.text().await.unwrap_or_default(),
        });
    }
    let root: Value = resp.json().await?;
    Ok(parse_show_json(trimmed, &root))
}

pub fn parse_show_json(name: &str, root: &Value) -> ModelShowInfo {
    let details = root.get("details");
    let family = details
        .and_then(|d| d.get("family"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let parameter_size = details
        .and_then(|d| d.get("parameter_size"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let quantization = details
        .and_then(|d| d.get("quantization_level"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let mut context_length: Option<u64> = None;
    if let Some(model_info) = root.get("model_info").and_then(|v| v.as_object()) {
        for (k, v) in model_info {
            if k.ends_with(".context_length") {
                context_length = v.as_u64();
                if context_length.is_some() {
                    break;
                }
            }
        }
    }
    let capabilities = root
        .get("capabilities")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();
    let system_prompt = root
        .get("system")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let modelfile = root
        .get("modelfile")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    ModelShowInfo {
        name: name.to_string(),
        family,
        parameter_size,
        quantization,
        context_length,
        capabilities,
        system_prompt,
        modelfile,
    }
}

pub async fn unload_model(backend: &OllamaBackend, name: &str) -> Result<()> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidInput("Model name is required".to_string()));
    }
    let host = backend.host_url().await;
    let url = format!("{}/api/generate", host.trim_end_matches('/'));
    let resp = backend
        .loopback_client()
        .post(&url)
        .json(&json!({
            "model": trimmed,
            "keep_alive": 0
        }))
        .timeout(Duration::from_secs(15))
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(CoreError::OllamaApi {
            status: resp.status().as_u16(),
            message: resp.text().await.unwrap_or_default(),
        });
    }
    Ok(())
}

pub async fn delete_model(backend: &OllamaBackend, name: &str) -> Result<()> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidInput("Model name is required".to_string()));
    }
    let host = backend.host_url().await;
    let url = format!("{}/api/delete", host.trim_end_matches('/'));
    let resp = backend
        .loopback_client()
        .delete(&url)
        .json(&json!({ "name": trimmed }))
        .timeout(Duration::from_secs(20))
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(CoreError::OllamaApi {
            status: resp.status().as_u16(),
            message: resp.text().await.unwrap_or_default(),
        });
    }
    Ok(())
}

fn build_chat_payload(req: &QuickTestRequest, include_think: bool) -> Value {
    let mut messages = Vec::new();
    if let Some(sys) = req.system_prompt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        messages.push(json!({ "role": "system", "content": sys }));
    }
    messages.push(json!({ "role": "user", "content": req.prompt }));

    let mut payload = json!({
        "model": req.model_name,
        "stream": true,
        "messages": messages,
        "options": {
            "num_ctx": req.num_ctx.clamp(512, 65536),
            "temperature": 0.2
        }
    });
    if include_think {
        payload["think"] = json!(req.thinking_enabled);
    }
    if req.unload_after {
        payload["keep_alive"] = json!(0);
    }
    payload
}

pub async fn run_quick_test_stream(
    backend: &OllamaBackend,
    req: QuickTestRequest,
    tx: mpsc::Sender<QuickTestStreamEvent>,
) -> Result<BenchmarkResult> {
    if req.model_name.trim().is_empty() || req.prompt.trim().is_empty() {
        return Err(CoreError::InvalidInput(
            "Model name and prompt are required".to_string(),
        ));
    }

    let _ = tx
        .send(QuickTestStreamEvent::Loading {
            model_name: req.model_name.clone(),
        })
        .await;

    let host = backend.host_url().await;
    let url = format!("{}/api/chat", host.trim_end_matches('/'));
    let started = Instant::now();

    let mut resp = backend
        .loopback_client()
        .post(&url)
        .json(&build_chat_payload(&req, true))
        .timeout(Duration::from_secs(180))
        .send()
        .await?;

    // Older Ollama builds or models that reject the `think` parameter return 400.
    if resp.status().as_u16() == 400 {
        let body = resp.text().await.unwrap_or_default();
        if body.to_lowercase().contains("think") {
            resp = backend
                .loopback_client()
                .post(&url)
                .json(&build_chat_payload(&req, false))
                .timeout(Duration::from_secs(180))
                .send()
                .await?;
        } else {
            return Err(CoreError::OllamaApi {
                status: 400,
                message: body,
            });
        }
    }

    if !resp.status().is_success() {
        let status = resp.status().as_u16();
        let message = resp.text().await.unwrap_or_default();
        let _ = tx
            .send(QuickTestStreamEvent::Error {
                message: message.clone(),
            })
            .await;
        return Err(CoreError::OllamaApi { status, message });
    }

    let mut stream = resp.bytes_stream();
    let mut line_buf = Vec::<u8>::new();
    let mut output_preview = String::new();
    let mut ttft_ms: Option<f64> = None;
    let mut prompt_tokens: u64 = 0;
    let mut output_tokens: u64 = 0;
    let mut eval_duration_ns: u64 = 0;
    let mut load_duration_ns: u64 = 0;

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res?;
        line_buf.extend_from_slice(&chunk);
        while let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = line_buf.drain(..=pos).collect();
            let trimmed = std::str::from_utf8(&line).unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(obj) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            if let Some(err) = obj.get("error").and_then(|v| v.as_str()) {
                let _ = tx
                    .send(QuickTestStreamEvent::Error {
                        message: err.to_string(),
                    })
                    .await;
                return Err(CoreError::OllamaApi {
                    status: 500,
                    message: err.to_string(),
                });
            }
            if let Some(delta) = obj
                .get("message")
                .and_then(|m| m.get("content"))
                .and_then(|c| c.as_str())
            {
                if !delta.is_empty() {
                    if ttft_ms.is_none() {
                        ttft_ms = Some(started.elapsed().as_secs_f64() * 1000.0);
                    }
                    output_preview.push_str(delta);
                    let _ = tx
                        .send(QuickTestStreamEvent::Delta {
                            text: delta.to_string(),
                        })
                        .await;
                }
            }
            if obj.get("done").and_then(|v| v.as_bool()) == Some(true) {
                prompt_tokens = obj
                    .get("prompt_eval_count")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                output_tokens = obj.get("eval_count").and_then(|v| v.as_u64()).unwrap_or(0);
                eval_duration_ns = obj
                    .get("eval_duration")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                load_duration_ns = obj
                    .get("load_duration")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
            }
        }
    }

    let total_ms = started.elapsed().as_secs_f64() * 1000.0;
    let load_duration_ms = load_duration_ns as f64 / 1_000_000.0;
    let decode_tokens_per_sec = if eval_duration_ns > 0 && output_tokens > 0 {
        output_tokens as f64 / (eval_duration_ns as f64 / 1_000_000_000.0)
    } else if total_ms > 0.0 && output_tokens > 0 {
        output_tokens as f64 / (total_ms / 1000.0)
    } else {
        0.0
    };

    let vram_after_bytes = if req.unload_after {
        Some(0)
    } else {
        list_running(backend)
            .await
            .ok()
            .and_then(|items| {
                items
                    .into_iter()
                    .find(|m| m.name == req.model_name)
                    .map(|m| m.size_vram_bytes)
            })
    };

    let result = BenchmarkResult {
        model_name: req.model_name,
        prompt_preset: req.prompt_preset,
        num_ctx: req.num_ctx.clamp(512, 65536),
        thinking_enabled: req.thinking_enabled,
        output_preview,
        ttft_ms: ttft_ms.unwrap_or(total_ms),
        decode_tokens_per_sec,
        total_ms,
        prompt_tokens,
        output_tokens,
        load_duration_ms,
        was_cold_load: load_duration_ms > 500.0,
        vram_after_bytes,
    };

    let _ = tx
        .send(QuickTestStreamEvent::Done {
            result: result.clone(),
        })
        .await;
    Ok(result)
}
