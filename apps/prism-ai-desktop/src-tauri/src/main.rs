// SPDX-License-Identifier: MIT
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request},
    Router,
};
use prism_ai_core::{write_owner_only_file, PROTOCOL_VERSION};
use prism_ai_daemon::{init_app_state, routes::build_router, ServeOptions};
use serde::Serialize;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, State, WindowEvent,
};
use tower::ServiceExt;

const MAX_API_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

struct DesktopState {
    router: Router,
    data_dir: String,
    config_dir: String,
    close_to_tray: Arc<AtomicBool>,
}

#[derive(Debug, Serialize)]
struct PrismApiResponse {
    status: u16,
    body: Value,
}

#[derive(Debug, Serialize)]
struct DesktopInfo {
    app_version: String,
    protocol_version: String,
    os: String,
    arch: String,
    cli_exe_path: String,
    data_dir: String,
    config_dir: String,
    close_to_tray: bool,
}

fn resolve_cli_exe_path() -> String {
    let cli_name = if cfg!(target_os = "windows") {
        "prism-ai.exe"
    } else {
        "prism-ai"
    };
    if let Ok(cur) = std::env::current_exe() {
        if let Some(parent) = cur.parent() {
            let sibling = parent.join(cli_name);
            if sibling.is_file() {
                return sibling.to_string_lossy().into_owned();
            }
        }
    }
    cli_name.to_string()
}

fn is_allowed_http_method(raw: &str) -> Result<Method, String> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "GET" => Ok(Method::GET),
        "POST" => Ok(Method::POST),
        "PATCH" => Ok(Method::PATCH),
        "PUT" => Ok(Method::PUT),
        "DELETE" => Ok(Method::DELETE),
        other => Err(format!("Unsupported HTTP method: {other}")),
    }
}

#[tauri::command]
async fn prism_api(
    desktop: State<'_, DesktopState>,
    method: String,
    path: String,
    body: Option<Value>,
) -> Result<PrismApiResponse, String> {
    let http_method = is_allowed_http_method(&method)?;
    let trimmed_path = path.trim();
    if !trimmed_path.starts_with("/v1/") {
        return Err("API path must start with /v1/".to_string());
    }

    let mut builder = Request::builder().method(http_method).uri(trimmed_path);
    let req_body = if let Some(json_val) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        let bytes = serde_json::to_vec(&json_val)
            .map_err(|e| format!("Failed to serialize request body: {e}"))?;
        Body::from(bytes)
    } else {
        Body::empty()
    };

    let req = builder
        .body(req_body)
        .map_err(|e| format!("Failed to build request: {e}"))?;

    let resp = desktop
        .router
        .clone()
        .oneshot(req)
        .await
        .map_err(|e| format!("In-process router error: {e}"))?;

    let status = resp.status().as_u16();
    let bytes = to_bytes(resp.into_body(), MAX_API_RESPONSE_BYTES)
        .await
        .map_err(|e| format!("Failed to read response body: {e}"))?;

    let parsed = if bytes.is_empty() {
        Value::Null
    } else {
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(v) => v,
            Err(_) => json!({ "text": String::from_utf8_lossy(&bytes).into_owned() }),
        }
    };

    Ok(PrismApiResponse {
        status,
        body: parsed,
    })
}

#[tauri::command]
async fn pick_directory() -> Result<Option<String>, String> {
    tokio::task::spawn_blocking(pick_directory_blocking)
        .await
        .map_err(|e| format!("Folder picker join error: {e}"))?
}

fn pick_directory_blocking() -> Result<Option<String>, String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let script = "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.FolderBrowserDialog; if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $d.SelectedPath }";
        let out = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-STA", "-Command", script])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed to open Windows folder picker: {e}"))?;
        if !out.status.success() {
            return Err("Folder picker exited with an error".to_string());
        }
        let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Ok(if chosen.is_empty() { None } else { Some(chosen) });
    }
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("osascript")
            .args(["-e", "POSIX path of (choose folder)"])
            .output()
            .map_err(|e| format!("Failed to open macOS folder picker: {e}"))?;
        if !out.status.success() {
            return Ok(None);
        }
        let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Ok(if chosen.is_empty() { None } else { Some(chosen) });
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let out = std::process::Command::new("zenity")
            .args(["--file-selection", "--directory"])
            .output()
            .map_err(|e| format!("Failed to open directory picker: {e}"))?;
        if !out.status.success() {
            return Ok(None);
        }
        let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok(if chosen.is_empty() { None } else { Some(chosen) })
    }
}

#[tauri::command]
fn open_path(path: String) -> Result<Value, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("Path cannot be empty".to_string());
    }
    let target = Path::new(trimmed);
    if !target.exists() {
        return Err(format!("Path does not exist: {trimmed}"));
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new("explorer.exe")
            .arg(trimmed)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Failed to open path: {e}"))?;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(trimmed)
            .spawn()
            .map_err(|e| format!("Failed to open path: {e}"))?;
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(trimmed)
            .spawn()
            .map_err(|e| format!("Failed to open path: {e}"))?;
    }

    Ok(json!({ "ok": true, "path": trimmed }))
}

#[tauri::command]
fn get_desktop_info(desktop: State<'_, DesktopState>) -> DesktopInfo {
    DesktopInfo {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        protocol_version: PROTOCOL_VERSION.to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        cli_exe_path: resolve_cli_exe_path(),
        data_dir: desktop.data_dir.clone(),
        config_dir: desktop.config_dir.clone(),
        close_to_tray: desktop.close_to_tray.load(Ordering::Relaxed),
    }
}

const DESKTOP_SETTINGS_FILE: &str = "desktop-settings.json";

fn load_close_to_tray(config_dir: &Path) -> bool {
    let path = config_dir.join(DESKTOP_SETTINGS_FILE);
    let Ok(raw) = fs::read_to_string(path) else {
        return true;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return true;
    };
    val.get("close_to_tray")
        .and_then(Value::as_bool)
        .unwrap_or(true)
}

fn save_close_to_tray(config_dir: &Path, enabled: bool) -> Result<(), String> {
    let path = config_dir.join(DESKTOP_SETTINGS_FILE);
    let payload = json!({ "close_to_tray": enabled });
    write_owner_only_file(&path, payload.to_string().as_bytes())
        .map_err(|e| format!("Failed to persist desktop settings: {e}"))
}

#[tauri::command]
fn set_close_to_tray(desktop: State<'_, DesktopState>, enabled: bool) -> Result<bool, String> {
    save_close_to_tray(Path::new(&desktop.config_dir), enabled)?;
    desktop.close_to_tray.store(enabled, Ordering::Relaxed);
    Ok(enabled)
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn main() {
    let init = tauri::async_runtime::block_on(async {
        init_app_state(&ServeOptions {
            parent_pid: None,
            stdin_watchdog: false,
            write_lockfile: false,
            data_dir: None,
            home_dir: None,
        })
        .await
    })
    .expect("failed to initialize PrismAI core state");

    let events_tx = init.state.events.clone();
    let sync = init.state.sync.clone();
    let data_dir = init.paths.data_dir.to_string_lossy().into_owned();
    let config_dir = init.paths.config_dir.to_string_lossy().into_owned();
    let router = build_router(init.state);

    let close_to_tray = Arc::new(AtomicBool::new(load_close_to_tray(&init.paths.config_dir)));
    let quitting = Arc::new(AtomicBool::new(false));

    let desktop_state = DesktopState {
        router,
        data_dir,
        config_dir,
        close_to_tray: close_to_tray.clone(),
    };

    let sync_for_tray = sync.clone();
    let sync_for_close = sync.clone();
    let quit_flag_for_tray = quitting.clone();
    let quit_flag_for_close = quitting.clone();

    tauri::Builder::default()
        .manage(desktop_state)
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main_window(app);
        }))
        .setup(move |app| {
            // Forward daemon broadcast events to WebView as `prism-event`.
            let handle = app.handle().clone();
            let mut rx = events_tx.subscribe();
            tauri::async_runtime::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(evt) => {
                            let _ = handle.emit("prism-event", &evt);
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });

            // Build native system tray menu: Show / Sync Now / Quit.
            let show_item = MenuItem::with_id(app, "show", "显示 PrismAI", true, None::<&str>)?;
            let sync_item = MenuItem::with_id(app, "sync_now", "立即局域网同步", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "退出 PrismAI", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &sync_item, &quit_item])?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("PrismAI")
                .on_menu_event(move |app, event| match event.id().as_ref() {
                    "show" => show_main_window(app),
                    "sync_now" => {
                        let s = sync_for_tray.clone();
                        tauri::async_runtime::spawn(async move {
                            let _ = s.sync_all_online().await;
                        });
                    }
                    "quit" => {
                        quit_flag_for_tray.store(true, Ordering::Relaxed);
                        let s = sync_for_tray.clone();
                        let app_handle = app.clone();
                        tauri::async_runtime::spawn(async move {
                            s.shutdown().await;
                            app_handle.exit(0);
                        });
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            let _ = tray_builder.build(app)?;
            Ok(())
        })
        .on_window_event(move |window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.label() == "main"
                    && !quit_flag_for_close.load(Ordering::Relaxed)
                    && close_to_tray.load(Ordering::Relaxed)
                {
                    api.prevent_close();
                    let _ = window.hide();
                } else if window.label() == "main" && !quit_flag_for_close.load(Ordering::Relaxed) {
                    quit_flag_for_close.store(true, Ordering::Relaxed);
                    let s = sync_for_close.clone();
                    let app_handle = window.app_handle().clone();
                    tauri::async_runtime::spawn(async move {
                        s.shutdown().await;
                        app_handle.exit(0);
                    });
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            prism_api,
            pick_directory,
            open_path,
            get_desktop_info,
            set_close_to_tray
        ])
        .run(tauri::generate_context!())
        .expect("failed to run PrismAI desktop");
}
