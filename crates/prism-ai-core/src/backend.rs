// SPDX-License-Identifier: MIT

use crate::config::RuntimeConfig;
use crate::error::Result;
use crate::types::{
    BackendCapabilities, BenchmarkResult, InstalledModel, ModelShowInfo, PullRequest,
    QuickTestRequest, RunningModelState, RuntimeStatus,
};
use async_trait::async_trait;

pub type ProgressSender = tokio::sync::mpsc::Sender<(u64, u64, Option<String>)>;

#[async_trait]
pub trait LocalLLMBackend: Send + Sync {
    fn id(&self) -> &'static str;
    fn capabilities(&self) -> BackendCapabilities;

    async fn detect_status(&self) -> RuntimeStatus;
    async fn start_managed(&self, cfg: &RuntimeConfig) -> Result<RuntimeStatus>;
    async fn stop_managed(&self) -> Result<()>;
    async fn list_installed(&self) -> Result<Vec<InstalledModel>>;
    async fn list_running(&self) -> Result<Vec<RunningModelState>>;
    async fn show_model(&self, name: &str) -> Result<ModelShowInfo>;
    async fn unload_model(&self, name: &str) -> Result<()>;
    async fn delete_model(&self, name: &str) -> Result<()>;
    async fn pull_model(&self, req: PullRequest, tx: ProgressSender) -> Result<()>;
    async fn run_quick_test(&self, req: QuickTestRequest) -> Result<BenchmarkResult>;
}
