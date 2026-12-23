# prism-ai

Cross-platform Rust core, local HTTP/SSE daemon, and CLI for managing local LLMs (Ollama / LM Studio discovery), multi-source GGUF registry search & resumable pulls, hardware memory fit evaluation, and quick TTFT/decode benchmarks.

Designed as the unified local control-plane sidecar for **PrismKit** (macOS SwiftUI) and standalone CLI/desktop clients on Windows and Linux.

## Architecture

- `crates/prism-ai-core` — Zero-UI, zero-HTTP-server core library:
  - `runtime` — Cross-platform Ollama CLI detection, managed/attached lifecycle ownership, LM Studio `:1234` read-only discovery, and offline manifest scanning.
  - `models` — Installed/running inventory, show, unload (`keep_alive: 0`), safe delete, and streaming quick-test benchmark.
  - `registry` — Multi-source model discovery & pull queue: Ollama curated catalog + direct tag validation (no HTML scraping), Hugging Face API (+ custom mirrors like `hf-mirror.com` with `.gguf.part` Range resume + temporary `Modelfile` import), and ModelScope API.
  - `hardware` — Physical/unified memory budget (70% safety cap), disk free space preflight (`>= 1.25x`), and quantization fit classification.
  - `backend` — `LocalLLMBackend` trait abstraction for future `llama-server` support.
- `crates/prism-ai-daemon` — `axum` HTTP REST + SSE daemon bound strictly to `127.0.0.1:0` with 256-bit Bearer token auth, `Host`/`Origin` CSRF/rebinding protection, stdin EOF watchdog, and parent-PID watchdog.
- `crates/prism-ai-cli` — Single binary `prism-ai` (`serve`, `status`, `models ls|ps|pull|unload|rm`).
- `protocol/openapi-v1.json` — Protocol v1 OpenAPI 3.1 schema.

## Build & Test

```bash
cargo test --workspace
cargo build --release
```

## CLI Examples

```bash
prism-ai status --json
prism-ai models ls --json
prism-ai models ps --json
prism-ai models pull qwen3.5:4b --source ollama
prism-ai models unload --all
prism-ai serve --parent-pid $$
```

## License

MIT — see [LICENSE](./LICENSE).
