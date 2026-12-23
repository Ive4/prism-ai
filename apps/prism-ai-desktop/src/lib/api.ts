import type {
  AdoptBatchResponse,
  AgentsListResponse,
  ApplyEnabledMcpResponse,
  ApproveSafeBatchResponse,
  BatchSkillOpResult,
  CheckUpdatesResponse,
  ConflictResolution,
  CoreBlock,
  CoreBlocksResponse,
  CreateMemoryResponse,
  DaemonEvent,
  DeployMode,
  DesktopInfo,
  DiscoverSkillsResponse,
  ImportBatchMcpResponse,
  LogLine,
  McpBackupEntry,
  McpDiscoveredResponse,
  McpProbeResult,
  McpServerRecord,
  McpSyncApplyResponse,
  McpSyncPreviewResponse,
  McpTransport,
  MemoryConflictPair,
  MemoryDetail,
  MemoryEntry,
  MemoryLintReport,
  MemoryMcpSnippets,
  MemoryMcpTargetStatus,
  MigratePlaintextResponse,
  NearbyDevice,
  OpenBotExportResponse,
  PairingConfirmResponse,
  PairingHostResponse,
  PairingJoinResponse,
  ProbeAllMcpResponse,
  ProjectDirEntry,
  ResolveBatchResponse,
  RuleApplyResponse,
  RuleBridgeTarget,
  RulePreviewResponse,
  ScanSessionsReport,
  SessionDetail,
  SessionHandoff,
  SessionSearchHit,
  SessionSourceInfo,
  SetMcpServerAgentsResponse,
  SetupAllAgentsResponse,
  SkillConflictItem,
  SkillDetail,
  SkillPreset,
  SkillsMatrixResponse,
  SkillSummary,
  SkillVersionsResponse,
  StagingItem,
  SyncAuditEntry,
  SyncBatchSummary,
  SyncHeldItem,
  SyncPeerView,
  SyncSkillsResult,
  SyncStatusResponse,
  SystemHello,
  TrustedNetworkRecord,
  UnifiedAgentInfo,
  UpdateAllSkillsResponse,
} from '../types/prism';

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export class PrismApiError extends Error {
  status: number;
  code: string;
  body: unknown;

  constructor(status: number, code: string, message: string, body?: unknown) {
    super(message);
    this.name = 'PrismApiError';
    this.status = status;
    this.code = code;
    this.body = body;
  }
}

function extractApiError(status: number, body: unknown): PrismApiError {
  if (body && typeof body === 'object') {
    const rec = body as Record<string, unknown>;
    const code = typeof rec.error === 'string' ? rec.error : `HTTP_${status}`;
    const message = typeof rec.message === 'string' ? rec.message : `请求失败 (${status})`;
    return new PrismApiError(status, code, message, body);
  }
  return new PrismApiError(status, `HTTP_${status}`, `请求失败 (${status})`, body);
}

export async function prismApi<T = unknown>(
  method: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE',
  path: string,
  body?: unknown,
): Promise<T> {
  if (isTauriRuntime()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const args: { method: string; path: string; body?: unknown } = { method, path };
    if (body !== undefined) {
      args.body = body;
    }
    const resp = await invoke<{ status: number; body: unknown }>('prism_api', args);
    if (resp.status < 200 || resp.status >= 300) {
      throw extractApiError(resp.status, resp.body);
    }
    return resp.body as T;
  }

  const headers: Record<string, string> = {};
  const init: RequestInit = { method, headers };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const res = await fetch(path, init);
  const text = await res.text();
  let parsed: unknown = null;
  if (text.length > 0) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { message: text };
    }
  }
  if (!res.ok) {
    throw extractApiError(res.status, parsed);
  }
  return parsed as T;
}

export function subscribePrismEvents(onEvent: (ev: DaemonEvent) => void): () => void {
  let disposed = false;

  if (isTauriRuntime()) {
    let unlisten: (() => void) | null = null;
    import('@tauri-apps/api/event')
      .then(({ listen }) =>
        listen<DaemonEvent>('prism-event', (event) => {
          if (!disposed && event.payload && typeof event.payload.event === 'string') {
            onEvent(event.payload);
          }
        }),
      )
      .then((fn) => {
        if (disposed) {
          fn();
        } else {
          unlisten = fn;
        }
      })
      .catch(() => {
        // Ignore listener setup failure outside Tauri context
      });
    return () => {
      disposed = true;
      if (unlisten) unlisten();
    };
  }

  const es = new EventSource('/v1/events');
  es.onmessage = (msg) => {
    if (disposed || !msg.data) return;
    try {
      const parsed = JSON.parse(msg.data) as DaemonEvent;
      if (parsed && typeof parsed.event === 'string') {
        onEvent(parsed);
      }
    } catch {
      // Ignore keepalive or malformed event payload
    }
  };
  return () => {
    disposed = true;
    es.close();
  };
}

export async function pickDirectory(): Promise<string | null> {
  if (!isTauriRuntime()) {
    return null;
  }
  const { invoke } = await import('@tauri-apps/api/core');
  return invoke<string | null>('pick_directory');
}

export async function openPath(path: string): Promise<{ ok: boolean; path: string }> {
  if (!isTauriRuntime()) {
    return { ok: false, path };
  }
  const { invoke } = await import('@tauri-apps/api/core');
  return invoke<{ ok: boolean; path: string }>('open_path', { path });
}

const WEB_CLOSE_TO_TRAY_KEY = 'prism.closeToTray';

export async function getDesktopInfo(): Promise<DesktopInfo> {
  if (isTauriRuntime()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return invoke<DesktopInfo>('get_desktop_info');
  }
  const hello = await prismApi<SystemHello>('GET', '/v1/system/hello');
  const savedTray = localStorage.getItem(WEB_CLOSE_TO_TRAY_KEY);
  return {
    app_version: hello.core_version,
    protocol_version: hello.protocol_version,
    os: hello.os,
    arch: hello.arch,
    cli_exe_path: hello.os === 'windows' ? 'prism-ai.exe' : 'prism-ai',
    data_dir: '(Web 联调态，未绑定桌面宿主)',
    config_dir: '(Web 联调态，未绑定桌面宿主)',
    close_to_tray: savedTray === null ? true : savedTray === 'true',
  };
}

export async function setCloseToTray(enabled: boolean): Promise<boolean> {
  if (isTauriRuntime()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return invoke<boolean>('set_close_to_tray', { enabled });
  }
  localStorage.setItem(WEB_CLOSE_TO_TRAY_KEY, String(enabled));
  return enabled;
}

function enc(segment: string): string {
  return encodeURIComponent(segment);
}

function qs(params: Record<string, string | number | boolean | undefined | null>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && String(v).length > 0) {
      sp.set(k, String(v));
    }
  }
  const out = sp.toString();
  return out ? `?${out}` : '';
}

export const api = {
  system: {
    hello: () => prismApi<SystemHello>('GET', '/v1/system/hello'),
    logs: (source?: 'core' | 'ollama') =>
      prismApi<{ logs: LogLine[] }>('GET', `/v1/system/logs${qs({ source })}`),
    clearLogs: (source?: 'core' | 'ollama') =>
      prismApi<{ ok: boolean }>('DELETE', `/v1/system/logs${qs({ source })}`),
  },
  skills: {
    matrix: () => prismApi<SkillsMatrixResponse>('GET', '/v1/skills/matrix'),
    detail: (id: string) => prismApi<SkillDetail>('GET', `/v1/skills/${enc(id)}`),
    conflicts: () => prismApi<{ conflicts: SkillConflictItem[] }>('GET', '/v1/skills/conflicts'),
    deploy: (skill_ids: string[], agent_ids: string[], mode?: DeployMode) =>
      prismApi<BatchSkillOpResult>('POST', '/v1/skills/deploy', { skill_ids, agent_ids, mode }),
    undeploy: (skill_ids: string[], agent_ids: string[], force = false) =>
      prismApi<BatchSkillOpResult>('POST', '/v1/skills/undeploy', { skill_ids, agent_ids, force }),
    sync: (agent_id?: string, mode?: DeployMode) =>
      prismApi<SyncSkillsResult>('POST', '/v1/skills/sync', { agent_id, mode }),
    pause: (skill_id: string, paused_here?: boolean, local_only?: boolean) =>
      prismApi<SkillSummary>('POST', '/v1/skills/pause', { skill_id, paused_here, local_only }),
    adopt: (source_path: string, slug?: string, relink = true, agent_id?: string) =>
      prismApi<SkillSummary>('POST', '/v1/skills/adopt', { source_path, slug, relink, agent_id }),
    adoptBatch: (body: { items?: { source_path: string; slug?: string; agent_id?: string }[]; all_unmanaged?: boolean; skip_existing?: boolean; relink_writable?: boolean }) =>
      prismApi<AdoptBatchResponse>('POST', '/v1/skills/adopt-batch', body),
    deleteSkill: (id: string) => prismApi<{ ok: boolean; id: string; backup_path?: string | null }>('DELETE', `/v1/skills/${enc(id)}`),
    deleteUnmanaged: (agent_id: string, slug: string, path: string) =>
      prismApi<{ ok: boolean }>('POST', '/v1/skills/delete-unmanaged', { agent_id, slug, path }),
    resolve: (skill_id: string, agent_id: string, resolution: ConflictResolution) =>
      prismApi<{ ok: boolean }>('POST', '/v1/skills/resolve', { skill_id, agent_id, resolution }),
    resolveBatch: (resolution: ConflictResolution, only_broken = false, skill_ids: string[] = []) =>
      prismApi<ResolveBatchResponse>('POST', '/v1/skills/resolve-batch', { resolution, only_broken, skill_ids }),
    create: (body: { slug: string; name?: string; description?: string; body?: string; tags?: string[] }) =>
      prismApi<SkillSummary>('POST', '/v1/skills/create', body),
    importSkill: (body: { source: string; slug?: string; subpath?: string }) =>
      prismApi<SkillSummary>('POST', '/v1/skills/import', body),
    discover: (params: { tab?: string; q?: string; page?: number; limit?: number; refresh?: boolean }) =>
      prismApi<DiscoverSkillsResponse>('GET', `/v1/skills/discover${qs(params)}`),
    installRemote: (body: { source: string; skill_id: string; slug?: string; ref_sha?: string; target_agents?: string[] }) =>
      prismApi<SkillSummary>('POST', '/v1/skills/install-remote', body),
    checkUpdates: (skill_ids: string[] = []) =>
      prismApi<CheckUpdatesResponse>('POST', '/v1/skills/check-updates', { skill_ids }),
    updateAll: (force_replace_edits = false) =>
      prismApi<UpdateAllSkillsResponse>('POST', '/v1/skills/update-all', { force_replace_edits }),
    versions: (id: string) => prismApi<SkillVersionsResponse>('GET', `/v1/skills/${enc(id)}/versions`),
    switchVersion: (id: string, target_ref: string, force_replace_edits = false) =>
      prismApi<SkillSummary>('POST', `/v1/skills/${enc(id)}/switch-version`, { target_ref, force_replace_edits }),
    presets: () => prismApi<{ presets: SkillPreset[] }>('GET', '/v1/skills/presets'),
    savePreset: (preset: SkillPreset) => prismApi<SkillPreset>('POST', '/v1/skills/presets', preset),
    deletePreset: (id: string) => prismApi<{ ok: boolean }>('DELETE', `/v1/skills/presets/${enc(id)}`),
    addProject: (body: { name: string; path: string; mode?: DeployMode }) =>
      prismApi<ProjectDirEntry>('POST', '/v1/skills/projects', body),
    removeProject: (id: string) => prismApi<{ ok: boolean }>('DELETE', `/v1/skills/projects/${enc(id)}`),
  },
  mcp: {
    list: () => prismApi<{ servers: McpServerRecord[]; secret_backend: string }>('GET', '/v1/mcp/servers'),
    create: (body: {
      id?: string;
      name: string;
      transport: McpTransport;
      enabled?: boolean;
      local_only?: boolean;
      command?: string | null;
      args?: string[];
      working_directory?: string | null;
      url?: string | null;
      env?: Record<string, string>;
      headers?: Record<string, string>;
      agents?: string[];
      startup_timeout_secs?: number;
      call_timeout_secs?: number;
    }) => prismApi<McpServerRecord>('POST', '/v1/mcp/servers', body),
    patch: (id: string, body: Record<string, unknown>) =>
      prismApi<McpServerRecord>('PATCH', `/v1/mcp/servers/${enc(id)}`, body),
    remove: (id: string, remove_from_agents = true) =>
      prismApi<{ ok: boolean }>('DELETE', `/v1/mcp/servers/${enc(id)}${qs({ remove_from_agents })}`),
    setAgents: (id: string, body: { agent_id?: string; enabled?: boolean; agent_ids?: string[]; sync_now?: boolean }) =>
      prismApi<SetMcpServerAgentsResponse>('POST', `/v1/mcp/servers/${enc(id)}/agents`, body),
    openbotExport: (id: string) =>
      prismApi<OpenBotExportResponse>('GET', `/v1/mcp/servers/${enc(id)}/openbot-export`),
    discovered: () => prismApi<McpDiscoveredResponse>('GET', '/v1/mcp/discovered'),
    deleteDiscovered: (source_agent: string, name: string) =>
      prismApi<{ ok: boolean }>('POST', '/v1/mcp/discovered/delete', { source_agent, name }),
    importBatch: (items: { source_agent: string; name: string }[], migrate_plaintext = true) =>
      prismApi<ImportBatchMcpResponse>('POST', '/v1/mcp/import-batch', { items, migrate_plaintext }),
    applyEnabled: (server_ids: string[] = [], agent_ids: string[] = []) =>
      prismApi<ApplyEnabledMcpResponse>('POST', '/v1/mcp/apply-enabled', { server_ids, agent_ids }),
    probe: (server_id: string) => prismApi<McpProbeResult>('POST', '/v1/mcp/probe', { server_id }),
    probeAll: () => prismApi<ProbeAllMcpResponse>('POST', '/v1/mcp/probe-all'),
    setSecret: (server_id: string, key: string, value: string, scope: 'env' | 'header' = 'env') =>
      prismApi<McpServerRecord>('POST', '/v1/mcp/secrets', { server_id, key, value, scope }),
    deleteSecret: (server_id: string, key: string) =>
      prismApi<McpServerRecord>('DELETE', `/v1/mcp/secrets/${enc(server_id)}/${enc(key)}`),
    migratePlaintext: (source_agent: string, name: string, server_id?: string) =>
      prismApi<MigratePlaintextResponse>('POST', '/v1/mcp/migrate-plaintext', { source_agent, name, server_id }),
    syncPreview: (agent_ids: string[] = []) =>
      prismApi<McpSyncPreviewResponse>('POST', '/v1/mcp/sync/preview', { agent_ids }),
    syncApply: (agent_ids: string[] = []) =>
      prismApi<McpSyncApplyResponse>('POST', '/v1/mcp/sync/apply', { agent_ids }),
    backups: () => prismApi<{ backups: McpBackupEntry[] }>('GET', '/v1/mcp/backups'),
    rollback: (backup_id: string) => prismApi<McpBackupEntry>('POST', '/v1/mcp/rollback', { backup_id }),
  },
  memory: {
    coreBlocks: () => prismApi<CoreBlocksResponse>('GET', '/v1/memory/core-blocks'),
    createCoreBlock: (body: {
      label: string;
      scope_kind?: string;
      scope_key?: string;
      content: string;
      byte_limit?: number;
      user_locked?: boolean;
      priority?: number;
      privacy_tag?: string;
    }) => prismApi<CoreBlock>('POST', '/v1/memory/core-blocks', body),
    patchCoreBlock: (id: string, body: { content?: string; byte_limit?: number; user_locked?: boolean; priority?: number; privacy_tag?: string }) =>
      prismApi<CoreBlock>('PATCH', `/v1/memory/core-blocks/${enc(id)}`, body),
    deleteCoreBlock: (id: string, promote_to_tier1 = false) =>
      prismApi<{ ok: boolean; promoted_entry: MemoryEntry | null }>(
        'DELETE',
        `/v1/memory/core-blocks/${enc(id)}${qs({ promote_to_tier1 })}`,
      ),
    entries: (query: { q?: string; kind?: string; privacy_tag?: string; as_of?: string; include_superseded?: boolean; limit?: number }) =>
      prismApi<{ entries: MemoryEntry[] }>('GET', `/v1/memory/entries${qs(query)}`),
    entryDetail: (id: string) => prismApi<MemoryDetail>('GET', `/v1/memory/entries/${enc(id)}`),
    createEntry: (body: {
      title: string;
      content: string;
      why?: string;
      kind?: string;
      scope_kind?: string;
      scope_key?: string;
      tags?: string[];
      pinned?: boolean;
      privacy_tag?: string;
    }) => prismApi<CreateMemoryResponse>('POST', '/v1/memory/entries', body),
    patchEntry: (id: string, body: Record<string, unknown>) =>
      prismApi<MemoryEntry>('PATCH', `/v1/memory/entries/${enc(id)}`, body),
    supersedeEntry: (id: string, body: { title: string; content: string; why?: string; kind?: string; tags?: string[]; pinned?: boolean; privacy_tag?: string }) =>
      prismApi<MemoryEntry>('POST', `/v1/memory/entries/${enc(id)}/supersede`, body),
    deleteEntry: (id: string) => prismApi<{ ok: boolean }>('DELETE', `/v1/memory/entries/${enc(id)}`),
    conflicts: () => prismApi<{ conflicts: MemoryConflictPair[] }>('GET', '/v1/memory/conflicts'),
    resolveConflict: (conflict_id: string, body: { action: 'keep_local' | 'accept_remote' | 'merge_as_supersede'; merged_title?: string; merged_content?: string; merged_why?: string }) =>
      prismApi<MemoryEntry>('POST', `/v1/memory/conflicts/${enc(conflict_id)}/resolve`, body),
    staging: (source_kind?: string) =>
      prismApi<{ items: StagingItem[] }>('GET', `/v1/memory/staging${qs({ source_kind })}`),
    decideStaging: (id: string, body: { action: 'approve' | 'edit_and_approve' | 'reject'; edited_title?: string; edited_content?: string; edited_why?: string; edited_kind?: string; edited_scope_kind?: string; edited_scope_key?: string; edited_tags?: string[] }) =>
      prismApi<StagingItem>('POST', `/v1/memory/staging/${enc(id)}/decide`, body),
    approveSafeBatch: () => prismApi<ApproveSafeBatchResponse>('POST', '/v1/memory/staging/approve-safe-batch'),
    syncBatches: () => prismApi<{ batches: SyncBatchSummary[] }>('GET', '/v1/memory/sync-batches'),
    rollbackBatch: (batch_id: string) =>
      prismApi<SyncBatchSummary>('POST', `/v1/memory/sync-batches/${enc(batch_id)}/rollback`),
    lint: () => prismApi<MemoryLintReport>('POST', '/v1/memory/lint'),
  },
  sessions: {
    sources: () => prismApi<{ sources: SessionSourceInfo[] }>('GET', '/v1/sessions/sources'),
    patchSource: (tool_id: string, body: { enabled?: boolean; clear_cache_on_disable?: boolean; export_paths?: string[] }) =>
      prismApi<SessionSourceInfo>('PATCH', `/v1/sessions/sources/${enc(tool_id)}`, body),
    scan: () => prismApi<ScanSessionsReport>('POST', '/v1/sessions/scan'),
    rebuildCache: () => prismApi<{ ok: boolean }>('POST', '/v1/sessions/rebuild-cache'),
    search: (query: { q?: string; tool?: string; days?: number; limit?: number }) =>
      prismApi<{ hits: SessionSearchHit[] }>('GET', `/v1/sessions/search${qs(query)}`),
    detail: (id: string, from = 0, max_chars = 8000) =>
      prismApi<SessionDetail>('GET', `/v1/sessions/${enc(id)}${qs({ from, max_chars })}`),
    handoff: (id: string, redact_paths = true) =>
      prismApi<SessionHandoff>('POST', `/v1/sessions/${enc(id)}/handoff`, { mode: 'deterministic', redact_paths }),
    promoteToStaging: (id: string) =>
      prismApi<StagingItem>('POST', `/v1/sessions/${enc(id)}/promote-to-staging`),
  },
  bridge: {
    ruleTargets: (include_why = true) =>
      prismApi<{ targets: RuleBridgeTarget[] }>('GET', `/v1/memory/bridge/rule-targets${qs({ include_why })}`),
    previewRules: (target_paths: string[], include_why = true) =>
      prismApi<RulePreviewResponse>('POST', '/v1/memory/bridge/rule-targets/preview', { target_paths, include_why }),
    applyRules: (target_paths: string[], confirm_token: string, include_why = true) =>
      prismApi<RuleApplyResponse>('POST', '/v1/memory/bridge/rule-targets/apply', { target_paths, confirm_token, include_why }),
    mcpConfig: () => prismApi<{ targets: MemoryMcpTargetStatus[] }>('GET', '/v1/memory/bridge/mcp-config'),
    installMcp: (agent_id: string, remove = false) =>
      prismApi<{ ok: boolean }>('POST', '/v1/memory/bridge/mcp-config/install', { agent_id, remove }),
    mcpSnippet: () => prismApi<MemoryMcpSnippets>('GET', '/v1/memory/bridge/mcp-config/snippet'),
  },
  sync: {
    status: () => prismApi<SyncStatusResponse>('GET', '/v1/sync/status'),
    patchSettings: (body: Record<string, unknown>) =>
      prismApi<SyncStatusResponse>('PATCH', '/v1/sync/settings', body),
    panicLock: () => prismApi<SyncStatusResponse>('POST', '/v1/sync/panic-lock'),
    nearby: () => prismApi<{ devices: NearbyDevice[] }>('GET', '/v1/sync/nearby'),
    scan: () => prismApi<{ devices: NearbyDevice[] }>('POST', '/v1/sync/scan'),
    syncAllNow: () =>
      prismApi<{ synced_peers: number; sent_items: number; recv_items: number; sanitized_count: number; blocked_count: number }>(
        'POST',
        '/v1/sync/sync-now',
      ),
    pairingHost: (allow_untrusted_network_strict_qr = false) =>
      prismApi<PairingHostResponse>('POST', '/v1/sync/pairing/host', { allow_untrusted_network_strict_qr }),
    pairingJoin: (body: { endpoint: string; pin: string; qr_secret?: string; allow_untrusted_network_strict_qr?: boolean }) =>
      prismApi<PairingJoinResponse>('POST', '/v1/sync/pairing/join', body),
    pairingConfirm: (body: { session_id: string; sas_confirmed: boolean; preset: string; trust_current_network?: boolean; network_label?: string; user_confirmed_private_lan?: boolean }) =>
      prismApi<PairingConfirmResponse>('POST', '/v1/sync/pairing/confirm', body),
    pairingCancel: () => prismApi<{ ok: boolean }>('POST', '/v1/sync/pairing/cancel'),
    networks: () => prismApi<{ networks: TrustedNetworkRecord[] }>('GET', '/v1/sync/networks'),
    trustCurrentNetwork: (label: string, user_confirmed_private_lan: boolean) =>
      prismApi<TrustedNetworkRecord>('POST', '/v1/sync/networks/trust-current', { label, user_confirmed_private_lan }),
    removeNetwork: (id: string) => prismApi<{ ok: boolean }>('DELETE', `/v1/sync/networks/${enc(id)}`),
    peers: () => prismApi<{ peers: SyncPeerView[] }>('GET', '/v1/sync/peers'),
    patchPeer: (id: string, body: { memory_direction?: string; sessions_direction?: string; inbound_memory_mode?: string }) =>
      prismApi<SyncPeerView>('PATCH', `/v1/sync/peers/${enc(id)}`, body),
    syncPeerNow: (id: string) =>
      prismApi<{ sent_items: number; recv_items: number; sanitized_count: number; blocked_count: number }>(
        'POST',
        `/v1/sync/peers/${enc(id)}/sync-now`,
      ),
    pausePeer: (id: string) => prismApi<SyncPeerView>('POST', `/v1/sync/peers/${enc(id)}/pause`),
    resumePeer: (id: string) => prismApi<SyncPeerView>('POST', `/v1/sync/peers/${enc(id)}/resume`),
    revokePeer: (id: string, reason = 'user_revoked') =>
      prismApi<{ ok: boolean; local_history_preserved: boolean }>('DELETE', `/v1/sync/peers/${enc(id)}`, { reason }),
    audit: (limit = 100) => prismApi<{ entries: SyncAuditEntry[] }>('GET', `/v1/sync/audit${qs({ limit })}`),
    rollbackBatch: (id: string) => prismApi<{ ok: boolean; batch_id: string }>('POST', `/v1/sync/batches/${enc(id)}/rollback`),
    heldItems: (pending_only = true) =>
      prismApi<{ items: SyncHeldItem[] }>('GET', `/v1/sync/sanitized-items${qs({ pending_only })}`),
    resolveHeldItem: (id: string, action: 'send_redacted' | 'skip_forever') =>
      prismApi<SyncHeldItem>('POST', `/v1/sync/sanitized-items/${enc(id)}/resolve`, { action }),
  },
  agents: {
    list: () => prismApi<AgentsListResponse>('GET', '/v1/agents'),
    patch: (id: string, body: { enabled?: boolean; skills_mode?: DeployMode; custom_skills_dir?: string | null; custom_mcp_config_path?: string | null }) =>
      prismApi<UnifiedAgentInfo>('PATCH', `/v1/agents/${enc(id)}`, body),
    batch: (preset?: 'detected_only' | 'enable_all' | 'disable_all', updates: { id: string; enabled: boolean }[] = []) =>
      prismApi<{ agents: UnifiedAgentInfo[] }>('POST', '/v1/agents/batch', { preset, updates }),
    setupAll: (body?: { agent_ids?: string[]; apply_skills?: boolean; apply_mcp?: boolean }) =>
      prismApi<SetupAllAgentsResponse>('POST', '/v1/agents/setup-all', body ?? {}),
    createCustom: (body: { name: string; skills_dir?: string | null; mcp_config_path?: string | null; mcp_format?: string; deploy_mode?: DeployMode; enabled?: boolean }) =>
      prismApi<UnifiedAgentInfo>('POST', '/v1/agents/custom', body),
    deleteCustom: (id: string) => prismApi<{ ok: boolean }>('DELETE', `/v1/agents/custom/${enc(id)}`),
  },
};
