// TypeScript DTOs mirroring Rust structs in prism-ai-core, prism-ai-memory, prism-ai-sync, prism-ai-daemon

export type DomainId = 'skills' | 'mcp' | 'memory' | 'sync' | 'settings';
export type ThemePref = 'system' | 'light' | 'dark';
export type ResolvedTheme = 'light' | 'dark';

// ---- System & Desktop ----
export interface SystemHello {
  protocol_version: string;
  core_version: string;
  pid: number;
  os: string;
  arch: string;
  capabilities: string[];
}

export interface LogLine {
  timestamp: string;
  source: 'core' | 'ollama' | string;
  level: string;
  message: string;
}

export interface DesktopInfo {
  app_version: string;
  protocol_version: string;
  os: string;
  arch: string;
  cli_exe_path: string;
  data_dir: string;
  config_dir: string;
  close_to_tray: boolean;
}

export interface DaemonEvent {
  event: string;
  data?: Record<string, unknown>;
}

// ---- Skills ----
export type DeployMode = 'symlink' | 'copy';
export type SkillCellState =
  | 'linked'
  | 'copied'
  | 'drifted'
  | 'conflict'
  | 'broken'
  | 'readonly_builtin'
  | 'paused'
  | 'undeployed';
export type ConflictResolution = 'use_library' | 'keep_own' | 'promote_to_library';

export interface SecurityFinding {
  rule: string;
  severity: 'high' | 'medium';
  file: string;
  line: number;
  snippet: string;
}

export interface SkillVersionMeta {
  source_kind: string;
  repo: string | null;
  skill_path: string | null;
  branch: string | null;
  installed_commit: string | null;
  installed_version_label: string | null;
  installed_at: string | null;
  installed_hash: string | null;
  latest_commit: string | null;
  latest_checked_at: string | null;
  update_available: boolean;
}

export interface SkillSummary {
  id: string;
  name: string;
  description: string;
  path: string;
  sha256: string;
  file_count: number;
  size_bytes: number;
  paused_here: boolean;
  local_only: boolean;
  tags: string[];
  source: string | null;
  risk_findings: SecurityFinding[];
  has_risk: boolean;
  deployed_agents: string[];
  version?: SkillVersionMeta | null;
  has_local_edits?: boolean;
}

export interface SkillDetail {
  summary: SkillSummary;
  frontmatter_raw: string;
  markdown_body: string;
  skill_md_raw: string;
  files: string[];
}

export interface SkillAgentInfo {
  id: string;
  name: string;
  title: string | null;
  kind: string;
  skills_dir: string;
  extra_skills_dirs: string[];
  detected: boolean;
  is_ssot: boolean;
  readonly: boolean;
  mode: DeployMode;
  readonly_skill_count: number;
  enabled: boolean;
}

export interface SkillMatrixCell {
  skill_id: string;
  agent_id: string;
  state: SkillCellState;
  mode: DeployMode | null;
  effective_link_kind?: 'symlink' | 'junction' | 'copy' | string | null;
  managed_by_prism: boolean;
  target_path: string | null;
  local_hash: string | null;
  library_hash: string;
  detail: string | null;
}

export interface UnmanagedSkillDiscovery {
  slug: string;
  name: string;
  description: string;
  agent_id: string;
  agent_name: string;
  path: string;
  sha256: string;
  exists_in_library: boolean;
  readonly_source: boolean;
  has_risk: boolean;
  risk_count: number;
}

export interface SkillPreset {
  id: string;
  name: string;
  description: string;
  skill_ids: string[];
  agent_ids: string[];
}

export interface ProjectDirEntry {
  id: string;
  name: string;
  path: string;
  mode: DeployMode;
}

export interface SkillsMatrixResponse {
  central_dir: string;
  agents: SkillAgentInfo[];
  skills: SkillSummary[];
  cells: SkillMatrixCell[];
  unmanaged: UnmanagedSkillDiscovery[];
  presets: SkillPreset[];
  projects: ProjectDirEntry[];
  conflict_count: number;
  broken_count: number;
  risk_count: number;
}

export interface SkillConflictItem {
  skill_id: string;
  agent_id: string;
  agent_name: string;
  target_path: string;
  library_path: string;
  library_hash: string;
  local_hash: string | null;
  kind: string;
  diff: string;
}

export interface DiscoverSkillItem {
  source: string;
  skill_id: string;
  name: string;
  installs: number;
  weekly_installs: number | null;
  is_official: boolean;
  reputation_tier: string;
  skills_sh_url: string;
  already_installed: boolean;
  installed_slug: string | null;
}

export interface DiscoverSkillsResponse {
  tab: string;
  query: string;
  expanded_query: string | null;
  page: number;
  limit: number;
  total: number;
  has_more: boolean;
  items: DiscoverSkillItem[];
}

export interface SkillUpdateCheckItem {
  skill_id: string;
  repo: string;
  installed_commit: string | null;
  latest_commit: string | null;
  update_available: boolean;
  error: string | null;
}

export interface CheckUpdatesResponse {
  checked_count: number;
  updates_available_count: number;
  rate_limited: boolean;
  rate_limit_message: string | null;
  results: SkillUpdateCheckItem[];
}

export interface SkillBatchFailure {
  id: string;
  reason: string;
}

export interface UpdateAllSkillsResponse {
  updated_ids: string[];
  skipped_local_edits: string[];
  failed: SkillBatchFailure[];
}

export interface RemoteCommitEntry {
  sha: string;
  short_sha: string;
  message: string;
  author: string;
  date: string;
  is_current: boolean;
}

export interface SkillVersionsResponse {
  skill_id: string;
  repo: string | null;
  skill_path: string | null;
  installed_commit: string | null;
  has_local_edits: boolean;
  commits: RemoteCommitEntry[];
  message: string | null;
}

export interface BatchSkillOpResult {
  ok_count: number;
  skipped: string[];
  errors: string[];
}

export interface SyncSkillsResult {
  repaired_links: number;
  refreshed_copies: number;
  applied_modes: number;
  skipped_conflicts: number;
}

export interface AdoptBatchResponse {
  adopted_count: number;
  skipped_count: number;
  failed: SkillBatchFailure[];
}

export interface ResolveBatchResponse {
  resolved_count: number;
  skipped_count: number;
  failed: SkillBatchFailure[];
}

// ---- MCP ----
export type McpTransport = 'stdio' | 'http' | 'sse';

export interface McpProbeResult {
  server_id: string;
  ok: boolean;
  latency_ms: number;
  tool_count: number;
  tool_names: string[];
  error: string | null;
  probed_at: string;
}

export interface McpServerRecord {
  id: string;
  name: string;
  transport: McpTransport;
  enabled: boolean;
  local_only: boolean;
  command: string | null;
  args: string[];
  working_directory: string | null;
  url: string | null;
  env: Record<string, string>;
  headers: Record<string, string>;
  secret_keys: string[];
  agents: string[];
  startup_timeout_secs: number;
  call_timeout_secs: number;
  last_probe: McpProbeResult | null;
  openbot_sync_status: string;
}

export interface McpConfigWarning {
  agent_id: string;
  path: string;
  message: string;
}

export interface McpDiscoveredServer {
  source_agent: string;
  source_label: string;
  name: string;
  transport: McpTransport;
  enabled: boolean;
  command: string | null;
  args: string[];
  working_directory: string | null;
  url: string | null;
  non_secret_env: Record<string, string>;
  non_secret_headers: Record<string, string>;
  env_keys: string[];
  header_keys: string[];
  plaintext_secret_keys: string[];
  already_managed: boolean;
  readonly_source: boolean;
}

export interface McpDiscoveredResponse {
  servers: McpDiscoveredServer[];
  config_warnings: McpConfigWarning[];
  secret_backend: string;
}

export interface McpSyncTargetDiff {
  agent_id: string;
  agent_name: string;
  path: string;
  format: string;
  has_changes: boolean;
  blocked_error: string | null;
  diff: string;
}

export interface McpSyncPreviewResponse {
  targets: McpSyncTargetDiff[];
}

export interface McpBackupEntry {
  id: string;
  agent_id: string;
  target_path: string;
  backup_path: string;
  created_at: string;
}

export interface McpSyncApplyResponse {
  written_agents: string[];
  backups: McpBackupEntry[];
  errors: McpConfigWarning[];
}

export interface OpenBotExportResponse {
  server_id: string;
  name: string;
  openbot_sync_status: string;
  json_snippet: string;
  prompt: string;
  required_secret_keys: string[];
}

export interface ProbeAllMcpResponse {
  results: McpProbeResult[];
  ok_count: number;
  failed_count: number;
}

export interface MigratePlaintextResponse {
  server: McpServerRecord;
  migrated_keys: string[];
}

export interface ImportBatchMcpResponse {
  imported_count: number;
  merged_count: number;
  migrated_secrets_count: number;
  skipped_count: number;
  errors: string[];
}

export interface SetMcpServerAgentsResponse {
  server: McpServerRecord;
  written_agents: string[];
  backups: McpBackupEntry[];
  errors: McpConfigWarning[];
}

export interface ApplyEnabledMcpResponse {
  assigned_count: number;
  written_agents: string[];
  backups: McpBackupEntry[];
  errors: McpConfigWarning[];
}

// ---- Memory & Sessions v2.0 ----
export interface CoreBlock {
  id: string;
  label: string;
  scope_kind: string;
  scope_key: string;
  content: string;
  byte_len: number;
  byte_limit: number;
  user_locked: boolean;
  priority: number;
  privacy_tag: string;
  hlc_ts: string;
  origin_peer: string;
  updated_at: string;
}

export interface CoreBlocksResponse {
  blocks: CoreBlock[];
  used_bytes: number;
  budget_bytes: number;
  estimated_tokens: number;
  status: string;
}

export interface MemoryEntry {
  id: string;
  title: string;
  content: string;
  why: string;
  normalized_hash: string;
  kind: string;
  scope_kind: string;
  scope_key: string;
  tags: string[];
  origin: string;
  source_session_id: string | null;
  confidence: number;
  valid_from: string;
  valid_until: string | null;
  created_at: string;
  expired_at: string | null;
  superseded_by: string | null;
  access_count: number;
  last_accessed_at: string | null;
  pinned: boolean;
  halflife_days: number;
  privacy_tag: string;
  hlc_ts: string;
  origin_peer: string;
  conflict_of: string | null;
  deleted_at: string | null;
  has_conflict: boolean;
  has_contradiction: boolean;
  score: number;
  decay_factor: number;
}

export interface MemoryLink {
  src_id: string;
  dst_id: string;
  rel_type: string;
  created_at: string;
  hlc_ts: string;
}

export interface MemoryDetail {
  entry: MemoryEntry;
  links: MemoryLink[];
  evolution_chain: MemoryEntry[];
  conflicts: MemoryEntry[];
}

export interface MemoryConflictPair {
  base: MemoryEntry;
  conflict: MemoryEntry;
}

export interface StagingItem {
  staging_id: string;
  source_kind: string;
  source_ref: string;
  proposed_op: string;
  target_memory_id: string | null;
  payload: Record<string, unknown>;
  risk_flags: string[];
  locked_block_conflict: boolean;
  clock_drift: boolean;
  status: string;
  created_at: string;
  decided_at: string | null;
}

export interface CreateMemoryResponse {
  staged: boolean;
  entry: MemoryEntry | null;
  staging_item: StagingItem | null;
  risk_flags: string[];
}

export interface ApproveSafeBatchResponse {
  approved_count: number;
  skipped_count: number;
  approved_ids: string[];
  skipped_reasons: string[];
}

export interface SyncBatchSummary {
  batch_id: string;
  from_peer: string;
  applied_at: string;
  item_count: number;
  rolled_back_at: string | null;
}

export interface MemoryLintReport {
  contradiction_count: number;
  contradiction_pairs: [string, string][];
  expired_unsuperseded_count: number;
  duplicate_hash_groups: number;
}

export interface SessionSourceInfo {
  tool_id: string;
  display_name: string;
  enabled: boolean;
  detected: boolean;
  resolved_path: string | null;
  export_paths: string[];
  indexed_count: number;
  last_scan_at: string | null;
  last_error: string | null;
  is_export_only: boolean;
}

export interface ScanSessionsReport {
  scanned_tools: number;
  scanned_files: number;
  skipped_blacklisted: number;
  indexed_sessions: number;
  warnings: string[];
  elapsed_ms: number;
}

export interface SessionSearchHit {
  session_id: string;
  tool_id: string;
  title: string;
  project: string;
  updated_at: string;
  message_count: number;
  origin_peer: string;
  snippet: string;
}

export interface SessionChunkDTO {
  chunk_index: number;
  role: string;
  content: string;
  created_at: string;
}

export interface SessionDetail {
  session_id: string;
  tool_id: string;
  external_id: string;
  title: string;
  project: string;
  started_at: string;
  updated_at: string;
  message_count: number;
  origin_peer: string;
  chunks: SessionChunkDTO[];
  total_chars_returned: number;
  has_more: boolean;
  next_from: number | null;
}

export interface SessionHandoff {
  session_id: string;
  goal: string;
  decisions: string[];
  modified_files: string[];
  open_todos: string[];
  constraints_and_pitfalls: string[];
  source_session_ref: string;
  token_estimate: number;
  mode: string;
  markdown: string;
  generated_at: string;
}

export interface RuleBridgeTarget {
  id: string;
  label: string;
  path: string;
  exists: boolean;
  has_new_markers: boolean;
  has_legacy_markers: boolean;
  needs_migration: boolean;
  status: string;
}

export interface RuleTargetDiff {
  path: string;
  has_changes: boolean;
  needs_migration: boolean;
  diff: string;
}

export interface RulePreviewResponse {
  diffs: RuleTargetDiff[];
  confirm_token: string;
  include_why: boolean;
}

export interface RuleApplyResponse {
  written_paths: string[];
  backup_paths: string[];
}

export interface MemoryMcpTargetStatus {
  agent_id: string;
  name: string;
  config_path: string;
  installed: boolean;
  readonly: boolean;
}

export interface MemoryMcpSnippets {
  command: string;
  args: string[];
  json_snippet: string;
  toml_snippet: string;
}

// ---- LAN Sync ----
export type SyncDirectionStr = 'bidirectional' | 'send_only' | 'receive_only' | 'paused';

export interface NetworkFingerprint {
  gateway_mac: string;
  gateway_ip: string;
  subnet_cidr: string;
  interface_kind: string;
  fingerprint_hash: string;
}

export interface SyncStatusResponse {
  enabled: boolean;
  device_name: string;
  peer_id: string;
  peer_id_short: string;
  state: string;
  trusted_networks_only: boolean;
  allow_vpn_interfaces: boolean;
  outbound_secret_mode: string;
  inbound_memory_mode: string;
  network_security_mode: string;
  strict_pairing: boolean;
  stealth_mode_active: boolean;
  crypto_suite: string;
  listen_port: number | null;
  current_network: NetworkFingerprint | null;
  current_network_trusted: boolean;
  current_network_label: string | null;
  online_peers_count: number;
  total_peers_count: number;
  recent_sanitized_count: number;
  pending_held_count: number;
  key_store_backend: string;
  panic_locked?: boolean;
}

export interface EffectiveDirectionInfo {
  local: string;
  remote: string | null;
  effective: string;
  can_push: boolean;
  can_pull: boolean;
  restriction_code: string | null;
}

export interface SyncPeerView {
  peer_id: string;
  device_name: string;
  os: string;
  last_endpoint: string | null;
  status: string;
  memory_direction: SyncDirectionStr;
  sessions_direction: SyncDirectionStr;
  memory_effective: EffectiveDirectionInfo;
  sessions_effective: EffectiveDirectionInfo;
  inbound_memory_mode: string;
  paused_manual: boolean;
  revoked_by_remote: boolean;
  bytes_sent: number;
  bytes_received: number;
  items_sent: number;
  items_received: number;
  last_sync_at: string | null;
  paired_at: string;
}

export interface TrustedNetworkRecord {
  id: string;
  label: string;
  gateway_mac: string;
  gateway_ip: string;
  subnet_cidr: string;
  interface_kind: string;
  fingerprint_hash: string;
  trusted_at: string;
  last_seen_at: string;
}

export interface TrustedPeerRecord {
  peer_id: string;
  device_name: string;
  os: string;
  last_endpoint: string | null;
}

export interface SyncAuditEntry {
  id: string;
  created_at: string;
  peer_id: string | null;
  peer_name: string | null;
  domain_id: string | null;
  event_kind: string;
  rule_categories: string[];
  item_count: number;
  bytes_count: number;
  batch_id: string | null;
  rollbackable: boolean;
  rolled_back_at: string | null;
  summary_safe: string;
}

export interface SyncHeldItem {
  id: string;
  created_at: string;
  peer_id: string;
  domain_id: string;
  record_id: string;
  rule_categories: string[];
  preview_redacted: string;
  status: string;
}

export interface NearbyDevice {
  peer_id_short: string;
  device_name: string;
  os: string;
  endpoint: string;
  pairing_open: boolean;
  protocol_version: string;
  compatible: boolean;
  last_seen_at: string;
}

export interface PairingHostResponse {
  session_id: string;
  pin: string;
  qr_payload: string;
  qr_secret: string;
  expires_at: string;
  listen_port: number;
  strict_pairing: boolean;
  suggested_endpoint?: string | null;
}

export interface PairingJoinResponse {
  session_id: string;
  peer_id: string;
  peer_name: string;
  peer_os: string;
  sas_code: string;
  sas_words: string[];
  expires_at: string;
}

export interface PairingConfirmResponse {
  confirmed: boolean;
  peer: TrustedPeerRecord | null;
  message: string;
}

// ---- Agents ----
export interface UnifiedAgentInfo {
  id: string;
  name: string;
  short_label: string;
  title: string | null;
  kind: string;
  enabled: boolean;
  detected: boolean;
  supports_skills: boolean;
  supports_mcp: boolean;
  skills_dir: string | null;
  default_skills_dir: string | null;
  skills_is_ssot: boolean;
  skills_readonly: boolean;
  skills_mode: DeployMode;
  mcp_config_path: string | null;
  default_mcp_config_path: string | null;
  mcp_format: string | null;
  mcp_readonly: boolean;
  deployed_skill_count: number;
  configured_mcp_count: number;
}

export interface AgentsListResponse {
  agents: UnifiedAgentInfo[];
  central_skills_dir: string;
}

export interface SetupAllAgentsResponse {
  target_agent_ids: string[];
  skills_deployed_count: number;
  skills_skipped_count: number;
  mcp_assigned_count: number;
  mcp_written_agents: string[];
  mcp_backup_count: number;
  errors: string[];
}
