import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../lib/api';
import { copyToClipboard, formatDateTime, formatSecretBackend, utf8ByteLength } from '../lib/format';
import type {
  McpBackupEntry,
  McpDiscoveredResponse,
  McpServerRecord,
  McpSyncPreviewResponse,
  McpTransport,
  OpenBotExportResponse,
  UnifiedAgentInfo,
} from '../types/prism';
import {
  ConfirmModal,
  DiffBlock,
  EmptyState,
  ErrorBanner,
  InfoBar,
  InspectorDrawer,
  ModalDialog,
  SkeletonRows,
} from '../components/Common';
import { IconLock, IconPlug, IconPlus, IconRefresh, IconSearch, IconShield, IconTrash, IconWarn } from '../components/Icons';

type McpTab = 'all' | 'stdio' | 'http' | 'discovered' | 'attention';

interface McpViewProps {
  refreshSignal: number;
  onToast: (msg: string, tone?: 'neutral' | 'ok' | 'danger') => void;
  onOpenLogs: () => void;
  escapeSignal: number;
}

export const McpView: React.FC<McpViewProps> = ({ refreshSignal, onToast, onOpenLogs, escapeSignal }) => {
  const [tab, setTab] = useState<McpTab>('all');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [servers, setServers] = useState<McpServerRecord[]>([]);
  const [secretBackend, setSecretBackend] = useState('');
  const [discovered, setDiscovered] = useState<McpDiscoveredResponse | null>(null);
  const [agents, setAgents] = useState<UnifiedAgentInfo[]>([]);
  const [search, setSearch] = useState('');
  const [busy, setBusy] = useState(false);
  const [probingId, setProbingId] = useState<string | null>(null);

  // Drawer
  const [drawerId, setDrawerId] = useState<string | null>(null);
  const [drawerTab, setDrawerTab] = useState<'config' | 'probe' | 'secrets'>('config');
  const [secretKey, setSecretKey] = useState('');
  const [secretVal, setSecretVal] = useState('');
  const [secretScope, setSecretScope] = useState<'env' | 'header'>('env');

  // Modals
  const [formOpen, setFormOpen] = useState(false);
  const [editingServer, setEditingServer] = useState<McpServerRecord | null>(null);
  const [fName, setFName] = useState('');
  const [fTransport, setFTransport] = useState<McpTransport>('stdio');
  const [fCommand, setFCommand] = useState('');
  const [fArgs, setFArgs] = useState('');
  const [fWorkDir, setFWorkDir] = useState('');
  const [fUrl, setFUrl] = useState('');
  const [fLocalOnly, setFLocalOnly] = useState(false);

  const [syncPreview, setSyncPreview] = useState<McpSyncPreviewResponse | null>(null);
  const [backupsOpen, setBackupsOpen] = useState(false);
  const [backups, setBackups] = useState<McpBackupEntry[]>([]);
  const [exportData, setExportData] = useState<OpenBotExportResponse | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<McpServerRecord | null>(null);

  useEffect(() => {
    if (
      escapeSignal > 0 &&
      !formOpen &&
      !syncPreview &&
      !backupsOpen &&
      !exportData &&
      !deleteTarget &&
      drawerId
    ) {
      setDrawerId(null);
    }
  }, [escapeSignal, formOpen, syncPreview, backupsOpen, exportData, deleteTarget, drawerId]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [listRes, discRes, agentRes] = await Promise.all([
        api.mcp.list(),
        api.mcp.discovered(),
        api.agents.list(),
      ]);
      setServers(listRes.servers ?? []);
      setSecretBackend(listRes.secret_backend || discRes.secret_backend || '');
      setDiscovered(discRes);
      setAgents((agentRes.agents ?? []).filter((a) => a.supports_mcp && !a.mcp_readonly));
    } catch (e) {
      setError(e instanceof Error ? e.message : '加载 MCP 服务列表失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll, refreshSignal]);

  const plaintextCount = useMemo(
    () => (discovered?.servers ?? []).reduce((acc, s) => acc + s.plaintext_secret_keys.length, 0),
    [discovered],
  );
  const attentionCount = useMemo(() => {
    const failedProbes = servers.filter((s) => s.last_probe && !s.last_probe.ok).length;
    const warnings = discovered?.config_warnings.length ?? 0;
    return failedProbes + warnings + plaintextCount;
  }, [servers, discovered, plaintextCount]);

  const filteredServers = useMemo(() => {
    const q = search.trim().toLowerCase();
    return servers.filter((s) => {
      if (tab === 'stdio' && s.transport !== 'stdio') return false;
      if (tab === 'http' && s.transport === 'stdio') return false;
      if (tab === 'attention' && !(s.last_probe && !s.last_probe.ok)) return false;
      if (q) {
        const hay = `${s.id} ${s.name} ${s.command ?? ''} ${s.url ?? ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [servers, search, tab]);

  const drawerServer = servers.find((s) => s.id === drawerId) ?? null;

  const openCreateModal = (srv: McpServerRecord | null) => {
    setEditingServer(srv);
    if (srv) {
      setFName(srv.name);
      setFTransport(srv.transport);
      setFCommand(srv.command ?? '');
      setFArgs((srv.args ?? []).join(' '));
      setFWorkDir(srv.working_directory ?? '');
      setFUrl(srv.url ?? '');
      setFLocalOnly(srv.local_only);
    } else {
      setFName('');
      setFTransport('stdio');
      setFCommand('');
      setFArgs('');
      setFWorkDir('');
      setFUrl('');
      setFLocalOnly(false);
    }
    setFormOpen(true);
  };

  const handleSaveServer = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const argsList = fArgs.trim() ? fArgs.trim().split(/\s+/) : [];
      if (editingServer) {
        await api.mcp.patch(editingServer.id, {
          name: fName.trim(),
          transport: fTransport,
          command: fTransport === 'stdio' ? fCommand.trim() || null : null,
          args: fTransport === 'stdio' ? argsList : [],
          working_directory: fWorkDir.trim() || null,
          url: fTransport !== 'stdio' ? fUrl.trim() || null : null,
          local_only: fLocalOnly,
        });
        onToast('已更新 MCP 服务配置', 'ok');
      } else {
        await api.mcp.create({
          name: fName.trim(),
          transport: fTransport,
          command: fTransport === 'stdio' ? fCommand.trim() || null : null,
          args: fTransport === 'stdio' ? argsList : [],
          working_directory: fWorkDir.trim() || null,
          url: fTransport !== 'stdio' ? fUrl.trim() || null : null,
          local_only: fLocalOnly,
          agents: agents.filter((a) => a.enabled).map((a) => a.id),
        });
        onToast('已新增 MCP 服务', 'ok');
      }
      setFormOpen(false);
      await loadAll();
    } catch (err) {
      onToast(err instanceof Error ? err.message : '保存失败', 'danger');
    } finally {
      setBusy(false);
    }
  };

  const handleProbe = async (id: string) => {
    setProbingId(id);
    try {
      const res = await api.mcp.probe(id);
      await loadAll();
      onToast(
        res.ok ? `探活成功：${res.tool_count} 个工具 (${res.latency_ms} ms)` : `探活失败：${res.error || '未知错误'}`,
        res.ok ? 'ok' : 'danger',
      );
    } catch (e) {
      onToast(e instanceof Error ? e.message : '探活请求失败', 'danger');
    } finally {
      setProbingId(null);
    }
  };

  const handleProbeAll = async () => {
    setBusy(true);
    try {
      const res = await api.mcp.probeAll();
      await loadAll();
      onToast(`全部探活完成：成功 ${res.ok_count}，失败 ${res.failed_count}`, res.failed_count > 0 ? 'danger' : 'ok');
    } catch (e) {
      onToast(e instanceof Error ? e.message : '全部探活失败', 'danger');
    } finally {
      setBusy(false);
    }
  };

  const handlePreviewSync = async () => {
    setBusy(true);
    try {
      const prev = await api.mcp.syncPreview();
      setSyncPreview(prev);
    } catch (e) {
      onToast(e instanceof Error ? e.message : '生成同步预览失败', 'danger');
    } finally {
      setBusy(false);
    }
  };

  const handleApplySync = async () => {
    setBusy(true);
    try {
      const res = await api.mcp.syncApply();
      setSyncPreview(null);
      await loadAll();
      onToast(
        `已写入 ${res.written_agents.length} 个工具配置（备份 ${res.backups.length} 份）`,
        res.errors.length > 0 ? 'danger' : 'ok',
      );
    } catch (e) {
      onToast(e instanceof Error ? e.message : '写入配置失败', 'danger');
    } finally {
      setBusy(false);
    }
  };

  const handleOpenBackups = async () => {
    setBackupsOpen(true);
    try {
      const res = await api.mcp.backups();
      setBackups(res.backups ?? []);
    } catch (e) {
      onToast(e instanceof Error ? e.message : '加载快照列表失败', 'danger');
    }
  };

  const handleAddSecret = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!drawerServer || !secretKey.trim() || !secretVal) return;
    const bytes = utf8ByteLength(secretVal);
    if (bytes > 32 * 1024) {
      onToast('凭据超过 32 KB 上限，请改用 ${ENV_VAR} 环境变量引用', 'danger');
      return;
    }
    setBusy(true);
    try {
      await api.mcp.setSecret(drawerServer.id, secretKey.trim(), secretVal, secretScope);
      setSecretKey('');
      setSecretVal('');
      await loadAll();
      onToast(
        bytes > 2048
          ? `长凭据已自动分片安全托管（约 ${Math.ceil(bytes / 2048)} 片）`
          : `已托管至 ${formatSecretBackend(secretBackend)}`,
        'ok',
      );
    } catch (err) {
      onToast(err instanceof Error ? err.message : '写入凭据失败', 'danger');
    } finally {
      setBusy(false);
    }
  };

  const secretBytes = utf8ByteLength(secretVal);

  return (
    <>
      <div className="topbar">
        <div className="seg-tabs" role="tablist" aria-label="MCP 分类切换">
          {[
            { id: 'all', label: `全部 (${servers.length})` },
            { id: 'stdio', label: 'stdio' },
            { id: 'http', label: 'HTTP / SSE' },
            { id: 'discovered', label: `跨工具发现${discovered ? ` (${discovered.servers.length})` : ''}` },
            { id: 'attention', label: '需关注', dot: attentionCount > 0 },
          ].map((item) => (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={tab === item.id}
              className={`seg-tab${tab === item.id ? ' active' : ''}`}
              onClick={() => setTab(item.id as McpTab)}
            >
              {item.label}
              {item.dot ? <span className="alert-dot" aria-label="存在待处理项" /> : null}
            </button>
          ))}
        </div>
        <div className="topbar-meta">
          <span className="badge ok" title="敏感环境变量与请求头仅托管在系统凭据库，配置文件只保存占位符">
            <IconShield size={11} />
            {formatSecretBackend(secretBackend)}
          </span>
          <button type="button" className="btn btn-sm" disabled={busy} onClick={loadAll}>
            <IconRefresh size={13} />
            刷新
          </button>
        </div>
      </div>

      <section className="stage-card">
        <div className="toolbar">
          <div className="toolbar-left">
            <div className="search-wrap">
              <span className="search-icon">
                <IconSearch />
              </span>
              <input
                type="search"
                className="input"
                data-prism-search="true"
                placeholder="搜索服务名、命令或 URL…"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
          </div>
          <div className="toolbar-right">
            <button type="button" className="btn" disabled={busy || servers.length === 0} onClick={handleProbeAll}>
              全部探活
            </button>
            <button type="button" className="btn" disabled={busy} onClick={handleOpenBackups}>
              回滚快照
            </button>
            <button type="button" className="btn" disabled={busy} onClick={() => openCreateModal(null)}>
              <IconPlus size={13} />
              新增服务
            </button>
            <button type="button" className="btn btn-primary" disabled={busy || loading} onClick={handlePreviewSync}>
              预览并同步
            </button>
          </div>
        </div>

        {plaintextCount > 0 ? (
          <InfoBar
            tone="warn"
            action={
              <button type="button" className="btn btn-sm" onClick={() => setTab('discovered')}>
                去迁密
              </button>
            }
          >
            在外部工具配置中检测到 <strong>{plaintextCount}</strong> 个疑似明文密钥键名，建议迁入{formatSecretBackend(secretBackend)}。
          </InfoBar>
        ) : null}

        {error ? <ErrorBanner message={error} onRetry={loadAll} onOpenLogs={onOpenLogs} /> : null}

        <div className="stage-scroll">
          {loading ? (
            <SkeletonRows count={4} />
          ) : tab === 'discovered' ? (
            <>
              {(discovered?.config_warnings.length ?? 0) > 0 ? (
                <>
                  <div className="section-bar">
                    <span>配置告警（{discovered?.config_warnings.length}）</span>
                  </div>
                  {discovered?.config_warnings.map((w, idx) => (
                    <div className="list-row" key={`${w.agent_id}-${idx}`}>
                      <div className="row-title-line">
                        <span className="badge danger">只读保护</span>
                        <strong>{w.agent_id}</strong>
                        <span className="row-desc">{w.message}</span>
                      </div>
                      <span className="row-path">{w.path}</span>
                    </div>
                  ))}
                </>
              ) : null}
              {(discovered?.servers.length ?? 0) === 0 ? (
                <EmptyState
                  icon={<IconPlug size={22} />}
                  title="未发现未纳管的外部 MCP 服务"
                  description="各 AI 工具配置文件已扫描完毕。"
                />
              ) : (
                <>
                  <div className="section-bar">
                    <span>跨工具发现（{discovered?.servers.length}）</span>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={busy}
                      onClick={async () => {
                        const items = (discovered?.servers ?? [])
                          .filter((s) => !s.readonly_source && !s.already_managed)
                          .map((s) => ({ source_agent: s.source_agent, name: s.name }));
                        if (items.length === 0) {
                          onToast('没有可批量导入的未纳管服务');
                          return;
                        }
                        setBusy(true);
                        try {
                          const res = await api.mcp.importBatch(items, true);
                          await loadAll();
                          onToast(
                            `已导入 ${res.imported_count}，合并 ${res.merged_count}，迁密 ${res.migrated_secrets_count}`,
                            res.errors.length > 0 ? 'danger' : 'ok',
                          );
                        } catch (e) {
                          onToast(e instanceof Error ? e.message : '批量导入失败', 'danger');
                        } finally {
                          setBusy(false);
                        }
                      }}
                    >
                      批量导入并迁密
                    </button>
                  </div>
                  {discovered?.servers.map((d) => (
                    <div className="list-row" key={`${d.source_agent}|${d.name}`}>
                      <div className="row-head">
                        <div className="row-main">
                          <div className="row-title-line">
                            <span className="row-title">{d.name}</span>
                            <span className="badge info">{d.source_label}</span>
                            <span className="badge mono">{d.transport}</span>
                            {d.readonly_source ? (
                              <span className="badge">
                                <IconLock size={11} />
                                OpenBot 只读
                              </span>
                            ) : null}
                            {d.already_managed ? <span className="badge ok">已纳管</span> : null}
                            {d.plaintext_secret_keys.length > 0 ? (
                              <span className="badge warn">
                                <IconWarn size={11} />
                                明文待迁移：{d.plaintext_secret_keys.join(', ')}
                              </span>
                            ) : null}
                          </div>
                          <span className="row-path">
                            {d.transport === 'stdio' ? `${d.command ?? ''} ${d.args.join(' ')}`.trim() : d.url ?? '—'}
                          </span>
                        </div>
                        <div className="row-actions">
                          {d.plaintext_secret_keys.length > 0 && !d.readonly_source ? (
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={busy}
                              onClick={async () => {
                                setBusy(true);
                                try {
                                  const res = await api.mcp.migratePlaintext(d.source_agent, d.name);
                                  await loadAll();
                                  onToast(`已迁密 ${res.migrated_keys.length} 个键至 ${formatSecretBackend(secretBackend)}`, 'ok');
                                } catch (e) {
                                  onToast(e instanceof Error ? e.message : '迁密失败', 'danger');
                                } finally {
                                  setBusy(false);
                                }
                              }}
                            >
                              迁入凭据管理器
                            </button>
                          ) : null}
                          {!d.readonly_source && !d.already_managed ? (
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={busy}
                              onClick={async () => {
                                setBusy(true);
                                try {
                                  await api.mcp.importBatch([{ source_agent: d.source_agent, name: d.name }], true);
                                  await loadAll();
                                  onToast(`已导入 ${d.name}`, 'ok');
                                } catch (e) {
                                  onToast(e instanceof Error ? e.message : '导入失败', 'danger');
                                } finally {
                                  setBusy(false);
                                }
                              }}
                            >
                              导入
                            </button>
                          ) : null}
                          <button
                            type="button"
                            className="btn-icon danger"
                            disabled={busy || d.readonly_source}
                            title={d.readonly_source ? 'OpenBot 只读库禁止修改' : '从该工具配置移除'}
                            onClick={async () => {
                              setBusy(true);
                              try {
                                await api.mcp.deleteDiscovered(d.source_agent, d.name);
                                await loadAll();
                                onToast(`已移除发现项 ${d.name}`, 'ok');
                              } catch (e) {
                                onToast(e instanceof Error ? e.message : '移除失败', 'danger');
                              } finally {
                                setBusy(false);
                              }
                            }}
                          >
                            <IconTrash />
                          </button>
                        </div>
                      </div>
                    </div>
                  ))}
                </>
              )}
            </>
          ) : tab === 'attention' ? (
            (() => {
              const warnings = discovered?.config_warnings ?? [];
              const plaintextItems = (discovered?.servers ?? []).filter(
                (d) => d.plaintext_secret_keys.length > 0,
              );
              const failedServers = filteredServers;
              if (warnings.length === 0 && plaintextItems.length === 0 && failedServers.length === 0) {
                return (
                  <EmptyState
                    icon={<IconPlug size={22} />}
                    title="当前无待关注项"
                    description="已纳管 MCP 探活正常，跨工具配置无告警且未发现待迁移明文密钥。"
                    action={
                      <button type="button" className="btn" onClick={() => setTab('discovered')}>
                        查看跨工具发现
                      </button>
                    }
                  />
                );
              }
              return (
                <>
                  {warnings.length > 0 ? (
                    <>
                      <div className="section-bar">
                        <span>配置告警（{warnings.length}）</span>
                      </div>
                      {warnings.map((w, idx) => (
                        <div className="list-row" key={`warn-${w.agent_id}-${idx}`}>
                          <div className="row-title-line">
                            <span className="badge danger">只读保护</span>
                            <strong>{w.agent_id}</strong>
                            <span className="row-desc">{w.message}</span>
                          </div>
                          <span className="row-path">{w.path}</span>
                        </div>
                      ))}
                    </>
                  ) : null}
                  {plaintextItems.length > 0 ? (
                    <>
                      <div className="section-bar">
                        <span>待迁移明文密钥（{plaintextItems.length}）</span>
                        <span className="hint-muted">仅展示键名，迁移后原文件替换为引用占位符</span>
                      </div>
                      {plaintextItems.map((d) => (
                        <div className="list-row" key={`pt-${d.source_agent}|${d.name}`}>
                          <div className="row-head">
                            <div className="row-main">
                              <div className="row-title-line">
                                <span className="row-title">{d.name}</span>
                                <span className="badge info">{d.source_label}</span>
                                {d.readonly_source ? (
                                  <span className="badge">
                                    <IconLock size={11} />
                                    OpenBot 只读
                                  </span>
                                ) : null}
                                <span className="badge warn">
                                  <IconWarn size={11} />
                                  明文待迁移：{d.plaintext_secret_keys.join(', ')}
                                </span>
                              </div>
                              <span className="row-path">
                                {d.transport === 'stdio' ? `${d.command ?? ''} ${d.args.join(' ')}`.trim() : d.url ?? '—'}
                              </span>
                            </div>
                            <div className="row-actions">
                              {!d.readonly_source ? (
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  disabled={busy}
                                  onClick={async () => {
                                    setBusy(true);
                                    try {
                                      const res = await api.mcp.migratePlaintext(d.source_agent, d.name);
                                      await loadAll();
                                      onToast(`已迁密 ${res.migrated_keys.length} 个键至 ${formatSecretBackend(secretBackend)}`, 'ok');
                                    } catch (e) {
                                      onToast(e instanceof Error ? e.message : '迁密失败', 'danger');
                                    } finally {
                                      setBusy(false);
                                    }
                                  }}
                                >
                                  迁入凭据管理器
                                </button>
                              ) : null}
                            </div>
                          </div>
                        </div>
                      ))}
                    </>
                  ) : null}
                  {failedServers.length > 0 ? (
                    <>
                      <div className="section-bar">
                        <span>探活失败服务（{failedServers.length}）</span>
                      </div>
                      {failedServers.map((srv) => (
                        <div key={`fail-${srv.id}`} className={`list-row${drawerId === srv.id ? ' selected' : ''}`}>
                          <div className="row-head">
                            <div className="row-main">
                              <div className="row-title-line">
                                <span className="health-dot danger" aria-hidden="true" />
                                <button
                                  type="button"
                                  className="row-title"
                                  onClick={() => {
                                    setDrawerId(srv.id);
                                    setDrawerTab('config');
                                  }}
                                >
                                  {srv.name}
                                </button>
                                <span className="badge mono">{srv.transport}</span>
                                <span className="badge danger">探活失败</span>
                              </div>
                              {srv.last_probe?.error ? <span className="hint-danger">{srv.last_probe.error}</span> : null}
                            </div>
                            <div className="row-actions">
                              <button
                                type="button"
                                className="btn btn-sm"
                                disabled={!srv.enabled || probingId === srv.id || busy}
                                onClick={() => void handleProbe(srv.id)}
                              >
                                {probingId === srv.id ? '探活中…' : '重试探活'}
                              </button>
                            </div>
                          </div>
                        </div>
                      ))}
                    </>
                  ) : null}
                </>
              );
            })()
          ) : filteredServers.length === 0 ? (
            <EmptyState
              icon={<IconPlug size={22} />}
              title="统一注册表暂无匹配 MCP 服务"
              description="你可以新建服务，或点击「跨工具发现」导入已有工具配置。"
              action={
                <button type="button" className="btn" onClick={() => setTab('discovered')}>
                  查看跨工具发现
                </button>
              }
            />
          ) : (
            <>
              <div className="section-bar">
                <span>已纳管服务（{filteredServers.length}）</span>
                <span className="hint-muted">stdio 兼容 .cmd/.bat 且启用无黑窗探活</span>
              </div>
              {filteredServers.map((srv) => {
                const probe = srv.last_probe;
                const dotClass = !srv.enabled
                  ? 'health-dot'
                  : !probe
                    ? 'health-dot'
                    : probe.ok
                      ? 'health-dot ok'
                      : 'health-dot danger';
                return (
                  <div
                    key={srv.id}
                    className={`list-row${drawerId === srv.id ? ' selected' : ''}${!srv.enabled ? ' is-disabled' : ''}`}
                  >
                    <div className="row-head">
                      <div className="row-main">
                        <div className="row-title-line">
                          <span className={dotClass} aria-hidden="true" />
                          <button
                            type="button"
                            className="row-title"
                            onClick={() => {
                              setDrawerId(srv.id);
                              setDrawerTab('config');
                            }}
                          >
                            {srv.name}
                          </button>
                          <span className="badge mono">{srv.transport}</span>
                          {srv.transport === 'stdio' ? <span className="badge info">无黑窗</span> : null}
                          {srv.local_only ? <span className="badge">仅本机</span> : null}
                          {srv.secret_keys.length > 0 ? (
                            <span className="badge ok tabular">
                              <IconLock size={11} />
                              {srv.secret_keys.length} 密钥
                            </span>
                          ) : null}
                          {probe ? (
                            <>
                              <span className={`badge tabular ${probe.ok ? (probe.tool_count > 30 ? 'warn' : 'ok') : 'danger'}`}>
                                {probe.ok ? `${probe.tool_count} 工具` : '探活失败'}
                              </span>
                              <span className="badge tabular">{probe.latency_ms} ms</span>
                            </>
                          ) : null}
                        </div>
                        <span className="row-path">
                          {srv.transport === 'stdio'
                            ? `${srv.command ?? ''} ${(srv.args ?? []).join(' ')}`.trim()
                            : srv.url ?? '—'}
                        </span>
                        {probe && !probe.ok && probe.error ? <span className="hint-danger">{probe.error}</span> : null}
                      </div>
                      <div className="row-actions">
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={!srv.enabled || probingId === srv.id || busy}
                          onClick={() => void handleProbe(srv.id)}
                        >
                          {probingId === srv.id ? '探活中…' : '探活'}
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={async () => {
                            try {
                              const exp = await api.mcp.openbotExport(srv.id);
                              setExportData(exp);
                            } catch (e) {
                              onToast(e instanceof Error ? e.message : '生成 OpenBot 片段失败', 'danger');
                            }
                          }}
                        >
                          OpenBot 导出
                        </button>
                        <label className="switch-label">
                          <input
                            type="checkbox"
                            className="switch"
                            checked={srv.enabled}
                            onChange={async () => {
                              try {
                                await api.mcp.patch(srv.id, { enabled: !srv.enabled });
                                await loadAll();
                              } catch (e) {
                                onToast(e instanceof Error ? e.message : '切换失败', 'danger');
                              }
                            }}
                          />
                        </label>
                      </div>
                    </div>
                    <div className="chips-row">
                      {agents.map((agent) => {
                        const active = srv.agents.includes(agent.id);
                        return (
                          <button
                            key={agent.id}
                            type="button"
                            disabled={!srv.enabled || busy}
                            className={`agent-chip${active ? ' enabled' : ''}`}
                            onClick={async () => {
                              setBusy(true);
                              try {
                                await api.mcp.setAgents(srv.id, { agent_id: agent.id, enabled: !active, sync_now: true });
                                await loadAll();
                                onToast(`${agent.name} 已${active ? '移除' : '启用'} ${srv.name}`, 'ok');
                              } catch (e) {
                                onToast(e instanceof Error ? e.message : '更新工具开关失败', 'danger');
                              } finally {
                                setBusy(false);
                              }
                            }}
                          >
                            {agent.name}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </>
          )}
        </div>
      </section>

      {/* 340px Inspector Drawer */}
      <InspectorDrawer
        open={Boolean(drawerServer)}
        title={drawerServer?.name ?? ''}
        tabs={[
          { id: 'config', label: '配置' },
          { id: 'probe', label: '探活详情' },
          { id: 'secrets', label: '密钥托管' },
        ]}
        activeTab={drawerTab}
        onTabChange={(t) => setDrawerTab(t as 'config' | 'probe' | 'secrets')}
        onClose={() => setDrawerId(null)}
        footer={
          drawerServer ? (
            <>
              <button type="button" className="btn btn-sm" onClick={() => openCreateModal(drawerServer)}>
                编辑配置
              </button>
              <button type="button" className="btn btn-sm btn-danger-text" onClick={() => setDeleteTarget(drawerServer)}>
                删除服务
              </button>
            </>
          ) : null
        }
      >
        {drawerServer && drawerTab === 'config' ? (
          <div className="kv-block">
            <span className="kv-label">ID</span>
            <span className="mono">{drawerServer.id}</span>
            <span className="kv-label">传输类型</span>
            <span className="mono">{drawerServer.transport}</span>
            {drawerServer.transport === 'stdio' ? (
              <>
                <span className="kv-label">启动命令</span>
                <span className="mono" style={{ wordBreak: 'break-all' }}>
                  {drawerServer.command} {(drawerServer.args ?? []).join(' ')}
                </span>
                {drawerServer.working_directory ? (
                  <>
                    <span className="kv-label">工作目录</span>
                    <span className="mono" style={{ wordBreak: 'break-all' }}>
                      {drawerServer.working_directory}
                    </span>
                  </>
                ) : null}
              </>
            ) : (
              <>
                <span className="kv-label">Endpoint URL</span>
                <span className="mono" style={{ wordBreak: 'break-all' }}>
                  {drawerServer.url}
                </span>
              </>
            )}
            <span className="kv-label">超时设置（启动 / 调用）</span>
            <span className="tabular">
              {drawerServer.startup_timeout_secs}s / {drawerServer.call_timeout_secs}s
            </span>
          </div>
        ) : drawerServer && drawerTab === 'probe' ? (
          drawerServer.last_probe ? (
            <div className="kv-block">
              <div className="inline-flex" style={{ justifyContent: 'space-between' }}>
                <span className={`badge ${drawerServer.last_probe.ok ? 'ok' : 'danger'}`}>
                  {drawerServer.last_probe.ok ? '握手成功' : '握手失败'}
                </span>
                <span className="tabular hint-muted">{drawerServer.last_probe.latency_ms} ms</span>
              </div>
              <span className="hint-muted tabular">时间：{formatDateTime(drawerServer.last_probe.probed_at)}</span>
              {drawerServer.last_probe.error ? <span className="hint-danger">{drawerServer.last_probe.error}</span> : null}
              <span className="kv-label">暴露工具（{drawerServer.last_probe.tool_count}）</span>
              <pre className="code-block" style={{ padding: 0, background: 'transparent' }}>
                {drawerServer.last_probe.tool_names.join('\n') || '(无)'}
              </pre>
            </div>
          ) : (
            <span className="hint-muted">尚未探活，点击行内「探活」按钮发起握手检测。</span>
          )
        ) : drawerServer ? (
          <>
            <div className="kv-block">
              <span className="kv-label">托管后端</span>
              <strong>{formatSecretBackend(secretBackend)}</strong>
              <span className="hint-muted">
                Windows 凭据管理器单条上限 2,560 B；超过 2,048 B 将自动透明分片（最多 16 片 / 32 KB）。超过 32 KB 请改用 {'${ENV_VAR}'}。
              </span>
            </div>
            <div className="kv-block">
              <span className="kv-label">已托管键名（{drawerServer.secret_keys.length}）</span>
              {drawerServer.secret_keys.length === 0 ? (
                <span className="hint-muted">暂无密钥</span>
              ) : (
                drawerServer.secret_keys.map((k) => (
                  <div key={k} className="inline-flex" style={{ justifyContent: 'space-between' }}>
                    <span className="mono">{k}</span>
                    <span className="inline-flex">
                      <span className="mono hint-muted">••••••••</span>
                      <button
                        type="button"
                        className="btn-icon danger"
                        aria-label={`删除密钥 ${k}`}
                        onClick={async () => {
                          try {
                            await api.mcp.deleteSecret(drawerServer.id, k);
                            await loadAll();
                            onToast(`已移除密钥 ${k}`, 'ok');
                          } catch (e) {
                            onToast(e instanceof Error ? e.message : '删除密钥失败', 'danger');
                          }
                        }}
                      >
                        <IconTrash size={12} />
                      </button>
                    </span>
                  </div>
                ))
              )}
            </div>
            <form onSubmit={handleAddSecret} className="kv-block">
              <span className="kv-label">新增 / 轮换密钥</span>
              <select className="select" value={secretScope} onChange={(e) => setSecretScope(e.target.value as 'env' | 'header')}>
                <option value="env">环境变量（env）</option>
                <option value="header">HTTP 请求头（header）</option>
              </select>
              <input className="input mono" placeholder="键名，如 GITHUB_TOKEN" value={secretKey} onChange={(e) => setSecretKey(e.target.value)} required />
              <input
                type="password"
                className="input mono"
                placeholder="密钥值（只写不回显）"
                value={secretVal}
                onChange={(e) => setSecretVal(e.target.value)}
                required
              />
              {secretBytes > 2048 ? (
                <span className={secretBytes > 32 * 1024 ? 'hint-danger tabular' : 'hint-warn tabular'}>
                  {secretBytes > 32 * 1024
                    ? `超出 32 KB（当前 ${secretBytes} B），请改用 \${ENV_VAR}`
                    : `长凭据 ${secretBytes} B，保存时将自动分片（约 ${Math.ceil(secretBytes / 2048)} 片）`}
                </span>
              ) : null}
              <button type="submit" className="btn btn-sm" disabled={busy || secretBytes > 32 * 1024}>
                写入凭据管理器
              </button>
            </form>
          </>
        ) : null}
      </InspectorDrawer>

      {/* Create / Edit Modal */}
      <ModalDialog
        open={formOpen}
        title={editingServer ? `编辑 MCP：${editingServer.name}` : '新增 MCP 服务'}
        onClose={() => setFormOpen(false)}
        footer={
          <div className="modal-footer-right">
            <button type="button" className="btn" onClick={() => setFormOpen(false)}>
              取消
            </button>
            <button type="submit" form="mcp-server-form" className="btn btn-primary" disabled={busy}>
              {busy ? '保存中…' : '保存'}
            </button>
          </div>
        }
      >
        <form id="mcp-server-form" onSubmit={handleSaveServer} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div className="form-row">
            <div className="form-field">
              <label className="form-label">服务名称</label>
              <input className="input" value={fName} onChange={(e) => setFName(e.target.value)} required />
            </div>
            <div className="form-field">
              <label className="form-label">传输协议</label>
              <select className="select" value={fTransport} onChange={(e) => setFTransport(e.target.value as McpTransport)}>
                <option value="stdio">stdio（本地命令 / .cmd）</option>
                <option value="http">HTTP</option>
                <option value="sse">SSE</option>
              </select>
            </div>
          </div>
          {fTransport === 'stdio' ? (
            <>
              <div className="form-field">
                <label className="form-label">命令（支持 npx.cmd / uvx / prism-ai.exe）</label>
                <input className="input mono" value={fCommand} onChange={(e) => setFCommand(e.target.value)} required />
              </div>
              <div className="form-field">
                <label className="form-label">参数（空格分隔）</label>
                <input className="input mono" value={fArgs} onChange={(e) => setFArgs(e.target.value)} placeholder="-y @modelcontextprotocol/server-filesystem" />
              </div>
              <div className="form-field">
                <label className="form-label">工作目录（可选）</label>
                <input className="input mono" value={fWorkDir} onChange={(e) => setFWorkDir(e.target.value)} />
              </div>
            </>
          ) : (
            <div className="form-field">
              <label className="form-label">Endpoint URL</label>
              <input className="input mono" value={fUrl} onChange={(e) => setFUrl(e.target.value)} placeholder="http://127.0.0.1:8080/mcp" required />
            </div>
          )}
          <label className="checkbox-row">
            <input type="checkbox" checked={fLocalOnly} onChange={(e) => setFLocalOnly(e.target.checked)} />
            仅本机使用（Local-Only）
          </label>
        </form>
      </ModalDialog>

      {/* Sync Preview Diff Modal */}
      <ModalDialog
        open={Boolean(syncPreview)}
        title="写入前脱敏 Diff 预览"
        wide
        onClose={() => setSyncPreview(null)}
        footer={
          <div className="modal-footer-right">
            <button type="button" className="btn" onClick={() => setSyncPreview(null)}>
              取消
            </button>
            <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void handleApplySync()}>
              {busy ? '写入中…' : '备份并写入配置'}
            </button>
          </div>
        }
      >
        <div className="hint-muted">
          写入前将自动备份至 <span className="mono">%LOCALAPPDATA%\prism-ai\data\backups\mcp\</span>；全部密钥字段均掩码为 ••••••••。
        </div>
        {syncPreview?.targets.map((t) => (
          <div key={t.agent_id} className="kv-block">
            <div className="inline-flex" style={{ justifyContent: 'space-between' }}>
              <strong>{t.agent_name}</strong>
              <span className={`badge ${t.blocked_error ? 'danger' : t.has_changes ? 'info' : 'ok'}`}>
                {t.blocked_error ? '已拦截' : t.has_changes ? '待更新' : '无变更'}
              </span>
            </div>
            <span className="row-path">{t.path}</span>
            {t.blocked_error ? <span className="hint-danger">{t.blocked_error}</span> : null}
            {t.has_changes ? <DiffBlock diff={t.diff} /> : null}
          </div>
        ))}
      </ModalDialog>

      {/* Backups Rollback Modal */}
      <ModalDialog
        open={backupsOpen}
        title="MCP 配置备份快照"
        wide
        onClose={() => setBackupsOpen(false)}
        footer={
          <div className="modal-footer-right">
            <button type="button" className="btn btn-primary" onClick={() => setBackupsOpen(false)}>
              关闭
            </button>
          </div>
        }
      >
        {backups.length === 0 ? (
          <span className="hint-muted">暂无历史备份快照。</span>
        ) : (
          backups.map((b) => (
            <div className="kv-block" key={b.id}>
              <div className="inline-flex" style={{ justifyContent: 'space-between' }}>
                <strong>{b.agent_id}</strong>
                <span className="tabular hint-muted">{formatDateTime(b.created_at)}</span>
              </div>
              <span className="row-path">{b.target_path}</span>
              <div>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await api.mcp.rollback(b.id);
                      setBackupsOpen(false);
                      await loadAll();
                      onToast('已回滚至选定快照', 'ok');
                    } catch (e) {
                      onToast(e instanceof Error ? e.message : '回滚失败', 'danger');
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  回滚至此快照
                </button>
              </div>
            </div>
          ))
        )}
      </ModalDialog>

      {/* OpenBot Readonly Export Modal */}
      <ModalDialog
        open={Boolean(exportData)}
        title={`OpenBot 脱敏片段：${exportData?.name ?? ''}`}
        wide
        onClose={() => setExportData(null)}
        footer={
          <div className="modal-footer-right">
            <button
              type="button"
              className="btn"
              onClick={async () => {
                if (!exportData) return;
                const ok = await copyToClipboard(exportData.json_snippet);
                onToast(ok ? '已复制 JSON 片段' : '复制失败', ok ? 'ok' : 'danger');
              }}
            >
              复制 JSON
            </button>
            <button type="button" className="btn btn-primary" onClick={() => setExportData(null)}>
              关闭
            </button>
          </div>
        }
      >
        {exportData ? (
          <>
            <span className="hint-muted">{exportData.prompt}</span>
            {exportData.required_secret_keys.length > 0 ? (
              <span className="badge warn">需在目标端补充密钥键：{exportData.required_secret_keys.join(', ')}</span>
            ) : null}
            <pre className="code-block">{exportData.json_snippet}</pre>
          </>
        ) : null}
      </ModalDialog>

      <ConfirmModal
        open={Boolean(deleteTarget)}
        title="确认删除 MCP 服务"
        description={
          <>
            将从统一注册表移除 <strong>{deleteTarget?.name}</strong> 并清理受管工具配置。
          </>
        }
        confirmLabel="确认删除"
        danger
        busy={busy}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={async () => {
          if (!deleteTarget) return;
          setBusy(true);
          try {
            await api.mcp.remove(deleteTarget.id, true);
            if (drawerId === deleteTarget.id) setDrawerId(null);
            setDeleteTarget(null);
            await loadAll();
            onToast('已删除 MCP 服务', 'ok');
          } catch (e) {
            onToast(e instanceof Error ? e.message : '删除失败', 'danger');
          } finally {
            setBusy(false);
          }
        }}
      />
    </>
  );
};
