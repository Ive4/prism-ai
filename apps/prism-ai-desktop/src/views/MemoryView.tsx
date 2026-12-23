import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../lib/api';
import { copyToClipboard, formatDateTime, formatRiskFlag, utf8ByteLength } from '../lib/format';
import type {
  CoreBlock,
  CoreBlocksResponse,
  MemoryConflictPair,
  MemoryDetail,
  MemoryEntry,
  MemoryMcpSnippets,
  MemoryMcpTargetStatus,
  RuleBridgeTarget,
  RulePreviewResponse,
  SessionDetail,
  SessionHandoff,
  SessionSearchHit,
  SessionSourceInfo,
  StagingItem,
  SyncBatchSummary,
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
import { IconDatabase, IconLock, IconPlus, IconRefresh, IconSearch, IconShield, IconTrash, IconWarn } from '../components/Icons';

type MemoryTab = 'core' | 'vault' | 'staging' | 'sessions' | 'bridge';

interface MemoryViewProps {
  initialTab?: string | null;
  refreshSignal: number;
  onToast: (msg: string, tone?: 'neutral' | 'ok' | 'danger') => void;
  onOpenLogs: () => void;
  onCountsChange: (staging: number, conflicts: number) => void;
  escapeSignal: number;
}

export const MemoryView: React.FC<MemoryViewProps> = ({
  initialTab,
  refreshSignal,
  onToast,
  onOpenLogs,
  onCountsChange,
  escapeSignal,
}) => {
  const [tab, setTab] = useState<MemoryTab>('core');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Core Blocks
  const [coreData, setCoreData] = useState<CoreBlocksResponse | null>(null);
  const [coreDrawerId, setCoreDrawerId] = useState<string | null>(null);
  const [coreEditContent, setCoreEditContent] = useState('');
  const [coreCreateOpen, setCoreCreateOpen] = useState(false);
  const [newCoreLabel, setNewCoreLabel] = useState('');
  const [newCoreContent, setNewCoreContent] = useState('');
  const [newCoreLocked, setNewCoreLocked] = useState(false);
  const [newCoreLocal, setNewCoreLocal] = useState(false);

  // Vault
  const [entries, setEntries] = useState<MemoryEntry[]>([]);
  const [conflicts, setConflicts] = useState<MemoryConflictPair[]>([]);
  const [vaultQuery, setVaultQuery] = useState('');
  const [vaultKind, setVaultKind] = useState('');
  const [vaultPrivacy, setVaultPrivacy] = useState('');
  const [asOfEnabled, setAsOfEnabled] = useState(false);
  const [asOfDate, setAsOfDate] = useState(() => new Date().toISOString().slice(0, 10));
  const [entryDrawerId, setEntryDrawerId] = useState<string | null>(null);
  const [entryDrawerTab, setEntryDrawerTab] = useState<'detail' | 'evolution'>('detail');
  const [entryDetail, setEntryDetail] = useState<MemoryDetail | null>(null);
  const [entryCreateOpen, setEntryCreateOpen] = useState(false);
  const [newEntryTitle, setNewEntryTitle] = useState('');
  const [newEntryContent, setNewEntryContent] = useState('');
  const [newEntryWhy, setNewEntryWhy] = useState('');
  const [newEntryKind, setNewEntryKind] = useState('decision');
  const [newEntryLocal, setNewEntryLocal] = useState(false);
  const [supersedeOpen, setSupersedeOpen] = useState(false);
  const [supTitle, setSupTitle] = useState('');
  const [supContent, setSupContent] = useState('');
  const [supWhy, setSupWhy] = useState('');
  const [conflictModal, setConflictModal] = useState<MemoryConflictPair | null>(null);
  const [mergeTitle, setMergeTitle] = useState('');
  const [mergeContent, setMergeContent] = useState('');
  const [mergeWhy, setMergeWhy] = useState('');

  // Staging Inbox
  const [stagingItems, setStagingItems] = useState<StagingItem[]>([]);
  const [stagingFilter, setStagingFilter] = useState('');
  const [syncBatches, setSyncBatches] = useState<SyncBatchSummary[]>([]);
  const [showBatches, setShowBatches] = useState(true);
  const [editStaging, setEditStaging] = useState<StagingItem | null>(null);
  const [stTitle, setStTitle] = useState('');
  const [stContent, setStContent] = useState('');
  const [stWhy, setStWhy] = useState('');
  const [rollbackBatchTarget, setRollbackBatchTarget] = useState<SyncBatchSummary | null>(null);

  // Sessions
  const [sources, setSources] = useState<SessionSourceInfo[]>([]);
  const [sessionHits, setSessionHits] = useState<SessionSearchHit[]>([]);
  const [sessionQuery, setSessionQuery] = useState('');
  const [sessionTool, setSessionTool] = useState('');
  const [sessionDays, setSessionDays] = useState('0');
  const [sessionDrawerId, setSessionDrawerId] = useState<string | null>(null);
  const [sessionDrawerTab, setSessionDrawerTab] = useState<'chunks' | 'handoff'>('chunks');
  const [sessionDetail, setSessionDetail] = useState<SessionDetail | null>(null);
  const [handoff, setHandoff] = useState<SessionHandoff | null>(null);
  const [disableSourceModal, setDisableSourceModal] = useState<SessionSourceInfo | null>(null);
  const [openbotExportInput, setOpenbotExportInput] = useState('');

  // Bridge
  const [mcpTargets, setMcpTargets] = useState<MemoryMcpTargetStatus[]>([]);
  const [mcpSnippets, setMcpSnippets] = useState<MemoryMcpSnippets | null>(null);
  const [showSnippets, setShowSnippets] = useState(false);
  const [ruleTargets, setRuleTargets] = useState<RuleBridgeTarget[]>([]);
  const [selectedRulePaths, setSelectedRulePaths] = useState<string[]>([]);
  const [ruleIncludeWhy, setRuleIncludeWhy] = useState(true);
  const [rulePreview, setRulePreview] = useState<RulePreviewResponse | null>(null);

  useEffect(() => {
    if (initialTab && ['core', 'vault', 'staging', 'sessions', 'bridge'].includes(initialTab)) {
      setTab(initialTab as MemoryTab);
    }
  }, [initialTab]);

  useEffect(() => {
    if (
      escapeSignal > 0 &&
      !coreCreateOpen &&
      !entryCreateOpen &&
      !conflictModal &&
      !supersedeOpen &&
      !editStaging &&
      !rollbackBatchTarget &&
      !disableSourceModal &&
      !rulePreview
    ) {
      if (coreDrawerId) setCoreDrawerId(null);
      else if (entryDrawerId) setEntryDrawerId(null);
      else if (sessionDrawerId) setSessionDrawerId(null);
    }
  }, [
    escapeSignal,
    coreCreateOpen,
    entryCreateOpen,
    conflictModal,
    supersedeOpen,
    editStaging,
    rollbackBatchTarget,
    disableSourceModal,
    rulePreview,
    coreDrawerId,
    entryDrawerId,
    sessionDrawerId,
  ]);

  const loadSummaryCounts = useCallback(async () => {
    try {
      const [st, cf] = await Promise.all([api.memory.staging(), api.memory.conflicts()]);
      setStagingItems(st.items ?? []);
      setConflicts(cf.conflicts ?? []);
      onCountsChange(
        (st.items ?? []).filter((i) => i.status === 'pending').length,
        (cf.conflicts ?? []).length,
      );
    } catch {
      // Handled by main tab load
    }
  }, [onCountsChange]);

  const loadActiveTab = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [stRes, cfRes] = await Promise.all([api.memory.staging(stagingFilter || undefined), api.memory.conflicts()]);
      setStagingItems(stRes.items ?? []);
      setConflicts(cfRes.conflicts ?? []);
      onCountsChange(
        (stRes.items ?? []).filter((i) => i.status === 'pending').length,
        (cfRes.conflicts ?? []).length,
      );

      if (tab === 'core') {
        const res = await api.memory.coreBlocks();
        setCoreData(res);
      } else if (tab === 'vault') {
        const res = await api.memory.entries({
          q: vaultQuery || undefined,
          kind: vaultKind || undefined,
          privacy_tag: vaultPrivacy || undefined,
          as_of: asOfEnabled ? asOfDate : undefined,
          limit: 100,
        });
        setEntries(res.entries ?? []);
      } else if (tab === 'staging') {
        const bRes = await api.memory.syncBatches();
        setSyncBatches(bRes.batches ?? []);
      } else if (tab === 'sessions') {
        const [srcRes, hitRes] = await Promise.all([
          api.sessions.sources(),
          api.sessions.search({
            q: sessionQuery || undefined,
            tool: sessionTool || undefined,
            days: Number(sessionDays) > 0 ? Number(sessionDays) : undefined,
            limit: 60,
          }),
        ]);
        setSources(srcRes.sources ?? []);
        setSessionHits(hitRes.hits ?? []);
      } else if (tab === 'bridge') {
        const [mc, sn, rt] = await Promise.all([
          api.bridge.mcpConfig(),
          api.bridge.mcpSnippet(),
          api.bridge.ruleTargets(ruleIncludeWhy),
        ]);
        setMcpTargets(mc.targets ?? []);
        setMcpSnippets(sn);
        const targets = rt.targets ?? [];
        setRuleTargets(targets);
        setSelectedRulePaths((prev) =>
          prev.length > 0 ? prev.filter((p) => targets.some((t) => t.path === p)) : targets.map((t) => t.path),
        );
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : '加载记忆与会话数据失败');
    } finally {
      setLoading(false);
    }
  }, [tab, stagingFilter, vaultQuery, vaultKind, vaultPrivacy, asOfEnabled, asOfDate, sessionQuery, sessionTool, sessionDays, ruleIncludeWhy, onCountsChange]);

  useEffect(() => {
    void loadActiveTab();
  }, [loadActiveTab, refreshSignal]);

  useEffect(() => {
    if (!entryDrawerId) return;
    setEntryDetail(null);
    api.memory
      .entryDetail(entryDrawerId)
      .then((d) => setEntryDetail(d))
      .catch((e) => onToast(e instanceof Error ? e.message : '加载记忆详情失败', 'danger'));
  }, [entryDrawerId, onToast]);

  useEffect(() => {
    if (!sessionDrawerId) return;
    setSessionDetail(null);
    setHandoff(null);
    api.sessions
      .detail(sessionDrawerId, 0, 8000)
      .then((d) => setSessionDetail(d))
      .catch((e) => onToast(e instanceof Error ? e.message : '加载会话详情失败', 'danger'));
  }, [sessionDrawerId, onToast]);

  const coreDrawerBlock = useMemo<CoreBlock | null>(
    () => (coreData?.blocks ?? []).find((b) => b.id === coreDrawerId) ?? null,
    [coreData, coreDrawerId],
  );

  const pendingItems = useMemo(() => stagingItems.filter((i) => i.status === 'pending'), [stagingItems]);
  const zeroRiskCount = useMemo(
    () => pendingItems.filter((i) => i.risk_flags.length === 0 && !i.locked_block_conflict && !i.clock_drift).length,
    [pendingItems],
  );
  const enabledSourcesCount = useMemo(() => sources.filter((s) => s.enabled).length, [sources]);

  const openConflict = (pair: MemoryConflictPair) => {
    setConflictModal(pair);
    setMergeTitle(pair.base.title);
    setMergeContent(`${pair.base.content}\n\n---\n${pair.conflict.content}`);
    setMergeWhy('合并双机并发修改版本');
  };

  const rawBudgetPct = coreData ? (coreData.used_bytes / Math.max(1, coreData.budget_bytes)) * 100 : 0;
  const budgetPct = Math.min(100, rawBudgetPct);
  const budgetTone =
    (coreData ? coreData.used_bytes > coreData.budget_bytes : false) || coreData?.status === 'exceeded'
      ? 'danger'
      : rawBudgetPct > 75
        ? 'warn'
        : '';

  const coreEditBytes = utf8ByteLength(coreEditContent);

  return (
    <>
      <div className="topbar">
        <div className="seg-tabs" role="tablist" aria-label="记忆与会话分段">
          {[
            { id: 'core', label: '核心记忆' },
            { id: 'vault', label: '记忆库', dot: conflicts.length > 0 },
            { id: 'staging', label: `待审收件箱 (${pendingItems.length})`, dot: pendingItems.some((i) => i.risk_flags.length > 0) },
            { id: 'sessions', label: '跨工具会话' },
            { id: 'bridge', label: '接入桥接' },
          ].map((item) => (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={tab === item.id}
              className={`seg-tab${tab === item.id ? ' active' : ''}`}
              onClick={() => setTab(item.id as MemoryTab)}
            >
              {item.label}
              {item.dot ? <span className="alert-dot" /> : null}
            </button>
          ))}
        </div>
        <div className="topbar-meta">
          <button type="button" className="btn btn-sm" disabled={busy} onClick={loadActiveTab}>
            <IconRefresh size={13} />
            刷新
          </button>
        </div>
      </div>

      <section className="stage-card">
        {/* Per-tab Toolbar with sole Primary CTA */}
        {tab === 'core' ? (
          <>
            <div className="budget-panel">
              <div className="budget-head">
                <strong>Tier 0 核心注入预算</strong>
                <span className="tabular">
                  {coreData ? `${coreData.used_bytes.toLocaleString()} / ${coreData.budget_bytes.toLocaleString()} B · 约 ${coreData.estimated_tokens} tok` : '—'}
                </span>
              </div>
              <div className="progress-track">
                <div className={`progress-fill ${budgetTone}`} style={{ width: `${Math.min(100, budgetPct)}%` }} />
              </div>
            </div>
            <div className="toolbar">
              <div className="toolbar-left">
                <span className="hint-muted">开启「用户锁」可阻止高时间戳同步或外部提案覆盖该核心块。</span>
              </div>
              <div className="toolbar-right">
                <button type="button" className="btn btn-primary" disabled={busy} onClick={() => setCoreCreateOpen(true)}>
                  <IconPlus size={13} />
                  新增核心块
                </button>
              </div>
            </div>
          </>
        ) : tab === 'vault' ? (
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
                  placeholder="搜索记忆标题、正文或短词…"
                  value={vaultQuery}
                  onChange={(e) => setVaultQuery(e.target.value)}
                />
              </div>
              <select className="select" value={vaultKind} onChange={(e) => setVaultKind(e.target.value)}>
                <option value="">全部类型</option>
                <option value="decision">决策</option>
                <option value="fact">事实</option>
                <option value="preference">偏好</option>
                <option value="pitfall">踩坑</option>
                <option value="rule">规则</option>
              </select>
              <select className="select" value={vaultPrivacy} onChange={(e) => setVaultPrivacy(e.target.value)}>
                <option value="">全部范围</option>
                <option value="syncable">可同步</option>
                <option value="local_only">仅本机</option>
              </select>
              <label className="switch-label">
                <input type="checkbox" className="switch" checked={asOfEnabled} onChange={(e) => setAsOfEnabled(e.target.checked)} />
                历史回溯
              </label>
              {asOfEnabled ? (
                <input type="date" className="input tabular" value={asOfDate} onChange={(e) => setAsOfDate(e.target.value)} />
              ) : null}
            </div>
            <div className="toolbar-right">
              <button
                type="button"
                className="btn"
                disabled={busy}
                onClick={async () => {
                  try {
                    const rep = await api.memory.lint();
                    onToast(
                      `检查完成：矛盾 ${rep.contradiction_count} 对，过期未演进 ${rep.expired_unsuperseded_count}，重复组 ${rep.duplicate_hash_groups}`,
                      rep.contradiction_count > 0 ? 'danger' : 'ok',
                    );
                  } catch (e) {
                    onToast(e instanceof Error ? e.message : '检查失败', 'danger');
                  }
                }}
              >
                健康检查
              </button>
              <button type="button" className="btn btn-primary" disabled={busy || asOfEnabled} onClick={() => setEntryCreateOpen(true)}>
                <IconPlus size={13} />
                新增记忆
              </button>
            </div>
          </div>
        ) : tab === 'staging' ? (
          <div className="toolbar">
            <div className="toolbar-left">
              <div className="seg-tabs">
                {[
                  { id: '', label: '全部来源' },
                  { id: 'mcp_propose', label: 'MCP 提案' },
                  { id: 'lan_sync', label: '局域网同步' },
                  { id: 'llm_distill', label: '提炼建议' },
                  { id: 'manual', label: '手动' },
                ].map((f) => (
                  <button
                    key={f.id}
                    type="button"
                    className={`seg-tab${stagingFilter === f.id ? ' active' : ''}`}
                    style={{ height: 24, fontSize: 11.5 }}
                    onClick={() => setStagingFilter(f.id)}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
            </div>
            <div className="toolbar-right">
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy || zeroRiskCount === 0}
                onClick={async () => {
                  setBusy(true);
                  try {
                    const res = await api.memory.approveSafeBatch();
                    await loadActiveTab();
                    onToast(`已通过 ${res.approved_count} 条零风险项，跳过 ${res.skipped_count} 条风险/锁冲突项`, 'ok');
                  } catch (e) {
                    onToast(e instanceof Error ? e.message : '批量通过失败', 'danger');
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                批量通过零风险 ({zeroRiskCount})
              </button>
            </div>
          </div>
        ) : tab === 'sessions' ? (
          <>
            <div className="source-chips-bar">
              <span className="hint-muted" style={{ fontWeight: 600 }}>
                Opt-In 会话源（默认全关）：
              </span>
              {sources.map((src) => (
                <label key={src.tool_id} className="source-toggle-pill" title={src.resolved_path ?? (src.is_export_only ? '仅支持显式导出文件，硬拒 openbot.db' : '未探测到路径')}>
                  <input
                    type="checkbox"
                    className="switch"
                    checked={src.enabled}
                    onChange={async () => {
                      if (src.enabled) {
                        setDisableSourceModal(src);
                      } else {
                        try {
                          await api.sessions.patchSource(src.tool_id, { enabled: true });
                          await loadActiveTab();
                          onToast(`已开启只读源：${src.display_name}`, 'ok');
                        } catch (e) {
                          onToast(e instanceof Error ? e.message : '开启失败', 'danger');
                        }
                      }
                    }}
                  />
                  <span>{src.display_name}</span>
                  <span className="badge tabular">{src.indexed_count}</span>
                </label>
              ))}
            </div>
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
                    placeholder="检索已授权历史会话…"
                    value={sessionQuery}
                    onChange={(e) => setSessionQuery(e.target.value)}
                  />
                </div>
                <select className="select" value={sessionTool} onChange={(e) => setSessionTool(e.target.value)}>
                  <option value="">全部工具</option>
                  {sources.map((s) => (
                    <option key={s.tool_id} value={s.tool_id}>
                      {s.display_name}
                    </option>
                  ))}
                </select>
                <select className="select" value={sessionDays} onChange={(e) => setSessionDays(e.target.value)}>
                  <option value="0">全部时间</option>
                  <option value="1">今天</option>
                  <option value="7">近 7 天</option>
                  <option value="30">近 30 天</option>
                </select>
              </div>
              <div className="toolbar-right">
                <button
                  type="button"
                  className="btn"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await api.sessions.rebuildCache();
                      await loadActiveTab();
                      onToast('已重建会话检索缓存', 'ok');
                    } catch (e) {
                      onToast(e instanceof Error ? e.message : '重建缓存失败', 'danger');
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  重建缓存
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busy || enabledSourcesCount === 0}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      const rep = await api.sessions.scan();
                      await loadActiveTab();
                      onToast(
                        `扫描完成：${rep.indexed_sessions} 会话，跳过黑名单 ${rep.skipped_blacklisted} 项 (${rep.elapsed_ms} ms)`,
                        'ok',
                      );
                    } catch (e) {
                      onToast(e instanceof Error ? e.message : '扫描失败', 'danger');
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  立即扫描
                </button>
              </div>
            </div>
          </>
        ) : (
          <div className="toolbar">
            <div className="toolbar-left">
              <label className="switch-label">
                <input type="checkbox" className="switch" checked={ruleIncludeWhy} onChange={(e) => setRuleIncludeWhy(e.target.checked)} />
                规则托管块附带决策依据（why）
              </label>
            </div>
            <div className="toolbar-right">
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy || selectedRulePaths.length === 0}
                onClick={async () => {
                  setBusy(true);
                  try {
                    const prev = await api.bridge.previewRules(selectedRulePaths, ruleIncludeWhy);
                    setRulePreview(prev);
                  } catch (e) {
                    onToast(e instanceof Error ? e.message : '生成规则 Diff 预览失败', 'danger');
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                预览并写回
              </button>
            </div>
          </div>
        )}

        {/* Contextual InfoBars */}
        {tab === 'vault' && asOfEnabled ? (
          <InfoBar
            tone="info"
            action={
              <button type="button" className="btn btn-sm" onClick={() => setAsOfEnabled(false)}>
                回到今天
              </button>
            }
          >
            只读模式：当前正在查看 <strong className="tabular">{asOfDate}</strong> 时点有效的历史记忆快照，写入与开关已禁用。
          </InfoBar>
        ) : null}
        {tab === 'vault' && conflicts.length > 0 ? (
          <InfoBar
            tone="warn"
            action={
              <button type="button" className="btn btn-sm" onClick={() => openConflict(conflicts[0])}>
                查看并裁决
              </button>
            }
          >
            发现 <strong>{conflicts.length}</strong> 条跨机并发冲突副本，请双栏核对后裁决。
          </InfoBar>
        ) : null}

        {error ? <ErrorBanner message={error} onRetry={loadActiveTab} onOpenLogs={onOpenLogs} /> : null}

        <div className="stage-scroll">
          {loading ? (
            <SkeletonRows count={4} />
          ) : tab === 'core' ? (
            (coreData?.blocks.length ?? 0) === 0 ? (
              <EmptyState
                icon={<IconDatabase size={22} />}
                title="暂无核心记忆块"
                description="Tier 0 核心记忆控制在 8,192 B 以内，适合存放跨任务偏好、工程约定与身份规则。"
              />
            ) : (
              coreData?.blocks.map((block) => (
                <div className={`list-row${coreDrawerId === block.id ? ' selected' : ''}`} key={block.id}>
                  <div className="row-head">
                    <div className="row-main">
                      <div className="row-title-line">
                        <button
                          type="button"
                          className="row-title"
                          onClick={() => {
                            setCoreDrawerId(block.id);
                            setCoreEditContent(block.content);
                          }}
                        >
                          {block.label}
                        </button>
                        <span className="badge mono">{block.scope_kind}</span>
                        <span className="badge tabular">{block.byte_len} B</span>
                        {block.user_locked ? (
                          <span className="badge ok">
                            <IconLock size={11} />
                            已锁定
                          </span>
                        ) : null}
                        {block.privacy_tag === 'local_only' ? <span className="badge">仅本机</span> : null}
                      </div>
                      <p className="row-desc" style={{ whiteSpace: 'pre-wrap' }}>
                        {block.content.slice(0, 220)}
                        {block.content.length > 220 ? '…' : ''}
                      </p>
                    </div>
                    <div className="row-actions">
                      <label className="switch-label" title="防自动覆盖用户锁">
                        <span>用户锁</span>
                        <input
                          type="checkbox"
                          className="switch"
                          checked={block.user_locked}
                          onChange={async () => {
                            try {
                              await api.memory.patchCoreBlock(block.id, { user_locked: !block.user_locked });
                              await loadActiveTab();
                            } catch (e) {
                              onToast(e instanceof Error ? e.message : '更新失败', 'danger');
                            }
                          }}
                        />
                      </label>
                      <label className="switch-label" title="仅本机，不参与局域网同步">
                        <span>仅本机</span>
                        <input
                          type="checkbox"
                          className="switch"
                          checked={block.privacy_tag === 'local_only'}
                          onChange={async () => {
                            try {
                              await api.memory.patchCoreBlock(block.id, {
                                privacy_tag: block.privacy_tag === 'local_only' ? 'syncable' : 'local_only',
                              });
                              await loadActiveTab();
                            } catch (e) {
                              onToast(e instanceof Error ? e.message : '更新失败', 'danger');
                            }
                          }}
                        />
                      </label>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => {
                          setCoreDrawerId(block.id);
                          setCoreEditContent(block.content);
                        }}
                      >
                        编辑
                      </button>
                    </div>
                  </div>
                </div>
              ))
            )
          ) : tab === 'vault' ? (
            entries.length === 0 ? (
              <EmptyState
                icon={<IconDatabase size={22} />}
                title={asOfEnabled ? '该日期下无有效记忆快照' : '记忆库暂无匹配条目'}
                description="尝试清空搜索条件，或新增一条双时态记忆。"
              />
            ) : (
              entries.map((en) => (
                <div className={`list-row${entryDrawerId === en.id ? ' selected' : ''}${asOfEnabled ? ' is-disabled' : ''}`} key={en.id}>
                  <div className="row-head">
                    <div className="row-main">
                      <div className="row-title-line">
                        <button
                          type="button"
                          className="row-title"
                          onClick={() => {
                            setEntryDrawerId(en.id);
                            setEntryDrawerTab('detail');
                          }}
                        >
                          {en.title}
                        </button>
                        <span className="badge mono">{en.kind}</span>
                        {en.pinned ? <span className="badge accent">置顶</span> : null}
                        {en.privacy_tag === 'local_only' ? <span className="badge">仅本机</span> : null}
                        {en.superseded_by ? <span className="badge warn">已演进</span> : null}
                        {en.has_conflict ? <span className="badge danger">存在冲突</span> : null}
                      </div>
                      <p className="row-desc">{en.content.slice(0, 180)}</p>
                      <div className="row-meta">
                        <span className="tabular">生效：{formatDateTime(en.valid_from)}</span>
                        <span className="badge">{en.scope_kind}{en.scope_key ? `:${en.scope_key}` : ''}</span>
                        {en.tags.map((t) => (
                          <span key={t} className="badge">
                            {t}
                          </span>
                        ))}
                      </div>
                    </div>
                    <div className="row-actions">
                      <label className="switch-label">
                        <span>置顶</span>
                        <input
                          type="checkbox"
                          className="switch"
                          disabled={asOfEnabled}
                          checked={en.pinned}
                          onChange={async () => {
                            try {
                              await api.memory.patchEntry(en.id, { pinned: !en.pinned });
                              await loadActiveTab();
                            } catch (e) {
                              onToast(e instanceof Error ? e.message : '更新失败', 'danger');
                            }
                          }}
                        />
                      </label>
                      <label className="switch-label">
                        <span>仅本机</span>
                        <input
                          type="checkbox"
                          className="switch"
                          disabled={asOfEnabled}
                          checked={en.privacy_tag === 'local_only'}
                          onChange={async () => {
                            try {
                              await api.memory.patchEntry(en.id, {
                                privacy_tag: en.privacy_tag === 'local_only' ? 'syncable' : 'local_only',
                              });
                              await loadActiveTab();
                            } catch (e) {
                              onToast(e instanceof Error ? e.message : '更新失败', 'danger');
                            }
                          }}
                        />
                      </label>
                    </div>
                  </div>
                </div>
              ))
            )
          ) : tab === 'staging' ? (
            <>
              {pendingItems.length === 0 ? (
                <EmptyState
                  icon={<IconShield size={22} />}
                  title="待审收件箱为空"
                  description="来自 MCP 提案、局域网同步与提炼任务的外部变更都会先落在此处隔离审核。"
                />
              ) : (
                pendingItems.map((item) => {
                  const title = String(item.payload.title ?? item.proposed_op);
                  const content = String(item.payload.content ?? '');
                  const why = String(item.payload.why ?? '');
                  const hasRisk = item.risk_flags.length > 0 || item.locked_block_conflict || item.clock_drift;
                  return (
                    <div className="list-row" key={item.staging_id}>
                      <div className="row-head">
                        <div className="row-main">
                          <div className="row-title-line">
                            <span className="row-title">{title}</span>
                            <span className="badge info">{item.source_kind}</span>
                            {!hasRisk ? (
                              <span className="badge ok">零风险</span>
                            ) : (
                              <>
                                {item.locked_block_conflict ? <span className="badge danger">触及已锁定核心块</span> : null}
                                {item.clock_drift ? <span className="badge warn">时钟偏差</span> : null}
                                {item.risk_flags.map((rf) => (
                                  <span key={rf} className="badge warn">
                                    <IconWarn size={11} />
                                    {formatRiskFlag(rf)}
                                  </span>
                                ))}
                              </>
                            )}
                          </div>
                          <p className="row-desc">{content}</p>
                          {why ? <span className="hint-muted">依据：{why}</span> : null}
                        </div>
                        <div className="row-actions">
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busy}
                            onClick={async () => {
                              setBusy(true);
                              try {
                                await api.memory.decideStaging(item.staging_id, { action: 'approve' });
                                await loadActiveTab();
                                onToast('已通过并入库', 'ok');
                              } catch (e) {
                                onToast(e instanceof Error ? e.message : '通过失败', 'danger');
                              } finally {
                                setBusy(false);
                              }
                            }}
                          >
                            通过
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busy}
                            onClick={() => {
                              setEditStaging(item);
                              setStTitle(title);
                              setStContent(content);
                              setStWhy(why);
                            }}
                          >
                            编辑后通过
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-danger-text"
                            disabled={busy}
                            onClick={async () => {
                              setBusy(true);
                              try {
                                await api.memory.decideStaging(item.staging_id, { action: 'reject' });
                                await loadActiveTab();
                                onToast('已拒绝提案', 'ok');
                              } catch (e) {
                                onToast(e instanceof Error ? e.message : '拒绝失败', 'danger');
                              } finally {
                                setBusy(false);
                              }
                            }}
                          >
                            拒绝
                          </button>
                        </div>
                      </div>
                    </div>
                  );
                })
              )}
              <button type="button" className="batch-toggle-btn" onClick={() => setShowBatches((v) => !v)}>
                <span>最近 30 天同步批次（{syncBatches.length}）</span>
                <span>{showBatches ? '收起' : '展开'}</span>
              </button>
              {showBatches
                ? syncBatches.map((b) => (
                    <div className="list-row" key={b.batch_id}>
                      <div className="row-head">
                        <div className="row-main">
                          <div className="row-title-line">
                            <span className="mono">{b.batch_id.slice(0, 12)}</span>
                            <span className="badge info">{b.from_peer}</span>
                            <span className="badge tabular">{b.item_count} 条</span>
                            {b.rolled_back_at ? <span className="badge">已撤销</span> : null}
                          </div>
                          <span className="hint-muted tabular">应用时间：{formatDateTime(b.applied_at)}</span>
                        </div>
                        {!b.rolled_back_at ? (
                          <button type="button" className="btn btn-sm btn-danger-text" onClick={() => setRollbackBatchTarget(b)}>
                            撤销此批次
                          </button>
                        ) : null}
                      </div>
                    </div>
                  ))
                : null}
            </>
          ) : tab === 'sessions' ? (
            enabledSourcesCount === 0 ? (
              <EmptyState
                icon={<IconShield size={22} />}
                title="所有外部会话源默认关闭"
                description="为保护本机隐私，跨工具会话仅在您手动拨开上方工具开关后才会增量只读检索。OpenBot 仅支持显式导出文件，严禁直读 openbot.db。"
              />
            ) : (
              <>
                {sources.some((s) => s.is_export_only && s.enabled) ? (
                  <InfoBar tone="info">
                    <div className="inline-flex" style={{ width: '100%', justifyContent: 'space-between' }}>
                      <span>OpenBot 仅允许添加显式导出的 JSON/Markdown 文件路径（硬拒 openbot.db）：</span>
                      <div className="input-with-btn">
                        <input
                          className="input mono"
                          style={{ width: 220 }}
                          placeholder="导出文件路径"
                          value={openbotExportInput}
                          onChange={(e) => setOpenbotExportInput(e.target.value)}
                        />
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={async () => {
                            const ob = sources.find((s) => s.is_export_only);
                            if (!ob || !openbotExportInput.trim()) return;
                            try {
                              await api.sessions.patchSource(ob.tool_id, {
                                export_paths: [...ob.export_paths, openbotExportInput.trim()],
                              });
                              setOpenbotExportInput('');
                              await loadActiveTab();
                              onToast('已添加导出文件路径', 'ok');
                            } catch (e) {
                              onToast(e instanceof Error ? e.message : '添加失败（可能命中只读黑名单）', 'danger');
                            }
                          }}
                        >
                          添加
                        </button>
                      </div>
                    </div>
                  </InfoBar>
                ) : null}
                {sessionHits.length === 0 ? (
                  <EmptyState
                    icon={<IconSearch size={22} />}
                    title="未检索到会话记录"
                    description="点击右上角「立即扫描」同步已开启的会话源，或调整搜索条件。"
                  />
                ) : (
                  sessionHits.map((hit) => (
                    <div className={`list-row${sessionDrawerId === hit.session_id ? ' selected' : ''}`} key={hit.session_id}>
                      <div className="row-head">
                        <div className="row-main">
                          <div className="row-title-line">
                            <button
                              type="button"
                              className="row-title"
                              onClick={() => {
                                setSessionDrawerId(hit.session_id);
                                setSessionDrawerTab('chunks');
                              }}
                            >
                              {hit.title || hit.session_id}
                            </button>
                            <span className="badge info">{hit.tool_id}</span>
                            <span className="badge tabular">{hit.message_count} 消息</span>
                          </div>
                          {hit.snippet ? <p className="row-desc">{hit.snippet}</p> : null}
                          <div className="row-meta">
                            {hit.project ? <span className="row-path">{hit.project}</span> : null}
                            <span className="tabular">{formatDateTime(hit.updated_at)}</span>
                          </div>
                        </div>
                      </div>
                    </div>
                  ))
                )}
              </>
            )
          ) : (
            <>
              <div className="section-bar">
                <span>Memory MCP（prism-ai.exe mcp-memory --stdio）</span>
                <button type="button" className="btn btn-sm" onClick={() => setShowSnippets((v) => !v)}>
                  {showSnippets ? '隐藏配置片段' : '查看 / 复制片段'}
                </button>
              </div>
              {showSnippets && mcpSnippets ? (
                <div className="list-row">
                  <div className="inline-flex">
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={async () => {
                        const ok = await copyToClipboard(mcpSnippets.json_snippet);
                        onToast(ok ? '已复制 JSON 片段' : '复制失败', ok ? 'ok' : 'danger');
                      }}
                    >
                      复制 JSON
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={async () => {
                        const ok = await copyToClipboard(mcpSnippets.toml_snippet);
                        onToast(ok ? '已复制 TOML 片段' : '复制失败', ok ? 'ok' : 'danger');
                      }}
                    >
                      复制 TOML
                    </button>
                  </div>
                  <pre className="code-block">{mcpSnippets.json_snippet}</pre>
                  <pre className="code-block">{mcpSnippets.toml_snippet}</pre>
                </div>
              ) : null}
              {mcpTargets.map((t) => (
                <div className="list-row" key={t.agent_id}>
                  <div className="row-head">
                    <div className="row-main">
                      <div className="row-title-line">
                        <span className="row-title">{t.name}</span>
                        <span className={`badge ${t.installed ? 'ok' : ''}`}>{t.installed ? '已接入' : '未接入'}</span>
                        {t.readonly ? <span className="badge">只读</span> : null}
                      </div>
                      <span className="row-path">{t.config_path}</span>
                    </div>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={busy || t.readonly}
                      onClick={async () => {
                        setBusy(true);
                        try {
                          await api.bridge.installMcp(t.agent_id, t.installed);
                          await loadActiveTab();
                          onToast(`${t.name} 已${t.installed ? '移除' : '接入'} Memory MCP`, 'ok');
                        } catch (e) {
                          onToast(e instanceof Error ? e.message : '操作失败', 'danger');
                        } finally {
                          setBusy(false);
                        }
                      }}
                    >
                      {t.installed ? '移除' : '一键接入'}
                    </button>
                  </div>
                </div>
              ))}
              <div className="section-bar">
                <span>规则托管块（仅修改 prism-ai:memory 定界区）</span>
              </div>
              {ruleTargets.map((rt) => {
                const checked = selectedRulePaths.includes(rt.path);
                return (
                  <div className="list-row" key={rt.id}>
                    <div className="row-head">
                      <div className="row-main">
                        <label className="checkbox-row">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={(e) =>
                              setSelectedRulePaths((prev) =>
                                e.target.checked ? [...prev, rt.path] : prev.filter((p) => p !== rt.path),
                              )
                            }
                          />
                          <strong>{rt.label}</strong>
                          <span className={`badge ${rt.status === 'synced' ? 'ok' : rt.needs_migration ? 'warn' : 'info'}`}>
                            {rt.status === 'synced'
                              ? '已同步'
                              : rt.needs_migration
                                ? '待迁移旧标记'
                                : rt.status === 'outdated'
                                  ? '待更新'
                                  : rt.status === 'file_absent'
                                    ? '待创建'
                                    : '待插入托管块'}
                          </span>
                        </label>
                        <span className="row-path" style={{ paddingLeft: 24 }}>
                          {rt.path}
                        </span>
                      </div>
                    </div>
                  </div>
                );
              })}
            </>
          )}
        </div>
      </section>

      {/* Core Block Edit Drawer */}
      <InspectorDrawer
        open={Boolean(coreDrawerBlock)}
        title={coreDrawerBlock?.label ?? ''}
        onClose={() => setCoreDrawerId(null)}
        footer={
          coreDrawerBlock ? (
            <>
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await api.memory.deleteCoreBlock(coreDrawerBlock.id, true);
                    setCoreDrawerId(null);
                    await loadActiveTab();
                    onToast('已转存至记忆库并从 Core 移除', 'ok');
                  } catch (e) {
                    onToast(e instanceof Error ? e.message : '转存失败', 'danger');
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                转存至记忆库
              </button>
              <div className="inline-flex">
                <button
                  type="button"
                  className="btn btn-sm btn-danger-text"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await api.memory.deleteCoreBlock(coreDrawerBlock.id, false);
                      setCoreDrawerId(null);
                      await loadActiveTab();
                      onToast('已删除核心块', 'ok');
                    } catch (e) {
                      onToast(e instanceof Error ? e.message : '删除失败', 'danger');
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  删除
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await api.memory.patchCoreBlock(coreDrawerBlock.id, { content: coreEditContent });
                      setCoreDrawerId(null);
                      await loadActiveTab();
                      onToast('已保存核心记忆块', 'ok');
                    } catch (e) {
                      onToast(e instanceof Error ? e.message : '保存失败', 'danger');
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  保存
                </button>
              </div>
            </>
          ) : null
        }
      >
        <div className="form-field">
          <div className="inline-flex" style={{ justifyContent: 'space-between' }}>
            <span className="form-label">内容（UTF-8）</span>
            <span className={`tabular ${coreEditBytes > (coreDrawerBlock?.byte_limit ?? 2048) ? 'hint-danger' : 'hint-muted'}`}>
              {coreEditBytes} / {coreDrawerBlock?.byte_limit ?? 2048} B
            </span>
          </div>
          <textarea className="textarea" style={{ minHeight: 240 }} value={coreEditContent} onChange={(e) => setCoreEditContent(e.target.value)} />
        </div>
      </InspectorDrawer>

      {/* Vault Entry Drawer */}
      <InspectorDrawer
        open={Boolean(entryDrawerId)}
        title={entryDetail?.entry.title ?? '记忆详情'}
        tabs={[
          { id: 'detail', label: '详情与依据' },
          { id: 'evolution', label: '演化与关联' },
        ]}
        activeTab={entryDrawerTab}
        onTabChange={(t) => setEntryDrawerTab(t as 'detail' | 'evolution')}
        onClose={() => setEntryDrawerId(null)}
        footer={
          entryDetail ? (
            <>
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy || asOfEnabled}
                onClick={() => {
                  setSupTitle(entryDetail.entry.title);
                  setSupContent(entryDetail.entry.content);
                  setSupWhy('');
                  setSupersedeOpen(true);
                }}
              >
                演进取代
              </button>
              <button
                type="button"
                className="btn btn-sm btn-danger-text"
                disabled={busy || asOfEnabled}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await api.memory.deleteEntry(entryDetail.entry.id);
                    setEntryDrawerId(null);
                    await loadActiveTab();
                    onToast('已删除记忆', 'ok');
                  } catch (e) {
                    onToast(e instanceof Error ? e.message : '删除失败', 'danger');
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                删除
              </button>
            </>
          ) : null
        }
      >
        {!entryDetail ? (
          <SkeletonRows count={3} />
        ) : entryDrawerTab === 'detail' ? (
          <>
            <div className="kv-block">
              <span className="kv-label">正文</span>
              <div style={{ whiteSpace: 'pre-wrap', lineHeight: 1.55 }}>{entryDetail.entry.content}</div>
            </div>
            {entryDetail.entry.why ? (
              <div className="kv-block">
                <span className="kv-label">决策依据（why）</span>
                <div>{entryDetail.entry.why}</div>
              </div>
            ) : null}
            <div className="kv-block tabular">
              <span className="kv-label">元数据</span>
              <span className="hint-muted">ID：{entryDetail.entry.id}</span>
              <span className="hint-muted">来源：{entryDetail.entry.origin}</span>
              <span className="hint-muted">生效：{formatDateTime(entryDetail.entry.valid_from)}</span>
            </div>
          </>
        ) : (
          <>
            <div className="kv-block">
              <span className="kv-label">演化链（{entryDetail.evolution_chain.length}）</span>
              {entryDetail.evolution_chain.map((ev) => (
                <div key={ev.id} style={{ fontSize: 12 }}>
                  <strong>{ev.title}</strong>
                  <div className="hint-muted tabular">{formatDateTime(ev.valid_from)}</div>
                </div>
              ))}
            </div>
            <div className="kv-block">
              <span className="kv-label">关联（{entryDetail.links.length}）</span>
              {entryDetail.links.length === 0 ? (
                <span className="hint-muted">暂无关联</span>
              ) : (
                entryDetail.links.map((lk, idx) => (
                  <div key={idx} className="mono" style={{ fontSize: 11 }}>
                    {lk.rel_type} → {lk.dst_id}
                  </div>
                ))
              )}
            </div>
          </>
        )}
      </InspectorDrawer>

      {/* Session Detail & Handoff Drawer */}
      <InspectorDrawer
        open={Boolean(sessionDrawerId)}
        title={sessionDetail?.title ?? '会话详情'}
        tabs={[
          { id: 'chunks', label: '摘录预览' },
          { id: 'handoff', label: '脱敏交接包' },
        ]}
        activeTab={sessionDrawerTab}
        onTabChange={async (t) => {
          setSessionDrawerTab(t as 'chunks' | 'handoff');
          if (t === 'handoff' && sessionDrawerId && !handoff) {
            try {
              const h = await api.sessions.handoff(sessionDrawerId, true);
              setHandoff(h);
            } catch (e) {
              onToast(e instanceof Error ? e.message : '生成交接包失败', 'danger');
            }
          }
        }}
        onClose={() => setSessionDrawerId(null)}
        footer={
          sessionDrawerId ? (
            <>
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy}
                onClick={async () => {
                  try {
                    await api.sessions.promoteToStaging(sessionDrawerId);
                    await loadSummaryCounts();
                    onToast('已提炼决策并送入待审收件箱', 'ok');
                  } catch (e) {
                    onToast(e instanceof Error ? e.message : '提炼失败', 'danger');
                  }
                }}
              >
                提炼进待审
              </button>
              {handoff ? (
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={async () => {
                    const ok = await copyToClipboard(handoff.markdown);
                    onToast(ok ? '已复制脱敏交接包 Markdown' : '复制失败', ok ? 'ok' : 'danger');
                  }}
                >
                  复制 Markdown
                </button>
              ) : null}
            </>
          ) : null
        }
      >
        {sessionDrawerTab === 'chunks' ? (
          !sessionDetail ? (
            <SkeletonRows count={3} />
          ) : (
            sessionDetail.chunks.map((ch) => (
              <div className="kv-block" key={ch.chunk_index}>
                <span className="kv-label">{ch.role}</span>
                <div style={{ whiteSpace: 'pre-wrap', fontSize: 12 }}>{ch.content}</div>
              </div>
            ))
          )
        ) : !handoff ? (
          <SkeletonRows count={2} />
        ) : (
          <>
            <div className="inline-flex">
              <span className="badge ok">确定性离线抽取</span>
              <span className="badge tabular">约 {handoff.token_estimate} / 1,500 tok</span>
            </div>
            <pre className="code-block">{handoff.markdown}</pre>
          </>
        )}
      </InspectorDrawer>

      {/* Create Core Block Modal */}
      <ModalDialog
        open={coreCreateOpen}
        title="新增核心记忆块（Tier 0）"
        onClose={() => setCoreCreateOpen(false)}
        footer={
          <div className="modal-footer-right">
            <button type="button" className="btn" onClick={() => setCoreCreateOpen(false)}>
              取消
            </button>
            <button
              type="submit"
              form="core-create-form"
              className="btn btn-primary"
              disabled={busy}
            >
              创建
            </button>
          </div>
        }
      >
        <form
          id="core-create-form"
          style={{ display: 'flex', flexDirection: 'column', gap: 10 }}
          onSubmit={async (e) => {
            e.preventDefault();
            setBusy(true);
            try {
              await api.memory.createCoreBlock({
                label: newCoreLabel.trim(),
                content: newCoreContent,
                user_locked: newCoreLocked,
                privacy_tag: newCoreLocal ? 'local_only' : 'syncable',
              });
              setCoreCreateOpen(false);
              setNewCoreLabel('');
              setNewCoreContent('');
              setNewCoreLocked(false);
              setNewCoreLocal(false);
              await loadActiveTab();
              onToast('已创建核心记忆块', 'ok');
            } catch (err) {
              onToast(err instanceof Error ? err.message : '创建失败', 'danger');
            } finally {
              setBusy(false);
            }
          }}
        >
          <div className="form-field">
            <label className="form-label">块标签</label>
            <input className="input" placeholder="如：coding-style" value={newCoreLabel} onChange={(e) => setNewCoreLabel(e.target.value)} required />
          </div>
          <div className="form-field">
            <label className="form-label">内容（UTF-8: {utf8ByteLength(newCoreContent)} B）</label>
            <textarea className="textarea" value={newCoreContent} onChange={(e) => setNewCoreContent(e.target.value)} required />
          </div>
          <label className="checkbox-row">
            <input type="checkbox" checked={newCoreLocked} onChange={(e) => setNewCoreLocked(e.target.checked)} />
            开启用户锁（防止外部同步自动覆盖）
          </label>
          <label className="checkbox-row">
            <input type="checkbox" checked={newCoreLocal} onChange={(e) => setNewCoreLocal(e.target.checked)} />
            仅本机（不同步到局域网设备）
          </label>
        </form>
      </ModalDialog>

      {/* Create Vault Entry Modal */}
      <ModalDialog
        open={entryCreateOpen}
        title="新增记忆条目（Tier 1）"
        onClose={() => setEntryCreateOpen(false)}
        footer={
          <div className="modal-footer-right">
            <button type="button" className="btn" onClick={() => setEntryCreateOpen(false)}>
              取消
            </button>
            <button type="submit" form="entry-create-form" className="btn btn-primary" disabled={busy}>
              保存
            </button>
          </div>
        }
      >
        <form
          id="entry-create-form"
          style={{ display: 'flex', flexDirection: 'column', gap: 10 }}
          onSubmit={async (e) => {
            e.preventDefault();
            setBusy(true);
            try {
              const res = await api.memory.createEntry({
                title: newEntryTitle.trim(),
                content: newEntryContent,
                why: newEntryWhy.trim(),
                kind: newEntryKind,
                privacy_tag: newEntryLocal ? 'local_only' : 'syncable',
              });
              setEntryCreateOpen(false);
              setNewEntryTitle('');
              setNewEntryContent('');
              setNewEntryWhy('');
              setNewEntryLocal(false);
              await loadActiveTab();
              onToast(res.staged ? '检测到风险信号，已转入待审收件箱' : '已写入记忆库', res.staged ? 'neutral' : 'ok');
            } catch (err) {
              onToast(err instanceof Error ? err.message : '写入失败', 'danger');
            } finally {
              setBusy(false);
            }
          }}
        >
          <div className="form-row">
            <div className="form-field">
              <label className="form-label">标题</label>
              <input className="input" value={newEntryTitle} onChange={(e) => setNewEntryTitle(e.target.value)} required />
            </div>
            <div className="form-field">
              <label className="form-label">类型</label>
              <select className="select" value={newEntryKind} onChange={(e) => setNewEntryKind(e.target.value)}>
                <option value="decision">决策</option>
                <option value="fact">事实</option>
                <option value="preference">偏好</option>
                <option value="pitfall">踩坑</option>
                <option value="rule">规则</option>
              </select>
            </div>
          </div>
          <div className="form-field">
            <label className="form-label">正文</label>
            <textarea className="textarea" value={newEntryContent} onChange={(e) => setNewEntryContent(e.target.value)} required />
          </div>
          <div className="form-field">
            <label className="form-label">决策依据（why，可选）</label>
            <input className="input" value={newEntryWhy} onChange={(e) => setNewEntryWhy(e.target.value)} />
          </div>
          <label className="checkbox-row">
            <input type="checkbox" checked={newEntryLocal} onChange={(e) => setNewEntryLocal(e.target.checked)} />
            仅本机（Local-Only）
          </label>
        </form>
      </ModalDialog>

      {/* Supersede Modal */}
      <ModalDialog
        open={supersedeOpen}
        title="演进取代（Supersede）"
        onClose={() => setSupersedeOpen(false)}
        footer={
          <div className="modal-footer-right">
            <button type="button" className="btn" onClick={() => setSupersedeOpen(false)}>
              取消
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy || !entryDetail || !supTitle.trim()}
              onClick={async () => {
                if (!entryDetail) return;
                setBusy(true);
                try {
                  const created = await api.memory.supersedeEntry(entryDetail.entry.id, {
                    title: supTitle.trim(),
                    content: supContent,
                    why: supWhy.trim(),
                  });
                  setSupersedeOpen(false);
                  setEntryDrawerId(created.id);
                  await loadActiveTab();
                  onToast('已创建新版本并保留演化链', 'ok');
                } catch (e) {
                  onToast(e instanceof Error ? e.message : '演进失败', 'danger');
                } finally {
                  setBusy(false);
                }
              }}
            >
              提交新版本
            </button>
          </div>
        }
      >
        <div className="form-field">
          <label className="form-label">新标题</label>
          <input className="input" value={supTitle} onChange={(e) => setSupTitle(e.target.value)} />
        </div>
        <div className="form-field">
          <label className="form-label">新正文</label>
          <textarea className="textarea" value={supContent} onChange={(e) => setSupContent(e.target.value)} />
        </div>
        <div className="form-field">
          <label className="form-label">变更原因（why）</label>
          <input className="input" value={supWhy} onChange={(e) => setSupWhy(e.target.value)} />
        </div>
      </ModalDialog>

      {/* Two-column Conflict Resolution Modal */}
      <ModalDialog
        open={Boolean(conflictModal)}
        title="双栏并发冲突裁决"
        wide
        onClose={() => setConflictModal(null)}
        footer={
          conflictModal ? (
            <>
              <button
                type="button"
                className="btn"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await api.memory.resolveConflict(conflictModal.conflict.id, { action: 'keep_local' });
                    setConflictModal(null);
                    await loadActiveTab();
                    onToast('已保留本机版本', 'ok');
                  } catch (e) {
                    onToast(e instanceof Error ? e.message : '裁决失败', 'danger');
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                保留本机
              </button>
              <div className="modal-footer-right">
                <button
                  type="button"
                  className="btn"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await api.memory.resolveConflict(conflictModal.conflict.id, { action: 'accept_remote' });
                      setConflictModal(null);
                      await loadActiveTab();
                      onToast('已采用对端版本', 'ok');
                    } catch (e) {
                      onToast(e instanceof Error ? e.message : '裁决失败', 'danger');
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  采用对端
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await api.memory.resolveConflict(conflictModal.conflict.id, {
                        action: 'merge_as_supersede',
                        merged_title: mergeTitle.trim(),
                        merged_content: mergeContent,
                        merged_why: mergeWhy.trim(),
                      });
                      setConflictModal(null);
                      await loadActiveTab();
                      onToast('已合并为新演进版本', 'ok');
                    } catch (e) {
                      onToast(e instanceof Error ? e.message : '合并失败', 'danger');
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  合并为新版本
                </button>
              </div>
            </>
          ) : null
        }
      >
        {conflictModal ? (
          <>
            <div className="conflict-grid">
              <div className="kv-block">
                <span className="kv-label">本机版本（base）</span>
                <strong>{conflictModal.base.title}</strong>
                <div style={{ whiteSpace: 'pre-wrap', fontSize: 12 }}>{conflictModal.base.content}</div>
              </div>
              <div className="kv-block">
                <span className="kv-label">对端副本（conflict）</span>
                <strong>{conflictModal.conflict.title}</strong>
                <div style={{ whiteSpace: 'pre-wrap', fontSize: 12 }}>{conflictModal.conflict.content}</div>
              </div>
            </div>
            <div className="form-field">
              <label className="form-label">合并后标题</label>
              <input className="input" value={mergeTitle} onChange={(e) => setMergeTitle(e.target.value)} />
            </div>
            <div className="form-field">
              <label className="form-label">合并后正文</label>
              <textarea className="textarea" value={mergeContent} onChange={(e) => setMergeContent(e.target.value)} />
            </div>
          </>
        ) : null}
      </ModalDialog>

      {/* Edit & Approve Staging Modal */}
      <ModalDialog
        open={Boolean(editStaging)}
        title="编辑并通过待审提案"
        onClose={() => setEditStaging(null)}
        footer={
          <div className="modal-footer-right">
            <button type="button" className="btn" onClick={() => setEditStaging(null)}>
              取消
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy || !editStaging}
              onClick={async () => {
                if (!editStaging) return;
                setBusy(true);
                try {
                  await api.memory.decideStaging(editStaging.staging_id, {
                    action: 'edit_and_approve',
                    edited_title: stTitle.trim(),
                    edited_content: stContent,
                    edited_why: stWhy.trim(),
                  });
                  setEditStaging(null);
                  await loadActiveTab();
                  onToast('已编辑并通过入库', 'ok');
                } catch (e) {
                  onToast(e instanceof Error ? e.message : '提交失败', 'danger');
                } finally {
                  setBusy(false);
                }
              }}
            >
              保存并通过
            </button>
          </div>
        }
      >
        <div className="form-field">
          <label className="form-label">标题</label>
          <input className="input" value={stTitle} onChange={(e) => setStTitle(e.target.value)} />
        </div>
        <div className="form-field">
          <label className="form-label">正文</label>
          <textarea className="textarea" value={stContent} onChange={(e) => setStContent(e.target.value)} />
        </div>
        <div className="form-field">
          <label className="form-label">依据（why）</label>
          <input className="input" value={stWhy} onChange={(e) => setStWhy(e.target.value)} />
        </div>
      </ModalDialog>

      {/* Rule Bridge Diff Modal */}
      <ModalDialog
        open={Boolean(rulePreview)}
        title="规则托管块写回预览"
        wide
        onClose={() => setRulePreview(null)}
        footer={
          <div className="modal-footer-right">
            <button type="button" className="btn" onClick={() => setRulePreview(null)}>
              取消
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy || !rulePreview}
              onClick={async () => {
                if (!rulePreview) return;
                setBusy(true);
                try {
                  const res = await api.bridge.applyRules(selectedRulePaths, rulePreview.confirm_token, ruleIncludeWhy);
                  setRulePreview(null);
                  await loadActiveTab();
                  onToast(`已原子写回 ${res.written_paths.length} 个规则文件（备份 ${res.backup_paths.length} 份）`, 'ok');
                } catch (e) {
                  onToast(e instanceof Error ? e.message : '写回失败（confirm_token 可能已过期，请重试预览）', 'danger');
                } finally {
                  setBusy(false);
                }
              }}
            >
              备份并原子应用
            </button>
          </div>
        }
      >
        <span className="hint-muted">仅替换 prism-ai:memory 定界标记内的内容，区块外手写规则与原 CRLF/LF 换行字节级零改动。</span>
        {rulePreview?.diffs.map((d) => (
          <div className="kv-block" key={d.path}>
            <div className="inline-flex" style={{ justifyContent: 'space-between' }}>
              <span className="row-path">{d.path}</span>
              <span className={`badge ${d.has_changes ? 'info' : 'ok'}`}>{d.has_changes ? '待变更' : '无差异'}</span>
            </div>
            {d.has_changes ? <DiffBlock diff={d.diff} /> : null}
          </div>
        ))}
      </ModalDialog>

      {/* Disable Session Source Confirm */}
      <ModalDialog
        open={Boolean(disableSourceModal)}
        title={`关闭会话源：${disableSourceModal?.display_name ?? ''}`}
        onClose={() => setDisableSourceModal(null)}
        footer={
          disableSourceModal ? (
            <>
              <button
                type="button"
                className="btn"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await api.sessions.patchSource(disableSourceModal.tool_id, {
                      enabled: false,
                      clear_cache_on_disable: false,
                    });
                    setDisableSourceModal(null);
                    await loadActiveTab();
                    onToast('已停止扫描并保留现有缓存', 'ok');
                  } catch (e) {
                    onToast(e instanceof Error ? e.message : '关闭失败', 'danger');
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                关闭但保留缓存
              </button>
              <div className="modal-footer-right">
                <button type="button" className="btn" onClick={() => setDisableSourceModal(null)}>
                  取消
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await api.sessions.patchSource(disableSourceModal.tool_id, {
                        enabled: false,
                        clear_cache_on_disable: true,
                      });
                      setDisableSourceModal(null);
                      await loadActiveTab();
                      onToast('已关闭并清空派生索引缓存', 'ok');
                    } catch (e) {
                      onToast(e instanceof Error ? e.message : '关闭失败', 'danger');
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  关闭并清空缓存
                </button>
              </div>
            </>
          ) : null
        }
      >
        关闭后将停止增量扫描该工具的会话目录。你也可以同时清除已建立的派生索引缓存（绝不会修改原工具会话文件）。
      </ModalDialog>

      <ConfirmModal
        open={Boolean(rollbackBatchTarget)}
        title="撤销同步批次"
        description={
          <>
            确定撤销来自 <strong>{rollbackBatchTarget?.from_peer}</strong> 的批次（{rollbackBatchTarget?.item_count} 条）？将按前像回滚。
          </>
        }
        confirmLabel="确认撤销"
        danger
        busy={busy}
        onCancel={() => setRollbackBatchTarget(null)}
        onConfirm={async () => {
          if (!rollbackBatchTarget) return;
          setBusy(true);
          try {
            await api.memory.rollbackBatch(rollbackBatchTarget.batch_id);
            setRollbackBatchTarget(null);
            await loadActiveTab();
            onToast('已撤销同步批次', 'ok');
          } catch (e) {
            onToast(e instanceof Error ? e.message : '撤销失败', 'danger');
          } finally {
            setBusy(false);
          }
        }}
      />
    </>
  );
};
