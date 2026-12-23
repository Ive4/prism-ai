import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { api, openPath, pickDirectory } from '../lib/api';
import { formatBytes, formatDateTime, linkKindLabel, resolveEffectiveLinkKind } from '../lib/format';
import type {
  ConflictResolution,
  DeployMode,
  DiscoverSkillsResponse,
  SkillConflictItem,
  SkillDetail,
  SkillMatrixCell,
  SkillSummary,
  SkillsMatrixResponse,
  SkillVersionsResponse,
} from '../types/prism';
import {
  ConfirmModal,
  DiffBlock,
  EmptyState,
  ErrorBanner,
  InfoBar,
  InspectorDrawer,
  LinkKindBadge,
  ModalDialog,
  SkeletonRows,
} from '../components/Common';
import {
  IconCheck,
  IconFolder,
  IconFolderLink,
  IconLayers,
  IconLock,
  IconPlus,
  IconRefresh,
  IconSearch,
  IconTrash,
  IconWarn,
} from '../components/Icons';

type SkillTab = 'all' | 'deployed' | 'unmanaged' | 'alerts' | 'discover' | 'presets';

interface SkillsViewProps {
  initialTab?: string | null;
  refreshSignal: number;
  onToast: (msg: string, tone?: 'neutral' | 'ok' | 'danger') => void;
  onOpenLogs: () => void;
  onAlertCountChange: (count: number) => void;
  escapeSignal: number;
}

export const SkillsView: React.FC<SkillsViewProps> = ({
  initialTab,
  refreshSignal,
  onToast,
  onOpenLogs,
  onAlertCountChange,
  escapeSignal,
}) => {
  const [tab, setTab] = useState<SkillTab>('all');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [matrix, setMatrix] = useState<SkillsMatrixResponse | null>(null);
  const [conflicts, setConflicts] = useState<SkillConflictItem[]>([]);
  const [search, setSearch] = useState('');
  const [staged, setStaged] = useState<Record<string, boolean>>({});
  const [busy, setBusy] = useState(false);

  // Discover state
  const [discoverTab, setDiscoverTab] = useState<'all-time' | 'trending' | 'hot'>('all-time');
  const [discoverQuery, setDiscoverQuery] = useState('');
  const [discoverPage, setDiscoverPage] = useState(0);
  const [discoverLoading, setDiscoverLoading] = useState(false);
  const [discoverError, setDiscoverError] = useState<string | null>(null);
  const [discoverData, setDiscoverData] = useState<DiscoverSkillsResponse | null>(null);

  // Drawer state
  const [drawerSkillId, setDrawerSkillId] = useState<string | null>(null);
  const [drawerTab, setDrawerTab] = useState<'preview' | 'matrix' | 'versions'>('preview');
  const [skillDetail, setSkillDetail] = useState<SkillDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [versionsData, setVersionsData] = useState<SkillVersionsResponse | null>(null);
  const [versionsLoading, setVersionsLoading] = useState(false);

  // Modals
  const [createOpen, setCreateOpen] = useState(false);
  const [createMode, setCreateMode] = useState<'create' | 'import'>('create');
  const [newSlug, setNewSlug] = useState('');
  const [newName, setNewName] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newBody, setNewBody] = useState('');
  const [importSource, setImportSource] = useState('');
  const [importSlug, setImportSlug] = useState('');
  const [importSubpath, setImportSubpath] = useState('');

  const [conflictModal, setConflictModal] = useState<SkillConflictItem | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<SkillSummary | null>(null);

  // Presets & Projects form
  const [presetName, setPresetName] = useState('');
  const [presetDesc, setPresetDesc] = useState('');
  const [presetSkillIds, setPresetSkillIds] = useState<string[]>([]);
  const [presetAgentIds, setPresetAgentIds] = useState<string[]>([]);
  const [projectName, setProjectName] = useState('');
  const [projectPath, setProjectPath] = useState('');
  const [projectMode, setProjectMode] = useState<DeployMode>('copy');

  useEffect(() => {
    if (initialTab && ['all', 'deployed', 'unmanaged', 'alerts', 'discover', 'presets'].includes(initialTab)) {
      setTab(initialTab as SkillTab);
    }
  }, [initialTab]);

  useEffect(() => {
    if (escapeSignal > 0 && !createOpen && !conflictModal && !deleteTarget && drawerSkillId) {
      setDrawerSkillId(null);
    }
  }, [escapeSignal, createOpen, conflictModal, deleteTarget, drawerSkillId]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [mat, conf] = await Promise.all([api.skills.matrix(), api.skills.conflicts()]);
      setMatrix(mat);
      setConflicts(conf.conflicts ?? []);
      onAlertCountChange((mat.conflict_count ?? 0) + (mat.broken_count ?? 0) + (mat.risk_count ?? 0));
    } catch (e) {
      setError(e instanceof Error ? e.message : '加载 Skill 列表失败');
    } finally {
      setLoading(false);
    }
  }, [onAlertCountChange]);

  useEffect(() => {
    void loadAll();
  }, [loadAll, refreshSignal]);

  const loadDiscover = useCallback(
    async (page: number, dTab: string, q: string, refresh = false) => {
      setDiscoverLoading(true);
      setDiscoverError(null);
      try {
        const res = await api.skills.discover({ tab: dTab, q, page, limit: 20, refresh });
        setDiscoverData(res);
      } catch (e) {
        setDiscoverError(e instanceof Error ? e.message : '探索列表加载失败');
      } finally {
        setDiscoverLoading(false);
      }
    },
    [],
  );

  useEffect(() => {
    if (tab === 'discover' && !discoverData && !discoverLoading) {
      void loadDiscover(0, discoverTab, discoverQuery);
    }
  }, [tab, discoverData, discoverLoading, discoverTab, discoverQuery, loadDiscover]);

  useEffect(() => {
    if (!drawerSkillId) return;
    setDetailLoading(true);
    setSkillDetail(null);
    api.skills
      .detail(drawerSkillId)
      .then((d) => setSkillDetail(d))
      .catch((e) => onToast(e instanceof Error ? e.message : '读取 Skill 详情失败', 'danger'))
      .finally(() => setDetailLoading(false));
  }, [drawerSkillId, onToast]);

  useEffect(() => {
    if (!drawerSkillId || drawerTab !== 'versions') return;
    setVersionsLoading(true);
    setVersionsData(null);
    api.skills
      .versions(drawerSkillId)
      .then((v) => setVersionsData(v))
      .catch((e) => onToast(e instanceof Error ? e.message : '读取版本记录失败', 'danger'))
      .finally(() => setVersionsLoading(false));
  }, [drawerSkillId, drawerTab, onToast]);

  const cellMap = useMemo(() => {
    const map = new Map<string, SkillMatrixCell>();
    for (const c of matrix?.cells ?? []) {
      map.set(`${c.skill_id}|${c.agent_id}`, c);
    }
    return map;
  }, [matrix]);

  const deployableAgents = useMemo(
    () => (matrix?.agents ?? []).filter((a) => !a.is_ssot && !a.readonly),
    [matrix],
  );

  const visibleSkills = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (matrix?.skills ?? []).filter((s) => {
      if (tab === 'deployed' && s.deployed_agents.length === 0) return false;
      if (q) {
        const hay = `${s.id} ${s.name} ${s.description} ${s.tags.join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [matrix, search, tab]);

  const stagedEntries = useMemo(() => {
    const add: { skillId: string; agentId: string }[] = [];
    const remove: { skillId: string; agentId: string }[] = [];
    for (const [key, deploy] of Object.entries(staged)) {
      const [skillId, agentId] = key.split('|');
      if (!skillId || !agentId) continue;
      if (deploy) add.push({ skillId, agentId });
      else remove.push({ skillId, agentId });
    }
    return { add, remove, total: add.length + remove.length };
  }, [staged]);

  const updatesAvailableCount = useMemo(
    () => (matrix?.skills ?? []).filter((s) => s.version?.update_available).length,
    [matrix],
  );

  const alertCount = (matrix?.conflict_count ?? 0) + (matrix?.broken_count ?? 0) + (matrix?.risk_count ?? 0);

  const toggleStage = (skillId: string, agentId: string, cell: SkillMatrixCell | undefined) => {
    if (cell?.state === 'readonly_builtin') return;
    const key = `${skillId}|${agentId}`;
    const currentlyActive =
      cell?.state === 'linked' || cell?.state === 'copied' || cell?.state === 'drifted' || cell?.state === 'conflict' || cell?.state === 'broken';
    setStaged((prev) => {
      const next = { ...prev };
      if (key in next) {
        delete next[key];
      } else {
        next[key] = !currentlyActive;
      }
      return next;
    });
  };

  const applyStaged = async () => {
    if (stagedEntries.total === 0) return;
    setBusy(true);
    try {
      const errors: string[] = [];
      for (const item of stagedEntries.add) {
        const res = await api.skills.deploy([item.skillId], [item.agentId]);
        errors.push(...(res.errors ?? []));
      }
      for (const item of stagedEntries.remove) {
        const res = await api.skills.undeploy([item.skillId], [item.agentId]);
        errors.push(...(res.errors ?? []));
      }
      setStaged({});
      await loadAll();
      if (errors.length > 0) {
        onToast(`部分变更未完成：${errors[0]}`, 'danger');
      } else {
        onToast(`已应用 ${stagedEntries.total} 项部署变更`, 'ok');
      }
    } catch (e) {
      onToast(e instanceof Error ? e.message : '应用变更失败', 'danger');
    } finally {
      setBusy(false);
    }
  };

  const handleSync = async () => {
    setBusy(true);
    try {
      const res = await api.skills.sync();
      await loadAll();
      onToast(
        `同步完成：修复链接 ${res.repaired_links}，刷新拷贝 ${res.refreshed_copies}，跳过冲突 ${res.skipped_conflicts}`,
        'ok',
      );
    } catch (e) {
      onToast(e instanceof Error ? e.message : '批量同步失败', 'danger');
    } finally {
      setBusy(false);
    }
  };

  const handleCheckUpdates = async () => {
    setBusy(true);
    try {
      const res = await api.skills.checkUpdates();
      await loadAll();
      if (res.rate_limited) {
        onToast(res.rate_limit_message || '已触发 GitHub 速率限制，请稍后重试', 'danger');
      } else {
        onToast(`已检查 ${res.checked_count} 个 Skill，发现 ${res.updates_available_count} 项可更新`, 'ok');
      }
    } catch (e) {
      onToast(e instanceof Error ? e.message : '检查更新失败', 'danger');
    } finally {
      setBusy(false);
    }
  };

  const handleUpdateAll = async () => {
    setBusy(true);
    try {
      const res = await api.skills.updateAll(false);
      await loadAll();
      onToast(
        `已更新 ${res.updated_ids.length} 项，跳过本地改动 ${res.skipped_local_edits.length} 项，失败 ${res.failed.length} 项`,
        res.failed.length > 0 ? 'danger' : 'ok',
      );
    } catch (e) {
      onToast(e instanceof Error ? e.message : '一键更新失败', 'danger');
    } finally {
      setBusy(false);
    }
  };

  const handlePauseToggle = async (skill: SkillSummary) => {
    try {
      await api.skills.pause(skill.id, !skill.paused_here);
      await loadAll();
      onToast(skill.paused_here ? `已恢复 ${skill.name}` : `已暂停 ${skill.name}`, 'ok');
    } catch (e) {
      onToast(e instanceof Error ? e.message : '切换状态失败', 'danger');
    }
  };

  const handleResolveConflict = async (item: SkillConflictItem, resolution: ConflictResolution) => {
    setBusy(true);
    try {
      await api.skills.resolve(item.skill_id, item.agent_id, resolution);
      setConflictModal(null);
      await loadAll();
      onToast('已裁决冲突', 'ok');
    } catch (e) {
      onToast(e instanceof Error ? e.message : '裁决失败', 'danger');
    } finally {
      setBusy(false);
    }
  };

  const handleCreateOrImport = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      if (createMode === 'create') {
        if (!newSlug.trim()) throw new Error('请输入 Skill 标识（slug）');
        await api.skills.create({
          slug: newSlug.trim(),
          name: newName.trim() || undefined,
          description: newDesc.trim(),
          body: newBody || undefined,
        });
        onToast(`已创建 Skill：${newSlug.trim()}`, 'ok');
      } else {
        if (!importSource.trim()) throw new Error('请输入本地目录路径或 GitHub 仓库');
        await api.skills.importSkill({
          source: importSource.trim(),
          slug: importSlug.trim() || undefined,
          subpath: importSubpath.trim() || undefined,
        });
        onToast('导入 Skill 成功', 'ok');
      }
      setCreateOpen(false);
      setNewSlug('');
      setNewName('');
      setNewDesc('');
      setNewBody('');
      setImportSource('');
      setImportSlug('');
      setImportSubpath('');
      await loadAll();
    } catch (err) {
      onToast(err instanceof Error ? err.message : '操作失败', 'danger');
    } finally {
      setBusy(false);
    }
  };

  const handlePickImportDir = async () => {
    try {
      const dir = await pickDirectory();
      if (dir) setImportSource(dir);
      else if (!('__TAURI_INTERNALS__' in window)) {
        onToast('Web 联调态请直接粘贴目录路径或仓库地址');
      }
    } catch (e) {
      onToast(e instanceof Error ? e.message : '打开目录选择器失败', 'danger');
    }
  };

  const handlePickProjectDir = async () => {
    try {
      const dir = await pickDirectory();
      if (dir) {
        setProjectPath(dir);
        if (!projectName.trim()) {
          const parts = dir.split(/[\\/]/).filter(Boolean);
          setProjectName(parts[parts.length - 1] || 'project');
        }
      } else if (!('__TAURI_INTERNALS__' in window)) {
        onToast('Web 联调态请直接输入项目目录绝对路径');
      }
    } catch (e) {
      onToast(e instanceof Error ? e.message : '选择目录失败', 'danger');
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setBusy(true);
    try {
      await api.skills.deleteSkill(deleteTarget.id);
      if (drawerSkillId === deleteTarget.id) setDrawerSkillId(null);
      setDeleteTarget(null);
      await loadAll();
      onToast('已从中央库移除 Skill（受保护只读源不会被删）', 'ok');
    } catch (e) {
      onToast(e instanceof Error ? e.message : '删除失败', 'danger');
    } finally {
      setBusy(false);
    }
  };

  const drawerSkill = matrix?.skills.find((s) => s.id === drawerSkillId) ?? null;

  const renderPrimaryBadgeForSkill = (skillId: string) => {
    const kinds = new Set<'symlink' | 'junction' | 'copy'>();
    for (const a of matrix?.agents ?? []) {
      const c = cellMap.get(`${skillId}|${a.id}`);
      if (!c) continue;
      if (c.state === 'linked' || c.state === 'copied' || c.state === 'drifted') {
        const k = resolveEffectiveLinkKind(c);
        if (k) kinds.add(k);
      }
    }
    return Array.from(kinds).map((k) => <LinkKindBadge key={k} kind={k} />);
  };

  return (
    <>
      <div className="topbar">
        <div className="seg-tabs" role="tablist" aria-label="Skill 视图切换">
          {[
            { id: 'all', label: `全部${matrix ? ` (${matrix.skills.length})` : ''}` },
            { id: 'deployed', label: '已部署' },
            { id: 'unmanaged', label: `未纳管${matrix && matrix.unmanaged.length > 0 ? ` (${matrix.unmanaged.length})` : ''}` },
            { id: 'alerts', label: '告警', dot: alertCount > 0 },
            { id: 'discover', label: '探索发现' },
            { id: 'presets', label: '预设与项目' },
          ].map((item) => (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={tab === item.id}
              className={`seg-tab${tab === item.id ? ' active' : ''}`}
              onClick={() => setTab(item.id as SkillTab)}
            >
              {item.label}
              {item.dot ? <span className="alert-dot" aria-label="存在告警" /> : null}
            </button>
          ))}
        </div>
        <div className="topbar-meta">
          <button type="button" className="btn btn-sm" disabled={busy} onClick={loadAll} title="刷新 (Ctrl+R)">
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
                placeholder={tab === 'discover' ? '搜索 skills.sh…' : '搜索 Skill 名称、标识或标签…'}
                value={tab === 'discover' ? discoverQuery : search}
                onChange={(e) => {
                  if (tab === 'discover') setDiscoverQuery(e.target.value);
                  else setSearch(e.target.value);
                }}
                onKeyDown={(e) => {
                  if (tab === 'discover' && e.key === 'Enter') {
                    setDiscoverPage(0);
                    void loadDiscover(0, discoverTab, discoverQuery, true);
                  }
                }}
              />
            </div>
            {tab === 'discover' ? (
              <div className="inline-flex">
                {(['all-time', 'trending', 'hot'] as const).map((dt) => (
                  <button
                    key={dt}
                    type="button"
                    className={`btn btn-sm${discoverTab === dt ? ' btn-primary' : ''}`}
                    onClick={() => {
                      setDiscoverTab(dt);
                      setDiscoverPage(0);
                      void loadDiscover(0, dt, discoverQuery);
                    }}
                  >
                    {dt === 'all-time' ? '总榜' : dt === 'trending' ? '趋势' : '热门'}
                  </button>
                ))}
              </div>
            ) : null}
          </div>
          <div className="toolbar-right">
            {tab !== 'discover' && tab !== 'presets' ? (
              <>
                <button type="button" className="btn" disabled={busy || loading} onClick={handleCheckUpdates}>
                  检查更新
                </button>
                <button type="button" className="btn" disabled={busy || loading} onClick={handleSync}>
                  批量同步
                </button>
                {updatesAvailableCount > 0 ? (
                  <button type="button" className="btn" disabled={busy} onClick={handleUpdateAll}>
                    更新全部 ({updatesAvailableCount})
                  </button>
                ) : null}
                {/* Single primary CTA rule: downgrade to secondary when bottom staged action bar is open */}
                <button
                  type="button"
                  className={`btn${stagedEntries.total === 0 ? ' btn-primary' : ''}`}
                  disabled={busy}
                  onClick={() => {
                    setCreateMode('create');
                    setCreateOpen(true);
                  }}
                >
                  <IconPlus size={13} />
                  新建 / 导入
                </button>
              </>
            ) : tab === 'discover' ? (
              <button
                type="button"
                className="btn"
                disabled={discoverLoading}
                onClick={() => void loadDiscover(0, discoverTab, discoverQuery, true)}
              >
                搜索
              </button>
            ) : null}
          </div>
        </div>

        {(tab === 'all' || tab === 'deployed') && (
          <InfoBar tone="info">
            Windows 免开发者模式适配：部署自动采用 <strong className="mono">Symlink → Junction → Copy</strong> 三级降级；卸载或切换模式时仅移除重解析点，绝不删穿中央库源目录。
          </InfoBar>
        )}

        {error ? <ErrorBanner message={error} onRetry={loadAll} onOpenLogs={onOpenLogs} /> : null}

        <div className="stage-scroll">
          {loading ? (
            <SkeletonRows count={5} />
          ) : tab === 'all' || tab === 'deployed' ? (
            visibleSkills.length === 0 ? (
              <EmptyState
                icon={<IconLayers size={22} />}
                title={search ? '没有匹配的 Skill' : tab === 'deployed' ? '暂无已部署 Skill' : '中央仓库暂无 Skill'}
                description={
                  search
                    ? '调整搜索关键词，或切换到「探索发现」安装远程技能。'
                    : '你可以新建本地 Skill、导入本地目录 / GitHub 仓库，或前往「未纳管」一键纳管已有技能。'
                }
                action={
                  search ? (
                    <button type="button" className="btn" onClick={() => setSearch('')}>
                      清空筛选
                    </button>
                  ) : (
                    <button type="button" className="btn" onClick={() => setTab('unmanaged')}>
                      查看未纳管
                    </button>
                  )
                }
              />
            ) : (
              <>
                <div className="section-bar">
                  <span>中央仓库（{visibleSkills.length}）</span>
                  <span className="row-path" title={matrix?.central_dir}>
                    {matrix?.central_dir}
                  </span>
                </div>
                {visibleSkills.map((skill) => {
                  const isDisabled = skill.paused_here;
                  return (
                    <div
                      key={skill.id}
                      className={`list-row${drawerSkillId === skill.id ? ' selected' : ''}${isDisabled ? ' is-disabled' : ''}`}
                    >
                      <div className="row-head">
                        <div className="row-main">
                          <div className="row-title-line">
                            <button
                              type="button"
                              className="row-title"
                              onClick={() => {
                                setDrawerSkillId(skill.id);
                                setDrawerTab('preview');
                              }}
                            >
                              {skill.name}
                            </button>
                            <span className="badge mono">{skill.id}</span>
                            {skill.version?.installed_commit ? (
                              <span className="badge mono">{skill.version.installed_commit.slice(0, 7)}</span>
                            ) : null}
                            {skill.version?.update_available ? <span className="badge info">有更新</span> : null}
                            {skill.paused_here ? <span className="badge">已暂停</span> : null}
                            {skill.has_risk ? (
                              <span className="badge danger">
                                <IconWarn size={11} />
                                风险 {skill.risk_findings.length}
                              </span>
                            ) : null}
                            {renderPrimaryBadgeForSkill(skill.id)}
                          </div>
                          {skill.description ? <p className="row-desc">{skill.description}</p> : null}
                          <div className="row-meta">
                            <span className="meta-item tabular">{skill.file_count} 文件</span>
                            <span className="meta-item tabular">{formatBytes(skill.size_bytes)}</span>
                            <span className="meta-item row-path" title={skill.path}>
                              {skill.path}
                            </span>
                          </div>
                        </div>
                        <div className="row-actions">
                          <label className="switch-label" title="暂停后不再向工具目录自动同步">
                            <span>{skill.paused_here ? '已暂停' : '启用'}</span>
                            <input
                              type="checkbox"
                              className="switch"
                              checked={!skill.paused_here}
                              onChange={() => void handlePauseToggle(skill)}
                            />
                          </label>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => {
                              setDrawerSkillId(skill.id);
                              setDrawerTab('preview');
                            }}
                          >
                            详情
                          </button>
                        </div>
                      </div>
                      <div className="chips-row">
                        {(matrix?.agents ?? [])
                          .filter((a) => !a.is_ssot)
                          .map((agent) => {
                            const cell = cellMap.get(`${skill.id}|${agent.id}`);
                            const key = `${skill.id}|${agent.id}`;
                            const isStaged = key in staged;
                            const isReadonly = agent.readonly || cell?.state === 'readonly_builtin';
                            const effectiveKind = cell ? resolveEffectiveLinkKind(cell) : null;
                            let cls = 'agent-chip';
                            if (isStaged) cls += ' staged';
                            else if (cell?.state === 'conflict' || cell?.state === 'broken') cls += ' conflict';
                            else if (effectiveKind && (cell?.state === 'linked' || cell?.state === 'copied' || cell?.state === 'drifted')) {
                              cls += ` ${effectiveKind}`;
                            }
                            const modeText = isStaged
                              ? staged[key]
                                ? '待部署'
                                : '待解绑'
                              : cell?.state === 'readonly_builtin'
                                ? '内置锁定'
                                : cell?.state === 'conflict'
                                  ? '冲突'
                                  : cell?.state === 'broken'
                                    ? '断链'
                                    : effectiveKind
                                      ? linkKindLabel(effectiveKind)
                                      : '未部署';
                            return (
                              <button
                                key={agent.id}
                                type="button"
                                className={cls}
                                disabled={isReadonly || isDisabled}
                                title={
                                  isReadonly
                                    ? '只读内置或受保护源，禁止变更'
                                    : `${agent.name} · ${modeText}（点击加入暂存队列）`
                                }
                                onClick={() => toggleStage(skill.id, agent.id, cell)}
                              >
                                {isReadonly ? <IconLock size={11} /> : null}
                                <span>{agent.name}</span>
                                <span style={{ opacity: 0.8 }}>{modeText}</span>
                              </button>
                            );
                          })}
                      </div>
                    </div>
                  );
                })}
              </>
            )
          ) : tab === 'unmanaged' ? (
            (matrix?.unmanaged.length ?? 0) === 0 ? (
              <EmptyState
                icon={<IconFolderLink size={22} />}
                title="未发现未纳管 Skill"
                description="所有已探测 AI 工具目录内的 Skill 均已与中央库对齐。"
              />
            ) : (
              <>
                <div className="section-bar">
                  <span>未纳管发现（{matrix?.unmanaged.length}）</span>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        const res = await api.skills.adoptBatch({ all_unmanaged: true, skip_existing: true, relink_writable: true });
                        await loadAll();
                        onToast(`已纳管 ${res.adopted_count} 项，跳过 ${res.skipped_count} 项`, 'ok');
                      } catch (e) {
                        onToast(e instanceof Error ? e.message : '批量纳管失败', 'danger');
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    一键纳管全部
                  </button>
                </div>
                {matrix?.unmanaged.map((u) => (
                  <div className="list-row" key={`${u.agent_id}|${u.path}`}>
                    <div className="row-head">
                      <div className="row-main">
                        <div className="row-title-line">
                          <span className="row-title">{u.name}</span>
                          <span className="badge mono">{u.slug}</span>
                          <span className="badge info">{u.agent_name}</span>
                          {u.exists_in_library ? <span className="badge warn">库中已存在</span> : null}
                          {u.readonly_source ? <span className="badge">只读源</span> : null}
                          {u.has_risk ? <span className="badge danger">风险 {u.risk_count}</span> : null}
                        </div>
                        {u.description ? <p className="row-desc">{u.description}</p> : null}
                        <span className="row-path" title={u.path}>
                          {u.path}
                        </span>
                      </div>
                      <div className="row-actions">
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              await api.skills.adopt(u.path, u.slug, !u.readonly_source, u.agent_id);
                              await loadAll();
                              onToast(`已纳管 ${u.slug}`, 'ok');
                            } catch (e) {
                              onToast(e instanceof Error ? e.message : '纳管失败', 'danger');
                            } finally {
                              setBusy(false);
                            }
                          }}
                        >
                          纳管
                        </button>
                        <button
                          type="button"
                          className="btn-icon danger"
                          disabled={busy || u.readonly_source}
                          title={u.readonly_source ? '只读内置源禁止删除' : '删除未纳管副本'}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              await api.skills.deleteUnmanaged(u.agent_id, u.slug, u.path);
                              await loadAll();
                              onToast(`已删除未纳管项 ${u.slug}`, 'ok');
                            } catch (e) {
                              onToast(e instanceof Error ? e.message : '删除失败', 'danger');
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
            )
          ) : tab === 'alerts' ? (
            conflicts.length === 0 && (matrix?.risk_count ?? 0) === 0 ? (
              <EmptyState
                icon={<IconCheck size={22} />}
                title="无冲突、断链或风险告警"
                description="所有 Skill 链接与静态安全规则均处于健康状态。"
              />
            ) : (
              <>
                {conflicts.length > 0 ? (
                  <>
                    <div className="section-bar">
                      <span>冲突与断链（{conflicts.length}）</span>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={busy}
                        onClick={async () => {
                          setBusy(true);
                          try {
                            const res = await api.skills.resolveBatch('use_library', true);
                            await loadAll();
                            onToast(`已修复断链 ${res.resolved_count} 项，跳过 ${res.skipped_count} 项`, 'ok');
                          } catch (e) {
                            onToast(e instanceof Error ? e.message : '批量修复失败', 'danger');
                          } finally {
                            setBusy(false);
                          }
                        }}
                      >
                        全部修复断链
                      </button>
                    </div>
                    {conflicts.map((c) => (
                      <div className="list-row" key={`${c.skill_id}|${c.agent_id}`}>
                        <div className="row-head">
                          <div className="row-main">
                            <div className="row-title-line">
                              <span className="row-title">{c.skill_id}</span>
                              <span className="badge danger">{c.kind === 'broken' ? '断链' : c.kind === 'drifted' ? '已漂移' : '冲突'}</span>
                              <span className="badge">{c.agent_name}</span>
                            </div>
                            <span className="row-path">{c.target_path}</span>
                          </div>
                          <div className="row-actions">
                            <button type="button" className="btn btn-sm" onClick={() => setConflictModal(c)}>
                              查看 Diff 并裁决
                            </button>
                          </div>
                        </div>
                      </div>
                    ))}
                  </>
                ) : null}
                {(matrix?.skills ?? [])
                  .filter((s) => s.has_risk)
                  .map((s) => (
                    <div className="list-row" key={`risk-${s.id}`}>
                      <div className="row-head">
                        <div className="row-main">
                          <div className="row-title-line">
                            <button
                              type="button"
                              className="row-title"
                              onClick={() => {
                                setDrawerSkillId(s.id);
                                setDrawerTab('preview');
                              }}
                            >
                              {s.name}
                            </button>
                            <span className="badge warn">静态风险 {s.risk_findings.length} 项</span>
                          </div>
                          <span className="row-desc">
                            {s.risk_findings.map((f) => `${f.rule} (${f.file}:${f.line})`).slice(0, 3).join('；')}
                          </span>
                        </div>
                      </div>
                    </div>
                  ))}
              </>
            )
          ) : tab === 'discover' ? (
            discoverError ? (
              <ErrorBanner message={discoverError} onRetry={() => void loadDiscover(discoverPage, discoverTab, discoverQuery, true)} />
            ) : discoverLoading ? (
              <SkeletonRows count={5} />
            ) : (discoverData?.items.length ?? 0) === 0 ? (
              <EmptyState
                icon={<IconSearch size={22} />}
                title="未找到远程 Skill"
                description="尝试更换关键词或切换总榜 / 趋势 / 热门。"
              />
            ) : (
              <>
                <div className="section-bar">
                  <span>
                    skills.sh（第 {discoverPage + 1} 页，共 {discoverData?.total ?? 0} 项）
                  </span>
                  <div className="inline-flex">
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={discoverPage === 0 || discoverLoading}
                      onClick={() => {
                        const np = discoverPage - 1;
                        setDiscoverPage(np);
                        void loadDiscover(np, discoverTab, discoverQuery);
                      }}
                    >
                      上一页
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={!discoverData?.has_more || discoverLoading}
                      onClick={() => {
                        const np = discoverPage + 1;
                        setDiscoverPage(np);
                        void loadDiscover(np, discoverTab, discoverQuery);
                      }}
                    >
                      下一页
                    </button>
                  </div>
                </div>
                {discoverData?.items.map((item) => (
                  <div className="list-row" key={`${item.source}/${item.skill_id}`}>
                    <div className="row-head">
                      <div className="row-main">
                        <div className="row-title-line">
                          <span className="row-title">{item.name}</span>
                          <span className="badge mono">{item.source}</span>
                          {item.is_official ? (
                            <span className="badge ok">官方</span>
                          ) : item.reputation_tier === 'popular' ? (
                            <span className="badge info">热门</span>
                          ) : item.reputation_tier === 'caution' ? (
                            <span className="badge warn">留意审查</span>
                          ) : null}
                          {item.already_installed ? <span className="badge ok">已安装</span> : null}
                        </div>
                        <div className="row-meta">
                          <span className="tabular">安装量 {item.installs.toLocaleString()}</span>
                          {item.weekly_installs ? <span className="tabular">周增 {item.weekly_installs.toLocaleString()}</span> : null}
                          <span className="row-path">{item.skill_id}</span>
                        </div>
                      </div>
                      <div className="row-actions">
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy || item.already_installed}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              await api.skills.installRemote({ source: item.source, skill_id: item.skill_id });
                              await loadAll();
                              await loadDiscover(discoverPage, discoverTab, discoverQuery);
                              onToast(`已安装 ${item.name}`, 'ok');
                            } catch (e) {
                              onToast(e instanceof Error ? e.message : '安装失败', 'danger');
                            } finally {
                              setBusy(false);
                            }
                          }}
                        >
                          {item.already_installed ? '已安装' : '安装'}
                        </button>
                      </div>
                    </div>
                  </div>
                ))}
              </>
            )
          ) : (
            <>
              <div className="section-bar">
                <span>部署预设（{matrix?.presets.length ?? 0}）</span>
              </div>
              <div className="list-row">
                <div className="form-row">
                  <input
                    type="text"
                    className="input"
                    placeholder="预设名称（如：日常研发）"
                    value={presetName}
                    onChange={(e) => setPresetName(e.target.value)}
                  />
                  <input
                    type="text"
                    className="input"
                    placeholder="描述（可选）"
                    value={presetDesc}
                    onChange={(e) => setPresetDesc(e.target.value)}
                  />
                </div>
                <div className="chips-row">
                  <span className="hint-muted">Skill：</span>
                  {(matrix?.skills ?? []).map((s) => {
                    const active = presetSkillIds.includes(s.id);
                    return (
                      <button
                        key={s.id}
                        type="button"
                        className={`agent-chip${active ? ' enabled' : ''}`}
                        onClick={() =>
                          setPresetSkillIds((prev) => (active ? prev.filter((x) => x !== s.id) : [...prev, s.id]))
                        }
                      >
                        {s.name}
                      </button>
                    );
                  })}
                </div>
                <div className="chips-row">
                  <span className="hint-muted">目标工具：</span>
                  {deployableAgents.map((a) => {
                    const active = presetAgentIds.includes(a.id);
                    return (
                      <button
                        key={a.id}
                        type="button"
                        className={`agent-chip${active ? ' junction' : ''}`}
                        onClick={() =>
                          setPresetAgentIds((prev) => (active ? prev.filter((x) => x !== a.id) : [...prev, a.id]))
                        }
                      >
                        {a.name}
                      </button>
                    );
                  })}
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    disabled={busy || !presetName.trim()}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        await api.skills.savePreset({
                          id: `preset-${Date.now()}`,
                          name: presetName.trim(),
                          description: presetDesc.trim(),
                          skill_ids: presetSkillIds,
                          agent_ids: presetAgentIds,
                        });
                        setPresetName('');
                        setPresetDesc('');
                        setPresetSkillIds([]);
                        setPresetAgentIds([]);
                        await loadAll();
                        onToast('已保存预设', 'ok');
                      } catch (e) {
                        onToast(e instanceof Error ? e.message : '保存预设失败', 'danger');
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    保存预设
                  </button>
                </div>
              </div>
              {(matrix?.presets ?? []).map((p) => (
                <div className="list-row" key={p.id}>
                  <div className="row-head">
                    <div className="row-main">
                      <div className="row-title-line">
                        <span className="row-title">{p.name}</span>
                        <span className="badge tabular">{p.skill_ids.length} Skills</span>
                        <span className="badge info tabular">{p.agent_ids.length} 工具</span>
                      </div>
                      {p.description ? <p className="row-desc">{p.description}</p> : null}
                    </div>
                    <div className="row-actions">
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={busy || p.skill_ids.length === 0 || p.agent_ids.length === 0}
                        onClick={async () => {
                          setBusy(true);
                          try {
                            await api.skills.deploy(p.skill_ids, p.agent_ids);
                            await loadAll();
                            onToast(`已按预设「${p.name}」执行部署`, 'ok');
                          } catch (e) {
                            onToast(e instanceof Error ? e.message : '应用预设失败', 'danger');
                          } finally {
                            setBusy(false);
                          }
                        }}
                      >
                        一键部署
                      </button>
                      <button
                        type="button"
                        className="btn-icon danger"
                        aria-label="删除预设"
                        onClick={async () => {
                          try {
                            await api.skills.deletePreset(p.id);
                            await loadAll();
                            onToast('已删除预设', 'ok');
                          } catch (e) {
                            onToast(e instanceof Error ? e.message : '删除失败', 'danger');
                          }
                        }}
                      >
                        <IconTrash />
                      </button>
                    </div>
                  </div>
                </div>
              ))}

              <div className="section-bar">
                <span>项目目录（{matrix?.projects.length ?? 0}）</span>
              </div>
              <div className="list-row">
                <div className="form-row">
                  <input
                    type="text"
                    className="input"
                    placeholder="项目显示名"
                    value={projectName}
                    onChange={(e) => setProjectName(e.target.value)}
                  />
                  <div className="input-with-btn">
                    <input
                      type="text"
                      className="input"
                      placeholder="项目目录绝对路径"
                      value={projectPath}
                      onChange={(e) => setProjectPath(e.target.value)}
                    />
                    <button type="button" className="btn btn-sm" onClick={handlePickProjectDir}>
                      <IconFolder size={13} />
                      选择
                    </button>
                  </div>
                </div>
                <div className="inline-flex">
                  <select className="select" value={projectMode} onChange={(e) => setProjectMode(e.target.value as DeployMode)}>
                    <option value="copy">Copy（推荐：随项目 Git 提交）</option>
                    <option value="symlink">Symlink / Junction（自动降级）</option>
                  </select>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busy || !projectName.trim() || !projectPath.trim()}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        await api.skills.addProject({ name: projectName.trim(), path: projectPath.trim(), mode: projectMode });
                        setProjectName('');
                        setProjectPath('');
                        await loadAll();
                        onToast('已添加项目目录', 'ok');
                      } catch (e) {
                        onToast(e instanceof Error ? e.message : '添加项目目录失败', 'danger');
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    添加项目目录
                  </button>
                </div>
              </div>
              {(matrix?.projects ?? []).map((proj) => (
                <div className="list-row" key={proj.id}>
                  <div className="row-head">
                    <div className="row-main">
                      <div className="row-title-line">
                        <span className="row-title">{proj.name}</span>
                        <LinkKindBadge kind={proj.mode} />
                      </div>
                      <span className="row-path">{proj.path}</span>
                    </div>
                    <div className="row-actions">
                      <button
                        type="button"
                        className="btn-icon danger"
                        aria-label="移除项目目录"
                        onClick={async () => {
                          try {
                            await api.skills.removeProject(proj.id);
                            await loadAll();
                            onToast('已移除项目目录', 'ok');
                          } catch (e) {
                            onToast(e instanceof Error ? e.message : '移除失败', 'danger');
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
        </div>

        {/* Bottom Staged Action Bar (sole Primary CTA when visible) */}
        {stagedEntries.total > 0 ? (
          <div className="action-bar">
            <span className="action-bar-info">
              待应用 {stagedEntries.total} 项变更（新增 {stagedEntries.add.length} / 解绑 {stagedEntries.remove.length}）
            </span>
            <div className="inline-flex">
              <button type="button" className="btn" disabled={busy} onClick={() => setStaged({})}>
                放弃
              </button>
              <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void applyStaged()}>
                {busy ? '正在应用…' : '应用部署变更'}
              </button>
            </div>
          </div>
        ) : null}
      </section>

      {/* 340px Inspector Drawer */}
      <InspectorDrawer
        open={Boolean(drawerSkillId)}
        title={drawerSkill?.name ?? drawerSkillId ?? ''}
        tabs={[
          { id: 'preview', label: '预览' },
          { id: 'matrix', label: '部署矩阵' },
          { id: 'versions', label: '版本' },
        ]}
        activeTab={drawerTab}
        onTabChange={(t) => setDrawerTab(t as 'preview' | 'matrix' | 'versions')}
        onClose={() => setDrawerSkillId(null)}
        footer={
          drawerSkill ? (
            <>
              <button
                type="button"
                className="btn btn-sm"
                onClick={async () => {
                  try {
                    const res = await openPath(drawerSkill.path);
                    if (!res.ok) onToast(`路径：${drawerSkill.path}`);
                  } catch (e) {
                    onToast(e instanceof Error ? e.message : '打开目录失败', 'danger');
                  }
                }}
              >
                在资源管理器中显示
              </button>
              <button
                type="button"
                className="btn btn-sm btn-danger-text"
                onClick={() => setDeleteTarget(drawerSkill)}
              >
                删除
              </button>
            </>
          ) : null
        }
      >
        {drawerTab === 'preview' ? (
          detailLoading ? (
            <SkeletonRows count={3} />
          ) : skillDetail ? (
            <>
              <div className="kv-block">
                <span className="kv-label">SHA-256</span>
                <span className="mono" style={{ fontSize: 11, wordBreak: 'break-all' }}>
                  {skillDetail.summary.sha256}
                </span>
                <span className="kv-label" style={{ marginTop: 4 }}>
                  文件清单（{skillDetail.files.length}）
                </span>
                <span className="mono" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                  {skillDetail.files.slice(0, 12).join('\n')}
                </span>
              </div>
              {skillDetail.summary.risk_findings.length > 0 ? (
                <div className="kv-block" style={{ background: 'var(--sem-danger-bg)', color: 'var(--sem-danger-fg)' }}>
                  <span className="kv-label" style={{ color: 'inherit' }}>
                    静态安全规则提示
                  </span>
                  {skillDetail.summary.risk_findings.map((f, i) => (
                    <div key={i} style={{ fontSize: 11.5 }}>
                      [{f.severity}] {f.rule} ({f.file}:{f.line})
                    </div>
                  ))}
                </div>
              ) : null}
              <div className="kv-block">
                <span className="kv-label">SKILL.md 正文</span>
                <pre className="code-block" style={{ padding: 0, background: 'transparent' }}>
                  {skillDetail.skill_md_raw}
                </pre>
              </div>
            </>
          ) : null
        ) : drawerTab === 'matrix' && drawerSkill ? (
          (matrix?.agents ?? [])
            .filter((a) => !a.is_ssot)
            .map((a) => {
              const cell = cellMap.get(`${drawerSkill.id}|${a.id}`);
              const kind = cell ? resolveEffectiveLinkKind(cell) : null;
              return (
                <div className="kv-block" key={a.id}>
                  <div className="inline-flex" style={{ justifyContent: 'space-between' }}>
                    <strong>{a.name}</strong>
                    {kind && (cell?.state === 'linked' || cell?.state === 'copied' || cell?.state === 'drifted') ? (
                      <LinkKindBadge kind={kind} />
                    ) : (
                      <span className="badge">{cell?.state === 'readonly_builtin' ? '内置锁定' : cell?.state ?? '未部署'}</span>
                    )}
                  </div>
                  <span className="row-path" title={cell?.target_path ?? a.skills_dir}>
                    {cell?.target_path ?? a.skills_dir}
                  </span>
                  {cell?.detail ? <span className="hint-muted">{cell.detail}</span> : null}
                </div>
              );
            })
        ) : versionsLoading ? (
          <SkeletonRows count={3} />
        ) : versionsData ? (
          <>
            {versionsData.message ? <div className="hint-muted">{versionsData.message}</div> : null}
            {versionsData.commits.length === 0 ? (
              <div className="hint-muted">该 Skill 暂无远程 Git 历史版本记录。</div>
            ) : (
              versionsData.commits.map((c) => (
                <div className="kv-block" key={c.sha}>
                  <div className="inline-flex" style={{ justifyContent: 'space-between' }}>
                    <span className="mono" style={{ fontWeight: 600 }}>
                      {c.short_sha}
                    </span>
                    {c.is_current ? (
                      <span className="badge ok">当前版本</span>
                    ) : (
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={busy || !drawerSkillId}
                        onClick={async () => {
                          if (!drawerSkillId) return;
                          setBusy(true);
                          try {
                            await api.skills.switchVersion(drawerSkillId, c.sha, false);
                            await loadAll();
                            const v = await api.skills.versions(drawerSkillId);
                            setVersionsData(v);
                            onToast(`已切换至版本 ${c.short_sha}`, 'ok');
                          } catch (e) {
                            onToast(e instanceof Error ? e.message : '切换版本失败', 'danger');
                          } finally {
                            setBusy(false);
                          }
                        }}
                      >
                        切换
                      </button>
                    )}
                  </div>
                  <span style={{ fontSize: 12 }}>{c.message}</span>
                  <span className="hint-muted tabular">
                    {c.author} / {formatDateTime(c.date)}
                  </span>
                </div>
              ))
            )}
          </>
        ) : null}
      </InspectorDrawer>

      {/* Create / Import Modal */}
      <ModalDialog
        open={createOpen}
        title="新建或导入 Skill"
        onClose={() => setCreateOpen(false)}
        footer={
          <div className="modal-footer-right">
            <button type="button" className="btn" onClick={() => setCreateOpen(false)}>
              取消
            </button>
            <button type="submit" form="skill-create-form" className="btn btn-primary" disabled={busy}>
              {busy ? '处理中…' : createMode === 'create' ? '创建到中央库' : '导入到中央库'}
            </button>
          </div>
        }
      >
        <div className="seg-tabs">
          <button
            type="button"
            className={`seg-tab${createMode === 'create' ? ' active' : ''}`}
            onClick={() => setCreateMode('create')}
          >
            新建空白 Skill
          </button>
          <button
            type="button"
            className={`seg-tab${createMode === 'import' ? ' active' : ''}`}
            onClick={() => setCreateMode('import')}
          >
            导入目录或 GitHub
          </button>
        </div>
        <form id="skill-create-form" onSubmit={handleCreateOrImport} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          {createMode === 'create' ? (
            <>
              <div className="form-field">
                <label className="form-label">标识（slug，必填）</label>
                <input className="input" placeholder="如：code-review-helper" value={newSlug} onChange={(e) => setNewSlug(e.target.value)} required />
              </div>
              <div className="form-field">
                <label className="form-label">显示名称（可选）</label>
                <input className="input" placeholder="如：代码评审助手" value={newName} onChange={(e) => setNewName(e.target.value)} />
              </div>
              <div className="form-field">
                <label className="form-label">简短描述</label>
                <input className="input" placeholder="说明此 Skill 的用途与触发时机" value={newDesc} onChange={(e) => setNewDesc(e.target.value)} />
              </div>
              <div className="form-field">
                <label className="form-label">SKILL.md 正文（可选）</label>
                <textarea className="textarea mono" placeholder="# 使用指引" value={newBody} onChange={(e) => setNewBody(e.target.value)} />
              </div>
            </>
          ) : (
            <>
              <div className="form-field">
                <label className="form-label">来源（本地文件夹路径 或 owner/repo 或 GitHub URL）</label>
                <div className="input-with-btn">
                  <input
                    className="input"
                    placeholder="C:\path\to\skill 或 owner/repo"
                    value={importSource}
                    onChange={(e) => setImportSource(e.target.value)}
                    required
                  />
                  <button type="button" className="btn btn-sm" onClick={handlePickImportDir}>
                    <IconFolder size={13} />
                    浏览
                  </button>
                </div>
              </div>
              <div className="form-row">
                <div className="form-field">
                  <label className="form-label">自定义 slug（可选）</label>
                  <input className="input" value={importSlug} onChange={(e) => setImportSlug(e.target.value)} />
                </div>
                <div className="form-field">
                  <label className="form-label">子目录（可选）</label>
                  <input className="input" placeholder="skills/my-skill" value={importSubpath} onChange={(e) => setImportSubpath(e.target.value)} />
                </div>
              </div>
            </>
          )}
        </form>
      </ModalDialog>

      {/* Conflict Diff Modal */}
      <ModalDialog
        open={Boolean(conflictModal)}
        title={`冲突裁决：${conflictModal?.skill_id ?? ''}（${conflictModal?.agent_name ?? ''}）`}
        wide
        onClose={() => setConflictModal(null)}
        footer={
          conflictModal ? (
            <>
              <button
                type="button"
                className="btn"
                disabled={busy}
                onClick={() => void handleResolveConflict(conflictModal, 'keep_own')}
              >
                保留工具本地
              </button>
              <div className="modal-footer-right">
                <button
                  type="button"
                  className="btn"
                  disabled={busy}
                  onClick={() => void handleResolveConflict(conflictModal, 'promote_to_library')}
                >
                  回纳覆盖中央库
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busy}
                  onClick={() => void handleResolveConflict(conflictModal, 'use_library')}
                >
                  使用中央库版本
                </button>
              </div>
            </>
          ) : null
        }
      >
        {conflictModal ? (
          <>
            <div className="hint-muted mono">
              中央库：{conflictModal.library_path}
              <br />
              目标：{conflictModal.target_path}
            </div>
            <DiffBlock diff={conflictModal.diff} />
          </>
        ) : null}
      </ModalDialog>

      <ConfirmModal
        open={Boolean(deleteTarget)}
        title="确认删除 Skill"
        description={
          <>
            将从中央库移除 <strong>{deleteTarget?.name}</strong> 并安全解绑工具链接（Junction 仅删除联接点本身；只读内置源自动跳过）。
          </>
        }
        confirmLabel="确认删除"
        danger
        busy={busy}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => void handleConfirmDelete()}
      />
    </>
  );
};
