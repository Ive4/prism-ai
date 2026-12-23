import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { api, getDesktopInfo, isTauriRuntime, openPath, pickDirectory, setCloseToTray } from '../lib/api';
import { copyToClipboard } from '../lib/format';
import type { DeployMode, DesktopInfo, ThemePref, UnifiedAgentInfo } from '../types/prism';
import {
  ConfirmModal,
  EmptyState,
  ErrorBanner,
  InspectorDrawer,
  ModalDialog,
  SkeletonRows,
} from '../components/Common';
import { IconFolder, IconPlus, IconRefresh, IconSearch, IconSliders, IconTrash } from '../components/Icons';

type SettingsTab = 'tools' | 'general' | 'diagnostics';

interface SettingsViewProps {
  themePref: ThemePref;
  onThemePrefChange: (pref: ThemePref) => void;
  refreshSignal: number;
  onToast: (msg: string, tone?: 'neutral' | 'ok' | 'danger') => void;
  onOpenLogs: () => void;
  escapeSignal: number;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  themePref,
  onThemePrefChange,
  refreshSignal,
  onToast,
  onOpenLogs,
  escapeSignal,
}) => {
  const [tab, setTab] = useState<SettingsTab>('tools');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [agents, setAgents] = useState<UnifiedAgentInfo[]>([]);
  const [centralDir, setCentralDir] = useState('');
  const [desktopInfo, setDesktopInfo] = useState<DesktopInfo | null>(null);
  const [filter, setFilter] = useState<'all' | 'enabled' | 'detected'>('all');
  const [search, setSearch] = useState('');

  // Drawer (edit paths)
  const [drawerAgent, setDrawerAgent] = useState<UnifiedAgentInfo | null>(null);
  const [editSkillsDir, setEditSkillsDir] = useState('');
  const [editMcpPath, setEditMcpPath] = useState('');
  const [editMode, setEditMode] = useState<DeployMode>('symlink');

  // Create Custom Agent modal
  const [customOpen, setCustomOpen] = useState(false);
  const [cName, setCName] = useState('');
  const [cSkillsDir, setCSkillsDir] = useState('');
  const [cMcpPath, setCMcpPath] = useState('');
  const [cFormat, setCFormat] = useState('claude_json');
  const [cMode, setCMode] = useState<DeployMode>('symlink');

  const [deleteTarget, setDeleteTarget] = useState<UnifiedAgentInfo | null>(null);

  useEffect(() => {
    if (escapeSignal > 0 && !customOpen && !deleteTarget && drawerAgent) {
      setDrawerAgent(null);
    }
  }, [escapeSignal, customOpen, deleteTarget, drawerAgent]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [aRes, dInfo] = await Promise.all([api.agents.list(), getDesktopInfo()]);
      setAgents(aRes.agents ?? []);
      setCentralDir(aRes.central_skills_dir ?? '');
      setDesktopInfo(dInfo);
    } catch (e) {
      setError(e instanceof Error ? e.message : '加载工具与设置失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll, refreshSignal]);

  const visibleAgents = useMemo(() => {
    const q = search.trim().toLowerCase();
    return agents.filter((a) => {
      if (filter === 'enabled' && !a.enabled) return false;
      if (filter === 'detected' && !a.detected) return false;
      if (q && !`${a.id} ${a.name} ${a.skills_dir ?? ''} ${a.mcp_config_path ?? ''}`.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [agents, filter, search]);

  const openAgentDrawer = (a: UnifiedAgentInfo) => {
    setDrawerAgent(a);
    setEditSkillsDir(a.skills_dir ?? '');
    setEditMcpPath(a.mcp_config_path ?? '');
    setEditMode(a.skills_mode);
  };

  const handleOpenPath = async (p: string) => {
    try {
      const res = await openPath(p);
      if (!res.ok) {
        const copied = await copyToClipboard(p);
        onToast(copied ? `Web 联调态已复制路径：${p}` : `路径：${p}`);
      }
    } catch (e) {
      onToast(e instanceof Error ? e.message : '打开目录失败', 'danger');
    }
  };

  return (
    <>
      <div className="topbar">
        <div className="seg-tabs" role="tablist" aria-label="AI 工具与设置分段">
          {[
            { id: 'tools', label: `AI 工具总览 (${agents.length})` },
            { id: 'general', label: '通用与托盘' },
            { id: 'diagnostics', label: '路径与诊断' },
          ].map((item) => (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={tab === item.id}
              className={`seg-tab${tab === item.id ? ' active' : ''}`}
              onClick={() => setTab(item.id as SettingsTab)}
            >
              {item.label}
            </button>
          ))}
        </div>
        <div className="topbar-meta">
          <button type="button" className="btn btn-sm" disabled={busy} onClick={loadAll}>
            <IconRefresh size={13} />
            刷新
          </button>
        </div>
      </div>

      <section className="stage-card">
        {tab === 'tools' ? (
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
                  placeholder="搜索工具名称或路径…"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </div>
              <div className="seg-tabs">
                {[
                  { id: 'all', label: '全部' },
                  { id: 'enabled', label: '已启用' },
                  { id: 'detected', label: '已检测' },
                ].map((f) => (
                  <button
                    key={f.id}
                    type="button"
                    className={`seg-tab${filter === f.id ? ' active' : ''}`}
                    style={{ height: 24, fontSize: 11.5 }}
                    onClick={() => setFilter(f.id as typeof filter)}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
            </div>
            <div className="toolbar-right">
              <button
                type="button"
                className="btn"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await api.agents.batch('detected_only');
                    await loadAll();
                    onToast('已切换为仅启用已检测工具', 'ok');
                  } catch (e) {
                    onToast(e instanceof Error ? e.message : '操作失败', 'danger');
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                仅启用已检测
              </button>
              <button type="button" className="btn" disabled={busy} onClick={() => setCustomOpen(true)}>
                <IconPlus size={13} />
                添加自定义工具
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy || loading}
                onClick={async () => {
                  setBusy(true);
                  try {
                    const res = await api.agents.setupAll();
                    await loadAll();
                    onToast(
                      `初始化完成：Skill 部署 ${res.skills_deployed_count}，MCP 写入 ${res.mcp_written_agents.length} 个工具`,
                      res.errors.length > 0 ? 'danger' : 'ok',
                    );
                  } catch (e) {
                    onToast(e instanceof Error ? e.message : '一键初始化失败', 'danger');
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                一键配置 Skill 与 MCP
              </button>
            </div>
          </div>
        ) : null}

        {error ? <ErrorBanner message={error} onRetry={loadAll} onOpenLogs={onOpenLogs} /> : null}

        <div className="stage-scroll">
          {loading ? (
            <SkeletonRows count={5} />
          ) : tab === 'tools' ? (
            visibleAgents.length === 0 ? (
              <EmptyState
                icon={<IconSliders size={22} />}
                title="没有匹配的 AI 工具"
                description="调整筛选条件或添加自定义工具。"
                action={
                  <button
                    type="button"
                    className="btn"
                    onClick={() => {
                      setSearch('');
                      setFilter('all');
                    }}
                  >
                    清空筛选
                  </button>
                }
              />
            ) : (
              visibleAgents.map((a) => (
                <div className={`list-row${!a.enabled ? ' is-disabled' : ''}`} key={a.id}>
                  <div className="row-head">
                    <div className="row-main">
                      <div className="row-title-line">
                        <span className="row-title">{a.name}</span>
                        <span className={`badge ${a.detected ? 'ok' : ''}`}>{a.detected ? '已检测' : '未探测到'}</span>
                        {a.kind === 'custom' ? <span className="badge info">自定义</span> : null}
                        {a.skills_readonly || a.mcp_readonly ? <span className="badge">含只读保护</span> : null}
                      </div>
                      <div className="row-meta tabular">
                        {a.supports_skills ? <span>Skill：{a.deployed_skill_count}</span> : <span>不支持 Skill</span>}
                        {a.supports_mcp ? <span>MCP：{a.configured_mcp_count}</span> : <span>不支持 MCP</span>}
                      </div>
                      {a.skills_dir ? <span className="row-path">Skill: {a.skills_dir}</span> : null}
                      {a.mcp_config_path ? <span className="row-path">MCP: {a.mcp_config_path}</span> : null}
                    </div>
                    <div className="row-actions">
                      <button type="button" className="btn btn-sm" onClick={() => openAgentDrawer(a)}>
                        路径设置
                      </button>
                      {a.kind === 'custom' ? (
                        <button type="button" className="btn-icon danger" aria-label="删除自定义工具" onClick={() => setDeleteTarget(a)}>
                          <IconTrash />
                        </button>
                      ) : null}
                      <label className="switch-label">
                        <input
                          type="checkbox"
                          className="switch"
                          checked={a.enabled}
                          onChange={async () => {
                            try {
                              await api.agents.patch(a.id, { enabled: !a.enabled });
                              await loadAll();
                            } catch (e) {
                              onToast(e instanceof Error ? e.message : '切换失败', 'danger');
                            }
                          }}
                        />
                      </label>
                    </div>
                  </div>
                </div>
              ))
            )
          ) : tab === 'general' ? (
            <>
              <div className="settings-group-row">
                <div className="settings-row-info">
                  <span className="settings-row-title">外观主题</span>
                  <span className="settings-row-desc">遵循 Windows 11 Fluent 2 浅深双套色板，默认跟随系统。</span>
                </div>
                <div className="seg-tabs">
                  {[
                    { id: 'system', label: '跟随系统' },
                    { id: 'light', label: '浅色' },
                    { id: 'dark', label: '深色' },
                  ].map((t) => (
                    <button
                      key={t.id}
                      type="button"
                      className={`seg-tab${themePref === t.id ? ' active' : ''}`}
                      style={{ height: 26, fontSize: 12 }}
                      onClick={() => onThemePrefChange(t.id as ThemePref)}
                    >
                      {t.label}
                    </button>
                  ))}
                </div>
              </div>
              <div className="settings-group-row">
                <div className="settings-row-info">
                  <span className="settings-row-title">关闭窗口时最小化到系统托盘</span>
                  <span className="settings-row-desc">点击窗口右上角关闭按钮时保持后台驻留并持续运行局域网同步；从托盘右键可完全退出。</span>
                </div>
                <input
                  type="checkbox"
                  className="switch"
                  checked={Boolean(desktopInfo?.close_to_tray)}
                  onChange={async () => {
                    if (!desktopInfo) return;
                    const next = await setCloseToTray(!desktopInfo.close_to_tray);
                    setDesktopInfo({ ...desktopInfo, close_to_tray: next });
                    onToast(next ? '已开启关闭最小化到托盘' : '已改为点击关闭直接退出', 'ok');
                  }}
                />
              </div>
              <div className="settings-group-row">
                <div className="settings-row-info">
                  <span className="settings-row-title">首版功能说明</span>
                  <span className="settings-row-desc">当前首版专注 Skill、MCP、记忆与会话 v2.0 与局域网安全同步，按需在设置中查看目录与诊断日志。</span>
                </div>
              </div>
            </>
          ) : (
            <>
              <div className="settings-group-row">
                <div className="settings-row-info">
                  <span className="settings-row-title">版本与运行环境</span>
                  <span className="settings-row-desc tabular">
                    PrismAI v{desktopInfo?.app_version ?? '—'} · 协议 {desktopInfo?.protocol_version ?? '—'} · {desktopInfo?.os}/{desktopInfo?.arch} ·{' '}
                    {isTauriRuntime() ? 'Tauri 进程内 oneshot' : 'Web 开发代理模式'}
                  </span>
                </div>
                <button type="button" className="btn btn-sm" onClick={onOpenLogs}>
                  打开诊断日志
                </button>
              </div>
              <div className="settings-group-row">
                <div className="settings-row-info">
                  <span className="settings-row-title">伴生 CLI / Memory MCP 可执行文件</span>
                  <span className="settings-row-desc mono">{desktopInfo?.cli_exe_path ?? '—'}</span>
                </div>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={async () => {
                    if (!desktopInfo?.cli_exe_path) return;
                    const ok = await copyToClipboard(desktopInfo.cli_exe_path);
                    onToast(ok ? '已复制 CLI 路径' : '复制失败', ok ? 'ok' : 'danger');
                  }}
                >
                  复制路径
                </button>
              </div>
              <div className="settings-group-row">
                <div className="settings-row-info">
                  <span className="settings-row-title">数据目录（SQLite 与备份）</span>
                  <span className="settings-row-desc mono">{desktopInfo?.data_dir ?? '—'}</span>
                </div>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={!isTauriRuntime() || !desktopInfo?.data_dir}
                  title={!isTauriRuntime() ? '仅桌面端可用' : undefined}
                  onClick={() => void handleOpenPath(desktopInfo!.data_dir)}
                >
                  打开目录
                </button>
              </div>
              <div className="settings-group-row">
                <div className="settings-row-info">
                  <span className="settings-row-title">配置目录（config.toml / mcp-registry.json）</span>
                  <span className="settings-row-desc mono">{desktopInfo?.config_dir ?? '—'}</span>
                </div>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={!isTauriRuntime() || !desktopInfo?.config_dir}
                  title={!isTauriRuntime() ? '仅桌面端可用' : undefined}
                  onClick={() => void handleOpenPath(desktopInfo!.config_dir)}
                >
                  打开目录
                </button>
              </div>
              <div className="settings-group-row">
                <div className="settings-row-info">
                  <span className="settings-row-title">Skill 中央仓库（SSOT）</span>
                  <span className="settings-row-desc mono">{centralDir || '—'}</span>
                </div>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={!isTauriRuntime() || !centralDir}
                  title={!isTauriRuntime() ? '仅桌面端可用' : undefined}
                  onClick={() => void handleOpenPath(centralDir)}
                >
                  打开目录
                </button>
              </div>
            </>
          )}
        </div>
      </section>

      {/* Agent Paths Drawer */}
      <InspectorDrawer
        open={Boolean(drawerAgent)}
        title={`路径设置：${drawerAgent?.name ?? ''}`}
        onClose={() => setDrawerAgent(null)}
        footer={
          drawerAgent ? (
            <>
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await api.agents.patch(drawerAgent.id, {
                      custom_skills_dir: null,
                      custom_mcp_config_path: null,
                    });
                    setDrawerAgent(null);
                    await loadAll();
                    onToast('已恢复默认路径', 'ok');
                  } catch (e) {
                    onToast(e instanceof Error ? e.message : '恢复失败', 'danger');
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                恢复默认
              </button>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    const patchBody: {
                      skills_mode?: DeployMode;
                      custom_skills_dir?: string | null;
                      custom_mcp_config_path?: string | null;
                    } = { skills_mode: editMode };
                    if (drawerAgent.supports_skills && !drawerAgent.skills_readonly) {
                      patchBody.custom_skills_dir = editSkillsDir.trim() || null;
                    }
                    if (drawerAgent.supports_mcp && !drawerAgent.mcp_readonly) {
                      patchBody.custom_mcp_config_path = editMcpPath.trim() || null;
                    }
                    await api.agents.patch(drawerAgent.id, patchBody);
                    setDrawerAgent(null);
                    await loadAll();
                    onToast('已保存工具路径设置', 'ok');
                  } catch (e) {
                    onToast(e instanceof Error ? e.message : '保存失败', 'danger');
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                保存
              </button>
            </>
          ) : null
        }
      >
        {drawerAgent ? (
          <>
            {drawerAgent.supports_skills ? (
              <>
                <div className="form-field">
                  <label className="form-label">Skill 目录</label>
                  <div className="input-with-btn">
                    <input
                      className="input mono"
                      disabled={drawerAgent.skills_readonly}
                      value={editSkillsDir}
                      onChange={(e) => setEditSkillsDir(e.target.value)}
                    />
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={drawerAgent.skills_readonly}
                      onClick={async () => {
                        const d = await pickDirectory();
                        if (d) setEditSkillsDir(d);
                        else if (!isTauriRuntime()) onToast('Web 联调态请直接粘贴目录路径');
                      }}
                    >
                      <IconFolder size={13} />
                    </button>
                  </div>
                </div>
                <div className="form-field">
                  <label className="form-label">默认部署模式</label>
                  <select className="select" disabled={drawerAgent.skills_readonly} value={editMode} onChange={(e) => setEditMode(e.target.value as DeployMode)}>
                    <option value="symlink">自动降级（Symlink → Junction → Copy）</option>
                    <option value="copy">始终使用 Copy</option>
                  </select>
                </div>
              </>
            ) : null}
            {drawerAgent.supports_mcp ? (
              <div className="form-field">
                <label className="form-label">MCP 配置文件路径</label>
                <input
                  className="input mono"
                  disabled={drawerAgent.mcp_readonly}
                  value={editMcpPath}
                  onChange={(e) => setEditMcpPath(e.target.value)}
                />
              </div>
            ) : null}
          </>
        ) : null}
      </InspectorDrawer>

      {/* Add Custom Agent Modal */}
      <ModalDialog
        open={customOpen}
        title="添加自定义 AI 工具"
        onClose={() => setCustomOpen(false)}
        footer={
          <div className="modal-footer-right">
            <button type="button" className="btn" onClick={() => setCustomOpen(false)}>
              取消
            </button>
            <button type="submit" form="custom-agent-form" className="btn btn-primary" disabled={busy}>
              创建
            </button>
          </div>
        }
      >
        <form
          id="custom-agent-form"
          style={{ display: 'flex', flexDirection: 'column', gap: 10 }}
          onSubmit={async (e) => {
            e.preventDefault();
            setBusy(true);
            try {
              await api.agents.createCustom({
                name: cName.trim(),
                skills_dir: cSkillsDir.trim() || null,
                mcp_config_path: cMcpPath.trim() || null,
                mcp_format: cFormat,
                deploy_mode: cMode,
                enabled: true,
              });
              setCustomOpen(false);
              setCName('');
              setCSkillsDir('');
              setCMcpPath('');
              await loadAll();
              onToast('已添加自定义工具', 'ok');
            } catch (err) {
              onToast(err instanceof Error ? err.message : '添加失败', 'danger');
            } finally {
              setBusy(false);
            }
          }}
        >
          <div className="form-field">
            <label className="form-label">显示名称</label>
            <input className="input" value={cName} onChange={(e) => setCName(e.target.value)} required />
          </div>
          <div className="form-field">
            <label className="form-label">Skill 目录（可选）</label>
            <div className="input-with-btn">
              <input className="input mono" value={cSkillsDir} onChange={(e) => setCSkillsDir(e.target.value)} />
              <button
                type="button"
                className="btn btn-sm"
                onClick={async () => {
                  const d = await pickDirectory();
                  if (d) setCSkillsDir(d);
                  else if (!isTauriRuntime()) onToast('Web 联调态请直接粘贴目录路径');
                }}
              >
                <IconFolder size={13} />
              </button>
            </div>
          </div>
          <div className="form-field">
            <label className="form-label">MCP 配置文件路径（可选）</label>
            <input className="input mono" value={cMcpPath} onChange={(e) => setCMcpPath(e.target.value)} />
          </div>
          <div className="form-row">
            <div className="form-field">
              <label className="form-label">MCP 格式</label>
              <select className="select" value={cFormat} onChange={(e) => setCFormat(e.target.value)}>
                <option value="claude_json">claude_json</option>
                <option value="codex_toml">codex_toml</option>
                <option value="opencode_json">opencode_json</option>
                <option value="vscode_jsonc">vscode_jsonc</option>
              </select>
            </div>
            <div className="form-field">
              <label className="form-label">部署模式</label>
              <select className="select" value={cMode} onChange={(e) => setCMode(e.target.value as DeployMode)}>
                <option value="symlink">Symlink / Junction 自动降级</option>
                <option value="copy">Copy</option>
              </select>
            </div>
          </div>
        </form>
      </ModalDialog>

      <ConfirmModal
        open={Boolean(deleteTarget)}
        title="删除自定义工具"
        description={
          <>
            确定移除自定义工具 <strong>{deleteTarget?.name}</strong> 的纳管配置？
          </>
        }
        confirmLabel="删除"
        danger
        busy={busy}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={async () => {
          if (!deleteTarget) return;
          setBusy(true);
          try {
            await api.agents.deleteCustom(deleteTarget.id);
            setDeleteTarget(null);
            await loadAll();
            onToast('已删除自定义工具', 'ok');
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
