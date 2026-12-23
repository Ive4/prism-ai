import React, { useCallback, useEffect, useRef, useState } from 'react';
import { api, subscribePrismEvents } from './lib/api';
import type { DaemonEvent, DomainId, SyncStatusResponse, ThemePref } from './types/prism';
import {
  IconDatabase,
  IconLayers,
  IconPlug,
  IconPrism,
  IconRefresh,
  IconSliders,
  IconSync,
  IconTerminal,
} from './components/Icons';
import { Toast } from './components/Common';
import { LogsModal } from './components/LogsModal';
import { SidebarStatusPod } from './components/SidebarStatusPod';
import { SkillsView } from './views/SkillsView';
import { McpView } from './views/McpView';
import { MemoryView } from './views/MemoryView';
import { SyncView, type PairingEventState } from './views/SyncView';
import { SettingsView } from './views/SettingsView';

const NAV_ITEMS: { id: DomainId; label: string; icon: React.ReactNode; shortcut: string }[] = [
  { id: 'skills', label: 'Skill 管理', icon: <IconLayers />, shortcut: 'Ctrl+1' },
  { id: 'mcp', label: 'MCP 管理', icon: <IconPlug />, shortcut: 'Ctrl+2' },
  { id: 'memory', label: '记忆与会话', icon: <IconDatabase />, shortcut: 'Ctrl+3' },
  { id: 'sync', label: '局域网同步', icon: <IconSync />, shortcut: 'Ctrl+4' },
  { id: 'settings', label: 'AI 工具与设置', icon: <IconSliders />, shortcut: 'Ctrl+5' },
];

const THEME_STORAGE_KEY = 'prism.themePref';

function resolveTheme(pref: ThemePref): 'light' | 'dark' {
  if (pref === 'light' || pref === 'dark') return pref;
  if (typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: dark)').matches) {
    return 'dark';
  }
  return 'light';
}

export const App: React.FC = () => {
  const [domain, setDomain] = useState<DomainId>('skills');
  const [jumpSubTab, setJumpSubTab] = useState<{ domain: DomainId; tab: string; seq: number } | null>(null);
  const [themePref, setThemePref] = useState<ThemePref>(() => {
    try {
      const saved = localStorage.getItem(THEME_STORAGE_KEY);
      if (saved === 'light' || saved === 'dark' || saved === 'system') return saved;
    } catch {
      // Ignore storage failures
    }
    return 'system';
  });

  const [refreshSignal, setRefreshSignal] = useState(0);
  const [escapeSignal, setEscapeSignal] = useState(0);
  const [logsOpen, setLogsOpen] = useState(false);

  const [toast, setToast] = useState<{ msg: string; tone: 'neutral' | 'ok' | 'danger' } | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  // Global status pod summary
  const [coreError, setCoreError] = useState<string | null>(null);
  const [appVersion, setAppVersion] = useState('0.1.0');
  const [syncStatus, setSyncStatus] = useState<SyncStatusResponse | null>(null);
  const [syncActiveText, setSyncActiveText] = useState<string | null>(null);
  const [scanActiveText, setScanActiveText] = useState<string | null>(null);
  const [pendingStagingCount, setPendingStagingCount] = useState(0);
  const [memoryConflictCount, setMemoryConflictCount] = useState(0);
  const [skillAlertCount, setSkillAlertCount] = useState(0);
  const [pairingEvent, setPairingEvent] = useState<PairingEventState | null>(null);

  const showToast = useCallback((msg: string, tone: 'neutral' | 'ok' | 'danger' = 'neutral') => {
    setToast({ msg, tone });
    if (toastTimerRef.current !== null) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => setToast(null), 3200);
  }, []);

  // Apply theme & listen to OS theme changes when set to 'system'
  useEffect(() => {
    const apply = () => {
      const resolved = resolveTheme(themePref);
      document.documentElement.dataset.theme = resolved;
      document.documentElement.style.backgroundColor = resolved === 'dark' ? '#1C1C1C' : '#F9F9F9';
    };
    apply();
    try {
      localStorage.setItem(THEME_STORAGE_KEY, themePref);
    } catch {
      // Ignore storage errors
    }
    if (themePref !== 'system' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    mq.addEventListener('change', apply);
    return () => mq.removeEventListener('change', apply);
  }, [themePref]);

  const loadGlobalSummary = useCallback(async () => {
    try {
      const hello = await api.system.hello();
      setAppVersion(hello.core_version);
      setCoreError(null);
    } catch (e) {
      setCoreError(e instanceof Error ? e.message : '无法连接核心守护进程');
      return;
    }

    const [stRes, matRes, stagingRes, conflictRes] = await Promise.allSettled([
      api.sync.status(),
      api.skills.matrix(),
      api.memory.staging(),
      api.memory.conflicts(),
    ]);
    if (stRes.status === 'fulfilled') setSyncStatus(stRes.value);
    if (matRes.status === 'fulfilled') {
      const m = matRes.value;
      setSkillAlertCount((m.conflict_count ?? 0) + (m.broken_count ?? 0) + (m.risk_count ?? 0));
    }
    if (stagingRes.status === 'fulfilled') {
      setPendingStagingCount((stagingRes.value.items ?? []).filter((i) => i.status === 'pending').length);
    }
    if (conflictRes.status === 'fulfilled') {
      setMemoryConflictCount((conflictRes.value.conflicts ?? []).length);
    }
  }, []);

  useEffect(() => {
    void loadGlobalSummary();
  }, [loadGlobalSummary, refreshSignal]);

  // Global event subscription (Tauri `prism-event` or Web SSE `/v1/events`)
  useEffect(() => {
    const unsub = subscribePrismEvents((ev: DaemonEvent) => {
      const d = ev.data ?? {};
      switch (ev.event) {
        case 'memory.staging_updated':
          if (typeof d.pending_count === 'number') setPendingStagingCount(d.pending_count);
          break;
        case 'memory.conflict_detected':
          if (typeof d.conflict_count === 'number') setMemoryConflictCount(d.conflict_count);
          break;
        case 'sessions.scan_progress':
          setScanActiveText(`${String(d.tool_id ?? '')} · ${String(d.scanned_files ?? 0)}/${String(d.total_files ?? 0)}`);
          break;
        case 'sessions.scan_completed':
          setScanActiveText(null);
          break;
        case 'sync.progress':
          setSyncActiveText(`${String(d.peer_name ?? '')} · ${String(d.completed ?? 0)}/${String(d.total ?? 0)}`);
          break;
        case 'sync.batch_completed':
          setSyncActiveText(null);
          void loadGlobalSummary();
          break;
        case 'sync.network_changed':
        case 'sync.peer_presence':
        case 'sync.peer_revoked':
        case 'sync.outbound_sanitized':
        case 'sync.inbound_staged':
          void api.sync
            .status()
            .then((s) => setSyncStatus(s))
            .catch(() => {});
          break;
        case 'sync.pairing_state':
          setPairingEvent({
            session_id: String(d.session_id ?? ''),
            phase: String(d.phase ?? ''),
            peer_name: typeof d.peer_name === 'string' ? d.peer_name : null,
            sas_code: typeof d.sas_code === 'string' ? d.sas_code : null,
            sas_words: Array.isArray(d.sas_words) ? d.sas_words.map(String) : [],
            expires_at: typeof d.expires_at === 'string' ? d.expires_at : null,
            cooldown_until: typeof d.cooldown_until === 'string' ? d.cooldown_until : null,
            error: typeof d.error === 'string' ? d.error : null,
          });
          break;
        default:
          break;
      }
    });
    return unsub;
  }, [loadGlobalSummary]);

  // Keyboard shortcuts: Ctrl+1..5, Ctrl+F, Ctrl+R, Esc
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey) {
        if (e.key >= '1' && e.key <= '5') {
          e.preventDefault();
          setDomain(NAV_ITEMS[Number(e.key) - 1].id);
        } else if (e.key.toLowerCase() === 'f') {
          const searchEl = document.querySelector<HTMLInputElement>('[data-prism-search="true"]');
          if (searchEl) {
            e.preventDefault();
            searchEl.focus();
            searchEl.select();
          }
        } else if (e.key.toLowerCase() === 'r') {
          e.preventDefault();
          setRefreshSignal((s) => s + 1);
        }
      } else if (e.key === 'Escape') {
        if (!document.querySelector('.modal-backdrop')) {
          setEscapeSignal((s) => s + 1);
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const handleJump = useCallback((target: DomainId, subTab?: string) => {
    setDomain(target);
    if (subTab) {
      setJumpSubTab((prev) => ({ domain: target, tab: subTab, seq: (prev?.seq ?? 0) + 1 }));
    }
  }, []);

  const handleMemoryCounts = useCallback((staging: number, conflicts: number) => {
    setPendingStagingCount(staging);
    setMemoryConflictCount(conflicts);
  }, []);

  return (
    <div className="app-shell">
      <div className="workspace-body">
        <aside className="sidebar" aria-label="工作区导航">
          <div className="sidebar-brand">
            <span className="sidebar-brand-mark">
              <IconPrism />
            </span>
            <span className="sidebar-brand-title">PrismAI</span>
            <span className="sidebar-brand-tag">Win</span>
          </div>

          <div className="nav-group-label">工作区</div>
          <nav className="nav-list">
            {NAV_ITEMS.map((item) => {
              const badgeCount =
                item.id === 'memory' && pendingStagingCount > 0 ? pendingStagingCount : null;
              const showDot =
                (item.id === 'skills' && skillAlertCount > 0) ||
                (item.id === 'memory' && memoryConflictCount > 0) ||
                (item.id === 'sync' && (syncStatus?.pending_held_count ?? 0) > 0);
              return (
                <button
                  key={item.id}
                  type="button"
                  className={`nav-item${domain === item.id ? ' active' : ''}`}
                  title={`${item.label} (${item.shortcut})`}
                  onClick={() => setDomain(item.id)}
                >
                  <span className="icon-box">{item.icon}</span>
                  <span className="nav-label">{item.label}</span>
                  <span className="nav-badge-group">
                    {showDot ? <span className="alert-dot" /> : null}
                    {badgeCount !== null ? <span className="count-pill">{badgeCount}</span> : null}
                  </span>
                </button>
              );
            })}
          </nav>

          <SidebarStatusPod
            summary={{
              coreError,
              appVersion,
              syncStatus,
              syncActiveText,
              scanActiveText,
              pendingStagingCount,
              memoryConflictCount,
              skillAlertCount,
              pendingHeldCount: syncStatus?.pending_held_count ?? 0,
            }}
            onJump={handleJump}
            onOpenLogs={() => setLogsOpen(true)}
          />

          <div className="sidebar-footer">
            <button type="button" className="sidebar-footer-btn" onClick={() => setLogsOpen(true)}>
              <IconTerminal size={15} />
              <span>诊断日志</span>
            </button>
            <button
              type="button"
              className="btn-icon"
              title="刷新全部状态 (Ctrl+R)"
              aria-label="刷新全部状态"
              onClick={() => setRefreshSignal((s) => s + 1)}
            >
              <IconRefresh />
            </button>
          </div>
        </aside>

        <main className="main-pane">
          {domain === 'skills' ? (
            <SkillsView
              initialTab={jumpSubTab?.domain === 'skills' ? jumpSubTab.tab : null}
              refreshSignal={refreshSignal}
              onToast={showToast}
              onOpenLogs={() => setLogsOpen(true)}
              onAlertCountChange={setSkillAlertCount}
              escapeSignal={escapeSignal}
            />
          ) : domain === 'mcp' ? (
            <McpView
              refreshSignal={refreshSignal}
              onToast={showToast}
              onOpenLogs={() => setLogsOpen(true)}
              escapeSignal={escapeSignal}
            />
          ) : domain === 'memory' ? (
            <MemoryView
              initialTab={jumpSubTab?.domain === 'memory' ? jumpSubTab.tab : null}
              refreshSignal={refreshSignal}
              onToast={showToast}
              onOpenLogs={() => setLogsOpen(true)}
              onCountsChange={handleMemoryCounts}
              escapeSignal={escapeSignal}
            />
          ) : domain === 'sync' ? (
            <SyncView
              initialTab={jumpSubTab?.domain === 'sync' ? jumpSubTab.tab : null}
              refreshSignal={refreshSignal}
              pairingEvent={pairingEvent}
              onToast={showToast}
              onOpenLogs={() => setLogsOpen(true)}
              onStatusUpdated={setSyncStatus}
            />
          ) : (
            <SettingsView
              themePref={themePref}
              onThemePrefChange={setThemePref}
              refreshSignal={refreshSignal}
              onToast={showToast}
              onOpenLogs={() => setLogsOpen(true)}
              escapeSignal={escapeSignal}
            />
          )}
        </main>
      </div>

      <LogsModal open={logsOpen} onClose={() => setLogsOpen(false)} onToast={showToast} />
      <Toast message={toast?.msg ?? null} tone={toast?.tone ?? 'neutral'} />
    </div>
  );
};
