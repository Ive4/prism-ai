import React, { useCallback, useEffect, useState } from 'react';
import { api } from '../lib/api';
import { copyToClipboard, formatDateTime } from '../lib/format';
import type { LogLine, SyncAuditEntry } from '../types/prism';
import { ModalDialog, SkeletonRows } from './Common';

type LogTab = 'core' | 'sync' | 'all';

export const LogsModal: React.FC<{
  open: boolean;
  onClose: () => void;
  onToast: (msg: string, tone?: 'neutral' | 'ok' | 'danger') => void;
}> = ({ open, onClose, onToast }) => {
  const [tab, setTab] = useState<LogTab>('core');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [logs, setLogs] = useState<LogLine[]>([]);
  const [audit, setAudit] = useState<SyncAuditEntry[]>([]);

  const load = useCallback(async (target: LogTab) => {
    setLoading(true);
    setError(null);
    try {
      if (target === 'sync') {
        const res = await api.sync.audit(100);
        setAudit(res.entries ?? []);
      } else {
        const res = await api.system.logs(target === 'core' ? 'core' : undefined);
        setLogs(res.logs ?? []);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : '读取诊断日志失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (open) {
      void load(tab);
    }
  }, [open, tab, load]);

  const formattedText =
    tab === 'sync'
      ? audit
          .map(
            (e) =>
              `[${formatDateTime(e.created_at)}] ${e.event_kind} ${e.peer_name ?? ''} (${e.item_count} 条 / ${e.bytes_count} B) ${e.summary_safe}`,
          )
          .join('\n') || '(暂无局域网同步审计日志)'
      : logs
          .map((l) => `[${formatDateTime(l.timestamp)}] [${l.source}/${l.level}] ${l.message}`)
          .join('\n') || '(暂无日志输出)';

  const handleCopy = async () => {
    const ok = await copyToClipboard(formattedText);
    onToast(ok ? '已复制脱敏日志到剪贴板' : '复制失败，请手动选中复制', ok ? 'ok' : 'danger');
  };

  const handleClear = async () => {
    try {
      await api.system.clearLogs('core');
      onToast('已清空核心内存日志', 'ok');
      await load(tab);
    } catch (e) {
      onToast(e instanceof Error ? e.message : '清空失败', 'danger');
    }
  };

  return (
    <ModalDialog
      open={open}
      title="诊断日志（已脱敏）"
      wide
      onClose={onClose}
      footer={
        <>
          <div className="inline-flex">
            {tab !== 'sync' ? (
              <button type="button" className="btn btn-sm" onClick={handleClear}>
                清空核心日志
              </button>
            ) : null}
            <button type="button" className="btn btn-sm" onClick={() => void load(tab)}>
              刷新
            </button>
          </div>
          <div className="modal-footer-right">
            <button type="button" className="btn" onClick={handleCopy}>
              复制日志
            </button>
            <button type="button" className="btn btn-primary" onClick={onClose}>
              关闭
            </button>
          </div>
        </>
      }
    >
      <div className="seg-tabs">
        <button type="button" className={`seg-tab${tab === 'core' ? ' active' : ''}`} onClick={() => setTab('core')}>
          守护核心
        </button>
        <button type="button" className={`seg-tab${tab === 'sync' ? ' active' : ''}`} onClick={() => setTab('sync')}>
          局域网同步审计
        </button>
        <button type="button" className={`seg-tab${tab === 'all' ? ' active' : ''}`} onClick={() => setTab('all')}>
          全部日志
        </button>
      </div>
      <span className="hint-muted">密钥与凭据字段已在核心边界统一掩码为 ••••••••，可安全复制用于排查。</span>
      {error ? (
        <div className="hint-danger">{error}</div>
      ) : loading ? (
        <SkeletonRows count={4} />
      ) : (
        <pre className="code-block" style={{ maxHeight: '52vh', fontSize: 11.5 }}>
          {formattedText}
        </pre>
      )}
    </ModalDialog>
  );
};
