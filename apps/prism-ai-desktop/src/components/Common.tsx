import React, { useEffect } from 'react';
import { IconClose, IconEmptyBox, IconFolderLink, IconInfo, IconLink, IconCopy, IconWarn } from './Icons';
import { linkKindLabel, linkKindTone, type EffectiveLinkKind } from '../lib/format';

export const SkeletonRows: React.FC<{ count?: number }> = ({ count = 5 }) => (
  <div className="skeleton-list" aria-busy="true" aria-label="正在加载">
    {Array.from({ length: count }).map((_, i) => (
      <div className="skeleton-row" key={i}>
        <div className="skeleton-col">
          <div className={`sk-bar ${i % 2 === 0 ? 'w30' : 'w55'}`} />
          <div className={`sk-bar ${i % 3 === 0 ? 'w75' : 'w55'}`} />
        </div>
        <div className="sk-pill" />
      </div>
    ))}
  </div>
);

export const EmptyState: React.FC<{
  icon?: React.ReactNode;
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ icon, title, description, action }) => (
  <div className="empty-state">
    <div className="empty-icon">{icon ?? <IconEmptyBox />}</div>
    <h3 className="empty-title">{title}</h3>
    <p className="empty-desc">{description}</p>
    {action ? <div className="inline-flex">{action}</div> : null}
  </div>
);

export const InfoBar: React.FC<{
  tone?: 'info' | 'warn' | 'danger';
  children: React.ReactNode;
  action?: React.ReactNode;
}> = ({ tone = 'info', children, action }) => (
  <div className={`infobar ${tone}`} role={tone === 'danger' ? 'alert' : 'status'}>
    {tone === 'info' ? <IconInfo /> : <IconWarn />}
    <div className="infobar-text">{children}</div>
    {action ? <div className="inline-flex">{action}</div> : null}
  </div>
);

export const ErrorBanner: React.FC<{
  message: string;
  onRetry?: () => void;
  onOpenLogs?: () => void;
}> = ({ message, onRetry, onOpenLogs }) => (
  <InfoBar
    tone="danger"
    action={
      <>
        {onOpenLogs ? (
          <button type="button" className="btn btn-sm" onClick={onOpenLogs}>
            查看日志
          </button>
        ) : null}
        {onRetry ? (
          <button type="button" className="btn btn-sm btn-primary" onClick={onRetry}>
            重试
          </button>
        ) : null}
      </>
    }
  >
    {message}
  </InfoBar>
);

export const LinkKindBadge: React.FC<{ kind: EffectiveLinkKind | null }> = ({ kind }) => {
  if (!kind) return null;
  const tone = linkKindTone(kind);
  const label = linkKindLabel(kind);
  const tooltip =
    kind === 'symlink'
      ? '目录符号链接（Symlink），实时同步中央库变更'
      : kind === 'junction'
        ? 'NTFS 目录联接（Junction），免开发者模式；删除仅解绑联接点，绝不删穿中央库'
        : '受管拷贝（Copy），跨卷或受限目录回退副本，修改后需重新同步';
  return (
    <span className={`badge ${tone}`} title={tooltip}>
      {kind === 'symlink' ? <IconLink /> : kind === 'junction' ? <IconFolderLink /> : <IconCopy size={11} />}
      {label}
    </span>
  );
};

export const DiffBlock: React.FC<{ diff: string }> = ({ diff }) => {
  const lines = diff ? diff.split('\n') : ['(无内容差异)'];
  return (
    <pre className="code-block">
      {lines.map((line, i) => {
        if (line.startsWith('+') && !line.startsWith('+++')) {
          return (
            <span key={i} className="diff-line-add">
              {line}
            </span>
          );
        }
        if (line.startsWith('-') && !line.startsWith('---')) {
          return (
            <span key={i} className="diff-line-del">
              {line}
            </span>
          );
        }
        if (line.startsWith('@@') || line.startsWith('---') || line.startsWith('+++')) {
          return (
            <span key={i} className="diff-line-meta">
              {line}
            </span>
          );
        }
        return <span key={i} style={{ display: 'block', padding: '0 4px' }}>{line || ' '}</span>;
      })}
    </pre>
  );
};

export const ModalDialog: React.FC<{
  open: boolean;
  title: React.ReactNode;
  wide?: boolean;
  onClose: () => void;
  footer?: React.ReactNode;
  children: React.ReactNode;
}> = ({ open, title, wide, onClose, footer, children }) => {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className={`modal-dialog${wide ? ' wide' : ''}`}>
        <div className="modal-head">
          <h2 className="modal-title">{title}</h2>
          <button type="button" className="btn-icon" aria-label="关闭弹窗" onClick={onClose}>
            <IconClose />
          </button>
        </div>
        <div className="modal-body">{children}</div>
        {footer ? <div className="modal-footer">{footer}</div> : null}
      </div>
    </div>
  );
};

export const ConfirmModal: React.FC<{
  open: boolean;
  title: string;
  description: React.ReactNode;
  confirmLabel?: string;
  danger?: boolean;
  busy?: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}> = ({ open, title, description, confirmLabel = '确认', danger, busy, onCancel, onConfirm }) => (
  <ModalDialog
    open={open}
    title={title}
    onClose={onCancel}
    footer={
      <div className="modal-footer-right">
        <button type="button" className="btn" disabled={busy} onClick={onCancel}>
          取消
        </button>
        <button
          type="button"
          className={`btn ${danger ? 'btn-danger-solid' : 'btn-primary'}`}
          disabled={busy}
          onClick={onConfirm}
        >
          {busy ? '处理中…' : confirmLabel}
        </button>
      </div>
    }
  >
    <div style={{ fontSize: 13, lineHeight: 1.55 }}>{description}</div>
  </ModalDialog>
);

export const InspectorDrawer: React.FC<{
  open: boolean;
  title: string;
  tabs?: { id: string; label: string }[];
  activeTab?: string;
  onTabChange?: (tab: string) => void;
  onClose: () => void;
  footer?: React.ReactNode;
  children: React.ReactNode;
}> = ({ open, title, tabs, activeTab, onTabChange, onClose, footer, children }) => (
  <>
    <div className={`drawer-scrim${open ? ' open' : ''}`} onClick={onClose} aria-hidden={!open} />
    <aside className={`inspector-drawer${open ? ' open' : ''}`} aria-label={title} aria-hidden={!open}>
      <div className="drawer-head">
        <div className="drawer-title" title={title}>
          {title}
        </div>
        <button type="button" className="btn-icon" aria-label="关闭详情抽屉" onClick={onClose}>
          <IconClose />
        </button>
      </div>
      {tabs && tabs.length > 0 && onTabChange ? (
        <div className="drawer-tabs">
          <div className="seg-tabs">
            {tabs.map((t) => (
              <button
                key={t.id}
                type="button"
                className={`seg-tab${activeTab === t.id ? ' active' : ''}`}
                style={{ height: 26, fontSize: 12 }}
                onClick={() => onTabChange(t.id)}
              >
                {t.label}
              </button>
            ))}
          </div>
        </div>
      ) : null}
      <div className="drawer-body">{children}</div>
      {footer ? <div className="drawer-footer">{footer}</div> : null}
    </aside>
  </>
);

export const Toast: React.FC<{
  message: string | null;
  tone?: 'neutral' | 'ok' | 'danger';
}> = ({ message, tone = 'neutral' }) => {
  if (!message) return null;
  return (
    <div className={`toast open${tone !== 'neutral' ? ` ${tone}` : ''}`} role="status" aria-live="polite">
      {message}
    </div>
  );
};
