import React from 'react';
import { IconChevRight } from './Icons';
import { isTauriRuntime } from '../lib/api';
import type { DomainId, SyncStatusResponse } from '../types/prism';

export interface PodSummary {
  coreError: string | null;
  appVersion: string;
  syncStatus: SyncStatusResponse | null;
  syncActiveText: string | null;
  scanActiveText: string | null;
  pendingStagingCount: number;
  memoryConflictCount: number;
  skillAlertCount: number;
  pendingHeldCount: number;
}

export const SidebarStatusPod: React.FC<{
  summary: PodSummary;
  onJump: (domain: DomainId, subTab?: string) => void;
  onOpenLogs: () => void;
}> = ({ summary, onJump, onOpenLogs }) => {
  const { syncStatus, coreError } = summary;
  const untrustedPaused =
    Boolean(syncStatus?.enabled) &&
    Boolean(syncStatus?.trusted_networks_only) &&
    !syncStatus?.current_network_trusted;
  const isPanicLocked = syncStatus?.state === 'disabled' && (syncStatus?.total_peers_count ?? 0) > 0 && !syncStatus?.enabled;

  // Strict single-LED priority: danger > warn > info (blue) > ok (green) > muted
  let lampClass = 'status-lamp';
  let title = '守护运行中';
  let subtitle = '局域网未开启';
  let mainAction = () => onJump('sync', 'peers');

  if (coreError) {
    lampClass = 'status-lamp danger';
    title = '核心未就绪';
    subtitle = coreError.slice(0, 28);
    mainAction = onOpenLogs;
  } else if (isPanicLocked) {
    lampClass = 'status-lamp warn';
    title = '同步已冻结或暂停';
    subtitle = '点击查看局域网同步';
    mainAction = () => onJump('sync', 'peers');
  } else if (untrustedPaused) {
    lampClass = 'status-lamp warn';
    title = '陌生网络已暂停';
    subtitle = '同步未运行 · 保护隐私';
    mainAction = () => onJump('sync', 'networks');
  } else if (summary.pendingHeldCount > 0) {
    lampClass = 'status-lamp warn';
    title = '同步需关注';
    subtitle = `${summary.pendingHeldCount} 项脱敏待确认`;
    mainAction = () => onJump('sync', 'audit');
  } else if (summary.syncActiveText) {
    lampClass = 'status-lamp info';
    title = '正在同步';
    subtitle = summary.syncActiveText;
    mainAction = () => onJump('sync', 'peers');
  } else if (summary.scanActiveText) {
    lampClass = 'status-lamp info';
    title = '正在扫描';
    subtitle = summary.scanActiveText;
    mainAction = () => onJump('memory', 'sessions');
  } else if (syncStatus?.enabled) {
    lampClass = 'status-lamp';
    title = '守护运行中';
    subtitle = `局域网 ${syncStatus.online_peers_count} 台在线`;
    mainAction = () => onJump('sync', 'peers');
  } else {
    lampClass = 'status-lamp';
    title = '守护运行中';
    subtitle = '本地就绪 · 局域网未开启';
    mainAction = () => onJump('sync', 'peers');
  }

  const stripParts: string[] = [];
  if (summary.pendingStagingCount > 0) stripParts.push(`待审 ${summary.pendingStagingCount}`);
  if (summary.memoryConflictCount > 0) stripParts.push(`冲突 ${summary.memoryConflictCount}`);
  if (summary.skillAlertCount > 0) stripParts.push(`Skill 告警 ${summary.skillAlertCount}`);

  const handleStripClick = () => {
    if (summary.pendingStagingCount > 0) {
      onJump('memory', 'staging');
    } else if (summary.memoryConflictCount > 0) {
      onJump('memory', 'vault');
    } else {
      onJump('skills', 'alerts');
    }
  };

  const tooltip = [
    `PrismAI v${summary.appVersion || '0.1.0'}`,
    isTauriRuntime() ? '模式：进程内 oneshot' : '模式：Web 开发代理',
    syncStatus?.listen_port ? `同步端口：${syncStatus.listen_port}` : '同步端口：未监听',
  ].join('\n');

  return (
    <div className="status-pod" title={tooltip}>
      <button type="button" className="status-pod-main" onClick={mainAction}>
        <div className="status-pod-row">
          <span className={lampClass} aria-hidden="true" />
          <span className="status-pod-title">{title}</span>
        </div>
        <div className="status-pod-sub">{subtitle}</div>
      </button>
      {stripParts.length > 0 ? (
        <button type="button" className="status-pod-strip" onClick={handleStripClick}>
          <span>{stripParts.join(' / ')}</span>
          <IconChevRight />
        </button>
      ) : null}
    </div>
  );
};
