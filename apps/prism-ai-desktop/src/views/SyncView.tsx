import React, { useCallback, useEffect, useState } from 'react';
import { api } from '../lib/api';
import {
  copyToClipboard,
  formatBytes,
  formatCountdown,
  formatDateTime,
  formatDirectionLabel,
  formatPinDisplay,
  formatRelativeTime,
  formatRestrictionReason,
  formatSecretBackend,
  parsePairingInvite,
} from '../lib/format';
import type {
  NearbyDevice,
  PairingHostResponse,
  SyncAuditEntry,
  SyncDirectionStr,
  SyncHeldItem,
  SyncPeerView,
  SyncStatusResponse,
  TrustedNetworkRecord,
} from '../types/prism';
import { ConfirmModal, EmptyState, ErrorBanner, InfoBar, ModalDialog, SkeletonRows } from '../components/Common';
import { IconRefresh, IconShield, IconSync } from '../components/Icons';
import { QrSvg } from '../components/QrSvg';

type SyncTab = 'peers' | 'networks' | 'audit';

export interface PairingEventState {
  session_id: string;
  phase: string;
  peer_name?: string | null;
  sas_code?: string | null;
  sas_words?: string[];
  expires_at?: string | null;
  cooldown_until?: string | null;
  error?: string | null;
}

interface SyncViewProps {
  initialTab?: string | null;
  refreshSignal: number;
  pairingEvent: PairingEventState | null;
  onToast: (msg: string, tone?: 'neutral' | 'ok' | 'danger') => void;
  onOpenLogs: () => void;
  onStatusUpdated: (st: SyncStatusResponse) => void;
}

export const SyncView: React.FC<SyncViewProps> = ({
  initialTab,
  refreshSignal,
  pairingEvent,
  onToast,
  onOpenLogs,
  onStatusUpdated,
}) => {
  const [tab, setTab] = useState<SyncTab>('peers');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [status, setStatus] = useState<SyncStatusResponse | null>(null);
  const [peers, setPeers] = useState<SyncPeerView[]>([]);
  const [networks, setNetworks] = useState<TrustedNetworkRecord[]>([]);
  const [heldItems, setHeldItems] = useState<SyncHeldItem[]>([]);
  const [auditEntries, setAuditEntries] = useState<SyncAuditEntry[]>([]);

  // Confirmations
  const [panicOpen, setPanicOpen] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState<SyncPeerView | null>(null);
  const [autoMergePeer, setAutoMergePeer] = useState<SyncPeerView | null>(null);
  const [trustNetOpen, setTrustNetOpen] = useState(false);
  const [trustNetLabel, setTrustNetLabel] = useState('');
  const [trustNetConfirmed, setTrustNetConfirmed] = useState(false);

  // Pairing Modal State
  const [pairOpen, setPairOpen] = useState(false);
  const [pairRole, setPairRole] = useState<'host' | 'join'>('host');
  const [hostData, setHostData] = useState<PairingHostResponse | null>(null);
  const [showQr, setShowQr] = useState(false);
  const [nearby, setNearby] = useState<NearbyDevice[]>([]);
  const [inviteRaw, setInviteRaw] = useState('');
  const [joinEndpoint, setJoinEndpoint] = useState('');
  const [joinPin, setJoinPin] = useState('');
  const [joinQrSecret, setJoinQrSecret] = useState('');
  const [sasSessionId, setSasSessionId] = useState<string | null>(null);
  const [sasPeerName, setSasPeerName] = useState('');
  const [sasCode, setSasCode] = useState('');
  const [sasWords, setSasWords] = useState<string[]>([]);
  const [sasExpiresAt, setSasExpiresAt] = useState<string | null>(null);
  const [sasPreset, setSasPreset] = useState<'memory_only' | 'bidirectional_all' | 'send_only_backup'>('memory_only');
  const [sasTrustNet, setSasTrustNet] = useState(false);
  const [pairError, setPairError] = useState<string | null>(null);
  const [cooldownUntil, setCooldownUntil] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    if (initialTab && ['peers', 'networks', 'audit'].includes(initialTab)) {
      setTab(initialTab as SyncTab);
    }
  }, [initialTab]);

  useEffect(() => {
    if (!pairOpen) return;
    const timer = window.setInterval(() => setNowMs(Date.now()), 500);
    return () => window.clearInterval(timer);
  }, [pairOpen]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [stRes, pRes, nRes, hRes, aRes] = await Promise.all([
        api.sync.status(),
        api.sync.peers(),
        api.sync.networks(),
        api.sync.heldItems(true),
        api.sync.audit(100),
      ]);
      setStatus(stRes);
      onStatusUpdated(stRes);
      setPeers(pRes.peers ?? []);
      setNetworks(nRes.networks ?? []);
      setHeldItems(hRes.items ?? []);
      setAuditEntries(aRes.entries ?? []);
    } catch (e) {
      setError(e instanceof Error ? e.message : '加载局域网同步状态失败');
    } finally {
      setLoading(false);
    }
  }, [onStatusUpdated]);

  useEffect(() => {
    void loadAll();
  }, [loadAll, refreshSignal]);

  // Listen to backend `sync.pairing_state` pushes for Host SAS transition
  useEffect(() => {
    if (!pairOpen || !pairingEvent) return;
    if (pairingEvent.phase === 'awaiting_confirmation' && pairingEvent.sas_code) {
      setSasSessionId(pairingEvent.session_id);
      setSasPeerName(pairingEvent.peer_name || '新设备');
      setSasCode(pairingEvent.sas_code);
      setSasWords(pairingEvent.sas_words ?? []);
      if (pairingEvent.expires_at) setSasExpiresAt(pairingEvent.expires_at);
      setPairError(null);
    } else if (pairingEvent.phase === 'cooldown') {
      setCooldownUntil(pairingEvent.cooldown_until ?? null);
      setPairError(pairingEvent.error || '连续输错配对码，已进入冷却');
    } else if (pairingEvent.phase === 'failed') {
      setPairError(pairingEvent.error || '配对未完成');
    } else if (pairingEvent.phase === 'completed') {
      setPairOpen(false);
      setSasSessionId(null);
      setHostData(null);
      onToast(`已完成与「${pairingEvent.peer_name || '新设备'}」的零信任配对`, 'ok');
      void loadAll();
    }
  }, [pairOpen, pairingEvent, loadAll, onToast]);

  const startHostPairing = useCallback(async () => {
    setBusy(true);
    setPairError(null);
    setCooldownUntil(null);
    setSasSessionId(null);
    try {
      const resp = await api.sync.pairingHost(!status?.current_network_trusted);
      setHostData(resp);
      setNowMs(Date.now());
    } catch (e) {
      setPairError(e instanceof Error ? e.message : '生成配对码失败');
    } finally {
      setBusy(false);
    }
  }, [status]);

  const openPairingModal = () => {
    setPairOpen(true);
    setPairRole('host');
    setHostData(null);
    setSasSessionId(null);
    setPairError(null);
    setCooldownUntil(null);
    void startHostPairing();
    api.sync
      .nearby()
      .then((r) => setNearby(r.devices ?? []))
      .catch(() => {});
  };

  const closePairingModal = async () => {
    setPairOpen(false);
    setSasSessionId(null);
    setHostData(null);
    setPairError(null);
    try {
      await api.sync.pairingCancel();
    } catch {
      // Ignore cancel errors on close
    }
  };

  const handleJoinPairing = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setPairError(null);
    try {
      const resp = await api.sync.pairingJoin({
        endpoint: joinEndpoint.trim(),
        pin: joinPin.replace(/\s+/g, ''),
        qr_secret: joinQrSecret.trim() || undefined,
        allow_untrusted_network_strict_qr: !status?.current_network_trusted,
      });
      setSasSessionId(resp.session_id);
      setSasPeerName(resp.peer_name);
      setSasCode(resp.sas_code);
      setSasWords(resp.sas_words ?? []);
      setSasExpiresAt(resp.expires_at);
    } catch (err) {
      setPairError(err instanceof Error ? err.message : '配对连接失败');
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmSas = async () => {
    if (!sasSessionId) return;
    setBusy(true);
    setPairError(null);
    try {
      const resp = await api.sync.pairingConfirm({
        session_id: sasSessionId,
        sas_confirmed: true,
        preset: sasPreset,
        trust_current_network: sasTrustNet,
        user_confirmed_private_lan: sasTrustNet,
      });
      if (resp.confirmed) {
        setPairOpen(false);
        setSasSessionId(null);
        setHostData(null);
        onToast(resp.message || '设备已信任并建立加密通道', 'ok');
        await loadAll();
      } else {
        setPairError(resp.message || '对端尚未确认，请核对两台设备屏幕');
      }
    } catch (err) {
      setPairError(err instanceof Error ? err.message : '确认失败');
    } finally {
      setBusy(false);
    }
  };

  const activeCountdown = formatCountdown(sasSessionId ? sasExpiresAt : hostData?.expires_at, nowMs);
  const cooldownCountdown = cooldownUntil ? formatCountdown(cooldownUntil, nowMs) : null;
  const untrustedPaused =
    Boolean(status?.enabled) && Boolean(status?.trusted_networks_only) && !status?.current_network_trusted;
  const controlsDisabled = !status?.enabled || untrustedPaused;

  return (
    <>
      <div className="topbar">
        <div className="seg-tabs" role="tablist" aria-label="局域网同步分段">
          {[
            { id: 'peers', label: `已配对设备 (${peers.length})` },
            { id: 'networks', label: `信任网络 (${networks.length})` },
            { id: 'audit', label: '脱敏与审计', dot: heldItems.length > 0 },
          ].map((item) => (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={tab === item.id}
              className={`seg-tab${tab === item.id ? ' active' : ''}`}
              onClick={() => setTab(item.id as SyncTab)}
            >
              {item.label}
              {item.dot ? <span className="alert-dot" /> : null}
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
        <div className="toolbar">
          <div className="toolbar-left">
            <label className="switch-label">
              <input
                type="checkbox"
                className="switch"
                checked={Boolean(status?.enabled)}
                onChange={async () => {
                  if (!status) return;
                  setBusy(true);
                  try {
                    const next = await api.sync.patchSettings({ enabled: !status.enabled });
                    setStatus(next);
                    onStatusUpdated(next);
                    onToast(next.enabled ? '已开启局域网加密同步' : '已暂停局域网同步', 'ok');
                  } catch (e) {
                    onToast(e instanceof Error ? e.message : '切换失败', 'danger');
                  } finally {
                    setBusy(false);
                  }
                }}
              />
              <strong>局域网同步总开关</strong>
            </label>
            {status ? (
              <span className="badge mono" title={`加密套件：${status.crypto_suite}`}>
                {status.device_name} · {status.peer_id_short}
              </span>
            ) : null}
          </div>
          <div className="toolbar-right">
            <button
              type="button"
              className="btn"
              disabled={busy || controlsDisabled || peers.length === 0}
              onClick={async () => {
                setBusy(true);
                try {
                  const res = await api.sync.syncAllNow();
                  await loadAll();
                  onToast(
                    `同步完成：${res.synced_peers} 台设备，发送 ${res.sent_items} / 接收 ${res.recv_items} 条`,
                    'ok',
                  );
                } catch (e) {
                  onToast(e instanceof Error ? e.message : '同步失败', 'danger');
                } finally {
                  setBusy(false);
                }
              }}
            >
              立即同步全部
            </button>
            <button type="button" className="btn btn-danger-text" disabled={busy} onClick={() => setPanicOpen(true)}>
              紧急冻结
            </button>
            <button type="button" className="btn btn-primary" disabled={busy} onClick={openPairingModal}>
              配对新设备
            </button>
          </div>
        </div>

        {status ? (
          untrustedPaused ? (
            <InfoBar
              tone="warn"
              action={
                <button type="button" className="btn btn-sm" onClick={() => setTab('networks')}>
                  去信任当前网络
                </button>
              }
            >
              当前处于陌生网络，同步已自动暂停（Fail-Closed）。若 Mac 无法连接此电脑，请在 Windows 安全中心允许 PrismAI 专用网络访问或使用手动私网 IP 配对。
            </InfoBar>
          ) : (
            <InfoBar tone="info">
              <span>
                加密套件：<span className="mono">{status.crypto_suite}</span>
                {status.listen_port ? <span className="tabular"> · 监听端口 {status.listen_port}</span> : ' · 未监听'}
                {` · 密钥后端：${formatSecretBackend(status.key_store_backend)}`}
              </span>
            </InfoBar>
          )
        ) : null}

        {error ? <ErrorBanner message={error} onRetry={loadAll} onOpenLogs={onOpenLogs} /> : null}

        <div className="stage-scroll">
          {loading ? (
            <SkeletonRows count={4} />
          ) : tab === 'peers' ? (
            peers.length === 0 ? (
              <EmptyState
                icon={<IconSync size={22} />}
                title="尚未配对任何局域网设备"
                description="与 MacBook（PrismKit）或其他 Windows 设备当面核验 6 位安全指纹（SAS），建立零信任 TLS 1.3 mTLS 双向加密同步通道。"
                action={
                  <button type="button" className="btn" onClick={openPairingModal}>
                    发起首次配对
                  </button>
                }
              />
            ) : (
              peers.map((peer) => {
                const memRestricted = peer.memory_effective.local !== peer.memory_effective.effective;
                const sesRestricted = peer.sessions_effective.local !== peer.sessions_effective.effective;
                const peerDisabled = controlsDisabled || peer.paused_manual || peer.revoked_by_remote;
                return (
                  <div className={`list-row${peerDisabled ? ' is-disabled' : ''}`} key={peer.peer_id}>
                    <div className="row-head">
                      <div className="row-main">
                        <div className="row-title-line">
                          <span
                            className={`health-dot ${
                              peer.revoked_by_remote ? 'danger' : peer.paused_manual ? '' : peer.status === 'online' ? 'ok' : ''
                            }`}
                          />
                          <span className="row-title">{peer.device_name}</span>
                          <span className="badge mono">{peer.os}</span>
                          <span className={`badge ${peer.status === 'online' ? 'ok' : peer.revoked_by_remote ? 'danger' : ''}`}>
                            {peer.revoked_by_remote
                              ? '对方已吊销'
                              : peer.paused_manual
                                ? '已手动暂停'
                                : peer.status === 'online'
                                  ? '在线'
                                  : '离线'}
                          </span>
                        </div>
                        <div className="row-meta tabular">
                          <span>最近同步：{formatRelativeTime(peer.last_sync_at)}</span>
                          <span>发送：{peer.items_sent} 条 ({formatBytes(peer.bytes_sent)})</span>
                          <span>接收：{peer.items_received} 条 ({formatBytes(peer.bytes_received)})</span>
                        </div>
                      </div>
                      <div className="row-actions">
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy || peerDisabled}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              const res = await api.sync.syncPeerNow(peer.peer_id);
                              await loadAll();
                              onToast(`已同步 ${peer.device_name}：发送 ${res.sent_items} / 接收 ${res.recv_items}`, 'ok');
                            } catch (e) {
                              onToast(e instanceof Error ? e.message : '同步失败', 'danger');
                            } finally {
                              setBusy(false);
                            }
                          }}
                        >
                          立即同步
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy || peer.revoked_by_remote}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              if (peer.paused_manual) await api.sync.resumePeer(peer.peer_id);
                              else await api.sync.pausePeer(peer.peer_id);
                              await loadAll();
                            } catch (e) {
                              onToast(e instanceof Error ? e.message : '切换失败', 'danger');
                            } finally {
                              setBusy(false);
                            }
                          }}
                        >
                          {peer.paused_manual ? '恢复' : '暂停'}
                        </button>
                        <button type="button" className="btn btn-sm btn-danger-text" disabled={busy} onClick={() => setRevokeTarget(peer)}>
                          解除配对并吊销信任
                        </button>
                      </div>
                    </div>

                    <div className="sync-peer-body">
                      <div className="sync-domain-box">
                        <div className="sync-domain-head">
                          <span>记忆（memory）</span>
                          <select
                            className="select"
                            disabled={busy || !status?.enabled || peer.revoked_by_remote}
                            value={peer.memory_direction}
                            onChange={async (e) => {
                              try {
                                await api.sync.patchPeer(peer.peer_id, { memory_direction: e.target.value as SyncDirectionStr });
                                await loadAll();
                              } catch (err) {
                                onToast(err instanceof Error ? err.message : '更新方向失败', 'danger');
                              }
                            }}
                          >
                            <option value="bidirectional">双向同步</option>
                            <option value="send_only">仅发送</option>
                            <option value="receive_only">仅接收</option>
                            <option value="paused">暂停</option>
                          </select>
                        </div>
                        <span className={memRestricted ? 'hint-warn' : 'hint-muted'}>
                          生效方向：{formatDirectionLabel(peer.memory_effective.effective)}
                          {peer.memory_effective.restriction_code
                            ? `（${formatRestrictionReason(peer.memory_effective.restriction_code)}）`
                            : ''}
                        </span>
                        <div className="inline-flex" style={{ justifyContent: 'space-between', marginTop: 2 }}>
                          <span className="hint-muted">入站策略</span>
                          <select
                            className="select"
                            style={{ height: 26, fontSize: 12 }}
                            disabled={busy || !status?.enabled}
                            value={peer.inbound_memory_mode}
                            onChange={async (e) => {
                              const next = e.target.value;
                              if (next === 'auto_merge') {
                                setAutoMergePeer(peer);
                                return;
                              }
                              try {
                                await api.sync.patchPeer(peer.peer_id, { inbound_memory_mode: 'staging' });
                                await loadAll();
                              } catch (err) {
                                onToast(err instanceof Error ? err.message : '更新策略失败', 'danger');
                              }
                            }}
                          >
                            <option value="staging">进入待审收件箱（推荐）</option>
                            <option value="auto_merge">高信任直接合并</option>
                          </select>
                        </div>
                      </div>

                      <div className="sync-domain-box">
                        <div className="sync-domain-head">
                          <span>会话（sessions）</span>
                          <select
                            className="select"
                            disabled={busy || !status?.enabled || peer.revoked_by_remote}
                            value={peer.sessions_direction}
                            onChange={async (e) => {
                              try {
                                await api.sync.patchPeer(peer.peer_id, { sessions_direction: e.target.value as SyncDirectionStr });
                                await loadAll();
                              } catch (err) {
                                onToast(err instanceof Error ? err.message : '更新方向失败', 'danger');
                              }
                            }}
                          >
                            <option value="bidirectional">双向同步</option>
                            <option value="send_only">仅发送</option>
                            <option value="receive_only">仅接收</option>
                            <option value="paused">暂停</option>
                          </select>
                        </div>
                        <span className={sesRestricted ? 'hint-warn' : 'hint-muted'}>
                          生效方向：{formatDirectionLabel(peer.sessions_effective.effective)}
                          {peer.sessions_effective.restriction_code
                            ? `（${formatRestrictionReason(peer.sessions_effective.restriction_code)}）`
                            : ''}
                        </span>
                        <span className="hint-muted">仅追加只读索引副本，绝不修改本机原工具日志。</span>
                      </div>
                    </div>
                  </div>
                );
              })
            )
          ) : tab === 'networks' ? (
            <>
              <div className="settings-group-row">
                <div className="settings-row-info">
                  <span className="settings-row-title">仅在信任网络同步（Fail-Closed）</span>
                  <span className="settings-row-desc">Windows 端采用默认网关 MAC + 子网指纹哈希，零位置权限要求；切入陌生 Wi-Fi 自动暂停。</span>
                </div>
                <input
                  type="checkbox"
                  className="switch"
                  checked={Boolean(status?.trusted_networks_only)}
                  onChange={async () => {
                    if (!status) return;
                    const next = await api.sync.patchSettings({ trusted_networks_only: !status.trusted_networks_only });
                    setStatus(next);
                    onStatusUpdated(next);
                  }}
                />
              </div>
              <div className="settings-group-row">
                <div className="settings-row-info">
                  <span className="settings-row-title">允许私网隧道（Tailscale / WireGuard）</span>
                  <span className="settings-row-desc">仅允许私网隧道接口，公网 IP 仍硬阻断。</span>
                </div>
                <input
                  type="checkbox"
                  className="switch"
                  checked={Boolean(status?.allow_vpn_interfaces)}
                  onChange={async () => {
                    if (!status) return;
                    const next = await api.sync.patchSettings({ allow_vpn_interfaces: !status.allow_vpn_interfaces });
                    setStatus(next);
                    onStatusUpdated(next);
                  }}
                />
              </div>
              <div className="settings-group-row">
                <div className="settings-row-info">
                  <span className="settings-row-title">出站敏感检测策略</span>
                  <span className="settings-row-desc">命中 PEM 私钥一律硬阻断；普通敏感字段按下方策略挂起或自动脱敏。</span>
                </div>
                <select
                  className="select"
                  value={status?.outbound_secret_mode ?? 'hold'}
                  onChange={async (e) => {
                    const next = await api.sync.patchSettings({ outbound_secret_mode: e.target.value });
                    setStatus(next);
                    onStatusUpdated(next);
                  }}
                >
                  <option value="hold">挂起待人工确认（推荐）</option>
                  <option value="redact">自动脱敏后发送</option>
                </select>
              </div>
              <div className="section-bar">
                <span>当前网络指纹</span>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={!status?.current_network || status.current_network_trusted}
                  onClick={() => {
                    setTrustNetLabel(status?.current_network_label || '家庭/办公局域网');
                    setTrustNetConfirmed(false);
                    setTrustNetOpen(true);
                  }}
                >
                  {status?.current_network_trusted ? '已信任' : '信任当前网络'}
                </button>
              </div>
              <div className="list-row">
                {status?.current_network ? (
                  <div className="row-meta mono">
                    <span>网关 IP：{status.current_network.gateway_ip}</span>
                    <span>网关 MAC：{status.current_network.gateway_mac}</span>
                    <span>子网：{status.current_network.subnet_cidr}</span>
                    <span>接口：{status.current_network.interface_kind}</span>
                  </div>
                ) : (
                  <span className="hint-warn">未解析到有效的非虚拟默认网关指纹，当前按 Fail-Closed 保护。</span>
                )}
              </div>
              <div className="section-bar">
                <span>已信任网络（{networks.length}）</span>
              </div>
              {networks.map((n) => (
                <div className="list-row" key={n.id}>
                  <div className="row-head">
                    <div className="row-main">
                      <div className="row-title-line">
                        <span className="row-title">{n.label}</span>
                        <span className="badge mono">{n.subnet_cidr}</span>
                        <span className="badge">{n.interface_kind}</span>
                      </div>
                      <span className="row-path">
                        网关 {n.gateway_ip} / {n.gateway_mac}
                      </span>
                    </div>
                    <button
                      type="button"
                      className="btn btn-sm btn-danger-text"
                      onClick={async () => {
                        try {
                          await api.sync.removeNetwork(n.id);
                          await loadAll();
                          onToast('已移除受信任网络', 'ok');
                        } catch (e) {
                          onToast(e instanceof Error ? e.message : '移除失败', 'danger');
                        }
                      }}
                    >
                      移除
                    </button>
                  </div>
                </div>
              ))}
            </>
          ) : (
            <>
              <div className="section-bar">
                <span>待处理出站脱敏项（{heldItems.length}）</span>
              </div>
              {heldItems.length === 0 ? (
                <div className="list-row">
                  <span className="hint-muted">暂无挂起的敏感出站项。</span>
                </div>
              ) : (
                heldItems.map((h) => (
                  <div className="list-row" key={h.id}>
                    <div className="row-head">
                      <div className="row-main">
                        <div className="row-title-line">
                          <span className="badge info">{h.domain_id}</span>
                          {h.rule_categories.map((c) => (
                            <span key={c} className="badge warn">
                              {c}
                            </span>
                          ))}
                        </div>
                        <pre className="code-block" style={{ padding: 8, marginTop: 4 }}>
                          {h.preview_redacted}
                        </pre>
                      </div>
                      <div className="row-actions">
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              await api.sync.resolveHeldItem(h.id, 'send_redacted');
                              await loadAll();
                              onToast('已脱敏放行发送', 'ok');
                            } catch (e) {
                              onToast(e instanceof Error ? e.message : '操作失败', 'danger');
                            } finally {
                              setBusy(false);
                            }
                          }}
                        >
                          脱敏后发送
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger-text"
                          disabled={busy}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              await api.sync.resolveHeldItem(h.id, 'skip_forever');
                              await loadAll();
                              onToast('已标记仅本机并永久跳过', 'ok');
                            } catch (e) {
                              onToast(e instanceof Error ? e.message : '操作失败', 'danger');
                            } finally {
                              setBusy(false);
                            }
                          }}
                        >
                          永久跳过（仅本机）
                        </button>
                      </div>
                    </div>
                  </div>
                ))
              )}
              <div className="section-bar">
                <span>30 天零明文审计日志（{auditEntries.length}）</span>
              </div>
              {auditEntries.length === 0 ? (
                <div className="list-row">
                  <span className="hint-muted">暂无同步审计记录。</span>
                </div>
              ) : (
                auditEntries.map((ev) => (
                  <div className="list-row" key={ev.id}>
                    <div className="row-head">
                      <div className="row-main">
                        <div className="row-title-line">
                          <span className="badge mono">{ev.event_kind}</span>
                          {ev.peer_name ? <span className="badge info">{ev.peer_name}</span> : null}
                          <span className="badge tabular">{ev.item_count} 条</span>
                          <span className="badge tabular">{formatBytes(ev.bytes_count)}</span>
                          {ev.rolled_back_at ? <span className="badge">已撤销</span> : null}
                        </div>
                        <span className="row-desc">{ev.summary_safe}</span>
                        <span className="hint-muted tabular">{formatDateTime(ev.created_at)}</span>
                      </div>
                      {ev.rollbackable && ev.batch_id && !ev.rolled_back_at ? (
                        <button
                          type="button"
                          className="btn btn-sm btn-danger-text"
                          disabled={busy}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              await api.sync.rollbackBatch(ev.batch_id!);
                              await loadAll();
                              onToast('已撤销该同步批次', 'ok');
                            } catch (e) {
                              onToast(e instanceof Error ? e.message : '撤销失败', 'danger');
                            } finally {
                              setBusy(false);
                            }
                          }}
                        >
                          撤销此批次
                        </button>
                      ) : null}
                    </div>
                  </div>
                ))
              )}
            </>
          )}
        </div>
      </section>

      {/* Pairing Modal (Host / Join + SAS Confirmation) */}
      <ModalDialog
        open={pairOpen}
        title={sasSessionId ? '核对短安全指纹（SAS）' : '配对局域网设备（Mac ↔ Windows）'}
        onClose={() => void closePairingModal()}
        footer={
          sasSessionId ? (
            <>
              <button type="button" className="btn btn-danger-text" disabled={busy} onClick={() => void closePairingModal()}>
                指纹不一致，取消
              </button>
              <div className="modal-footer-right">
                <button type="button" className="btn btn-primary" disabled={busy || activeCountdown.expired} onClick={() => void handleConfirmSas()}>
                  两边一致，确认信任
                </button>
              </div>
            </>
          ) : pairRole === 'host' ? (
            <>
              <button type="button" className="btn" disabled={busy} onClick={() => void startHostPairing()}>
                重新生成
              </button>
              <div className="modal-footer-right">
                <button type="button" className="btn" onClick={() => setShowQr((v) => !v)}>
                  {showQr ? '显示 6 位码' : '显示二维码'}
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={!hostData}
                  onClick={async () => {
                    if (!hostData) return;
                    const ok = await copyToClipboard(hostData.qr_payload);
                    onToast(ok ? '已复制安全邀请码' : '复制失败', ok ? 'ok' : 'danger');
                  }}
                >
                  复制安全邀请码
                </button>
              </div>
            </>
          ) : (
            <div className="modal-footer-right">
              <button type="button" className="btn" onClick={() => void closePairingModal()}>
                取消
              </button>
              <button type="submit" form="pair-join-form" className="btn btn-primary" disabled={busy}>
                {busy ? '连接中…' : '发起握手'}
              </button>
            </div>
          )
        }
      >
        {pairError ? <div className="hint-danger">{pairError}</div> : null}
        {cooldownCountdown && !cooldownCountdown.expired ? (
          <div className="badge danger tabular">冷却剩余：{cooldownCountdown.formatted}</div>
        ) : null}

        {sasSessionId ? (
          <>
            <span className="row-desc">
              请确认本机与 <strong>{sasPeerName}</strong> 屏幕上显示的 6 位指纹与安全词完全一致：
            </span>
            <div className="pin-display">{sasCode}</div>
            {sasWords.length > 0 ? (
              <div className="inline-flex" style={{ justifyContent: 'center' }}>
                {sasWords.map((w) => (
                  <span key={w} className="badge info mono">
                    {w}
                  </span>
                ))}
              </div>
            ) : null}
            <div className="hint-muted tabular" style={{ textAlign: 'center' }}>
              剩余确认时间：{activeCountdown.formatted}
            </div>
            <div className="form-field">
              <span className="form-label">初始同步方向预设</span>
              {[
                { id: 'memory_only', label: '仅同步记忆，会话暂停（推荐）' },
                { id: 'bidirectional_all', label: '主力双机双向共享记忆与会话' },
                { id: 'send_only_backup', label: '单向备份：仅发给对方' },
              ].map((p) => (
                <label className="radio-row" key={p.id}>
                  <input
                    type="radio"
                    name="sas-preset"
                    checked={sasPreset === p.id}
                    onChange={() => setSasPreset(p.id as typeof sasPreset)}
                  />
                  {p.label}
                </label>
              ))}
            </div>
            {!status?.current_network_trusted ? (
              <label className="checkbox-row">
                <input type="checkbox" checked={sasTrustNet} onChange={(e) => setSasTrustNet(e.target.checked)} />
                我确认当前处于私人局域网，一并记住为受信任网络
              </label>
            ) : null}
          </>
        ) : (
          <>
            <div className="seg-tabs">
              <button
                type="button"
                className={`seg-tab${pairRole === 'host' ? ' active' : ''}`}
                onClick={() => {
                  setPairRole('host');
                  if (!hostData) void startHostPairing();
                }}
              >
                展示配对码（被连接方）
              </button>
              <button
                type="button"
                className={`seg-tab${pairRole === 'join' ? ' active' : ''}`}
                onClick={() => setPairRole('join')}
              >
                输入配对码（发起方）
              </button>
            </div>

            {pairRole === 'host' ? (
              !hostData ? (
                <SkeletonRows count={2} />
              ) : (
                <>
                  {showQr ? (
                    <div className="qr-frame">
                      <QrSvg value={hostData.qr_payload} size={160} />
                    </div>
                  ) : (
                    <div className="pin-display">{formatPinDisplay(hostData.pin)}</div>
                  )}
                  <div className="inline-flex" style={{ justifyContent: 'center' }}>
                    <span className={`badge tabular ${activeCountdown.expired ? 'danger' : 'info'}`}>
                      {activeCountdown.expired ? '配对码已过期，请重新生成' : `剩余 ${activeCountdown.formatted}`}
                    </span>
                    {hostData.suggested_endpoint ? (
                      <span className="badge mono">{hostData.suggested_endpoint}</span>
                    ) : null}
                  </div>
                  <span className="hint-muted" style={{ textAlign: 'center' }}>
                    有效期按服务端 expires_at 实时计算；等待对端发起连接后将自动进入 SAS 指纹核验步。
                  </span>
                </>
              )
            ) : (
              <form id="pair-join-form" onSubmit={handleJoinPairing} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div className="inline-flex" style={{ justifyContent: 'space-between' }}>
                  <span className="form-label">附近发现的设备</span>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={async () => {
                      try {
                        const r = await api.sync.scan();
                        setNearby(r.devices ?? []);
                      } catch (e) {
                        onToast(e instanceof Error ? e.message : '扫描失败', 'danger');
                      }
                    }}
                  >
                    扫描附近
                  </button>
                </div>
                {nearby.length > 0 ? (
                  <div className="chips-row">
                    {nearby.map((d) => (
                      <button
                        key={d.peer_id_short}
                        type="button"
                        className="agent-chip junction"
                        onClick={() => setJoinEndpoint(d.endpoint)}
                      >
                        {d.device_name} ({d.endpoint})
                      </button>
                    ))}
                  </div>
                ) : null}
                <div className="form-field">
                  <label className="form-label">粘贴安全邀请码（可选，自动填入以下字段）</label>
                  <input
                    className="input mono"
                    placeholder="prism-ai-pair://v2?..."
                    value={inviteRaw}
                    onChange={(e) => {
                      setInviteRaw(e.target.value);
                      const parsed = parsePairingInvite(e.target.value);
                      if (parsed) {
                        if (parsed.endpoint) setJoinEndpoint(parsed.endpoint);
                        if (parsed.pin) setJoinPin(parsed.pin);
                        if (parsed.qr_secret) setJoinQrSecret(parsed.qr_secret);
                      }
                    }}
                  />
                </div>
                <div className="form-row">
                  <div className="form-field">
                    <label className="form-label">私网地址（IP:Port）</label>
                    <input
                      className="input mono"
                      placeholder="192.168.1.20:41235"
                      value={joinEndpoint}
                      onChange={(e) => setJoinEndpoint(e.target.value)}
                      required
                    />
                  </div>
                  <div className="form-field">
                    <label className="form-label">6 位配对码</label>
                    <input
                      className="input mono"
                      placeholder="123456"
                      value={joinPin}
                      onChange={(e) => setJoinPin(e.target.value)}
                      required
                    />
                  </div>
                </div>
                <div className="form-field">
                  <label className="form-label">邀请秘密（128 位 qr_secret，可选）</label>
                  <input className="input mono" value={joinQrSecret} onChange={(e) => setJoinQrSecret(e.target.value)} />
                </div>
              </form>
            )}
          </>
        )}
      </ModalDialog>

      {/* Trust Current Network Modal */}
      <ModalDialog
        open={trustNetOpen}
        title="信任当前局域网"
        onClose={() => setTrustNetOpen(false)}
        footer={
          <div className="modal-footer-right">
            <button type="button" className="btn" onClick={() => setTrustNetOpen(false)}>
              取消
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy || !trustNetConfirmed || !trustNetLabel.trim()}
              onClick={async () => {
                setBusy(true);
                try {
                  await api.sync.trustCurrentNetwork(trustNetLabel.trim(), true);
                  setTrustNetOpen(false);
                  await loadAll();
                  onToast('已信任当前网络并恢复同步', 'ok');
                } catch (e) {
                  onToast(e instanceof Error ? e.message : '信任网络失败', 'danger');
                } finally {
                  setBusy(false);
                }
              }}
            >
              确认信任
            </button>
          </div>
        }
      >
        <div className="form-field">
          <label className="form-label">网络名称</label>
          <input className="input" value={trustNetLabel} onChange={(e) => setTrustNetLabel(e.target.value)} />
        </div>
        <label className="checkbox-row">
          <input type="checkbox" checked={trustNetConfirmed} onChange={(e) => setTrustNetConfirmed(e.target.checked)} />
          我确认当前连接的是私人局域网（非公共 Wi-Fi）
        </label>
      </ModalDialog>

      <ConfirmModal
        open={panicOpen}
        title="紧急冻结局域网同步（Panic Lock）"
        description={
          <>
            将立即停止所有同步传输、关闭监听与配对窗口，并联动侧栏状态灯切换为琥珀警告。历史本地数据不会丢失。
          </>
        }
        confirmLabel="立即冻结"
        danger
        busy={busy}
        onCancel={() => setPanicOpen(false)}
        onConfirm={async () => {
          setBusy(true);
          try {
            const st = await api.sync.panicLock();
            setStatus(st);
            onStatusUpdated(st);
            setPanicOpen(false);
            onToast('已触发紧急冻结', 'ok');
          } catch (e) {
            onToast(e instanceof Error ? e.message : '冻结失败', 'danger');
          } finally {
            setBusy(false);
          }
        }}
      />

      <ConfirmModal
        open={Boolean(revokeTarget)}
        title="解除配对并吊销信任"
        description={
          <>
            将永久吊销 <strong>{revokeTarget?.device_name}</strong> 的加密信任，对方将立即收到拒连响应。本机已同步的历史记忆默认保留。
          </>
        }
        confirmLabel="确认吊销"
        danger
        busy={busy}
        onCancel={() => setRevokeTarget(null)}
        onConfirm={async () => {
          if (!revokeTarget) return;
          setBusy(true);
          try {
            await api.sync.revokePeer(revokeTarget.peer_id, 'user_revoked');
            setRevokeTarget(null);
            await loadAll();
            onToast('已解除配对并吊销信任', 'ok');
          } catch (e) {
            onToast(e instanceof Error ? e.message : '吊销失败', 'danger');
          } finally {
            setBusy(false);
          }
        }}
      />

      <ConfirmModal
        open={Boolean(autoMergePeer)}
        title="切换为高信任直接合并"
        description={
          <>
            来自 <strong>{autoMergePeer?.device_name}</strong> 的入站记忆将跳过常规审核直接合入记忆库（含风险标签或锁定核心块冲突的项目仍会被拦截至待审收件箱，30 天内支持按批次一键撤销）。
          </>
        }
        confirmLabel="确认切换"
        busy={busy}
        onCancel={() => setAutoMergePeer(null)}
        onConfirm={async () => {
          if (!autoMergePeer) return;
          setBusy(true);
          try {
            await api.sync.patchPeer(autoMergePeer.peer_id, { inbound_memory_mode: 'auto_merge' });
            setAutoMergePeer(null);
            await loadAll();
            onToast('已切换为高信任直接合并', 'ok');
          } catch (e) {
            onToast(e instanceof Error ? e.message : '切换失败', 'danger');
          } finally {
            setBusy(false);
          }
        }}
      />
    </>
  );
};
