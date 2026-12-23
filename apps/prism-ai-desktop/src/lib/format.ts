import type { SkillMatrixCell } from '../types/prism';

const utf8Encoder = new TextEncoder();

export function utf8ByteLength(input: string): number {
  return utf8Encoder.encode(input).length;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return '尚未同步';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const diffSec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
  if (diffSec < 15) return '刚刚';
  if (diffSec < 60) return `${diffSec} 秒前`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin} 分钟前`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr} 小时前`;
  return formatDateTime(iso);
}

export function formatCountdown(expiresAtIso: string | null | undefined, nowMs: number): {
  remainingSec: number;
  formatted: string;
  expired: boolean;
} {
  if (!expiresAtIso) {
    return { remainingSec: 0, formatted: '00:00', expired: true };
  }
  const target = Date.parse(expiresAtIso);
  if (Number.isNaN(target)) {
    return { remainingSec: 0, formatted: '--:--', expired: false };
  }
  const remainingSec = Math.max(0, Math.ceil((target - nowMs) / 1000));
  const mm = String(Math.floor(remainingSec / 60)).padStart(2, '0');
  const ss = String(remainingSec % 60).padStart(2, '0');
  return { remainingSec, formatted: `${mm}:${ss}`, expired: remainingSec === 0 };
}

export type EffectiveLinkKind = 'symlink' | 'junction' | 'copy';

export function resolveEffectiveLinkKind(
  cell: Pick<SkillMatrixCell, 'effective_link_kind' | 'mode'>,
): EffectiveLinkKind | null {
  const raw = (cell.effective_link_kind ?? cell.mode ?? '').toLowerCase();
  if (raw === 'symlink' || raw === 'junction' || raw === 'copy') return raw;
  return null;
}

export function linkKindLabel(kind: EffectiveLinkKind | null): string {
  if (kind === 'symlink') return 'Symlink';
  if (kind === 'junction') return 'Junction';
  if (kind === 'copy') return 'Copy';
  return '未知';
}

export function linkKindTone(kind: EffectiveLinkKind | null): 'ok' | 'info' | 'warn' | 'neutral' {
  if (kind === 'symlink') return 'ok';
  if (kind === 'junction') return 'info';
  if (kind === 'copy') return 'warn';
  return 'neutral';
}

export function formatSecretBackend(backend: string | null | undefined): string {
  const key = (backend ?? '').toLowerCase();
  if (key === 'windows_credential_manager') return 'Windows 凭据管理器';
  if (key === 'memory') return '内存凭据库（测试态）';
  if (key === 'keychain') return '系统凭据库（macOS）';
  if (!key) return '系统凭据库';
  return `系统凭据库 (${backend})`;
}

export function formatDirectionLabel(dir: string | null | undefined): string {
  switch (dir) {
    case 'bidirectional': return '双向同步';
    case 'send_only': return '仅发送';
    case 'receive_only': return '仅接收';
    case 'paused': return '暂停';
    case 'no_flow': return '无数据流';
    default: return dir || '—';
  }
}

export function formatRestrictionReason(code: string | null | undefined): string {
  switch (code) {
    case 'local_paused': return '本机已暂停';
    case 'remote_paused': return '对端已暂停';
    case 'both_send_only': return '双端均为仅发送，交集无数据流';
    case 'both_receive_only': return '双端均为仅接收，交集无数据流';
    case 'remote_send_only': return '对端设为仅发送，实际仅接收';
    case 'remote_receive_only': return '对端设为仅接收，实际仅发送';
    default: return '';
  }
}

export function formatRiskFlag(flag: string): string {
  switch (flag) {
    case 'locked_core_block':
    case 'locked_block_conflict':
      return '触及已锁定核心块';
    case 'clock_drift':
      return '时钟偏差';
    case 'prompt_injection':
      return '提示词注入疑点';
    case 'dlp_redacted':
      return '已脱敏敏感字段';
    default:
      return flag;
  }
}

export function parsePairingInvite(raw: string): {
  endpoint: string;
  pin: string;
  qr_secret: string;
} | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const normalized = trimmed.startsWith('prism-ai-pair://')
      ? trimmed.replace('prism-ai-pair://', 'http://')
      : trimmed;
    const url = new URL(normalized);
    const ep = url.searchParams.get('ep') || '';
    const port = url.searchParams.get('port') || '';
    const pin = url.searchParams.get('pin') || '';
    const qr = url.searchParams.get('qr') || '';
    let endpoint = ep;
    if (ep && port && !ep.includes(':') && !ep.startsWith('[')) {
      endpoint = `${ep}:${port}`;
    } else if (ep && port && ep.startsWith('[') && !ep.includes(']:')) {
      endpoint = `${ep}:${port}`;
    }
    return { endpoint, pin, qr_secret: qr };
  } catch {
    return null;
  }
}

export function formatPinDisplay(pin: string): string {
  const clean = pin.replace(/\s+/g, '');
  if (clean.length === 6) return `${clean.slice(0, 3)} ${clean.slice(3)}`;
  return pin;
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}
