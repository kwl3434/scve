import { ApiError } from './api';
import type { MessageKey, Vars } from './i18n';
import { DEPLOY_ERROR_KEYS, ERROR_KEYS, own } from './keys';
import type { Priority } from './types';

type T = (key: MessageKey, vars?: Vars) => string;

const MINUTE = 60000;
const HOUR = 3600000;
const DAY = 86400000;

function pad(n: number): string {
  return n < 10 ? `0${n}` : String(n);
}

/** Parses an API time. Go zero times (year 1) and empty values count as missing. */
export function parseTime(iso: string | null | undefined): number | null {
  if (!iso) return null;
  const ms = Date.parse(iso);
  if (Number.isNaN(ms) || ms < Date.UTC(1971, 0, 1)) return null;
  return ms;
}

/** All times are shown in UTC, like the API. */
export function formatUtc(iso: string | null | undefined, withTime = true): string {
  const ms = parseTime(iso);
  if (ms === null) return '—';
  const d = new Date(ms);
  const date = `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
  if (!withTime) return date;
  return `${date} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} UTC`;
}

export function formatDateUtc(ms: number): string {
  const d = new Date(ms);
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
}

export function relativeTime(iso: string | null | undefined, t: T, now = Date.now()): string {
  const ms = parseTime(iso);
  if (ms === null) return t('never');
  const diff = Math.max(0, now - ms);
  if (diff < MINUTE) return t('justNow');
  if (diff < HOUR) return t('minsAgo', { n: Math.floor(diff / MINUTE) });
  if (diff < DAY) return t('hoursAgo', { n: Math.floor(diff / HOUR) });
  return t('daysAgo', { n: Math.floor(diff / DAY) });
}

export interface DueInfo {
  text: string;
  overdue: boolean;
  days: number;
}

export function dueInfo(iso: string | null | undefined, t: T, now = Date.now()): DueInfo | null {
  const ms = parseTime(iso);
  if (ms === null) return null;
  const diff = ms - now;
  if (diff < 0) {
    const days = Math.max(1, Math.ceil(-diff / DAY));
    return { text: t('overdueDays', { days }), overdue: true, days };
  }
  const hours = Math.round(diff / HOUR);
  if (hours < 48) return { text: t('dueInHours', { hours: Math.max(1, hours) }), overdue: false, days: 0 };
  return { text: t('dueInDays', { days: Math.ceil(diff / DAY) }), overdue: false, days: 0 };
}

export function isPastDue(iso: string | null | undefined, now = Date.now()): boolean {
  const ms = parseTime(iso);
  return ms !== null && ms < now;
}

/** Hours as "36h" or "4.5d". */
export function formatHours(hours: number, t: T): string {
  if (hours < 48) return t('hoursValue', { n: Math.round(hours * 10) / 10 });
  return t('daysValue', { n: Math.round((hours / 24) * 10) / 10 });
}

/** Remaining time as "5h" or "3d". */
export function formatRemaining(ms: number, t: T): string {
  return formatHours(Math.max(0, ms) / HOUR, t);
}

export function epssPercent(epss: number): string {
  return (epss * 100).toFixed(epss >= 0.1 ? 1 : 2);
}

export function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${i === 0 ? v : v.toFixed(1)} ${units[i]}`;
}

export const PRIORITY_RANK: Record<Priority, number> = { urgent: 3, high: 2, normal: 1 };

export function rank(p: string): number {
  return PRIORITY_RANK[p as Priority] ?? 0;
}

export async function copyText(text: string): Promise<boolean> {
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Clipboard blocked: the value stays selectable on screen.
  }
  return false;
}

export function errorText(err: unknown, t: T): string {
  if (err instanceof ApiError) {
    switch (err.message) {
      case 'invalid_email': return t('invalidEmail');
      case 'email_target_required': return t('emailTargetRequired');
      case 'public_url_required': return t('publicUrlRequired');
      case 'certificate_required': return t('certificateRequired');
      case 'weak_password': return t('passwordWeak');
      case 'code_required':
      case 'wrong_code': return t('twoFactorWrongCode');
      case 'email_failed': return t('enrollEmailFailed');
    }
    const key = (err.status === 409 && own(DEPLOY_ERROR_KEYS, err.message)) || ERROR_KEYS[err.status];
    if (key) return t(key);
    return t('errServer', { status: err.status });
  }
  return t('errNetwork');
}
