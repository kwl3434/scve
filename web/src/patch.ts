import type { I18nValue, MessageKey } from './i18n';
import { messages } from './i18n';
import type { AuditEvent, Finding, HostState, JobEvent, Plan, PlanHost, PlanState } from './types';

type T = I18nValue['t'];
export const states: Record<HostState | PlanState, MessageKey> = {
  'needs-approval': 'awaitingApproval', approved: 'approved', running: 'running', done: 'completed',
  paused: 'paused', halted: 'halted', stopped: 'stopped', rejected: 'rejected', superseded: 'superseded',
  expired: 'planExpired', pending: 'pending', sent: 'sent', 'rolled-back': 'rolledBack', failed: 'failed',
  refused: 'refused', lost: 'lost', skipped: 'skipped',
};

export const active = (p: Plan) => ['needs-approval', 'approved', 'running', 'paused', 'halted'].includes(p.state);
export const failed = (h: PlanHost) => ['rolled-back', 'failed', 'lost', 'refused'].includes(h.state);

export function includesFinding(p: Plan, f: Finding) {
  return f.ecosystem === p.ecosystem && f.status === 'open' && p.hosts.some(h =>
    h.host_id === f.host_id && h.state !== 'skipped' &&
    (p.package === (f.source || f.package) || h.targets?.some(v => v.name === f.package)));
}

export const days = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'] as const;
export const dayName = (d: string, t: T) => days.includes(d as typeof days[number]) ? t(d as typeof days[number]) : d;
export const ringName = (ring: number, t: T) => ring ? t('ringNumber', { n: ring }) : t('canary');

export function statusText(value: string, t: T) {
  return Object.hasOwnProperty.call(states, value) ? t(states[value as keyof typeof states]) : value;
}

// The agent can refuse a job before the patch engine starts. Both use
// message keys, while package diffs and probe output are literal text.
function message(key: string, t: T, fallback: string, params?: string[] | null) {
  if (!key.startsWith('patch.') && !key.startsWith('job.reason.')) return fallback;
  if (!Object.hasOwnProperty.call(messages.en, key)) return t('unknownEvent');
  const vars = Object.fromEntries((params ?? []).map((v, i) => [String(i), v]));
  const text = t(key as MessageKey, vars);
  if (key === 'patch.commandExit' && params?.[2]) return text + ' ' + params[2];
  return text;
}

export const stepText = (step: string, t: T) => message('patch.state.' + step, t, step);
export const eventText = (e: JobEvent, t: T) => message(e.detail_key ?? '', t, e.detail || '', e.params);
export const reasonText = (value: string, t: T) =>
  value === 'needs-import' ? t('fixImport') : message(value, t, statusText(value, t));
export const hostEvents = (p: Plan | undefined, id: number) => (p?.events ?? []).filter(e => e.host_id === id);

const auditActions: Record<string, MessageKey> = {
  'plan-created': 'auditCreated', 'plan-join': 'auditJoin', 'job-sent': 'auditSent',
  'job-invalid': 'auditInvalid', 'job-cancelled': 'auditCancelled', 'host-lost': 'lost',
  'hosts-skipped': 'skipped', hold: 'held',
  approve: 'approve', reject: 'reject', pause: 'pause', resume: 'resume', stop: 'stop',
};

export function planAudit(event: AuditEvent, plan: Plan, t: T) {
  const action = event.action === 'POST' ? event.target.split('/').pop()! : event.action;
  const title = Object.prototype.hasOwnProperty.call(auditActions, action) ? t(auditActions[action])
    : statusText(action.replace(/^plan-/, ''), t);
  if (!event.detail) return title;
  try {
    const d = JSON.parse(event.detail);
    const ids: number[] = d.host_ids ?? (d.host_id ? [d.host_id] : []);
    const names = ids.map(id => plan.hosts.find(h => h.host_id === id)?.hostname ?? t('hostFallback', { id }));
    return [
      title, names.join(', '), d.hosts != null && t('planHosts', { n: d.hosts }),
      d.state && statusText(d.state, t), d.reason && (event.action === 'POST' ? d.reason : reasonText(d.reason, t)),
      d.job && t('auditJobId') + ' ' + d.job,
    ].filter(Boolean).join(' · ');
  } catch {
    return title + ' · ' + event.detail;
  }
}

export function eventTime(time: string) {
  const date = new Date(time);
  return isNaN(date.valueOf()) ? time : date.toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
}

export function rollbackInfo(events: JobEvent[]) {
  const start = events.find(e => e.step === 'rolling-back' && e.status === 'started');
  const end = events.find(e => e.step === 'rolled-back' && e.status === 'passed');
  const seconds = start && end ? (Date.parse(end.time) - Date.parse(start.time)) / 1000 : NaN;
  const failure = events.find(e => e.status === 'failed');
  const changes = events.filter(e => e.step === 'installing' && e.status === 'passed')
    .flatMap(e => (e.detail ?? '').split('; '))
    .map(diff => /^(\S+) (\S+) -> (\S+)$/.exec(diff))
    .filter((m): m is RegExpExecArray => m !== null)
    .map(([, name, from, to]) => ({ name, from, to }));
  return { failure, changes, seconds: seconds >= 0 ? Math.round(seconds * 10) / 10 : undefined };
}
