import type { I18nValue, MessageKey } from './i18n';
import { messages } from './i18n';
import { parseTime } from './format';
import type { Cluster, Deployment, Session, Workload, WorkloadContainer } from './types';

type T = I18nValue['t'];
const MINUTE = 60000;

/** What the person saw when the dialog opened. A later list must not change it. */
export interface Target {
  cluster: Cluster;
  workload: Workload;
  container: WorkloadContainer;
}

// The rules for image names are those of internal/kube. The server decides;
// here they only show what a person must still correct or confirm.
const IMAGE = /^[a-zA-Z0-9][a-zA-Z0-9.-]*(:[0-9]+)?(\/[a-z0-9]+([._-]+[a-z0-9]+)*)*(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(@sha256:[0-9a-f]{64})?$/;

export function validImage(image: string): boolean {
  // A registry port needs a slash after it, otherwise the colon starts a tag.
  const last = image.split('@')[0].split('/').pop() ?? '';
  return IMAGE.test(image) && last.split(':').length <= 2;
}

function untagged(image: string): string {
  const name = image.split('@')[0];
  const colon = name.lastIndexOf(':');
  return colon > name.lastIndexOf('/') ? name.slice(0, colon) : name;
}

/** Registry and path: nginx and docker.io/library/nginx are the same. */
export function repository(image: string): string {
  const name = untagged(image);
  const slash = name.indexOf('/');
  if (slash < 0) return 'docker.io/library/' + name;
  const first = name.slice(0, slash);
  const rest = name.slice(slash + 1);
  if (first === 'docker.io' && !rest.includes('/')) return 'docker.io/library/' + rest;
  if (first === 'localhost' || /[.:]/.test(first)) return name;
  return 'docker.io/' + name;
}

export function normalizeImage(image: string): string {
  return repository(image) + (image.slice(untagged(image).length) || ':latest');
}

/** Refusals, reasons and notes arrive as message keys with parameters. */
export function kubeText(key: string, t: T, params?: string[] | null): string {
  if (!Object.prototype.hasOwnProperty.call(messages.en, key)) return t('kubeUnknownReason', { key });
  return t(key as MessageKey, Object.fromEntries((params ?? []).map((v, i) => [String(i), v])));
}

export function stepName(state: string, t: T): string {
  const key = 'kube.state.' + state;
  return Object.prototype.hasOwnProperty.call(messages.en, key) ? t(key as MessageKey) : state;
}

/** The server starts nothing through a gateway that was silent for 15 minutes. */
export function silent(c: Cluster, now = Date.now()): boolean {
  const reported = parseTime(c.reported_at);
  return reported === null || now - reported > 15 * MINUTE;
}

const workloadOf = (c: Cluster, seen: { namespace: string; kind: string; name: string }) =>
  c.workloads.find(w => w.namespace === seen.namespace && w.kind === seen.kind && w.name === seen.name);

export const UNHEALTHY = 'kube.reason.unhealthy';

/** A person must confirm that the new image is meant as a repair. */
export function needsRepair(seen: Target, list: Cluster[]): boolean {
  const c = list.find(x => x.host_id === seen.cluster.host_id && x.context === seen.cluster.context);
  return !!c && workloadOf(c, seen.workload)?.refusal === UNHEALTHY;
}

/**
 * Why the server would not start this deployment now, or ''. The checks and
 * their order are those of internal/server/deployments.go.
 */
export function deployRefusal(seen: Target, list: Cluster[], stopped: boolean, again: boolean): MessageKey | '' {
  // A gateway can serve another cluster later. Then the one that was seen is gone.
  const c = list.find(x => x.host_id === seen.cluster.host_id && x.context === seen.cluster.context);
  if (stopped) return 'deployErrStop';
  if (!c) return 'deployErrCluster';
  if (!c.allow_deploy) return 'deployErrOff';
  if (silent(c)) return 'deployErrSilent';
  const w = workloadOf(c, seen.workload);
  const container = w?.containers.find(x => x.name === seen.container.name);
  if (!w || !container) return 'err404';
  if (w.refusal && w.refusal !== UNHEALTHY) return 'deployErrRefused';
  if (container.image !== seen.container.image) return 'deployErrChanged';
  if (again && !container.always) return 'deployErrAlways';
  return w.deployment ? 'deployErrBusy' : '';
}

/**
 * Why the server would not put the previous image back now, or ''. can_undo
 * only says that this is the last change of the workload. The other checks and
 * their order are those of internal/server/deployments.go.
 */
export function undoRefusal(d: Deployment, list: Cluster[], stopped: boolean): MessageKey | '' {
  const c = list.find(x => x.host_id === d.host_id);
  if (stopped) return 'deployErrStop';
  if (!c?.allow_deploy) return 'deployErrOff';
  if (silent(c)) return 'deployErrSilent';
  if (c.context !== d.context) return 'deployErrUndo';
  const w = workloadOf(c, d);
  // An unhealthy workload is a reason to go back.
  if (w?.refusal && w.refusal !== UNHEALTHY) return 'deployErrRefused';
  if (w?.containers.find(x => x.name === d.container)?.image !== d.image) {
    // The gateway sends its list a moment after the result.
    return (parseTime(c.listed_at) ?? 0) < (parseTime(d.updated_at) ?? 0) ? 'deployUndoWait' : 'deployErrUndo';
  }
  return w?.deployment ? 'deployErrBusy' : '';
}

/** A deployment that reached another cluster than the chosen one. */
export interface Misplaced {
  chosen: string;
  got: string;
  /** Why it could not be cancelled at once. */
  error?: { status: number; code: string };
}

const MISPLACED_KEY = 'scve-misplaced-';

// Login returns the account name. Only /me also returns its id.
const warningKey = (session: Session, id: number) => MISPLACED_KEY + JSON.stringify([session.name, id]);

export function storeMisplaced(session: Session, id: number, warning: Misplaced): void {
  try {
    window.sessionStorage.setItem(warningKey(session, id), JSON.stringify({ uid: session.id, warning }));
  } catch {
    // The signed-in screen keeps the warning even without storage.
  }
}

/** Only restore a saved warning after the server has shown this account the deployment. */
export function savedMisplaced(session: Session, d: Deployment): Misplaced | null {
  if (d.created_by_uid != null && session.id !== d.created_by_uid) return null;
  try {
    const saved = JSON.parse(window.sessionStorage.getItem(warningKey(session, d.id)) ?? 'null');
    if (saved?.uid !== undefined && saved.uid !== session.id) return null;
    return saved?.warning?.got === d.context ? saved.warning : null;
  } catch {
    return null;
  }
}

export function clearMisplaced(): void {
  try {
    const storage = window.sessionStorage;
    for (let i = storage.length - 1; i >= 0; i--) {
      const key = storage.key(i);
      if (key?.startsWith(MISPLACED_KEY)) storage.removeItem(key);
    }
  } catch {
    // Storage unavailable.
  }
}

export const unfinished = (d: Deployment) => d.state === 'sent' || d.state === 'running';

/** All units of Go in nanoseconds. It knows two signs for micro. */
const UNITS: Record<string, number> = {
  h: 3600e9, m: 60e9, s: 1e9, ms: 1e6, us: 1e3, '\u00b5s': 1e3, '\u03bcs': 1e3, ns: 1,
};

/** Go durations such as 10m, 1h30m0s or 60000000us. */
export function durationMs(text: string): number {
  let ns = 0;
  for (const [, n, unit] of text.matchAll(/([\d.]+)(ns|[u\u00b5\u03bc]s|ms|h|m|s)/g)) ns += Number(n) * UNITS[unit];
  return ns / 1e6;
}

/** Only after this silence can a running deployment be given up. */
export function overdue(d: Deployment, now = Date.now()): boolean {
  const heard = parseTime(d.updated_at);
  return d.state === 'running' && heard !== null &&
    now - heard >= durationMs(d.timeout) + durationMs(d.soak) + 45 * MINUTE;
}

interface Result {
  tone: 'ok' | 'info' | 'neutral' | 'urgent';
  icon: string;
  label: MessageKey;
  text: MessageKey;
}

export function deploymentResult(d: Deployment): Result {
  const undo = d.action === 'undo';
  switch (d.state) {
    case 'sent':
      return { tone: 'info', icon: 'clock', label: 'deployWaiting', text: d.ahead ? 'deployQueuedText' : 'deployWaitingText' };
    case 'running':
      return { tone: 'info', icon: 'clock', label: 'running',
        text: undo || d.events?.some(e => e.state === 'rolling-back') ? 'deployBackText' : 'deployRunningText' };
    case 'done':
      return d.undone_by ? { tone: 'neutral', icon: 'rollback', label: 'deployUndone', text: 'deployUndoneText' }
        : { tone: 'ok', icon: 'check', label: 'completed', text: 'deployDoneText' };
    case 'rolled-back':
      // For an undo this is the success.
      return undo ? { tone: 'ok', icon: 'check', label: 'deployRestored', text: 'deployRestoredText' }
        : { tone: 'urgent', icon: 'rollback', label: 'rolledBack', text: 'deployRolledBackText' };
    case 'rollback-failed':
      return { tone: 'urgent', icon: 'alert', label: 'deployBackFailed', text: 'deployBackFailedText' };
    case 'refused':
      return { tone: 'urgent', icon: 'alert', label: 'deployRefused', text: 'deployRefusedText' };
    case 'cancelled':
      return { tone: 'neutral', icon: 'slash', label: 'deployCancelled', text: 'deployCancelledText' };
    case 'expired':
      return { tone: 'neutral', icon: 'slash', label: 'planExpired', text: 'deployExpiredText' };
    default:
      return { tone: 'urgent', icon: 'alert', label: 'deployNoResult', text: 'deployNoResultText' };
  }
}
