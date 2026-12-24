// Message keys chosen at runtime. Kept here as literal maps so the i18n test
// can check every one of them exists in all locales.
import type { MessageKey } from './i18n';
import type { Fix, FindingStatus, Priority, Role, TargetKind } from './types';

export const PRIORITY_KEYS: Record<Priority, MessageKey> = {
  urgent: 'prioUrgent',
  high: 'prioHigh',
  normal: 'prioNormal',
};

export const FIX_KEYS: Record<Fix, MessageKey> = {
  'fixable-internal': 'fixInternal',
  'fixable-external': 'fixExternal',
  'needs-import': 'fixImport',
  'needs-rebuild': 'fixRebuild',
  'no-fix': 'fixNone',
};

export const STATUS_KEYS: Record<FindingStatus, MessageKey> = {
  open: 'statusOpen',
  fixed: 'statusFixed',
  exception: 'statusException',
};

export const ROLE_KEYS: Record<Role, MessageKey> = {
  admin: 'roleAdmin',
  remediator: 'roleRemediator',
  auditor: 'roleAuditor',
};

export const LOCATION_KEYS: Record<string, MessageKey> = {
  internal: 'internal',
  external: 'external',
  unknown: 'locationUnknown',
};

export const TOKEN_KIND_KEYS: Record<string, MessageKey> = {
  enroll: 'kindEnroll',
  agent: 'kindAgent',
  api: 'kindApi',
};

export const SCOPE_KEYS: Record<string, MessageKey> = {
  read: 'scopeRead',
  act: 'scopeAct',
  agent: 'scopeAgent',
};

export const TARGET_KIND_KEYS: Record<TargetKind, MessageKey> = {
  webhook: 'kindWebhook',
  slack: 'kindSlack',
  email: 'kindEmail',
};

export const VIA_KEYS: Record<string, MessageKey> = {
  ui: 'viaUi',
  api: 'viaApi',
  ai: 'viaAi',
};

export const UPDATE_STATUS_KEYS: Record<string, MessageKey> = {
  queued: 'statusQueued',
  running: 'statusRunning',
  complete: 'statusComplete',
  failed: 'statusFailed',
};

export const ERROR_KEYS: Record<number, MessageKey> = {
  0: 'errNetwork',
  400: 'err400',
  401: 'err401',
  403: 'err403',
  404: 'err404',
  409: 'err409',
  413: 'err413',
  429: 'err429',
};

/** For names from outside: __proto__ or constructor must not find anything. */
export function own<T>(map: Record<string, T>, name: string): T | undefined {
  return Object.prototype.hasOwnProperty.call(map, name) ? map[name] : undefined;
}

/** Codes of 409 answers for Kubernetes deployments. */
export const DEPLOY_ERROR_KEYS: Record<string, MessageKey> = {
  emergency_stop: 'deployErrStop',
  deploy_off: 'deployErrOff',
  gateway_silent: 'deployErrSilent',
  workload_refused: 'deployErrRefused',
  image_changed: 'deployErrChanged',
  same_image: 'deployErrSame',
  not_always: 'deployErrAlways',
  other_repository: 'deployErrRepository',
  busy: 'deployErrBusy',
  cannot_undo: 'deployErrUndo',
  running: 'deployErrRunning',
  finished: 'deployErrFinished',
};

/** The agent reports one of these English texts when it cannot list workloads. */
export const GATEWAY_PROBLEM_KEYS: Record<string, MessageKey> = {
  'invalid or unsafe kubeconfig': 'gatewayKubeconfig',
  'cannot read Kubernetes workloads': 'gatewayWorkloads',
  'workload report exceeds 8 MiB': 'gatewayTooLarge',
};

export const ALL_DYNAMIC_KEYS: MessageKey[] = [
  ...Object.values(PRIORITY_KEYS),
  ...Object.values(FIX_KEYS),
  ...Object.values(STATUS_KEYS),
  ...Object.values(ROLE_KEYS),
  ...Object.values(LOCATION_KEYS),
  ...Object.values(TOKEN_KIND_KEYS),
  ...Object.values(SCOPE_KEYS),
  ...Object.values(TARGET_KIND_KEYS),
  ...Object.values(VIA_KEYS),
  ...Object.values(UPDATE_STATUS_KEYS),
  ...Object.values(ERROR_KEYS),
  ...Object.values(DEPLOY_ERROR_KEYS),
  ...Object.values(GATEWAY_PROBLEM_KEYS),
];
