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
];
