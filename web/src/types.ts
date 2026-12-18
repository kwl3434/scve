// Shapes returned by API v1 (api/openapi.yaml). Only fields the manager uses.

export type Role = 'admin' | 'remediator' | 'auditor';
export type Lang = 'en' | 'ko' | 'ja';
export type Priority = 'urgent' | 'high' | 'normal';
export type Fix = 'no-fix' | 'fixable-internal' | 'fixable-external' | 'needs-import';
export type FindingStatus = 'open' | 'fixed' | 'exception';

export interface Session {
  id?: number;
  csrf_token: string;
  name: string;
  role: string;
  language: string;
}

export interface Finding {
  package: string;
  source?: string;
  installed_version: string;
  id: string;
  advisories: string[];
  fixed_version?: string;
  kev: boolean;
  epss: number;
  priority: Priority;
  due: string;
  fix: Fix;
  cve_id: string;
  host_id: number;
  ecosystem: string;
  status: FindingStatus;
  first_seen: string;
  last_seen: string;
  fixed_at?: string;
}

export interface FindingsPage {
  items: Finding[];
  total: number;
  page: number;
}

export interface Upgrade {
  ecosystem: string;
  package: string;
  target_version: string;
  version?: string;
  priority: Priority;
  hosts: number[];
  cves: string[];
}

export interface Today {
  counts: {
    urgent_open: number;
    past_due: number;
    waiting_import: number;
    exceptions_expiring: number;
  };
  urgent: Upgrade[];
}

export interface Host {
  id: number;
  hostname: string;
  machine_id: string;
  group: string;
  owner_team_id: number | null;
  os: string;
  ecosystem: string;
  agent_version: string;
  last_seen: string;
}

export interface Package {
  name: string;
  version: string;
  source?: string;
  source_version?: string;
  manager?: string;
  arch?: string;
}

export interface Repo {
  kind: 'apt' | 'yum' | string;
  url: string;
  file?: string;
  suite?: string;
  components?: string[];
  location: 'internal' | 'external' | 'unknown' | string;
  enabled: boolean;
}

export interface HostDetail extends Host {
  packages: Package[] | null;
  repos: Repo[] | null;
  findings: Finding[] | null;
}

export interface CveDetail {
  id: string;
  hosts: number[];
  findings: Finding[];
}

export interface ExceptionItem {
  id: number;
  cve_id: string;
  host_id: number | null;
  reason: string;
  until: string;
  created_by: string;
  created_at: string;
}

export interface Trends {
  daily: { date: string; urgent: number; high: number; normal: number }[];
  mean_time_to_fix_hours: Partial<Record<Priority, number>>;
}

export interface FileMeta {
  releases?: string[];
  fetched_at: string;
  size: number;
  sha256: string;
}

export interface VulnDB {
  osv_updated_at?: string;
  kev_updated_at?: string;
  epss_updated_at?: string;
  files?: Record<string, FileMeta> | null;
}

export interface User {
  id: number;
  name: string;
  role: Role;
  language: '' | Lang;
  team_ids: number[];
  disabled: boolean;
}

export interface Team {
  id: number;
  name: string;
}

export interface TokenInfo {
  id: number;
  kind: 'enroll' | 'agent' | 'api';
  scope: 'agent' | 'act' | 'read';
  group?: string;
  host_id: number | null;
  created_by: number | null;
  expires_at?: string;
  last_used?: string;
}

export interface Issued {
  id: number;
  token: string;
  expires_at: string | null;
}

export type TargetKind = 'email' | 'slack' | 'webhook';

export interface NotificationTarget {
  kind: TargetKind;
  lang: Lang;
  url?: string;
  daily_time?: string;
  smtp?: string;
  username?: string;
  password?: string;
  from?: string;
  to?: string;
}

export interface Policy {
  high_epss: number;
  urgent_hours: number;
  high_hours: number;
  normal_hours: number;
}

export interface Settings {
  policy: Policy;
  notification_targets: NotificationTarget[] | null;
  delivery_failures?: { target: number; attempts: number; retry_at: number }[] | null;
  rematch_error?: string;
  update_status?: '' | 'queued' | 'running' | 'complete' | 'failed';
}

export interface AuditEvent {
  id: number;
  time: string;
  actor: string;
  via: 'ui' | 'api' | 'ai' | string;
  action: string;
  target: string;
  detail?: string;
}
