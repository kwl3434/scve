// Shapes returned by API v1 (api/openapi.yaml). Only fields the manager uses.

export type Role = 'admin' | 'remediator' | 'auditor';
export type Lang = 'en' | 'ko' | 'ja' | 'zh-TW';
export type Priority = 'urgent' | 'high' | 'normal';
export type Fix = 'no-fix' | 'fixable-internal' | 'fixable-external' | 'needs-import' | 'needs-rebuild';
/** What scve does not patch. OS packages have no place. */
export type Place = 'library' | 'container';
export type FindingStatus = 'open' | 'fixed' | 'exception';

export interface Session {
  id?: number;
  csrf_token: string;
  name: string;
  role: string;
  language: string;
  two_factor?: boolean;
}

/** What an authenticator app needs. The picture has rows of 0 and 1. */
export interface TwoFactorSetup {
  secret: string;
  uri: string;
  qr: string[];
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
  /** Windows update with the fix, such as KB5133464. */
  update?: string;
  place?: Place;
  container?: string;
  location?: string;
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
  place?: Place;
  where?: string[];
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
  patch?: { allow_patch: boolean; stateful: boolean; engine: string };
  reboot_required?: boolean;
  auto_updates?: string[];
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
  holds?: Hold[];
  packages: Package[] | null;
  repos: Repo[] | null;
  findings: Finding[] | null;
  libraries?: number;
  containers?: ContainerImage[];
}

export interface ContainerImage {
  name: string;
  containers: { id: string; name?: string; image?: string; pod?: string }[];
  os: string;
  ecosystem: string;
  packages: number;
  libraries: number;
  problem?: 'unsupported' | 'unreadable' | '';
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
  update_status?: string;
  /** Hosts refused in the last minutes for lack of data. Not sent to remediators. */
  waiting?: { hostname: string; ecosystem: string }[];
  /** Ecosystems that containers and libraries need. Not sent to remediators. */
  missing?: string[];
}

export interface User {
  id: number;
  name: string;
  role: Role;
  language: '' | Lang;
  team_ids: number[];
  disabled: boolean;
  two_factor?: boolean;
}

export interface Team {
  id: number;
  name: string;
  email?: string;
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
  emailed_to?: string;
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

export interface Discovery {
  libraries: boolean;
  containers: boolean;
}

export interface Settings {
  policy: Policy;
  discovery?: Discovery;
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

export type PlanState = 'needs-approval' | 'approved' | 'running' | 'done' | 'paused' | 'halted'
  | 'rejected' | 'stopped' | 'expired' | 'superseded';
export type HostState = 'pending' | 'sent' | 'running' | 'done' | 'rolled-back' | 'failed' | 'refused' | 'lost' | 'skipped';

export interface PlanHost {
  host_id: number;
  hostname: string;
  ring: number;
  state: HostState;
  auto_updates?: string[];
  reason?: string;
  job_id?: string;
  tx_id?: string;
  updated_at: string;
  targets?: { name: string; arch: string; version: string }[];
}

export interface Hold {
  id: number;
  host_id: number;
  hostname?: string;
  plan_id?: number | null;
  package: string;
  reason: string;
  created_at: string;
}

export interface JobEvent {
  time: string;
  host_id: number;
  job_id: string;
  step: string;
  status: string;
  detail?: string;
  detail_key?: string;
  params?: string[] | null;
}

export interface Plan {
  id: number;
  group: string;
  ecosystem: string;
  package: string;
  target_version: string;
  priority: Priority;
  state: PlanState;
  reason?: string;
  notes?: string[];
  created_at: string;
  updated_at: string;
  approved_by?: string;
  approved_by_kind?: 'user' | 'policy';
  approved_at?: string;
  start_after?: string;
  rings: number[][];
  hosts: PlanHost[];
  events?: JobEvent[];
  holds?: Hold[];
  audit?: AuditEvent[];
}

export interface WorkloadContainer {
  name: string;
  image: string;
  /** The nodes ask for the tag at every start, so it can be pulled again. */
  always: boolean;
  /** null: no visible host could check this image. That is not zero. */
  findings: Record<Priority, number> | null;
}

export interface Workload {
  namespace: string;
  kind: string;
  name: string;
  wanted: number;
  available: number;
  containers: WorkloadContainer[];
  refusal?: string;
  params?: string[] | null;
  /** The unfinished deployment of this workload. */
  deployment: { id: number; state: string } | null;
}

export interface Cluster {
  host_id: number;
  hostname: string;
  context: string;
  allow_deploy: boolean;
  problem: string;
  reported_at: string;
  listed_at: string | null;
  workloads: Workload[];
}

export type DeploymentState = 'sent' | 'running' | 'done' | 'refused' | 'rolled-back' | 'rollback-failed'
  | 'cancelled' | 'expired' | 'lost';
export type DeploymentAction = 'redeploy' | 'undo';

export interface DeploymentEvent {
  time: string;
  state: string;
  key?: string;
  params?: string[] | null;
}

export interface Deployment {
  id: number;
  host_id: number | null;
  hostname: string;
  context: string;
  namespace: string;
  kind: string;
  name: string;
  container: string;
  action: DeploymentAction;
  undo_of: number | null;
  undone_by: number | null;
  can_undo: boolean;
  before_image: string;
  image: string;
  timeout: string;
  soak: string;
  /** The person accepted a workload that was not healthy. */
  repair?: boolean;
  /** Deployments that the gateway handles before this waiting one. */
  ahead?: number;
  state: DeploymentState;
  reason: string;
  params?: string[] | null;
  notes?: string[] | null;
  created_by: string;
  created_by_uid?: number | null;
  created_at: string;
  not_after: string;
  started_at: string;
  updated_at: string;
  comment: string;
  /** Only in GET /deployments/{id}. */
  events?: DeploymentEvent[];
}

export type Mode = 'auto' | 'approval' | 'off';
export interface HealthCheck {
  kind: 'unit' | 'port' | 'http' | 'error_rate';
  unit?: string;
  addr?: string;
  url?: string;
  insecure?: boolean;
  max_pct?: number;
}

export interface GroupPolicy {
  window?: { days: string[]; start: string; end: string; tz: string };
  canary_hosts?: string[];
  max_parallel?: number;
  by_priority?: Partial<Record<Priority, Mode>>;
  checks?: HealthCheck[];
}

export interface PatchPolicy {
  by_priority: Record<Priority, Mode>;
  canary: number;
  rings: number[];
  soak?: string;
  external?: boolean;
  checks?: HealthCheck[];
  groups?: Record<string, GroupPolicy>;
}
