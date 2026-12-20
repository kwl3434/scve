// Generated test values only; nothing here is a real credential.

export const CSRF = 'csrf-test-token-0001';

export function session(role: 'admin' | 'remediator' | 'auditor', id = 1) {
  return { id, name: `${role}-user`, role, language: 'en', csrf_token: CSRF };
}

const HOUR = 3600 * 1000;

export function iso(offsetMs: number): string {
  return new Date(Date.now() + offsetMs).toISOString();
}

export const hosts = [
  {
    id: 1,
    hostname: 'web-01.example.test',
    machine_id: 'machine-0001',
    group: 'web',
    owner_team_id: 1,
    os: 'Debian GNU/Linux 12 (bookworm)',
    ecosystem: 'Debian:12',
    agent_version: '0.2.0',
    last_seen: iso(-HOUR),
  },
  {
    id: 2,
    hostname: 'db-01.example.test',
    machine_id: 'machine-0002',
    group: 'db',
    owner_team_id: 2,
    os: 'Debian GNU/Linux 12 (bookworm)',
    ecosystem: 'Debian:12',
    agent_version: '0.2.0',
    last_seen: iso(-2 * HOUR),
  },
];

function finding(hostId: number, cve: string, kev: boolean, epss: number) {
  return {
    package: 'openssl',
    source: 'openssl',
    installed_version: '3.0.11-1~deb12u2',
    id: cve,
    advisories: ['DSA-0001-1'],
    fixed_version: '3.0.15-1~deb12u1',
    kev,
    epss,
    priority: 'urgent',
    due: iso(12 * HOUR),
    fix: 'fixable-internal',
    cve_id: cve,
    host_id: hostId,
    ecosystem: 'Debian:12',
    status: 'open',
    first_seen: iso(-48 * HOUR),
    last_seen: iso(-HOUR),
  };
}

export const urgentFindings = [
  finding(1, 'CVE-2024-0001', true, 0.62),
  finding(1, 'CVE-2024-0002', false, 0.03),
  finding(2, 'CVE-2024-0001', true, 0.62),
];

export const today = {
  counts: { urgent_open: 3, past_due: 1, waiting_import: 2, exceptions_expiring: 0 },
  urgent: [
    {
      ecosystem: 'Debian:12',
      package: 'openssl',
      target_version: '3.0.15-1~deb12u1',
      priority: 'urgent',
      hosts: [1, 2],
      cves: ['CVE-2024-0001', 'CVE-2024-0002'],
    },
  ],
};

export const vulndb = {
  osv_updated_at: iso(-3 * HOUR),
  kev_updated_at: iso(-3 * HOUR),
  epss_updated_at: iso(-3 * HOUR),
  files: {},
};

/** Routes every signed-in screen shell needs, plus the Today screen. */
export const shellRoutes = {
  'GET /plans': { body: [] },
  'GET /holds': { body: [] },
  'GET /policy': { body: { by_priority: { urgent: 'approval', high: 'approval', normal: 'off' }, rings: [10, 50, 100], canary: 1, external: false } },
  'GET /emergency-stop': { body: { on: false } },
  'GET /today': { body: today },
  'GET /vulndb': { body: vulndb },
  'GET /hosts': { body: hosts },
  'GET /findings.json': { body: urgentFindings },
};
