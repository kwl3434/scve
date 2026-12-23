import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import App from '../App';
import { mockApi } from '../test/mockApi';
import { hosts, session, shellRoutes, urgentFindings, vulndb } from '../test/fixtures';

const policy = { high_epss: 0.1, urgent_hours: 24, high_hours: 168, normal_hours: 720 };
const lodash = {
  ...urgentFindings[0], package: 'lodash', source: undefined, installed_version: '4.17.15', fixed_version: '4.17.21', ecosystem: 'npm',
  cve_id: 'CVE-2026-7001', id: 'CVE-2026-7001', fix: 'needs-rebuild', place: 'container', container: 'shop:1', location: '/app',
};
const upgrade = { ecosystem: 'npm', package: 'lodash', target_version: '4.17.21', priority: 'urgent', hosts: [1], cves: ['CVE-2026-7001'] };

function start(path: string, role: 'admin' | 'auditor', routes: Record<string, unknown>) {
  window.history.replaceState(null, '', path);
  const api = mockApi({ ...shellRoutes, 'GET /me': { body: session(role) }, ...routes } as Parameters<typeof mockApi>[0]);
  render(<App />);
  return api;
}

describe('libraries and containers', () => {
  it('are switched on by an administrator', async () => {
    const api = start('/admin/policy', 'admin', {
      'GET /settings': { body: { policy, notification_targets: [], discovery: { libraries: false, containers: true } } },
      'PATCH /settings': { body: {} },
    });
    const box = await screen.findByRole('checkbox', { name: /Libraries of applications/ });
    expect((box as HTMLInputElement).checked).toBe(false);
    expect((screen.getByRole('checkbox', { name: 'Running containers' }) as HTMLInputElement).checked).toBe(true);
    fireEvent.click(box);
    await waitFor(() => expect(api.calls.find((c) => c.method === 'PATCH')?.body).toEqual({ discovery: { libraries: true, containers: true } }));
  });

  it('cannot be switched by others', async () => {
    start('/admin/policy', 'auditor', {
      'GET /settings': { body: { policy, notification_targets: [], discovery: { libraries: false, containers: false } } },
    });
    expect(((await screen.findByRole('checkbox', { name: 'Running containers' })) as HTMLInputElement).disabled).toBe(true);
  });

  it('ask the owner to update instead of offering a plan', async () => {
    start('/today', 'admin', {
      'GET /findings.json': { body: [lodash, { ...lodash, place: 'library', container: undefined, location: '/srv/web' }] },
      'GET /today': {
        body: {
          counts: { urgent_open: 2, past_due: 0, waiting_import: 0, exceptions_expiring: 0 },
          urgent: [{ ...upgrade, place: 'container', where: ['shop:1'] }, { ...upgrade, place: 'library', where: ['/srv/web'] }],
        },
      },
    });
    const rows = (await screen.findAllByText('lodash → 4.17.21')).map((x) => x.closest('.upgrade-row') as HTMLElement);
    expect(rows).toHaveLength(2);
    expect(within(rows[0]).getByText('shop:1')).toBeTruthy();
    expect(within(rows[1]).getByText('/srv/web')).toBeTruthy();
    for (const row of rows) {
      expect(within(row).getByText('Update the app or image')).toBeTruthy();
      expect(within(row).getByText(/The owner updates the application or image/)).toBeTruthy();
    }
  });

  it('are listed with the host', async () => {
    start('/assets/1', 'admin', {
      'GET /teams': { body: [] },
      'GET /hosts/1': {
        body: {
          ...hosts[0], packages: [], repos: [], holds: [], findings: [lodash], libraries: 0,
          containers: [
            { name: 'shop:1', containers: [{ id: 'a'.repeat(64), name: 'api', pod: 'shop/api-7d' }], os: 'Alpine Linux v3.22', ecosystem: 'Alpine:v3.22', packages: 17, libraries: 66 },
            { name: 'odd', containers: [{ id: 'b'.repeat(64) }], os: '', ecosystem: '', packages: 0, libraries: 0, problem: 'unreadable' },
          ],
        },
      },
    });
    expect(await screen.findByText('Container images (2)')).toBeTruthy();
    expect(screen.getByText('shop/api-7d/api')).toBeTruthy();
    expect(screen.getByText(/Packages: 17 · Libraries: 66/)).toBeTruthy();
    expect(screen.getByText('The agent could not read this container.')).toBeTruthy();
    expect(screen.getByText('shop:1 · /app')).toBeTruthy();
  });

  it('say which data is missing and load it', async () => {
    const api = start('/today', 'admin', {
      'GET /vulndb': { body: { ...vulndb, missing: ['Alpine:v3.22', 'npm'] } },
      'POST /vulndb/update': { status: 202, body: {} },
    });
    expect(await screen.findByText(/Data is missing for: Alpine:v3.22, npm/)).toBeTruthy();
    expect(screen.queryByText(/Hosts waiting/)).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Update from the internet' }));
    await waitFor(() => expect(api.calls.find((c) => c.path === '/vulndb/update')?.body).toEqual({ ecosystems: ['Alpine:v3.22', 'npm'] }));
  });
});
