import { describe, expect, it } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import App from '../App';
import { mockApi } from '../test/mockApi';
import { iso, session, shellRoutes } from '../test/fixtures';
import { canAdminister, canReadAdminData, canView, canWrite } from '../permissions';

type RoleName = 'admin' | 'remediator' | 'auditor';

const exceptions = [
  {
    id: 7,
    cve_id: 'CVE-2024-0001',
    host_id: 1,
    reason: 'Compensating control in place (test)',
    until: iso(10 * 86400000),
    created_by: 'admin-user',
    created_at: iso(-86400000),
  },
];

async function openAs(role: RoleName, path: string) {
  window.history.replaceState(null, '', path);
  const api = mockApi({
    ...shellRoutes,
    'GET /me': { body: session(role) },
    'GET /exceptions': { body: exceptions },
    'GET /users': { body: [{ id: 1, name: `${role}-user`, role, language: 'en', team_ids: [], disabled: false }] },
    'GET /teams': { body: [{ id: 1, name: 'Platform' }] },
  });
  render(<App />);
  return api;
}

function mainNav() {
  return screen.getByRole('navigation', { name: 'Main sections' });
}

describe('role-based hiding', () => {
  it('permission rules match the server roles', () => {
    expect(canView('remediator', 'admin')).toBe(false);
    expect(canView('remediator', 'audit')).toBe(false);
    expect(canView('auditor', 'admin')).toBe(true);
    expect(canView('auditor', 'audit')).toBe(true);
    expect(canView('admin', 'audit')).toBe(true);
    expect(canView('unknown', 'today')).toBe(false);
    expect(canWrite('auditor')).toBe(false);
    expect(canWrite('remediator')).toBe(true);
    expect(canAdminister('remediator')).toBe(false);
    expect(canReadAdminData('remediator')).toBe(false);
    expect(canReadAdminData('auditor')).toBe(true);
  });

  it('remediators do not see Administration or the audit log', async () => {
    const { calls } = await openAs('remediator', '/today');
    await screen.findByRole('heading', { level: 1, name: 'Today' });
    const nav = mainNav();
    expect(within(nav).queryByRole('button', { name: 'Administration' })).toBeNull();
    expect(within(nav).queryByRole('button', { name: 'Audit log' })).toBeNull();
    expect(within(nav).getByRole('button', { name: 'Exceptions' })).toBeTruthy();
    // No requests a remediator would get 403 for.
    expect(calls.some((c) => ['/teams', '/users', '/settings', '/tokens', '/audit'].includes(c.path))).toBe(false);
  });

  it('remediators opening /admin directly get a not-available message', async () => {
    const { calls } = await openAs('remediator', '/admin/users');
    expect(await screen.findByText('This screen is not available for your role.')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Add user' })).toBeNull();
    expect(calls.some((c) => c.path === '/users')).toBe(false);
  });

  it('remediators can add exceptions for their hosts', async () => {
    await openAs('remediator', '/exceptions');
    await screen.findByRole('button', { name: 'CVE-2024-0001' });
    expect(screen.getByRole('button', { name: 'Add exception' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Remove' })).toBeTruthy();
  });

  it('auditors see everything but no write actions', async () => {
    await openAs('auditor', '/exceptions');
    await screen.findByRole('button', { name: 'CVE-2024-0001' });
    const nav = mainNav();
    expect(within(nav).getByRole('button', { name: 'Administration' })).toBeTruthy();
    expect(within(nav).getByRole('button', { name: 'Audit log' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Add exception' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Remove' })).toBeNull();
    expect(screen.getByText('Read-only: your role can view this information but not change it.')).toBeTruthy();
  });

  it('auditors can read users in Administration but cannot add or edit', async () => {
    await openAs('auditor', '/admin/users');
    expect(await screen.findByRole('rowheader', { name: /auditor-user/ })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Add user' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull();
  });

  it('admins get the write actions', async () => {
    await openAs('admin', '/admin/users');
    expect(await screen.findByRole('button', { name: 'Add user' })).toBeTruthy();
    expect(screen.getByRole('tab', { name: 'Users' }).getAttribute('aria-selected')).toBe('true');
    // An admin cannot remove their own account.
    await screen.findByRole('rowheader', { name: /admin-user/ });
    expect(screen.queryByRole('button', { name: 'Remove' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Edit' })).toBeTruthy();
  });
});
