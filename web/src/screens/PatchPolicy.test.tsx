import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import App from '../App';
import { mockApi, type Route } from '../test/mockApi';
import { CSRF, session, shellRoutes } from '../test/fixtures';
import policy from '../test/policy.json';
import type { Role } from '../types';

function open(role: Role, routes: Record<string, Route> = {}) {
  window.history.replaceState(null, '', '/policy');
  const api = mockApi({
    ...shellRoutes,
    'GET /me': { body: session(role) },
    'GET /policy': { body: policy },
    ...routes,
  });
  render(<App />);
  return api.calls;
}

const change = (name: string, value: string) => fireEvent.change(screen.getByLabelText(name), { target: { value } });
const button = (name: string) => screen.findByRole('button', { name });
const click = (name: string) => fireEvent.click(screen.getByRole('button', { name }));

describe('Patch policy', () => {
  it('keeps the unsaved badge and draft across navigation until discard or save', async () => {
    open('admin', { 'PUT /policy': call => ({ body: call.body }) });
    await button('Save policy');
    const item = () => within(screen.getByRole('navigation', { name: 'Main sections' })).getByText('Patch policy');
    const badge = () => item().closest('button')!.querySelector('.nav-badge.is-warn');
    expect(badge()).toBeNull();
    change('Urgent', 'auto');
    expect(badge()?.textContent).toBe('!');
    const tabs = within(screen.getByRole('navigation', { name: 'Mobile navigation' }));
    fireEvent.click(tabs.getByText('Today'));
    await button('Review approvals');
    expect(badge()?.textContent).toBe('!');
    fireEvent.click(tabs.getByText('More'));
    const sheet = within(screen.getByRole('dialog'));
    expect(sheet.getByTitle('Unsaved changes').textContent).toBe('!');
    fireEvent.click(sheet.getByText('Patch policy'));
    await button('Save policy');
    expect((screen.getByLabelText('Urgent') as HTMLSelectElement).value).toBe('auto');
    click('Discard changes');
    expect(badge()).toBeNull();
    change('Urgent', 'auto');
    click('Save policy');
    await waitFor(() => expect(badge()).toBeNull());
  });

  it('updates the live summary and saves priority, checks and group overrides with PUT', async () => {
    const calls = open('admin', { 'PUT /policy': call => ({ body: call.body }) });
    await button('Save policy');
    const summary = document.querySelector('.policy-summary-banner')!;
    expect(summary.textContent).toContain('30s');
    expect(summary.textContent).toContain('ubuntu-a');
    change('Urgent', 'auto');
    expect(summary.textContent).toContain('Urgent — Automatic');
    expect(summary.textContent).toContain('Unsaved changes');
    change('Ring percentages, ending in 100', '10, 30, 100');
    change('lab · Max hosts at once (0 for unlimited)', '2');
    change('lab · Normal', 'off');
    fireEvent.click(screen.getByLabelText('lab · Maintenance window'));
    change('lab · Time zone', 'Asia/Seoul');
    fireEvent.click(document.querySelector('.policy-checks-grid input')!);
    change('Service unit', 'nginx.service');
    click('Save policy');
    const write = calls.find(c => c.method === 'PUT');
    expect(write?.path).toBe('/policy');
    expect(write?.headers['X-CSRF-Token']).toBe(CSRF);
    expect(write?.body).toEqual({
      ...policy, by_priority: { ...policy.by_priority, urgent: 'auto' }, rings: [10, 30, 100],
      checks: [{ kind: 'unit', unit: 'nginx.service' }],
      groups: { lab: { ...policy.groups.lab, max_parallel: 2, by_priority: { normal: 'off' },
        window: { days: ['mon','tue','wed','thu','fri','sat','sun'], start: '22:00', end: '05:00', tz: 'Asia/Seoul' } } },
    });
    await waitFor(() => expect(summary.textContent).toContain('Policy active'));
  });

  it('validates ring percentages and preserves edits after a 400', async () => {
    const calls = open('admin', { 'PUT /policy': { status: 400 } });
    await button('Save policy');
    change('Ring percentages, ending in 100', '10, 40');
    click('Save policy');
    expect(await screen.findByText(/End with 100/)).toBeTruthy();
    expect(calls.some(c => c.method === 'PUT')).toBe(false);
    change('Ring percentages, ending in 100', '100');
    change('Monitoring duration', 'invalid');
    click('Save policy');
    expect(await screen.findByText(/server rejected the policy/)).toBeTruthy();
    expect((screen.getByLabelText('Monitoring duration') as HTMLInputElement).value).toBe('invalid');
    click('Discard changes');
    expect((screen.getByLabelText('Monitoring duration') as HTMLInputElement).value).toBe('30s');
  });

  it('resets only the draft until saved', async () => {
    const calls = open('admin');
    fireEvent.click(await button('Reset defaults'));
    expect((screen.getByLabelText('Normal') as HTMLSelectElement).value).toBe('off');
    expect((screen.getByLabelText('Allow external repositories') as HTMLInputElement).checked).toBe(false);
    expect(calls.some(c => c.method === 'PUT')).toBe(false);
  });

  it.each(['auditor', 'remediator'] as const)('is read-only for %s', async role => {
    open(role);
    const input = await screen.findByLabelText('Urgent');
    expect(input.matches(':disabled')).toBe(true);
    expect(screen.queryByRole('button', { name: 'Save policy' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Reset defaults' })).toBeNull();
    expect(screen.getByText(/Read-only/)).toBeTruthy();
  });
});

describe('Emergency stop', () => {
  it('requires confirmation and posts on and off with audit reasons', async () => {
    let state = { on: false, reason: '' };
    const calls = open('admin', {
      'GET /emergency-stop': () => ({ body: state }),
      'POST /emergency-stop': call => {
        state = call.body as typeof state;
        return { body: state };
      },
    });
    fireEvent.click(await button('Emergency stop'));
    expect(calls.some(c => c.method === 'POST')).toBe(false);
    change('Reason (optional)', 'freeze');
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Emergency stop' }));
    const banner = await screen.findByRole('alert');
    expect(banner.textContent).toContain('freeze');
    expect(banner.textContent).toContain('Running jobs will finish');
    fireEvent.click(await button('Lift emergency stop'));
    change('Reason (optional)', 'ready');
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Lift emergency stop' }));
    await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
    const writes = calls.filter(c => c.method === 'POST' && c.path === '/emergency-stop');
    expect(writes.map(c => c.body)).toEqual([{ on: true, reason: 'freeze' }, { on: false, reason: 'ready' }]);
    expect(writes.every(c => c.headers['X-CSRF-Token'] === CSRF)).toBe(true);
  });

  it.each(['remediator', 'auditor'] as const)('shows the global banner without controls to %s', async role => {
    open(role, { 'GET /emergency-stop': { body: { on: true, by: 'Ops', reason: 'freeze' } } });
    expect((await screen.findByRole('alert')).textContent).toContain('Ops');
    expect(screen.queryByRole('button', { name: 'Lift emergency stop' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Emergency stop' })).toBeNull();
  });
});
