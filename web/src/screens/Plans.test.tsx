import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import App from '../App';
import { messages } from '../i18n';
import type { Lang } from '../types';
import { mockApi, type Route } from '../test/mockApi';
import { CSRF, hosts, session, shellRoutes, today, urgentFindings } from '../test/fixtures';
import done from '../test/plan-36.json';
import halted from '../test/plan-75.json';
import holds from '../test/holds.json';
import policy from '../test/policy.json';
import type { Role } from '../types';

const pending = {
  ...done, id: 12, state: 'needs-approval', approved_at: '', approved_by: '', priority: 'urgent',
  package: 'openssl', ecosystem: 'Debian:12', group: 'web',
  hosts: [{ ...done.hosts[0], state: 'pending', targets: [] }], rings: [[1]], events: [],
};

function open(path: string, routes: Record<string, Route> = {}, role: Role = 'admin') {
  window.history.replaceState(null, '', path);
  const api = mockApi({
    ...shellRoutes, 'GET /me': { body: session(role) },
    'GET /teams': { body: [{ id: 1, name: 'Ops' }] },
    'GET /plans': { body: [pending, done, halted] },
    'GET /plans/12': { body: pending },
    'GET /plans/36': { body: done },
    'GET /plans/75': { body: halted },
    'GET /holds': { body: holds },
    'GET /policy': { body: policy },
    'GET /upgrades': { body: today.urgent },
    ...routes,
  });
  render(<App />);
  return api.calls;
}

const button = (name: string) => screen.findByRole('button', { name });
const confirm = (name: string) => within(screen.getByRole('dialog')).getByRole('button', { name });
const change = (element: HTMLElement, value: string) => fireEvent.change(element, { target: { value } });
const mainNav = () => screen.getByRole('navigation', { name: 'Main sections' });
const mobileNav = () => screen.getByRole('navigation', { name: 'Mobile navigation' });
const badge = (label: string, nav = mainNav()) =>
  within(nav).getByText(label).closest('button')!.querySelector('.nav-badge, .mobile-nav-dot');

describe('Patch navigation', () => {
  it('groups the rail and shares pending, halted, hold, fleet and import counts', async () => {
    open('/rollouts/75');
    await screen.findByText('Host timeline · alma-a');
    const nav = within(mainNav());
    expect(nav.getAllByRole('group').map(g => g.getAttribute('aria-label')))
      .toEqual(['Overview', 'Patching & rollback', 'Assets & settings']);
    const patch = nav.getByRole('group', { name: 'Patching & rollback' });
    expect(Array.from(patch.querySelectorAll('.nav-item-label'), el => el.textContent))
      .toEqual(['Approvals', 'Rollouts', 'Rollbacks', 'Kubernetes']);
    for (const menu of [mainNav(), mobileNav()]) {
      expect(badge('Approvals', menu)?.textContent).toBe('1');
      expect(badge('Approvals', menu)?.classList.contains('is-info')).toBe(true);
      expect(badge('Rollouts', menu)?.getAttribute('title')).toBe('1 halted');
      expect(badge('Rollouts', menu)?.classList.contains('is-urgent')).toBe(true);
      expect(badge('Rollbacks', menu)?.textContent).toBe('1');
      expect(badge('Rollbacks', menu)?.classList.contains('is-urgent')).toBe(true);
      expect(within(menu).getByText('Rollouts').closest('button')?.getAttribute('aria-current')).toBe('page');
    }
    expect(badge('Assets')?.textContent).toBe('2');
    expect(badge('Repositories & import')?.textContent).toBe('2');
    expect(badge('Repositories & import')?.classList.contains('is-warn')).toBe(true);
    change(screen.getByLabelText('Language'), 'ko');
    expect(screen.getByRole('group', { name: '패치·롤백' })).toBeTruthy();
    change(screen.getByLabelText('언어 선택'), 'ja');
    expect(screen.getByRole('group', { name: 'パッチ・復旧' })).toBeTruthy();
  });

  it('counts active and paused rollouts in blue and hides empty queues', async () => {
    open('/today', {
      'GET /plans': { body: [done, { ...pending, state: 'running' }, { ...halted, state: 'paused' }] },
      'GET /holds': { body: [] },
    });
    await button('Review approvals');
    expect(badge('Rollouts')?.textContent).toBe('2');
    expect(badge('Rollouts')?.classList.contains('is-info')).toBe(true);
    expect(badge('Approvals')).toBeNull();
    expect(badge('Rollbacks', mobileNav())).toBeNull();
  });

  it('opens five mobile tabs and restores focus after closing More', async () => {
    open('/policy');
    await button('Save policy');
    expect(Array.from(mobileNav().querySelectorAll('.mobile-nav-label'), el => el.textContent))
      .toEqual(['Today', 'Approvals', 'Rollouts', 'Rollbacks', 'More']);
    const more = within(mobileNav()).getByRole('button', { name: 'More' });
    expect(more.getAttribute('aria-current')).toBe('page');
    more.focus();
    fireEvent.click(more);
    const sheet = screen.getByRole('dialog', { name: 'More sections' });
    expect(sheet.classList.contains('side-panel')).toBe(true);
    expect(sheet.contains(document.activeElement)).toBe(true);
    for (const title of ['Risk overview', 'CVE detail', 'Assets', 'Repositories & import', 'Patch policy']) {
      expect(within(sheet).getByText(title)).toBeTruthy();
    }
    expect(badge('Assets', sheet)?.textContent).toBe('2');
    expect(sheet.querySelector('[aria-current="page"]')?.textContent).toBe('Patch policy');
    fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(document.activeElement).toBe(more);
    fireEvent.click(within(mobileNav()).getByText('Approvals'));
    await button('Approve');
    expect(window.location.pathname).toBe('/approvals');
  });
});

describe('Approvals', () => {
  it('reviews policy, owner and CVEs and approves with CSRF', async () => {
    let state = 'needs-approval';
    const calls = open('/approvals', {
      'GET /plans': () => ({ body: [{ ...pending, state }] }),
      'POST /plans/12/approve': () => {
        state = 'approved';
        return { body: { ...pending, state } };
      },
    });
    expect(await screen.findByText(/This priority requires approval/)).toBeTruthy();
    expect(await screen.findByText('Ops')).toBeTruthy();
    expect(await button('CVE-2024-0001')).toBeTruthy();
    fireEvent.click(await button('Approve'));
    fireEvent.click(confirm('Approve'));
    expect(await screen.findByText(/No plans match/)).toBeTruthy();
    expect(badge('Approvals')).toBeNull();
    const call = calls.find(c => c.method === 'POST');
    expect(call?.path).toBe('/plans/12/approve');
    expect(call?.headers['X-CSRF-Token']).toBe(CSRF);
    expect(call?.body).toEqual({});
  });

  it('folds a long CVE list and keeps what matters outside the phone details', async () => {
    const list = (n: number) => Array.from({ length: n }, (_, i) =>
      ({ ...urgentFindings[0], cve_id: `CVE-2026-100${i}`, id: `CVE-2026-100${i}` }));
    open('/approvals', { 'GET /findings.json': { body: list(6) } });
    const more = await button('Show 3 more');
    const card = more.closest<HTMLElement>('.approval-card')!;
    const shown = () => within(card).getAllByRole('button', { name: /^CVE-/ }).length;
    expect(shown()).toBe(3);
    fireEvent.click(more);
    expect(shown()).toBe(6);
    fireEvent.click(await button('Show fewer'));
    expect(shown()).toBe(3);

    const details = await button('Details');
    expect(details.getAttribute('aria-expanded')).toBe('false');
    expect(card.contains(document.getElementById(details.getAttribute('aria-controls')!))).toBe(true);
    // Phones hide .approval-more until the card is open.
    for (const text of [/This priority requires approval/, 'CVEs: 6', 'KEV · Exploited', 'Maintenance window']) {
      expect(within(card).getByText(text).closest('.approval-more')).toBeNull();
    }
    expect(within(card).getByRole('button', { name: 'Approve' }).closest('.approval-more')).toBeNull();
    fireEvent.click(details);
    expect(details.getAttribute('aria-expanded')).toBe('true');
    expect(card.classList.contains('is-open')).toBe(true);
  });

  it('shows four CVEs without a button', async () => {
    open('/approvals', { 'GET /findings.json': { body: [0, 1, 2, 3].map(i =>
      ({ ...urgentFindings[0], cve_id: `CVE-2026-100${i}`, id: `CVE-2026-100${i}` })) } });
    expect(await button('CVE-2026-1003')).toBeTruthy();
    expect(screen.queryByRole('button', { name: /^Show \d+ more$/ })).toBeNull();
  });

  it('sends scheduled approval as UTC and blocks past times', async () => {
    const calls = open('/approvals', { 'POST /plans/12/approve': { body: pending } });
    fireEvent.click(await button('Change schedule'));
    const input = screen.getByLabelText('Earliest start (UTC)');
    change(input, '2000-01-01T01:00');
    expect(confirm('Approve with schedule').hasAttribute('disabled')).toBe(true);
    change(input, '2099-05-01T13:30');
    fireEvent.click(confirm('Approve with schedule'));
    await waitFor(() => expect(calls.find(c => c.method === 'POST')?.body)
      .toEqual({ start_after: '2099-05-01T13:30:00.000Z' }));
  });

  it('requires a rejection reason and explains a shared-plan 403', async () => {
    const calls = open('/approvals', { 'POST /plans/12/reject': { status: 403 } }, 'remediator');
    fireEvent.click(await button('Reject'));
    const note = screen.getByRole('textbox');
    change(note, '   ');
    expect(confirm('Reject').hasAttribute('disabled')).toBe(true);
    change(note, ' delayed ');
    fireEvent.click(confirm('Reject'));
    expect(await screen.findByText(/do not have permission/)).toBeTruthy();
    expect(calls.find(c => c.method === 'POST')?.body).toEqual({ reason: 'delayed' });
    expect(calls.some(c => c.path === '/teams')).toBe(false);
  });

  it('keeps a conflict visible without reporting success', async () => {
    open('/approvals', { 'POST /plans/12/approve': { status: 409 } });
    fireEvent.click(await button('Approve'));
    fireEvent.click(confirm('Approve'));
    expect(await screen.findByText('The plan changed. Refresh and review it again.')).toBeTruthy();
    expect(screen.queryByText('Updated plan #12.')).toBeNull();
  });

  it('hides actions from auditors', async () => {
    open('/approvals', {}, 'auditor');
    await button('View plan');
    expect(screen.queryByRole('button', { name: 'Approve' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Reject' })).toBeNull();
  });
});

describe('Rollouts', () => {
  it.each(['job.reason.allow-patch-off', 'job.reason.notStarted', 'patch.invalidConfig'] as const)(
    'translates refused job %s in failure alerts, timelines and rollback records', async key => {
      const member = { ...halted.hosts[0], state: 'refused', tx_id: '' };
      const event = { host_id: member.host_id, time: member.updated_at, step: 'job', status: 'failed', detail_key: key };
      const plan = { ...halted, hosts: [member], events: undefined };
      open('/rollouts', {
        'GET /plans': { body: [plan] },
        'GET /plans/75': { body: { ...plan, events: [event] } },
        'GET /holds': { body: [{ ...holds[0], reason: 'refused' }] },
      });
      const verify = async (selector: string, step: boolean) => {
        for (const lang of ['en', 'ko', 'ja', 'zh-TW'] as const) {
          change(screen.getByLabelText(messages[document.documentElement.lang as Lang].langLabel), lang);
          await waitFor(() => expect(document.querySelector(selector)?.textContent).toContain(messages[lang][key]));
          const text = document.querySelector(selector)!.textContent!;
          if (step) expect(text).toContain(messages[lang]['patch.state.job']);
          expect(text).not.toContain(key);
        }
        change(screen.getByLabelText(messages['zh-TW'].langLabel), 'en');
      };
      await screen.findByRole('alert');
      await verify('.rollout-failure-detail', false);
      fireEvent.click(await button('Host timelines'));
      await verify('.host-timeline', true);
      await verify('.rollout-failure-detail', false);
      fireEvent.click(within(screen.getByRole('alert')).getByText('Rollbacks'));
      await verify('.cause-summary', true);
      expect(document.querySelector('.is-restored')).toBeNull();
    });

  it.each([['running', 'Pause'], ['approved', 'Pause'], ['paused', 'Resume'], ['halted', 'Stop']])(
    'sends the allowed %s action %s', async (state, verb) => {
      const route = '/plans/12/' + verb.toLowerCase();
      const calls = open('/rollouts', {
        'GET /plans': { body: [{ ...pending, state }] },
        ['POST ' + route]: { body: pending },
      });
      fireEvent.click(await button(verb));
      if (verb === 'Stop') change(screen.getByRole('textbox'), 'maintenance');
      fireEvent.click(confirm(verb));
      await waitFor(() => expect(calls.find(c => c.path === route)?.body)
        .toEqual(verb === 'Stop' ? { reason: 'maintenance' } : {}));
    });

  it('filters plans and shows a halted host and the recorded failure', async () => {
    open('/rollouts');
    change(await screen.findByLabelText('State'), 'halted');
    expect(await screen.findByText(/Canary halted after a failure on alma-a/)).toBeTruthy();
    expect(await screen.findByText(/app-check/)).toBeTruthy();
    expect(screen.queryByText('Ubuntu:24.04:LTS')).toBeNull();
    fireEvent.click(await button('Host timelines'));
    expect(await screen.findByText('Host timeline · alma-a')).toBeTruthy();
  });

  it('shows both recorded rings and switches Ubuntu host events without mixing them', async () => {
    open('/rollouts/36');
    expect(await screen.findByText('Host timeline · ubuntu-a')).toBeTruthy();
    expect(screen.getAllByRole('progressbar')).toHaveLength(2);
    expect(screen.getAllByText('Checks passed on 1 of 1 hosts')).toHaveLength(2);
    expect(screen.getByText(/Plan created · Hosts · 1/)).toBeTruthy();
    expect(screen.queryByText(/job-sent/)).toBeNull();
    expect(screen.getByText('Automatic updaters may change packages outside scve.')).toBeTruthy();
    expect(screen.getByText(/unattended-upgrades/)).toBeTruthy();
    const events = () => Array.from(document.querySelectorAll('.host-timeline time')).map(n => n.getAttribute('datetime'));
    expect(events()).toEqual(done.events.filter(e => e.host_id === 1).map(e => e.time));
    expect(screen.getByText('2 checks passed over 30s.')).toBeTruthy();
    fireEvent.click(await button('ubuntu-b'));
    expect(events()).toEqual(done.events.filter(e => e.host_id === 3).map(e => e.time));
    change(screen.getByLabelText('Ring'), '0');
    expect(screen.queryByRole('button', { name: 'ubuntu-b' })).toBeNull();
    expect(screen.getByText('Host timeline · ubuntu-a')).toBeTruthy();
  });

  it('shows AlmaLinux failure, automatic rollback and verification in order', async () => {
    open('/rollouts/75');
    await screen.findByText('Host timeline · alma-a');
    const list = document.querySelector('.host-timeline')!;
    expect(list.querySelectorAll('li')).toHaveLength(halted.events.length);
    expect(list.textContent).toMatch(/app-check.*Automatic rollback.*Undid 3 changes.*3 checks passed/);
    expect(list.querySelector('.is-failed')).toBeTruthy();
    expect(list.querySelector('.is-rollback')).toBeTruthy();
    expect(list.textContent).toContain('Restored in');
    expect(screen.getByText('nginx-core:x86_64 → 2:1.20.1-32.el9_9.2.alma.2')).toBeTruthy();
    change(screen.getByLabelText('Language'), 'ko');
    expect(list.textContent).toContain('연속 3회');
    change(screen.getByLabelText('언어 선택'), 'ja');
    expect(list.textContent).toContain('3回連続');
  });
});

describe('Rollback records', () => {
  it('schedules only a new plan for the held host and package', async () => {
    const next = { ...halted, state: 'needs-approval', id: 76, hosts: [{ ...halted.hosts[0], state: 'pending' }] };
    const calls = open('/rollbacks', {
      'GET /plans': { body: [next, { ...halted, state: 'stopped' }] },
      'POST /plans/76/approve': { body: { ...next, state: 'approved' } },
    });
    fireEvent.click(await button('Schedule retry'));
    expect(screen.getByRole('dialog').textContent).toContain('The hold stays in place');
    change(screen.getByLabelText('Earliest start (UTC)'), '2099-06-01T11:30');
    fireEvent.click(confirm('Approve with schedule'));
    await waitFor(() => expect(calls.filter(c => c.method !== 'GET').map(c => [c.path, c.body]))
      .toEqual([['/plans/76/approve', { start_after: '2099-06-01T11:30:00.000Z' }]]));
  });

  it('restores the recorded version chain and keeps history after clearing a hold', async () => {
    let held = true;
    const calls = open('/rollbacks', {
      'GET /holds': () => ({ body: held ? holds : [] }),
      'DELETE /holds/1': () => { held = false; return { status: 204 }; },
    });
    expect(await screen.findByText(/app-check/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Schedule retry' })).toBeNull();
    const chain = document.querySelector('.version-chain')!;
    expect(chain.querySelector('.is-failed')?.textContent).toBe('2:1.20.1-32.el9_9.2.alma.2');
    expect(chain.querySelector('.is-restored')?.textContent).toBe('2:1.20.1-32.el9_9.1.alma.2');
    fireEvent.click(await button('Clear hold'));
    expect(calls.some(c => c.method === 'DELETE')).toBe(false);
    fireEvent.click(confirm('Clear hold'));
    await waitFor(() => expect(document.querySelector('tbody')?.textContent).toContain('Hold cleared'));
    expect(badge('Rollbacks')).toBeNull();
    expect(calls.find(c => c.method === 'DELETE')?.path).toBe('/holds/1');
    fireEvent.click(await button('Host timelines'));
    expect(await screen.findByText('Host timeline · alma-a')).toBeTruthy();
  });

  it.each(['auditor', 'remediator'] as const)('does not offer hold release to %s', async role => {
    open('/rollbacks', {}, role);
    await screen.findByText(/app-check/);
    expect(screen.queryByRole('button', { name: 'Clear hold' })).toBeNull();
  });
});

describe('Today, Upgrades and Assets', () => {
  it('counts pending plans and active holds and opens both lists', async () => {
    open('/today');
    const approvals = await screen.findByRole('article', { name: 'Pending approvals' });
    const rollbacks = await screen.findByRole('article', { name: 'Rollbacks and holds' });
    expect(within(approvals).getByText('1')).toBeTruthy();
    expect(within(rollbacks).getByText('1')).toBeTruthy();
    fireEvent.click(await button('Review approvals'));
    await button('Approve');
    fireEvent.click(within(screen.getByRole('navigation', { name: 'Main sections' })).getByText('Today'));
    fireEvent.click(await button('Review rollbacks'));
    expect(await button('Clear hold')).toBeTruthy();
  });

  it.each(['/today', '/upgrades'])('matches a source plan across thresholds on %s', async path => {
    open(path, {
      'GET /plans': { body: [{ ...pending, package: 'ssl-source' }, done] },
      'GET /findings.json': { body: urgentFindings.map(f => ({ ...f, source: 'ssl-source' })) },
    });
    fireEvent.click(await button('View plan'));
    expect(await screen.findByText('Rollout detail')).toBeTruthy();
    expect(window.location.pathname).toBe('/rollouts/12');
  });

  it('explains policy exclusions on Upgrades and ignores finished plans', async () => {
    open('/upgrades', {
      'GET /plans': { body: [{ ...pending, state: 'done' }] },
      'GET /policy': { body: { ...policy, by_priority: { urgent: 'off' } } },
    });
    expect(await screen.findByText(/Disabled by policy/)).toBeTruthy();
    expect(screen.queryByText('View plan')).toBeNull();
  });

  it('links each matching group and excludes unrelated hosts', async () => {
    const db = { ...pending, id: 13, group: 'db', hosts: [{ ...pending.hosts[0], host_id: 2 }] };
    const other = { ...pending, id: 14, group: 'other', hosts: [{ ...pending.hosts[0], host_id: 99 }] };
    open('/upgrades', { 'GET /plans': { body: [pending, db, other] } });
    expect(await button('View plan · web')).toBeTruthy();
    expect(await button('View plan · db')).toBeTruthy();
    expect(screen.queryByText(/View plan · other/)).toBeNull();
  });

  it('interprets omitted external as internal only', async () => {
    const { external, ...internal } = policy;
    open('/today', {
      'GET /policy': { body: internal },
      'GET /plans': { body: [] },
      'GET /findings.json': { body: urgentFindings.map(f => ({ ...f, fix: 'fixable-external' })) },
    });
    expect(await screen.findByText(/External repositories disabled/)).toBeTruthy();
  });

  it('keeps the import action and explains the missing plan', async () => {
    open('/upgrades', {
      'GET /plans': { body: [] },
      'GET /findings.json': { body: urgentFindings.map(f => ({ ...f, fix: 'needs-import' })) },
    });
    expect(await screen.findByText(/No plan · Import required/)).toBeTruthy();
    fireEvent.click(await button('Import package'));
    expect(window.location.pathname).toBe('/repos');
  });

  it('shows agent patch flags, updaters and holds on the asset', async () => {
    open('/assets/2', {
      'GET /hosts/2': { body: { ...hosts[1], patch: { allow_patch: true, engine: 'dnf', stateful: false },
        reboot_required: true, auto_updates: ['dnf-automatic.timer'], holds } },
    });
    const panel = within(await screen.findByRole('dialog'));
    expect(await panel.findByText('dnf')).toBeTruthy();
    expect(panel.getByText('dnf-automatic.timer')).toBeTruthy();
    expect(panel.getAllByText('Yes')).toHaveLength(2);
    expect(panel.getByText('No')).toBeTruthy();
    expect(panel.getByText(/nginx · Rolled back/)).toBeTruthy();
  });
});
