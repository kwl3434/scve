import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/react';
import App from '../App';
import { mockApi } from '../test/mockApi';
import { session, shellRoutes, today } from '../test/fixtures';

async function openToday(overrides: Record<string, unknown> = {}) {
  window.history.replaceState(null, '', '/today');
  const api = mockApi({ ...shellRoutes, 'GET /me': { body: session('admin') }, ...overrides });
  render(<App />);
  await screen.findByRole('heading', { level: 1, name: 'Today' });
  return api;
}

describe('Today', () => {
  it('shows the original four action cards with counts from /today', async () => {
    await openToday();
    const urgent = await screen.findByRole('article', { name: 'Urgent open' });
    expect(within(urgent).getByText('3')).toBeTruthy();
    expect(within(urgent).getByRole('button', { name: 'View urgent upgrades' })).toBeTruthy();

    const pastDue = screen.getByRole('article', { name: 'Past due' });
    expect(within(pastDue).getByText('1')).toBeTruthy();

    const imports = screen.getByRole('article', { name: 'Waiting for import' });
    expect(within(imports).getByText('2')).toBeTruthy();

    // A zero count reads as calm, with text and not only color.
    const expiring = screen.getByRole('article', { name: 'Exceptions expiring' });
    expect(within(expiring).getByText('0')).toBeTruthy();
    expect(within(expiring).getByText('No pending items')).toBeTruthy();

    expect(await screen.findByText('Items that need your attention across 2 managed Linux hosts.')).toBeTruthy();
  });

  it('jumps directly to past-due assets from the Today card', async () => {
    await openToday({ 'GET /trends': { body: { daily: [] } }, 'GET /teams': { body: [] }, 'GET /settings': { body: {} } });
    fireEvent.click(await screen.findByRole('button', { name: 'View past due' }));
    await screen.findByRole('heading', { name: 'Past-due assets' });
    expect(window.location.hash).toBe('#past-due-section');
    expect(document.activeElement?.id).toBe('past-due-section');
  });

  it('groups urgent work by upgrade with KEV, CVE and host counts', async () => {
    await openToday();
    expect(await screen.findByText('openssl → 3.0.15-1~deb12u1')).toBeTruthy();
    expect(screen.getByText('fixes 2 CVEs on 2 hosts')).toBeTruthy();
    // KEV and fix status come from the open findings, which load separately.
    expect(await screen.findByText('KEV · Exploited')).toBeTruthy();
    expect(await screen.findByText('Fixable (internal)')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Show CVEs (2)' }));
    expect(screen.getByRole('button', { name: 'CVE-2024-0001' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'CVE-2024-0002' })).toBeTruthy();
  });

  it('explains when there is no active plan', async () => {
    await openToday();
    expect(await screen.findByText(/No active plan/)).toBeTruthy();
  });

  it('filters the queue and shows an empty state when nothing matches', async () => {
    await openToday();
    await screen.findByText('openssl → 3.0.15-1~deb12u1');
    const pill = screen.getByRole('button', { name: 'Needs import (0)' });
    fireEvent.click(pill);
    expect(pill.getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByText('No package upgrades match the current filter.')).toBeTruthy();
    expect(screen.queryByText('openssl → 3.0.15-1~deb12u1')).toBeNull();
  });

  it('says so when nothing urgent is open', async () => {
    await openToday({
      'GET /today': { body: { counts: { ...today.counts, urgent_open: 0 }, urgent: [] } },
      'GET /findings.json': { body: [] },
    });
    expect(await screen.findByText('No urgent findings are open. Nice work.')).toBeTruthy();
  });

  it('switches the whole screen to Korean', async () => {
    await openToday();
    fireEvent.change(screen.getByLabelText('Language'), { target: { value: 'ko' } });
    expect(await screen.findByRole('heading', { level: 1, name: '오늘 확인할 항목' })).toBeTruthy();
    expect(document.documentElement.lang).toBe('ko');
    expect(screen.getByRole('article', { name: '긴급 미조치' })).toBeTruthy();
  });
});
