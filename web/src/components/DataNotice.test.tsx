import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import App from '../App';
import { mockApi } from '../test/mockApi';
import { hosts, session, shellRoutes, urgentFindings, vulndb } from '../test/fixtures';

const host = (n: number, ecosystem = 'Debian:12') => ({ hostname: `web-0${n}`, ecosystem });

async function open(role: 'admin' | 'auditor', data: Record<string, unknown>, more: Record<string, unknown> = {}) {
  window.history.replaceState(null, '', '/today');
  const api = mockApi({ ...shellRoutes, 'GET /me': { body: session(role) }, 'GET /vulndb': { body: { ...vulndb, ...data } }, ...more });
  render(<App />);
  await screen.findByRole('heading', { level: 1, name: 'Today' });
  return api;
}

describe('DataNotice', () => {
  afterEach(() => vi.useRealTimers());

  it('does not report missing data before the answer has arrived', async () => {
    let answer = () => {};
    window.history.replaceState(null, '', '/today');
    const { fetchMock } = mockApi({ ...shellRoutes, 'GET /me': { body: session('admin') }, 'GET /vulndb': { body: vulndb } });
    const arrived = new Promise<void>(resolve => { answer = resolve; });
    vi.stubGlobal('fetch', async (input: string, init?: RequestInit) => {
      if (String(input).endsWith('/vulndb')) await arrived;
      return fetchMock(input, init as Parameters<typeof fetchMock>[1]);
    });
    render(<App />);
    await screen.findByRole('heading', { level: 1, name: 'Today' });
    const footer = document.querySelector('.sidebar-footer')!;
    expect(footer.textContent).toContain('Loading');
    expect(footer.textContent).not.toContain('No vulnerability data yet');
    answer();
    await waitFor(() => expect(footer.textContent).toContain('DB updated'));
  });

  it('shows a host that arrives with its findings and stops waiting', async () => {
    let arrived = false;
    vi.useFakeTimers({ shouldAdvanceTime: true });
    window.history.replaceState(null, '', '/assets');
    mockApi({
      ...shellRoutes,
      'GET /me': { body: session('admin') },
      'GET /teams': { body: [] },
      'GET /hosts': () => ({ body: arrived ? [hosts[0]] : [] }),
      'GET /findings.json': () => ({ body: arrived ? urgentFindings : [] }),
      'GET /vulndb': () => ({ body: arrived ? vulndb : { ...vulndb, waiting: [host(1)] } }),
    });
    render(<App />);
    await screen.findByText('Hosts waiting for vulnerability data: web-01');
    arrived = true;
    for (let i = 0; i < 6 && !screen.queryByRole('button', { name: hosts[0].hostname }); i++) {
      await act(() => vi.advanceTimersByTimeAsync(10000));
    }
    const row = screen.getByRole('button', { name: hosts[0].hostname }).closest('tr')!;
    await waitFor(() => expect(row.querySelector('td:nth-child(5)')?.textContent).toContain('2'));
    await waitFor(() => expect(screen.queryByText(/Hosts waiting/)).toBeNull());
  });

  it('stays away when no host waits', async () => {
    await open('admin', {});
    expect(screen.queryByText(/Hosts waiting for vulnerability data/)).toBeNull();
  });

  it('names the waiting hosts and downloads the data they need', async () => {
    const api = await open(
      'admin',
      { waiting: [host(1), host(2), host(3, 'AlmaLinux:9'), host(4)] },
      { 'POST /vulndb/update': { status: 202, body: { rematch: 'queued' } } },
    );
    expect(await screen.findByText('Hosts waiting for vulnerability data: web-01, web-02, web-03 and 1 more')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Update from the internet' }));
    await waitFor(() =>
      expect(api.calls.find((c) => c.path === '/vulndb/update')?.body).toEqual({ ecosystems: ['Debian:12', 'AlmaLinux:9'] }),
    );
  });

  it('shows a running download without offering another', async () => {
    await open('admin', { waiting: [host(1)], update_status: 'running' });
    expect(await screen.findByText(/being downloaded/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Update from the internet' })).toBeNull();
  });

  it('explains a failed download and leads to the import', async () => {
    await open('admin', { waiting: [host(1)], update_status: 'failed' }, { 'GET /settings': { body: {} } });
    expect(await screen.findByText(/last download failed/)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Import an archive' }));
    expect(window.location.pathname).toBe('/admin/vulndb');
  });

  it('sends others to an administrator', async () => {
    await open('auditor', { waiting: [host(1)] });
    expect(await screen.findByText(/An administrator can add the data/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Update from the internet' })).toBeNull();
  });
});
