import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import App from '../App';
import { api, ApiError } from '../api';
import { messages, translate } from '../i18n';
import { DEPLOY_ERROR_KEYS } from '../keys';
import { durationMs, kubeText, normalizeImage, repository, validImage } from '../kubernetes';
import { navigate } from '../router';
import { mockApi, type Route } from '../test/mockApi';
import { CSRF, iso, session, shellRoutes } from '../test/fixtures';
import type { Role } from '../types';

const MIN = 60000;
const WEB = 'registry.corp/web:1.4.1';
const NEW = 'registry.corp/web:1.4.2';

const workload = (name: string, image: string, box = {}, more = {}) => ({
  namespace: 'shop', kind: 'deployment', name, wanted: 2, available: 2, refusal: '', params: null, deployment: null,
  containers: [{ name: 'app', image, always: false, findings: { urgent: 0, high: 0, normal: 0 }, ...box }], ...more,
});

const gateway = {
  host_id: 1, hostname: 'gate-01', context: 'prod', allow_deploy: true, problem: '',
  reported_at: iso(-MIN), listed_at: iso(-MIN) as string | null,
  workloads: [
    workload('web', WEB, { findings: { urgent: 2, high: 1, normal: 0 } }),
    workload('api', 'corp/api:latest', { always: true, findings: null }),
    workload('argo', 'corp/argo:1', {}, { refusal: 'kube.reason.gitops', params: ['Argo CD'] }),
    workload('odd', 'Corp/Odd:1'),
  ],
};

/** The gateway after the deployment below. */
const deployed = { ...gateway, workloads: [workload('web', NEW)] };

/** Another gateway with the same host name and context. */
const twin = { ...gateway, host_id: 2, workloads: [workload('billing', 'corp/billing:1')] };

const deployment = {
  id: 7, host_id: 1, hostname: 'gate-01', context: 'prod', namespace: 'shop', kind: 'deployment', name: 'web', container: 'app',
  action: 'redeploy', undo_of: null, undone_by: null, can_undo: false, before_image: WEB, image: NEW,
  timeout: '10m', soak: '5m', state: 'sent', reason: '', params: [], notes: [], created_by: 'admin-user',
  created_at: iso(-2 * MIN), not_after: iso(13 * MIN), started_at: '', updated_at: iso(-2 * MIN), comment: 'CVE fix', events: [],
};

function open(path: string, routes: Record<string, Route> = {}, role: Role = 'admin') {
  window.history.replaceState(null, '', path);
  const api = mockApi({
    ...shellRoutes, 'GET /me': { body: session(role) },
    'GET /clusters': { body: [gateway] },
    'GET /deployments': { body: [] },
    ...routes,
  });
  render(<App />);
  return api.calls;
}

const detail = (change: object, routes: Record<string, Route> = {}, role: Role = 'admin') =>
  open('/kubernetes/7', {
    'GET /clusters': { body: [deployed] }, 'GET /deployments/7': { body: { ...deployment, ...change } }, ...routes,
  }, role);

/** Lists are read again when the window gets the focus. */
const refocus = () => fireEvent(window, new Event('focus'));
const go = (path: string) => act(() => navigate(path));
const change = (element: HTMLElement, value: string) => fireEvent.change(element, { target: { value } });
const row = async (name: string) =>
  within((await screen.findByRole('rowheader', { name: new RegExp('^' + name) })).closest('tr')!);
const deployButtons = () => screen.queryAllByRole('button', { name: 'Deploy image' });

async function openDialog(name: string) {
  fireEvent.click((await row(name)).getByRole('button', { name: 'Deploy image' }));
  const dialog = within(screen.getByRole('dialog', { name: 'Deploy image · ' + name }));
  return {
    dialog,
    image: dialog.getByLabelText('New image') as HTMLInputElement,
    deploy: dialog.getByRole('button', { name: 'Deploy now' }) as HTMLButtonElement,
  };
}

const confirm = (name: string) => fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name }));

afterEach(() => vi.useRealTimers());

describe('Kubernetes workloads', () => {
  it.each([['admin', 2], ['remediator', 2], ['auditor', 0]] as const)('offers deployments to %s', async (role, n) => {
    open('/kubernetes', {}, role);
    await row('web');
    expect(deployButtons()).toHaveLength(n);
    expect(!!screen.queryByText(/^Read-only:/)).toBe(role === 'auditor');
    const nav = screen.getByRole('navigation', { name: 'Main sections' });
    expect(within(nav).getByRole('button', { name: 'Kubernetes' }).getAttribute('aria-current')).toBe('page');
  });

  it('shows the refusal instead of the button', async () => {
    open('/kubernetes');
    const argo = await row('argo');
    expect(argo.getByText(/^Argo CD manages this workload/)).toBeTruthy();
    expect(argo.queryByRole('button')).toBeNull();
    const odd = await row('odd');
    expect(odd.getByText(/does not support the image name Corp\/Odd:1/)).toBeTruthy();
    expect(odd.queryByRole('button')).toBeNull();
  });

  it('leads to an unfinished deployment instead of offering another', async () => {
    open('/kubernetes', {
      'GET /clusters': { body: [{ ...gateway, workloads: [workload('web', WEB, {}, { deployment: { id: 7, state: 'running' } })] }] },
      'GET /deployments/7': { body: { ...deployment, state: 'running' } },
    });
    const web = await row('web');
    expect(web.queryByRole('button', { name: 'Deploy image' })).toBeNull();
    fireEvent.click(web.getByRole('button', { name: 'Deployment #7 in progress' }));
    expect(await screen.findByText('Deployment detail')).toBeTruthy();
  });

  it('keeps the refusal next to the progress link during a rollout', async () => {
    const web = workload('web', WEB, {}, {
      available: 1, refusal: 'kube.reason.unhealthy', deployment: { id: 7, state: 'running' },
    });
    open('/kubernetes', { 'GET /clusters': { body: [{ ...gateway, workloads: [web] }] } });
    const actions = await row('web');
    expect(actions.getByText(/^The workload is not healthy now/)).toBeTruthy();
    expect(actions.getByRole('button', { name: 'Deployment #7 in progress' })).toBeTruthy();
    expect(actions.queryByRole('button', { name: 'Deploy image' })).toBeNull();
  });

  it('never shows findings that are not known as zero', async () => {
    open('/kubernetes');
    const api = await row('api');
    expect(api.getByText('Not known')).toBeTruthy();
    expect(api.queryByRole('img')).toBeNull();
    expect(api.queryByText('0')).toBeNull();
    expect((await row('argo')).getByRole('img').getAttribute('aria-label')).toBe('Urgent 0, high 0, normal 0');
    expect(screen.getByText(/It does not mean zero/)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'With findings (1)' }));
    expect(screen.queryByRole('rowheader', { name: /^api/ })).toBeNull();
    expect((await row('web')).getByRole('img').getAttribute('aria-label')).toBe('Urgent 2, high 1, normal 0');
  });

  it('searches names and images', async () => {
    open('/kubernetes');
    await row('web');
    change(screen.getByRole('searchbox'), 'CORP/API');
    expect(screen.getAllByRole('rowheader')).toHaveLength(1);
    await row('api');
    change(screen.getByRole('searchbox'), 'nothing');
    expect(screen.getByText('No workloads match.')).toBeTruthy();
  });

  it('shows the problem of the gateway, the age of the list and the command to allow deployments', async () => {
    open('/kubernetes', { 'GET /clusters': { body: [{
      ...gateway, allow_deploy: false, problem: 'cannot read Kubernetes workloads', listed_at: iso(-180 * MIN),
    }] } });
    await row('web');
    expect(screen.getByText('gate-01 cannot read the workloads of the cluster.')).toBeTruthy();
    expect(screen.getByText(/^Check kubectl/)).toBeTruthy();
    expect(screen.getByText(/^The list below is from .*\(3h ago\)/)).toBeTruthy();
    expect(screen.getByText('Deployments are not allowed on gate-01.')).toBeTruthy();
    expect(screen.getByText('sudo scve agent allow-deploy on')).toBeTruthy();
    expect(deployButtons()).toHaveLength(0);
  });

  it('starts nothing through a silent gateway', async () => {
    open('/kubernetes', { 'GET /clusters': { body: [{ ...gateway, reported_at: iso(-16 * MIN), listed_at: iso(-16 * MIN) }] } });
    await row('web');
    expect(screen.getByText(/^gate-01 has not reported since/)).toBeTruthy();
    expect(deployButtons()).toHaveLength(0);
  });

  it('starts nothing during the emergency stop', async () => {
    open('/kubernetes', { 'GET /emergency-stop': { body: { on: true } } });
    await row('web');
    await screen.findByText('Emergency stop is active');
    expect(deployButtons()).toHaveLength(0);
  });

  it.each(['__proto__', 'constructor', 'toString'])('shows the unknown problem %s as it is', async problem => {
    open('/kubernetes', { 'GET /clusters': { body: [{ ...gateway, problem }] } });
    await row('web');
    expect(screen.getByText(problem)).toBeTruthy();
  });

  it('explains how to set up a gateway', async () => {
    open('/kubernetes', { 'GET /clusters': { body: [] } });
    expect(await screen.findByText(/^sudo scve agent kubernetes --kubeconfig /)).toBeTruthy();
    expect(screen.getByText('sudo scve agent allow-deploy on')).toBeTruthy();
    expect(await screen.findByText('No deployments yet.')).toBeTruthy();
  });

  it('switches between clusters and stays there after a look at a deployment', async () => {
    open('/kubernetes', {
      'GET /clusters': { body: [gateway, { ...twin, hostname: 'gate-02' }] }, 'GET /deployments/7': { body: deployment },
    });
    await row('web');
    change(screen.getByLabelText('Cluster'), '2');
    await row('billing');
    expect(screen.queryByRole('rowheader', { name: /^web/ })).toBeNull();
    go('/kubernetes/7');
    await screen.findByText('Steps');
    go('/kubernetes');
    await row('billing');
    expect(screen.queryByRole('rowheader', { name: /^web/ })).toBeNull();
  });

  it('tells two gateways with the same names apart', async () => {
    open('/kubernetes', { 'GET /clusters': { body: [gateway, twin] } });
    await row('web');
    const picker = screen.getByLabelText('Cluster') as HTMLSelectElement;
    expect(Array.from(picker.options, o => o.text)).toEqual(['gate-01 · prod · Host #1', 'gate-01 · prod · Host #2']);
    change(picker, '2');
    expect((await openDialog('billing')).dialog.getByText(/^gate-01 · prod · Host #2 · shop/)).toBeTruthy();
  });

  it('stays with the first gateway when the order of the list changes', async () => {
    let clusters: unknown[] = [gateway, twin];
    open('/kubernetes', { 'GET /clusters': () => ({ body: clusters }) });
    await row('web');
    clusters = [twin, { ...gateway, workloads: [...gateway.workloads, workload('late', 'corp/late:1')] }];
    refocus();
    await row('late');
    expect((screen.getByLabelText('Cluster') as HTMLSelectElement).value).toBe('1');
    expect(screen.queryByRole('rowheader', { name: /^billing/ })).toBeNull();
  });

  it('shows another cluster only on request when the chosen gateway is gone', async () => {
    let clusters: unknown[] = [gateway, twin];
    open('/kubernetes', { 'GET /clusters': () => ({ body: clusters }) });
    await row('web');
    clusters = [twin];
    refocus();
    expect(await screen.findByText(/^The gateway you chose is no longer connected/)).toBeTruthy();
    expect(screen.queryByRole('rowheader')).toBeNull();
    change(screen.getByLabelText('Cluster'), '2');
    await row('billing');
  });

  it('asks every 5 seconds while a workload shows a deployment that the history does not', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let running: object | null = { id: 3, state: 'running' };
    const calls = open('/kubernetes', {
      'GET /clusters': () => ({ body: [{ ...gateway, workloads: [workload('web', WEB, {}, { deployment: running })] }] }),
    });
    const asked = (path: string) => calls.filter(c => c.path.startsWith(path)).length;
    await screen.findByRole('button', { name: 'Deployment #3 in progress' });
    await screen.findByText('No deployments yet.');
    const before = [asked('/clusters'), asked('/deployments')];
    await act(() => vi.advanceTimersByTimeAsync(5500));
    await waitFor(() => expect(asked('/clusters')).toBeGreaterThan(before[0]));
    await waitFor(() => expect(asked('/deployments')).toBeGreaterThan(before[1]));
    running = null;
    await act(() => vi.advanceTimersByTimeAsync(5500));
    await screen.findByRole('button', { name: 'Deploy image' });
    const after = asked('/clusters');
    await act(() => vi.advanceTimersByTimeAsync(15000));
    expect(asked('/clusters')).toBe(after);
  });
});

describe('Deploy dialog', () => {
  const started = { 'POST /deployments': { status: 201, body: deployment }, 'GET /deployments/7': { body: deployment } };

  it('sends the image that was seen and the new one, then shows the deployment', async () => {
    const calls = open('/kubernetes', started);
    const { dialog, image, deploy } = await openDialog('web');
    expect(dialog.getByText(/scve puts the previous image back/)).toBeTruthy();
    expect(image.value).toBe(WEB);
    expect(deploy.disabled).toBe(true);
    change(image, 'registry.corp/web:');
    expect(image.getAttribute('aria-invalid')).toBe('true');
    expect(deploy.disabled).toBe(true);
    change(image, ' ' + NEW + ' ');
    expect(dialog.queryByRole('checkbox')).toBeNull();
    change(dialog.getByLabelText('Then keep watching for'), '1');
    change(dialog.getByLabelText('Note (optional)'), ' CVE fix ');
    fireEvent.click(deploy);
    expect(await screen.findByText('Deployment detail')).toBeTruthy();
    expect(window.location.pathname).toBe('/kubernetes/7');
    const call = calls.find(c => c.method === 'POST')!;
    expect(call.headers['X-CSRF-Token']).toBe(CSRF);
    expect(call.body).toEqual({
      host_id: 1, namespace: 'shop', kind: 'deployment', name: 'web', container: 'app',
      expected: WEB, image: NEW, timeout: '10m', soak: '1m', comment: 'CVE fix', other_repository: false, repair: false,
    });
  });

  it('pulls the same tag again where the nodes ask for it', async () => {
    const calls = open('/kubernetes', started);
    const { dialog, image, deploy } = await openDialog('api');
    change(image, 'other.corp/api:1');
    fireEvent.click(dialog.getByRole('checkbox', { name: 'Pull the same tag again' }));
    expect(dialog.getAllByRole('checkbox')).toHaveLength(1);
    expect(image.disabled).toBe(true);
    fireEvent.click(deploy);
    await waitFor(() => expect(calls.find(c => c.method === 'POST')?.body)
      .toMatchObject({ expected: 'corp/api:latest', image: '', other_repository: false }));
  });

  it.each(['on refresh', 'just before sending'])('blocks a same-tag pull when always turns off %s', async when => {
    let always = true;
    const calls = open('/kubernetes', {
      ...started, 'GET /clusters': () => ({ body: [{ ...gateway, workloads: [workload('api', 'corp/api:latest', { always })] }] }),
    });
    const { dialog, image, deploy } = await openDialog('api');
    const again = dialog.getByRole('checkbox', { name: 'Pull the same tag again' });
    fireEvent.click(again);
    expect(deploy.disabled).toBe(false);
    always = false;
    if (when === 'on refresh') refocus();
    else fireEvent.click(deploy);
    expect((await dialog.findByRole('alert')).textContent).toBe(messages.en.deployErrAlways);
    await waitFor(() => expect(deploy.disabled).toBe(true));
    fireEvent.submit(image.form!);
    expect(calls.some(c => c.method === 'POST')).toBe(false);
    fireEvent.click(again);
    change(image, 'corp/api:2');
    expect(deploy.disabled).toBe(false);
    expect(dialog.queryByRole('alert')).toBeNull();
  });

  it('needs the check mark for exactly this other repository', async () => {
    const calls = open('/kubernetes', started);
    const { dialog, image, deploy } = await openDialog('web');
    change(image, 'other.corp/web:1.4.2');
    expect(deploy.disabled).toBe(true);
    fireEvent.click(dialog.getByRole('checkbox', { name: /other\.corp\/web/ }));
    expect(deploy.disabled).toBe(false);
    change(image, 'third.corp/web:1.4.2');
    expect((dialog.getByRole('checkbox', { name: /third\.corp\/web/ }) as HTMLInputElement).checked).toBe(false);
    expect(deploy.disabled).toBe(true);
    fireEvent.click(dialog.getByRole('checkbox'));
    fireEvent.click(deploy);
    await waitFor(() => expect(calls.find(c => c.method === 'POST')?.body)
      .toMatchObject({ image: 'third.corp/web:1.4.2', other_repository: true }));
  });

  describe('for a workload that is not healthy', () => {
    const sick = { ...gateway, workloads: [workload('web', WEB, {}, { available: 1, refusal: 'kube.reason.unhealthy' })] };

    it('deploys only after the check mark', async () => {
      const calls = open('/kubernetes', { ...started, 'GET /clusters': { body: [sick] } });
      expect((await row('web')).getByText('The workload is not healthy now.')).toBeTruthy();
      const { dialog, image, deploy } = await openDialog('web');
      expect(dialog.getByText(/that one is not healthy either/)).toBeTruthy();
      change(image, NEW);
      expect(deploy.disabled).toBe(true);
      fireEvent.click(dialog.getByRole('checkbox', { name: 'Deploy the new image as a repair' }));
      fireEvent.click(deploy);
      await waitFor(() => expect(calls.find(c => c.method === 'POST')?.body).toMatchObject({ image: NEW, repair: true }));
    });

    it('asks when it stops being healthy just before sending', async () => {
      let list = gateway;
      const calls = open('/kubernetes', { ...started, 'GET /clusters': () => ({ body: [list] }) });
      const { dialog, image, deploy } = await openDialog('web');
      change(image, NEW);
      expect(dialog.queryByRole('checkbox')).toBeNull();
      list = sick;
      fireEvent.click(deploy);
      const box = await dialog.findByRole('checkbox', { name: 'Deploy the new image as a repair' });
      expect(calls.some(c => c.method === 'POST')).toBe(false);
      expect(deploy.disabled).toBe(true);
      fireEvent.click(box);
      expect(deploy.disabled).toBe(false);
    });

    it('is not offered to auditors or without permission', async () => {
      open('/kubernetes', { 'GET /clusters': { body: [{ ...sick, allow_deploy: false }] } });
      expect((await row('web')).queryByRole('button')).toBeNull();
      cleanup();
      open('/kubernetes', { 'GET /clusters': { body: [sick] } }, 'auditor');
      expect((await row('web')).queryByRole('button')).toBeNull();
    });
  });

  it('sends nothing when the gateway serves another cluster by now', async () => {
    let context = 'prod';
    const calls = open('/kubernetes', { ...started, 'GET /clusters': () => ({ body: [{ ...gateway, context }] }) });
    const { dialog, image, deploy } = await openDialog('web');
    change(image, NEW);
    context = 'staging';
    expect(deploy.disabled).toBe(false);
    fireEvent.click(deploy);
    expect((await dialog.findByRole('alert')).textContent).toMatch(/another cluster than the one you chose/);
    expect(calls.some(c => c.method === 'POST')).toBe(false);
    // Only a new dialog, which names the new cluster, can start it.
    await waitFor(() => expect(document.querySelector('.card-subtitle')?.textContent).toContain('gate-01 · staging'));
    expect(deploy.disabled).toBe(true);
    fireEvent.click(dialog.getByRole('button', { name: 'Cancel' }));
    expect((await openDialog('web')).dialog.getByText(/^gate-01 · staging · Host #1 · shop/)).toBeTruthy();
  });

  it.each([
    ['another cluster', [{ ...gateway, context: 'staging' }], /another cluster than the one you chose/],
    ['no cluster', [], /another cluster than the one you chose/],
    ['only a gateway with the same names', [twin], /another cluster than the one you chose/],
    ['that deployments are off', [{ ...gateway, allow_deploy: false }], /not allowed on this gateway/],
    ['a silent gateway', [{ ...gateway, reported_at: iso(-16 * MIN) }], /more than 15 minutes/],
    ['no such workload', [{ ...gateway, workloads: [] }], /^Not found/],
    ['a refusal', [{ ...gateway, workloads: [workload('web', WEB, {}, { refusal: 'kube.reason.paused' })] }], /The workload list shows why/],
    ['another image', [deployed], /has another image now/],
    ['another deployment', [{ ...gateway, workloads: [workload('web', WEB, {}, { deployment: { id: 8, state: 'sent' } })] }], /not finished yet/],
  ] as const)('blocks the open dialog when the list shows %s', async (_, next, words) => {
    let clusters: readonly unknown[] = [gateway];
    const calls = open('/kubernetes', { ...started, 'GET /clusters': () => ({ body: clusters }) });
    const { dialog, image, deploy } = await openDialog('web');
    change(image, NEW);
    expect(deploy.disabled).toBe(false);
    clusters = next;
    refocus();
    expect((await dialog.findByRole('alert')).textContent).toMatch(words);
    expect(deploy.disabled).toBe(true);
    fireEvent.submit(image.form!);
    expect(calls.some(c => c.method === 'POST')).toBe(false);
  });

  it('sends nothing during an emergency stop that came after the dialog', async () => {
    let on = false;
    const calls = open('/kubernetes', { ...started, 'GET /emergency-stop': () => ({ body: { on } }) });
    const { dialog, image, deploy } = await openDialog('web');
    change(image, NEW);
    expect(deploy.disabled).toBe(false);
    on = true;
    refocus();
    expect((await dialog.findByRole('alert')).textContent).toMatch(/emergency stop is on/);
    expect(deploy.disabled).toBe(true);
    const asked = calls.filter(c => c.path === '/clusters').length;
    fireEvent.submit(image.form!);
    expect(calls.filter(c => c.path === '/clusters')).toHaveLength(asked);
    expect(calls.some(c => c.method === 'POST')).toBe(false);
    on = false;
    refocus();
    await waitFor(() => expect(deploy.disabled).toBe(false));
    expect(dialog.queryByRole('alert')).toBeNull();
    expect(image.value).toBe(NEW);
  });

  it('cancels a deployment that reached another cluster after all', async () => {
    const other = { ...deployment, context: 'staging' };
    const calls = open('/kubernetes', {
      'POST /deployments': { status: 201, body: other },
      'POST /deployments/7/cancel': { body: { ...other, state: 'cancelled' } },
      'GET /deployments/7': { body: { ...other, state: 'cancelled' } },
    });
    const { image, deploy } = await openDialog('web');
    change(image, NEW);
    fireEvent.click(deploy);
    expect(await screen.findByText('Cancelled')).toBeTruthy();
    expect(screen.getByText(/another cluster than the one you chose: staging instead of prod/)).toBeTruthy();
    expect(screen.getByText('It was cancelled before the start. Nothing was changed there.')).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(calls.filter(c => c.method === 'POST').map(c => c.path)).toEqual(['/deployments', '/deployments/7/cancel']);
  });

  it('warns before cancellation finishes and keeps the failure without browser storage', async () => {
    const other = { ...deployment, context: 'staging', state: 'running' };
    const storage = vi.spyOn(window, 'sessionStorage', 'get').mockImplementation(() => { throw new Error('blocked'); });
    let fail!: (error: ApiError) => void;
    const post = vi.spyOn(api, 'post').mockResolvedValueOnce({ ...other, state: 'sent' })
      .mockImplementationOnce(() => new Promise((_, reject) => { fail = reject; }));
    try {
      open('/kubernetes', { 'GET /deployments/7': { body: other } });
      const { image, deploy } = await openDialog('web');
      change(image, NEW);
      fireEvent.click(deploy);
      expect((await screen.findByRole('alert')).textContent).toContain(messages.en.deployWrongCancelling);
      expect(post).toHaveBeenLastCalledWith('/deployments/7/cancel', {});
      fail(new ApiError(409, 'running'));
      await screen.findByText(/It is in progress in staging now/);
      expect(screen.getByRole('alert').textContent).toContain(messages.en.deployErrRunning);
      go('/kubernetes');
      await row('web');
      go('/kubernetes/7');
      expect(await screen.findByText(/It is in progress in staging now/)).toBeTruthy();
    } finally {
      post.mockRestore();
      storage.mockRestore();
    }
  });

  it.each(['sign out', 'session expiry'])('clears the warning on %s before another account gets a 404', async end => {
    const other = { ...deployment, context: 'staging' };
    let status = 200;
    window.sessionStorage.setItem('unrelated', 'keep');
    open('/kubernetes', {
      'POST /deployments': { status: 201, body: other },
      'POST /deployments/7/cancel': { status: 409, body: { error: 'running' } },
      'GET /deployments/7': () => ({ status, body: status === 200 ? { ...other, state: 'running' } : {} }),
      'DELETE /session': { status: 204 },
      'POST /session': { body: session('remediator', 2) },
    });
    const { image, deploy } = await openDialog('web');
    change(image, NEW);
    fireEvent.click(deploy);
    await screen.findByText(/It is in progress in staging now/);
    expect(window.sessionStorage.length).toBe(2);
    if (end === 'sign out') fireEvent.click(screen.getByRole('button', { name: 'Sign out' }));
    else {
      status = 401;
      refocus();
    }
    const login = await screen.findByRole('button', { name: 'Sign in' });
    expect(window.sessionStorage.length).toBe(1);
    expect(window.sessionStorage.getItem('unrelated')).toBe('keep');
    status = 404;
    fireEvent.submit(login.closest('form')!);
    await screen.findByText(messages.en.err404);
    expect(screen.queryByText(/staging|The cancellation failed/)).toBeNull();
  });

  it('restores a warning only for its account and a visible deployment', async () => {
    const other = { ...deployment, context: 'staging' };
    open('/kubernetes', {
      'POST /deployments': { status: 201, body: other },
      'POST /deployments/7/cancel': { body: { ...other, state: 'cancelled' } },
      'GET /deployments/7': { body: { ...other, state: 'cancelled' } },
    });
    const { image, deploy } = await openDialog('web');
    change(image, NEW);
    fireEvent.click(deploy);
    await screen.findByText(messages.en.deployWrongCancelled);
    cleanup();
    detail({ ...other, state: 'cancelled' }, { 'GET /me': { body: session('admin', 2) } });
    await screen.findByText('Steps');
    expect(screen.queryByText(messages.en.deployWrongCancelled)).toBeNull();
    cleanup();
    detail({ ...other, state: 'cancelled' }, {}, 'auditor');
    await screen.findByText('Steps');
    expect(screen.queryByText(messages.en.deployWrongCancelled)).toBeNull();
    cleanup();
    detail({}, { 'GET /deployments/7': { status: 404 } });
    await screen.findByText(messages.en.err404);
    expect(screen.queryByText(/staging/)).toBeNull();
  });

  it('checks the deployment owner after a login without an id, and hides details when access ends', async () => {
    const other = { ...deployment, context: 'staging', created_by_uid: 1 };
    const cancelled = { ...other, state: 'cancelled' };
    open('/kubernetes', {
      'GET /me': { body: { ...session('admin'), id: undefined } },
      'POST /deployments': { status: 201, body: other },
      'POST /deployments/7/cancel': { body: cancelled },
      'GET /deployments/7': { body: cancelled },
    });
    const { image, deploy } = await openDialog('web');
    change(image, NEW);
    fireEvent.click(deploy);
    await screen.findByText(messages.en.deployWrongCancelled);
    cleanup();
    detail(cancelled, { 'GET /me': { body: session('admin', 2) } });
    await screen.findByText('Steps');
    expect(screen.queryByText(messages.en.deployWrongCancelled)).toBeNull();
    cleanup();
    let visible = true;
    detail({}, { 'GET /deployments/7': () => visible ? { body: cancelled } : { status: 404 } });
    await screen.findByText(messages.en.deployWrongCancelled);
    visible = false;
    refocus();
    await screen.findByText(messages.en.err404);
    expect(screen.queryByText(/staging/)).toBeNull();
    expect(screen.queryByText('Steps')).toBeNull();
  });

  it('keeps warning when the deployment in another cluster runs already', async () => {
    let state = 'running';
    const other = () => ({ ...deployment, context: 'staging', state });
    open('/kubernetes', {
      'POST /deployments': () => ({ status: 201, body: { ...other(), state: 'sent' } }),
      'POST /deployments/7/cancel': { status: 409, body: { error: 'running' } },
      'GET /deployments': () => ({ body: [other()] }),
      'GET /deployments/7': () => ({ body: other() }),
    });
    const { image, deploy } = await openDialog('web');
    change(image, NEW);
    fireEvent.click(deploy);
    const warned = async () => {
      await screen.findByText('It is in progress in staging now. Check the workload there.');
      const alert = screen.getByRole('alert').textContent;
      expect(alert).toContain('staging instead of prod');
      expect(alert).toContain('The cancellation failed: The deployment is running and cannot be stopped.');
    };
    await warned();
    // It is no short message: a look at the list and a reload do not lose it.
    go('/kubernetes');
    fireEvent.click(await screen.findByRole('button', { name: '#7 · web' }));
    await warned();
    cleanup();
    render(<App />);
    await warned();
    const language = screen.getByLabelText('Language');
    change(language, 'ko');
    expect(screen.getByRole('alert').textContent).toContain('취소하지 못했습니다: 배포가 진행 중이라 멈출 수 없습니다.');
    change(language, 'en');
    state = 'done';
    refocus();
    expect(await screen.findByText('It was not cancelled in time. The result is below.')).toBeTruthy();
    expect(screen.getByRole('alert').textContent).toContain('staging instead of prod');
  });

  it('asks to cancel again while the deployment can still start in another cluster', async () => {
    let state = 'sent';
    let status = 503;
    const other = () => ({ ...deployment, context: 'staging', state });
    open('/kubernetes', {
      'POST /deployments': () => ({ status: 201, body: other() }),
      'POST /deployments/7/cancel': () => {
        if (status === 200) state = 'cancelled';
        return { status, body: status === 200 ? other() : { error: '' } };
      },
      'GET /deployments/7': () => ({ body: other() }),
    });
    const { image, deploy } = await openDialog('web');
    change(image, NEW);
    fireEvent.click(deploy);
    expect(await screen.findByText(/still can\. Cancel it now\./)).toBeTruthy();
    expect(screen.getByRole('alert').textContent).toMatch(/The cancellation failed: .*\(503\)/);
    status = 200;
    fireEvent.click(screen.getByRole('button', { name: 'Cancel deployment' }));
    confirm('Cancel deployment');
    expect(await screen.findByText('It was cancelled before the start. Nothing was changed there.')).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  // The codes of internal/server/deployments.go.
  it.each([
    ['emergency_stop', /emergency stop is on/], ['deploy_off', /not allowed on this gateway/],
    ['gateway_silent', /more than 15 minutes/], ['workload_refused', /The workload list shows why/],
    ['image_changed', /has another image now/], ['same_image', /already uses this image/],
    ['not_always', /would not bring a newer image/], ['other_repository', /another repository\. Confirm it first/],
    ['busy', /not finished yet/], ['cannot_undo', /can no longer be undone/],
    ['running', /cannot be stopped/], ['finished', /has already ended/],
  ] as const)('says %s in words', async (code, words) => {
    open('/kubernetes', { 'POST /deployments': { status: 409, body: { error: code } } });
    const { dialog, image, deploy } = await openDialog('web');
    change(image, NEW);
    fireEvent.click(deploy);
    expect((await dialog.findByRole('alert')).textContent).toMatch(words);
    expect(deploy.disabled).toBe(false);
    for (const lang of ['ko', 'ja', 'zh-TW'] as const) expect(messages[lang][DEPLOY_ERROR_KEYS[code]]).toBeTruthy();
  });

  it.each([[400, 'invalid deployment'], [409, 'constructor']] as const)('keeps the input after the answer %s %s', async (status, error) => {
    open('/kubernetes', { 'POST /deployments': { status, body: { error } } });
    const { dialog, image, deploy } = await openDialog('web');
    change(image, NEW);
    fireEvent.click(deploy);
    expect((await dialog.findByRole('alert')).textContent).toBe(messages.en[`err${status}`]);
    expect(image.value).toBe(NEW);
  });
});

describe('Deployment detail', () => {
  it.each([
    ['a waiting one', { state: 'sent' }, 'admin', ['Cancel deployment']],
    ['a waiting one for auditors', { state: 'sent' }, 'auditor', []],
    // 10m to become ready, 5m of watching and 45m of silence.
    ['a running one', { state: 'running', updated_at: iso(-55 * MIN) }, 'admin', []],
    ['a silent one', { state: 'running', updated_at: iso(-61 * MIN) }, 'admin', ['Stop waiting']],
    ['a silent one for auditors', { state: 'running', updated_at: iso(-61 * MIN) }, 'auditor', []],
    ['one with a timeout in microseconds', { state: 'running', timeout: '60000000us', soak: '0', updated_at: iso(-45.5 * MIN) }, 'admin', []],
    ['the last change', { state: 'done', can_undo: true }, 'remediator', ['Put the previous image back']],
    ['the last change for auditors', { state: 'done', can_undo: true }, 'auditor', []],
    ['an older change', { state: 'done' }, 'admin', []],
    ['a refused one', { state: 'refused' }, 'admin', []],
  ] as const)('offers what is possible for %s', async (_, state, role, names) => {
    detail(state, {}, role);
    await screen.findByText('Steps');
    const buttons = () => within(document.querySelector<HTMLElement>('.rollout-controls')!).queryAllByRole('button');
    await waitFor(() => expect(buttons().map(b => b.textContent)).toEqual(names));
  });

  it.each([
    ['deployments are off', [{ ...deployed, allow_deploy: false }], /not allowed on this gateway/],
    ['the gateway is gone', [], /not allowed on this gateway/],
    ['the gateway is silent', [{ ...deployed, reported_at: iso(-16 * MIN) }], /more than 15 minutes/],
    ['the gateway serves another cluster', [{ ...deployed, context: 'staging' }], /can no longer be undone/],
    ['scve refuses the workload', [{ ...gateway, workloads: [workload('web', NEW, {}, { refusal: 'kube.reason.paused' })] }], /The workload list shows why/],
    ['the workload has another image', [gateway], /can no longer be undone/],
    ['the workload is gone', [{ ...gateway, workloads: [] }], /can no longer be undone/],
    ['another deployment runs', [{ ...gateway, workloads: [workload('web', NEW, {}, { deployment: { id: 8, state: 'running' } })] }], /not finished yet/],
  ] as const)('says why instead of offering the undo when %s', async (_, clusters, words) => {
    detail({ state: 'done', can_undo: true }, { 'GET /clusters': { body: clusters } });
    expect(await screen.findByText(words)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Put the previous image back' })).toBeNull();
  });

  it('offers no undo during the emergency stop', async () => {
    detail({ state: 'done', can_undo: true }, { 'GET /emergency-stop': { body: { on: true } } });
    expect(await screen.findByText('The emergency stop is on. No deployment can start.')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Put the previous image back' })).toBeNull();
  });

  it('offers the undo of an unhealthy workload', async () => {
    detail({ state: 'done', can_undo: true }, {
      'GET /clusters': { body: [{ ...gateway, workloads: [workload('web', NEW, {}, { refusal: 'kube.reason.unhealthy' })] }] },
    });
    expect(await screen.findByRole('button', { name: 'Put the previous image back' })).toBeTruthy();
  });

  it('offers the undo as soon as the list is newer than the result', async () => {
    let cluster = { ...gateway, listed_at: iso(-3 * MIN) };
    detail({ state: 'done', can_undo: true }, { 'GET /clusters': () => ({ body: [cluster] }) });
    expect(await screen.findByText(/sent its next workload list/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Put the previous image back' })).toBeNull();
    cluster = deployed;
    refocus();
    expect(await screen.findByRole('button', { name: 'Put the previous image back' })).toBeTruthy();
  });

  it.each([
    ['sent', 'Requested: pull the same tag again'], ['cancelled', 'Requested: pull the same tag again'],
    ['refused', 'Requested: pull the same tag again'], ['rolled-back', 'Requested: pull the same tag again'],
    ['done', 'Same tag pulled again'],
  ])('says "pulled" of the same tag only at the end: %s', async (state, text) => {
    detail({ state, image: WEB });
    expect(await screen.findByText(text)).toBeTruthy();
    expect(screen.queryAllByText(/same tag/i)).toHaveLength(1);
  });

  it('puts the previous image back and shows the new deployment', async () => {
    const undo = { ...deployment, id: 8, action: 'undo', undo_of: 7, before_image: NEW, image: WEB };
    const calls = detail({ state: 'done', can_undo: true }, {
      'POST /deployments/7/undo': { status: 201, body: undo },
      'GET /deployments/8': { body: undo },
    });
    fireEvent.click(await screen.findByRole('button', { name: 'Put the previous image back' }));
    expect(screen.getByRole('dialog').textContent).toContain(WEB);
    change(within(screen.getByRole('dialog')).getByRole('textbox'), 'slow');
    confirm('Put the previous image back');
    expect(await screen.findByRole('button', { name: 'Undo of #7' })).toBeTruthy();
    expect(window.location.pathname).toBe('/kubernetes/8');
    expect(calls.find(c => c.method === 'POST')?.body).toEqual({ comment: 'slow' });
  });

  it('cancels a waiting deployment', async () => {
    let state = 'sent';
    detail({}, {
      'GET /deployments/7': () => ({ body: { ...deployment, state } }),
      'POST /deployments/7/cancel': () => { state = 'cancelled'; return { body: { ...deployment, state } }; },
    });
    fireEvent.click(await screen.findByRole('button', { name: 'Cancel deployment' }));
    confirm('Cancel deployment');
    expect(await screen.findByText(/^Cancelled before the start\. Nothing was changed\./)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Cancel deployment' })).toBeNull();
  });

  it('says why a cancellation came too late', async () => {
    detail({}, { 'POST /deployments/7/cancel': { status: 409, body: { error: 'running' } } });
    fireEvent.click(await screen.findByRole('button', { name: 'Cancel deployment' }));
    confirm('Cancel deployment');
    expect(await screen.findByText('The deployment is running and cannot be stopped.')).toBeTruthy();
  });

  it('shows the steps, the cause and the notes of a rollback', async () => {
    const cause = { key: 'kube.reason.restarts', params: ['web-1/app', '2'] };
    detail({
      state: 'rolled-back', started_at: iso(-90000), reason: cause.key, params: cause.params, notes: ['kube.note.one-replica'],
      events: [
        { time: iso(-80000), state: 'installing', params: [WEB, NEW] },
        { time: iso(-70000), state: 'checking' },
        { time: iso(-60000), state: 'rolling-back', ...cause },
        { time: iso(-50000), state: 'rolled-back', ...cause },
      ],
    });
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('scve put the previous image back.');
    expect(alert.textContent).toContain('web-1/app keeps restarting (2 times).');
    expect(alert.textContent).toContain('There is only one pod');
    expect(Array.from(document.querySelectorAll('.tl-title'), el => el.textContent)).toEqual([
      'Started by admin-user', 'Taken over by the gateway', 'Setting the new image',
      'All pods run the new image; watching them', 'Putting the previous image back', 'The previous image runs again',
    ]);
    expect(Array.from(document.querySelectorAll('.tl-detail'), el => el.textContent)).toEqual(['web-1/app keeps restarting (2 times).']);
    expect(document.querySelectorAll('.tl-step.is-rollback')).toHaveLength(2);
    change(screen.getByLabelText('Language'), 'ko');
    expect(screen.getByRole('alert').textContent).toContain('web-1/app 컨테이너가 계속 다시 시작합니다(2번).');
  });

  it('says how many deployments come first', async () => {
    detail({ state: 'sent', ahead: 2 });
    expect(await screen.findByText(/^Waiting for 2 earlier deployments/)).toBeTruthy();
    expect(screen.queryByText(/It can start until/)).toBeNull();
  });

  it('names the way out when the previous image does not run either', async () => {
    detail({ action: 'undo', undo_of: 6, state: 'rollback-failed', reason: 'kube.reason.restarts', params: ['web-1/app', '2'] });
    expect((await screen.findByRole('alert')).textContent).toContain('deploy an image that worked from the workload list');
  });

  it('tells an old gateway from a broken repair', async () => {
    detail({ repair: true, state: 'refused', reason: 'job.reason.malformed' });
    expect((await screen.findByRole('alert')).textContent).toContain('too old for repairs');
  });

  it('shows a finished undo as a success', async () => {
    detail({ action: 'undo', undo_of: 6, state: 'rolled-back', before_image: NEW, image: WEB });
    expect(await screen.findByText('The previous image runs again.')).toBeTruthy();
    expect(screen.getByText('Previous image back').classList.contains('badge-ok')).toBe(true);
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('shows that a deployment was undone', async () => {
    detail({ state: 'done', undone_by: 9 });
    expect(await screen.findByText(/deployment #9 put the previous image back/)).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Undone by #9' })).toBeTruthy();
  });

  it('asks every 5 seconds until the deployment has ended', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let state = 'running';
    const calls = detail({}, { 'GET /deployments/7': () => ({ body: { ...deployment, state } }) });
    const asked = () => calls.filter(c => c.path === '/deployments/7').length;
    await screen.findByText('Running');
    const before = asked();
    await act(() => vi.advanceTimersByTimeAsync(5500));
    await waitFor(() => expect(asked()).toBeGreaterThan(before));
    state = 'done';
    await act(() => vi.advanceTimersByTimeAsync(5500));
    expect(await screen.findByText(/stayed healthy while scve watched them/)).toBeTruthy();
    const after = asked();
    await act(() => vi.advanceTimersByTimeAsync(15000));
    expect(asked()).toBe(after);
  });
});

describe('Deployment history', () => {
  it('lists results in words and opens the detail', async () => {
    const list = [
      { ...deployment, id: 9, action: 'undo', undo_of: 6, state: 'rolled-back' },
      { ...deployment, id: 8, state: 'rolled-back' },
      { ...deployment, state: 'rollback-failed', host_id: null },
    ];
    open('/kubernetes', { 'GET /deployments': { body: list }, 'GET /deployments/7': { body: list[2] } });
    expect(within((await screen.findByRole('button', { name: '#9 · web' })).closest('tr')!).getByText('Previous image back')).toBeTruthy();
    expect(within(screen.getByRole('button', { name: '#8 · web' }).closest('tr')!).getByText('Rolled back')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '#7 · web' }));
    expect((await screen.findByRole('alert')).textContent).toContain('Check the workload now.');
  });

  it('tells the request for the same tag from its result', async () => {
    const again = { ...deployment, image: WEB };
    open('/kubernetes', { 'GET /deployments': { body: [{ ...again, id: 9, state: 'cancelled' }, { ...again, id: 8, state: 'done' }] } });
    const cells = within((await screen.findByRole('button', { name: '#9 · web' })).closest('tr')!);
    expect(cells.getByText('Requested: pull the same tag again')).toBeTruthy();
    expect(within(screen.getByRole('button', { name: '#8 · web' }).closest('tr')!).getByText('Same tag pulled again')).toBeTruthy();
  });

  it('loads more on request', async () => {
    const list = Array.from({ length: 20 }, (_, i) => ({ ...deployment, id: 40 - i, state: 'done' }));
    const calls = open('/kubernetes', { 'GET /deployments': { body: list } });
    fireEvent.click(await screen.findByRole('button', { name: 'Show more' }));
    await waitFor(() => expect(calls.some(c => c.path === '/deployments?limit=40')).toBe(true));
  });
});

describe('image names and texts', () => {
  const digest = '@sha256:' + '0a'.repeat(32);

  it('checks names as internal/kube does', () => {
    for (const image of ['nginx', 'nginx:1', 'corp/web:1.4', 'registry:5000/a/b:1', 'localhost/web', 'nginx' + digest, 'nginx:1' + digest]) {
      expect(validImage(image), image).toBe(true);
    }
    for (const image of ['', 'nginx:', 'Corp/Web:1', 'a b', 'registry:5000:1', '-web', 'nginx@sha256:12', 'corp//web']) {
      expect(validImage(image), image).toBe(false);
    }
  });

  it('compares short and full names', () => {
    expect(normalizeImage('nginx')).toBe('docker.io/library/nginx:latest');
    expect(normalizeImage('docker.io/nginx:1')).toBe('docker.io/library/nginx:1');
    expect(normalizeImage('corp/web:1')).toBe('docker.io/corp/web:1');
    expect(normalizeImage('registry:5000/web')).toBe('registry:5000/web:latest');
    expect(repository('localhost/web:1' + digest)).toBe('localhost/web');
    expect(repository('nginx:1')).toBe(repository('docker.io/library/nginx:2'));
  });

  it('reads Go durations', () => {
    expect(['0', '0m', '90s', '10m', '1h30m0s', '1.5m'].map(durationMs)).toEqual([0, 0, 90000, 600000, 5400000, 90000]);
    for (const minute of ['60000ms', '60000000us', '60000000\u00b5s', '60000000\u03bcs', '60000000000ns', '+1m', '59s1000ms']) {
      expect(durationMs(minute), minute).toBe(MIN);
    }
  });

  it('has a text for every reason and note of the agent', () => {
    const keys = [
      ...['kubectl', 'forbidden', 'login', 'workload', 'container', 'image', 'same', 'gitops', 'owned', 'paused', 'on-delete', 'unhealthy', 'empty',
        'pull-policy', 'digest', 'rollout', 'restarts', 'not-ready', 'changed', 'interrupted'].map(k => 'kube.reason.' + k),
      ...['helm', 'no-readiness', 'pinned', 'one-replica', 'repair'].map(k => 'kube.note.' + k),
      ...['allow-deploy-off', 'kubeconfig', 'image-source', 'changed'].map(k => 'deploy.reason.' + k),
      ...['malformed', 'schema', 'id', 'replayed', 'not-yet-valid', 'expired', 'lifetime', 'replay-list'].map(k => 'job.reason.' + k),
    ];
    for (const lang of ['en', 'ko', 'ja', 'zh-TW'] as const) {
      const t = translate.bind(null, lang);
      for (const key of keys) expect(kubeText(key, t, ['one', 'two']), lang).not.toContain(key);
      expect(kubeText('kube.reason.future', t)).toContain('kube.reason.future');
    }
  });
});
