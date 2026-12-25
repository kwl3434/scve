import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import App from '../App';
import { mockApi, type Call } from '../test/mockApi';
import { session, shellRoutes } from '../test/fixtures';

const PASSWORD = 'generated-test-password-7f3a';
const CODES = ['aaaaa-22222', 'bbbbb-33333'];
const set = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
const press = (name: string) => fireEvent.click(screen.getByRole('button', { name }));

async function open(on: boolean, routes: Parameters<typeof mockApi>[0]) {
  const { calls } = mockApi({ ...shellRoutes, 'GET /me': { body: { ...session('auditor'), two_factor: on } }, ...routes });
  render(<App />);
  fireEvent.click(await screen.findByRole('button', { name: /My account/ }));
  await screen.findByRole('dialog', { name: 'My account' });
  press(on ? 'Turn off' : 'Turn on');
  await screen.findByRole('dialog', { name: 'Two-factor sign-in' });
  return calls;
}

describe('two-factor sign-in', () => {
  it('is set up with a picture, the first code and recovery codes', async () => {
    const calls = await open(false, {
      'POST /me/two-factor': (c: Call) =>
        (c.body as { current: string }).current === PASSWORD
          ? { body: { secret: 'ABCDEFGHIJ', uri: 'otpauth://totp/scve:a', qr: ['110', '001', '111'] } }
          : { status: 403, body: { error: 'wrong_password' } },
      'PUT /me/two-factor': (c: Call) =>
        (c.body as { code: string }).code === '123456' ? { body: { recovery_codes: CODES } } : { status: 400, body: { error: 'wrong_code' } },
    });
    set('Current password', 'wrong');
    press('Next');
    expect(await screen.findByText('The current password is incorrect.')).toBeTruthy();
    set('Current password', PASSWORD);
    press('Next');

    const picture = await screen.findByRole('img', { name: 'QR code for the authenticator app' });
    expect(picture.getAttribute('viewBox')).toBe('0 0 11 11');
    expect(picture.querySelector('path')?.getAttribute('d')).toBe('M4 4h2v1h-2zM6 5h1v1h-1zM4 6h3v1h-3z');
    expect(screen.getByText('ABCD EFGH IJ')).toBeTruthy();
    expect(document.activeElement).toBe(screen.getByLabelText('Code'));
    set('Code', '000000');
    press('Turn on');
    expect(await screen.findByText(/not correct or was already used/)).toBeTruthy();
    set('Code', '123456');
    press('Turn on');

    const list = await screen.findByRole('list', { name: 'Recovery codes' });
    expect(within(list).getAllByRole('listitem').map((li) => li.textContent)).toEqual(CODES);
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Copy' }));
    // They are shown only once, so a click beside the dialog keeps them.
    fireEvent.click(document.querySelector('.modal-backdrop') as Element);
    expect(screen.getByRole('list', { name: 'Recovery codes' })).toBeTruthy();
    press('I have saved them');
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(calls.filter((c) => c.path === '/me/two-factor')).toHaveLength(4);

    fireEvent.click(screen.getByRole('button', { name: /My account/ }));
    expect(screen.getByText(/^On\. Signing in needs/)).toBeTruthy();
  });

  it('is turned off with the password and a code', async () => {
    const calls = await open(true, { 'POST /me/two-factor/off': { status: 204 } });
    set('Current password', PASSWORD);
    expect((screen.getByRole('button', { name: 'Turn off' }) as HTMLButtonElement).disabled).toBe(true);
    set('Code', '123456');
    press('Turn off');
    expect(await screen.findByText('Two-factor sign-in is off.')).toBeTruthy();
    expect(calls.find((c) => c.path === '/me/two-factor/off')?.body).toEqual({ current: PASSWORD, code: '123456' });
    fireEvent.click(screen.getByRole('button', { name: /My account/ }));
    expect(screen.getByText(/^Off\. Turn it on/)).toBeTruthy();
  });

  it('asks for the code after the password when signing in', async () => {
    const { calls } = mockApi({
      ...shellRoutes,
      'GET /me': { status: 401, body: { error: 'Unauthorized' } },
      'POST /session': (c: Call) => {
        const b = c.body as { password: string; code?: string };
        if (b.password !== PASSWORD) return { status: 401, body: { error: 'Unauthorized' } };
        if (!b.code) return { status: 401, body: { error: 'code_required' } };
        return b.code === '123456' ? { body: session('auditor') } : { status: 401, body: { error: 'wrong_code' } };
      },
    });
    render(<App />);
    const password = async () => {
      fireEvent.change(await screen.findByLabelText('Name'), { target: { value: 'officer' } });
      set('Password', PASSWORD);
      press('Sign in');
      await screen.findByLabelText('Code');
    };
    await password();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.queryByLabelText('Password')).toBeNull();
    press('Back');
    expect((screen.getByLabelText('Password') as HTMLInputElement).value).toBe('');
    await password();
    set('Code', '000000');
    press('Sign in');
    expect(await screen.findByText(/not correct or was already used/)).toBeTruthy();
    expect((screen.getByLabelText('Code') as HTMLInputElement).value).toBe('');
    set('Code', '123456');
    press('Sign in');
    expect(await screen.findByRole('button', { name: /My account/ })).toBeTruthy();
    expect(calls.filter((c) => c.path === '/session').pop()?.body).toEqual({ name: 'officer', password: PASSWORD, code: '123456' });
  });

  it('can be turned off by an administrator for somebody else only', async () => {
    const user = { role: 'auditor', language: '', team_ids: [], disabled: false, two_factor: true };
    const { calls } = mockApi({
      ...shellRoutes,
      'GET /me': { body: { ...session('admin'), two_factor: true } },
      'GET /users': { body: [{ ...user, id: 1, name: 'admin-user', role: 'admin' }, { ...user, id: 2, name: 'bob' }] },
      'GET /teams': { body: [] },
      'PATCH /users/2': { body: {} },
    });
    window.history.replaceState(null, '', '/admin/users');
    render(<App />);
    const edit = await screen.findAllByRole('button', { name: 'Edit' });
    fireEvent.click(edit[0]);
    expect(screen.queryByLabelText(/Turn off two-factor sign-in/)).toBeNull();
    press('Cancel');
    fireEvent.click(edit[1]);
    fireEvent.click(screen.getByLabelText(/Turn off two-factor sign-in/));
    press('Save');
    await waitFor(() => expect(calls.find((c) => c.method === 'PATCH')?.body).toMatchObject({ name: 'bob', two_factor: false }));
  });
});
