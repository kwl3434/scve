import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import App from '../App';
import { mockApi, type Call } from '../test/mockApi';
import { CSRF, session, shellRoutes } from '../test/fixtures';

const PASSWORD = 'generated-test-password-7f3a';

function loginRoutes() {
  return {
    ...shellRoutes,
    'GET /me': { status: 401, body: { error: 'unauthorized' } },
    'POST /session': (c: Call) => {
      const b = c.body as { name?: string; password?: string };
      return b.name === 'officer' && b.password === PASSWORD
        ? { body: session('admin') }
        : { status: 401, body: { error: 'unauthorized' } };
    },
    'DELETE /session': { status: 204 },
  };
}

async function signIn(name: string, password: string) {
  fireEvent.change(await screen.findByLabelText('Name'), { target: { value: name } });
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: password } });
  fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
}

describe('login', () => {
  it('shows the login form without a session and opens Today after signing in', async () => {
    const { calls } = mockApi(loginRoutes());
    render(<App />);
    await signIn('officer', PASSWORD);

    expect(await screen.findByRole('heading', { level: 1, name: 'Today' })).toBeTruthy();
    const login = calls.find((c) => c.method === 'POST' && c.path === '/session');
    expect(login).toBeDefined();
    expect(login?.body).toEqual({ name: 'officer', password: PASSWORD });
    expect(login?.headers['Content-Type']).toBe('application/json');
    // Signing in itself needs no CSRF token.
    expect(login?.headers['X-CSRF-Token']).toBeUndefined();
  });

  it('shows a clear message for a wrong password and stays on the form', async () => {
    mockApi(loginRoutes());
    render(<App />);
    await signIn('officer', 'not-the-password');

    expect(await screen.findByText('Name or password is incorrect.')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Sign in' })).toBeTruthy();
    expect(screen.queryByRole('heading', { level: 1, name: 'Today' })).toBeNull();
  });

  it('tells the user to wait when sign-in is locked (429)', async () => {
    mockApi({ ...loginRoutes(), 'POST /session': { status: 429, body: { error: 'locked' } } });
    render(<App />);
    await signIn('officer', PASSWORD);
    expect(await screen.findByText('Too many attempts. Wait 15 minutes and try again.')).toBeTruthy();
  });

  it('sends the CSRF token from the session when signing out', async () => {
    const { calls } = mockApi(loginRoutes());
    render(<App />);
    await signIn('officer', PASSWORD);
    await screen.findByRole('heading', { level: 1, name: 'Today' });

    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'DELETE' && c.path === '/session')).toBe(true));
    const out = calls.find((c) => c.method === 'DELETE' && c.path === '/session');
    expect(out?.headers['X-CSRF-Token']).toBe(CSRF);
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeTruthy();
  });

  it('skips the form when a session already exists', async () => {
    mockApi({ ...shellRoutes, 'GET /me': { body: session('admin') } });
    render(<App />);
    expect(await screen.findByRole('heading', { level: 1, name: 'Today' })).toBeTruthy();
    expect(screen.queryByLabelText('Password')).toBeNull();
  });
});
