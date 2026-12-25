import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import App from '../App';
import { mockApi, type Call } from '../test/mockApi';
import { session, shellRoutes } from '../test/fixtures';

const OLD = 'generated-test-password-7f3a';
const NEW = 'another-test-password-91bc';

async function open(reply: (c: Call) => { status?: number; body?: unknown }) {
  const { calls } = mockApi({
    ...shellRoutes,
    'GET /me': { body: session('remediator') },
    'POST /me/password': reply,
    'DELETE /session': { status: 204 },
  });
  render(<App />);
  fireEvent.click(await screen.findByRole('button', { name: /My account/ }));
  await screen.findByRole('dialog', { name: 'My account' });
  return calls;
}

function fill(current: string, next: string, repeat = next) {
  fireEvent.change(screen.getByLabelText('Current password'), { target: { value: current } });
  fireEvent.change(screen.getByLabelText('New password'), { target: { value: next } });
  fireEvent.change(screen.getByLabelText('Repeat the new password'), { target: { value: repeat } });
  fireEvent.click(screen.getByRole('button', { name: 'Change password' }));
}

describe('my account', () => {
  it('changes the password and goes on with the new CSRF token', async () => {
    const calls = await open(() => ({ body: { ...session('remediator'), csrf_token: 'csrf-after-change' } }));
    fill(OLD, NEW);
    expect(await screen.findByText('Password changed.')).toBeTruthy();
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(calls.find((c) => c.path === '/me/password')?.body).toEqual({ current: OLD, new: NEW });
    fireEvent.click(screen.getAllByRole('button', { name: 'Sign out' })[0]);
    await waitFor(() => expect(calls.find((c) => c.method === 'DELETE')?.headers['X-CSRF-Token']).toBe('csrf-after-change'));
  });

  it('does not send two different new passwords', async () => {
    const calls = await open(() => ({ status: 500 }));
    fill(OLD, NEW, NEW + 'x');
    expect(await screen.findByText('The new passwords are not the same.')).toBeTruthy();
    expect(calls.some((c) => c.path === '/me/password')).toBe(false);
  });

  it.each([
    [403, 'wrong_password', 'The current password is incorrect.'],
    [400, 'weak_password', /too easy to guess/],
    [429, 'Too Many Requests', /Too many attempts/],
  ])('explains the answer %i %s and stays open', async (status, error, text) => {
    await open(() => ({ status, body: { error } }));
    fill(OLD, NEW);
    expect(await screen.findByText(text)).toBeTruthy();
    expect(screen.getByRole('dialog', { name: 'My account' })).toBeTruthy();
    expect((screen.getByRole('button', { name: 'Change password' }) as HTMLButtonElement).disabled).toBe(false);
  });
});
