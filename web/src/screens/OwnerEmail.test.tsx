import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import App from '../App';
import { session, shellRoutes } from '../test/fixtures';
import { mockApi, type Route } from '../test/mockApi';

function openAdmin(tab: string, routes: Record<string, Route>) {
  window.history.replaceState(null, '', `/admin/${tab}`);
  const { calls } = mockApi({
    ...shellRoutes,
    'GET /me': { body: session('admin') },
    'GET /users': { body: [] },
    'GET /tokens': { body: [] },
    'GET /settings': { body: { notification_targets: [] } },
    ...routes,
  });
  render(<App />);
  return calls;
}

const recipient = 'ops@example.test';

describe('owner email', () => {
  it('sends the enrollment command to the entered address and confirms the recipient', async () => {
    const calls = openAdmin('tokens', {
      'POST /tokens': { status: 201, body: { id: 7, token: 'example', emailed_to: recipient } },
    });
    fireEvent.click(await screen.findByRole('button', { name: 'New enrollment token' }));
    fireEvent.change(screen.getByLabelText('Send to (email)'), { target: { value: recipient } });
    fireEvent.change(screen.getByLabelText(/Group for the new host/), { target: { value: 'web' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(await screen.findByText(`Enrollment instructions sent to ${recipient}.`)).toBeTruthy();
    expect(calls.find(c => c.method === 'POST')?.body).toEqual({ kind: 'enroll', group: 'web', email: recipient });
    expect(screen.getByText('example')).toBeTruthy();
  });

  it('shows why enrollment failed and allows creating a token without email', async () => {
    const calls = openAdmin('tokens', {
      'POST /tokens': ({ body }) => (body as { email?: string }).email
        ? { status: 502, body: { error: 'email_failed' } }
        : { status: 201, body: { id: 8, token: 'example' } },
    });
    fireEvent.click(await screen.findByRole('button', { name: 'New enrollment token' }));
    const input = screen.getByLabelText('Send to (email)');
    fireEvent.change(input, { target: { value: recipient } });
    fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(await screen.findByText(/No enrollment token was kept/)).toBeTruthy();
    expect(screen.queryByText('example')).toBeNull();
    fireEvent.change(input, { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(await screen.findByText('example')).toBeTruthy();
    expect(calls.filter(c => c.method === 'POST')[1].body).toEqual({ kind: 'enroll' });
    expect(screen.queryByText(/Enrollment instructions sent/)).toBeNull();
  });

  it.each([
    ['invalid_email', /Enter one email address/],
    ['public_url_required', /Set --public-url/],
    ['email_target_required', /Add an email target/],
  ] as const)('explains %s without showing a token', async (error, explanation) => {
    openAdmin('tokens', { 'POST /tokens': { status: 400, body: { error } } });
    fireEvent.click(await screen.findByRole('button', { name: 'New enrollment token' }));
    fireEvent.change(screen.getByLabelText('Send to (email)'), { target: { value: recipient } });
    fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(await screen.findByText(explanation)).toBeTruthy();
    expect(screen.queryByText('Copy this token now')).toBeNull();
  });

  it('does not offer to email API tokens', async () => {
    openAdmin('tokens', {});
    fireEvent.click(await screen.findByRole('button', { name: 'New API token' }));
    expect(screen.queryByLabelText('Send to (email)')).toBeNull();
  });

  it('creates a team with one shared email address', async () => {
    const calls = openAdmin('teams', {
      'GET /teams': { body: [] },
      'POST /teams': { status: 201, body: { id: 3 } },
    });
    fireEvent.click(await screen.findByRole('button', { name: 'Add team' }));
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Web' } });
    fireEvent.change(screen.getByLabelText('Team email'), { target: { value: recipient } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(calls.find(c => c.method === 'POST')?.body).toEqual({ name: 'Web', email: recipient }));
  });

  it('shows the missing target warning and lets an admin clear the shared team address', async () => {
    const calls = openAdmin('teams', {
      'GET /teams': { body: [{ id: 2, name: 'Web', email: recipient }] },
      'PATCH /teams/2': { body: {} },
    });
    expect(await screen.findByText(recipient)).toBeTruthy();
    expect(await screen.findByText(/Add an email target/)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
    const input = screen.getByLabelText('Team email') as HTMLInputElement;
    expect(input.value).toBe(recipient);
    fireEvent.change(input, { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(calls.find(c => c.method === 'PATCH')?.body).toEqual({ name: 'Web', email: '' }));
  });
});
