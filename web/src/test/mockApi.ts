import { vi } from 'vitest';

// A fake same-origin API v1 for component tests. Keys are "METHOD /path" with
// or without the query string, for example "GET /findings.json?status=open".

export interface Call {
  method: string;
  path: string;
  headers: Record<string, string>;
  body: unknown;
}

export interface Reply {
  status?: number;
  body?: unknown;
}

export type Route = Reply | ((call: Call) => Reply);

export function mockApi(routes: Record<string, Route>) {
  const calls: Call[] = [];
  const fetchMock = vi.fn(async (input: unknown, init?: { method?: string; headers?: unknown; body?: unknown }) => {
    const url = typeof input === 'string' ? input : String((input as { url?: string }).url ?? input);
    const method = (init?.method ?? 'GET').toUpperCase();
    const path = url.replace(/^\/api\/v1/, '');
    const headers = { ...((init?.headers as Record<string, string> | undefined) ?? {}) };
    let body: unknown = undefined;
    if (typeof init?.body === 'string') body = JSON.parse(init.body);
    else if (init?.body !== undefined) body = init.body;
    const call: Call = { method, path, headers, body };
    calls.push(call);
    const route = routes[`${method} ${path}`] ?? routes[`${method} ${path.split('?')[0]}`];
    const reply: Reply =
      typeof route === 'function' ? route(call) : route ?? { status: 404, body: { error: 'not found' } };
    const status = reply.status ?? 200;
    return {
      ok: status >= 200 && status < 300,
      status,
      json: async () => (reply.body === undefined ? null : reply.body),
    };
  });
  vi.stubGlobal('fetch', fetchMock);
  return { calls, fetchMock };
}
