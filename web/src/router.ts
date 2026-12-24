import { useEffect, useState } from 'react';
import type { Screen } from './permissions';

// Client routes. The server returns index.html for browser navigation to any
// path without a file extension, so plain paths work on reload.
export interface Route {
  screen: Screen;
  param: string;
}

const SCREENS: Screen[] = ['today', 'risk', 'cve', 'upgrades', 'approvals', 'rollouts', 'rollbacks', 'kubernetes', 'policy', 'assets', 'repos', 'exceptions', 'admin', 'audit'];

export function parsePath(pathname: string): Route {
  const parts = pathname.split('/').filter(Boolean);
  const head = parts[0] || 'today';
  const screen = (SCREENS as string[]).includes(head) ? (head as Screen) : 'today';
  let param = '';
  if (parts[1]) {
    try {
      param = decodeURIComponent(parts[1]);
    } catch {
      param = '';
    }
  }
  return { screen, param };
}

export function pathFor(screen: Screen, param?: string | number): string {
  const base = `/${screen}`;
  return param === undefined || param === '' ? base : `${base}/${encodeURIComponent(String(param))}`;
}

const EVENT = 'scve:navigate';

export function navigate(path: string, replace = false): void {
  if (path === window.location.pathname) return;
  if (replace) window.history.replaceState(null, '', path);
  else window.history.pushState(null, '', path);
  window.dispatchEvent(new Event(EVENT));
}

export function useRoute(): Route {
  const [route, setRoute] = useState<Route>(() => parsePath(window.location.pathname));
  useEffect(() => {
    const update = () => setRoute(parsePath(window.location.pathname));
    window.addEventListener('popstate', update);
    window.addEventListener(EVENT, update);
    return () => {
      window.removeEventListener('popstate', update);
      window.removeEventListener(EVENT, update);
    };
  }, []);
  return route;
}
