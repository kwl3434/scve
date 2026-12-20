import { useMemo } from 'react';
import { useApi } from './hooks';
import { useManager, useRole } from './context';
import { canReadAdminData } from './permissions';
import { parseTime } from './format';
import type { MessageKey, Vars } from './i18n';
import type { Finding, Host, Team } from './types';

type T = (key: MessageKey, vars?: Vars) => string;

/** Team names. Remediators cannot list teams (403), so they see "Team #id". */
export function useTeams() {
  const role = useRole();
  const res = useApi<Team[]>(canReadAdminData(role) ? '/teams' : null);
  const names = useMemo(() => {
    const m = new Map<number, string>();
    for (const team of res.data ?? []) m.set(team.id, team.name);
    return m;
  }, [res.data]);
  return { ...res, names };
}

export function teamLabel(id: number | null | undefined, names: Map<number, string>, t: T): string {
  if (id === null || id === undefined) return t('noTeam');
  return names.get(id) ?? t('teamFallback', { id });
}

export function useHosts() {
  const { hosts: res } = useManager();
  const byId = useMemo(() => {
    const m = new Map<number, Host>();
    for (const h of res.data ?? []) m.set(h.id, h);
    return m;
  }, [res.data]);
  return { ...res, byId };
}

export function hostLabel(id: number | null | undefined, byId: Map<number, Host>, t: T): string {
  if (id === null || id === undefined) return t('scopeAllHosts');
  return byId.get(id)?.hostname ?? t('hostFallback', { id });
}

export interface HostCounts {
  urgent: number;
  high: number;
  normal: number;
  pastDue: number;
  oldestDue: number | null;
}

export function emptyCounts(): HostCounts {
  return { urgent: 0, high: 0, normal: 0, pastDue: 0, oldestDue: null };
}

/** Open findings per host: counts per priority and past-due details. */
export function countsByHost(findings: Finding[] | undefined, now = Date.now()): Map<number, HostCounts> {
  const out = new Map<number, HostCounts>();
  for (const f of findings ?? []) {
    if (f.status !== 'open') continue;
    let c = out.get(f.host_id);
    if (!c) {
      c = emptyCounts();
      out.set(f.host_id, c);
    }
    if (f.priority === 'urgent') c.urgent++;
    else if (f.priority === 'high') c.high++;
    else c.normal++;
    const due = parseTime(f.due);
    if (due !== null && due < now) {
      c.pastDue++;
      if (c.oldestDue === null || due < c.oldestDue) c.oldestDue = due;
    }
  }
  return out;
}

export const STALE_MS = 24 * 3600 * 1000;

export function isStale(lastSeen: string | undefined, now = Date.now()): boolean {
  const ms = parseTime(lastSeen);
  return ms === null || now - ms > STALE_MS;
}
