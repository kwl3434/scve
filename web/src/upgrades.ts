import { parseTime, rank } from './format';
import type { Finding, Fix, Upgrade } from './types';

export interface CveInfo {
  id: string;
  kev: boolean;
  epss: number;
  advisories: string[];
}

/** Details for one upgrade group, computed from its open findings. */
export interface UpgradeInfo {
  kev: boolean;
  maxEpss: number;
  earliestDue?: string;
  dominantFix: Fix;
  installed: string[];
  updates: string[];
  cves: Record<string, CveInfo>;
}

export function upgradeKey(u: Pick<Upgrade, 'ecosystem' | 'package' | 'target_version' | 'place'>): string {
  return `${u.ecosystem}\u0000${u.package}\u0000${u.target_version}\u0000${u.place ?? ''}`;
}

/** Same rule as the prototype: internal fixes win unless imports dominate. */
export function dominantFix(counts: Record<Fix, number>): Fix {
  if (counts['needs-rebuild'] > 0) return 'needs-rebuild';
  const internal = counts['fixable-internal'];
  const importN = counts['needs-import'];
  const external = counts['fixable-external'];
  if (internal === 0 && importN > 0) return 'needs-import';
  if (internal === 0 && importN === 0 && external > 0) return 'fixable-external';
  if (importN > internal) return 'needs-import';
  if (internal > 0) return 'fixable-internal';
  return 'no-fix';
}

export function buildUpgradeInfo(findings: Finding[] | undefined): Map<string, UpgradeInfo> {
  const out = new Map<string, UpgradeInfo>();
  const fixCounts = new Map<string, Record<Fix, number>>();
  for (const f of findings ?? []) {
    if (f.status !== 'open' || !f.fixed_version) continue;
    const key = upgradeKey({ ecosystem: f.ecosystem, package: f.package, target_version: f.fixed_version, place: f.place });
    let info = out.get(key);
    if (!info) {
      info = { kev: false, maxEpss: 0, dominantFix: 'no-fix', installed: [], updates: [], cves: {} };
      out.set(key, info);
      fixCounts.set(key, { 'fixable-internal': 0, 'fixable-external': 0, 'needs-import': 0, 'needs-rebuild': 0, 'no-fix': 0 });
    }
    if (f.kev) info.kev = true;
    if (f.epss > info.maxEpss) info.maxEpss = f.epss;
    const due = parseTime(f.due);
    if (due !== null && (info.earliestDue === undefined || due < Date.parse(info.earliestDue))) info.earliestDue = f.due;
    if (!info.installed.includes(f.installed_version)) info.installed.push(f.installed_version);
    if (f.update && !info.updates.includes(f.update)) info.updates.push(f.update);
    const counts = fixCounts.get(key) as Record<Fix, number>;
    counts[f.fix] = (counts[f.fix] ?? 0) + 1;
    const cveId = f.cve_id || f.id;
    const c = info.cves[cveId];
    if (!c) {
      info.cves[cveId] = { id: cveId, kev: f.kev, epss: f.epss, advisories: [...(f.advisories ?? [])] };
    } else {
      c.kev = c.kev || f.kev;
      c.epss = Math.max(c.epss, f.epss);
      for (const a of f.advisories ?? []) if (!c.advisories.includes(a)) c.advisories.push(a);
    }
  }
  for (const [key, info] of out) {
    info.dominantFix = dominantFix(fixCounts.get(key) as Record<Fix, number>);
  }
  return out;
}

/** Priority, then KEV, then earliest due, then host count. */
export function sortUpgrades(list: Upgrade[], info: Map<string, UpgradeInfo>): Upgrade[] {
  return [...list].sort((a, b) => {
    const ia = info.get(upgradeKey(a));
    const ib = info.get(upgradeKey(b));
    const byPrio = rank(b.priority) - rank(a.priority);
    if (byPrio) return byPrio;
    const byKev = (ib?.kev ? 1 : 0) - (ia?.kev ? 1 : 0);
    if (byKev) return byKev;
    const da = ia?.earliestDue ? Date.parse(ia.earliestDue) : Infinity;
    const db = ib?.earliestDue ? Date.parse(ib.earliestDue) : Infinity;
    if (da !== db) return da < db ? -1 : 1;
    return (b.hosts?.length ?? 0) - (a.hosts?.length ?? 0);
  });
}

export function matchesSearch(u: Upgrade, q: string): boolean {
  if (!q) return true;
  const hay = [u.package, u.target_version, u.ecosystem, ...(u.cves ?? []), ...(u.where ?? [])].join(' ').toLowerCase();
  return hay.includes(q.toLowerCase());
}
