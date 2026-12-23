import { useManager } from '../context';
import { useApi } from '../hooks';
import { useI18n } from '../i18n';
import { active } from '../patch';
import type { Finding, PatchPolicy, Upgrade } from '../types';
import { upgradeKey } from '../upgrades';
import { PlanLink } from './Patch';

// Fetch once per screen. A source plan can span several binary upgrades,
// advisory thresholds and host-specific versions.
export function useUpgradePlans(findings?: Finding[]) {
  const { plans, hosts } = useManager();
  const policy = useApi<PatchPolicy>('/policy');
  const byHost = new Map((hosts.data ?? []).map(h => [h.id, h]));
  const byUpgrade = new Map<string, Finding[]>();
  for (const f of findings ?? []) {
    if (!f.fixed_version) continue;
    const k = upgradeKey({ ...f, target_version: f.fixed_version });
    if (!byUpgrade.has(k)) byUpgrade.set(k, []);
    byUpgrade.get(k)!.push(f);
  }
  return { plans, policy: policy.data, byHost, byUpgrade };
}

export function UpgradePlan({ upgrade: u, data }: { upgrade: Upgrade; data: ReturnType<typeof useUpgradePlans> }) {
  const { t } = useI18n();
  const { plans, policy, byHost, byUpgrade } = data;
  if (u.place) return <span className="muted small no-plan">{t('noPlanRebuild')}</span>;
  if (plans.error) return <button className="link-btn" onClick={plans.reload}>{t('plansUnavailable')}</button>;
  if (!plans.data) return <span className="small">{t('loading')}</span>;
  const findings = byUpgrade.get(upgradeKey(u)) ?? [];
  const matches = plans.data.filter(p => active(p) && p.ecosystem === u.ecosystem &&
    p.hosts.some(h => u.hosts.includes(h.host_id) && h.state !== 'skipped' && (
      p.package === u.package || h.targets?.some(v => v.name === u.package) ||
      findings.some(f => f.host_id === h.host_id && f.source === p.package))));
  if (matches.length) return <>{matches.map(p =>
    <PlanLink key={p.id} id={p.id} group={matches.length > 1 ? p.group || '#' + p.id : undefined} />)}</>;
  const off = policy && u.hosts.every(id => {
    const host = byHost.get(id);
    if (!host && Object.keys(policy.groups ?? {}).length) return false;
    const modes = policy.groups?.[host?.group ?? '']?.by_priority;
    return (modes?.[u.priority] ?? policy.by_priority[u.priority]) === 'off';
  });
  const fixes = new Set(findings.map(f => f.fix));
  const reason = off ? 'noPlanOff' : fixes.size === 1 && fixes.has('needs-import') ? 'noPlanImport' :
    fixes.size === 1 && fixes.has('fixable-external') && policy && !policy.external ? 'noPlanExternal' :
    u.hosts.every(id => byHost.get(id)?.patch?.allow_patch === false) ? 'noPlanDisabled' : 'noPlan';
  return <span className="muted small no-plan">{t(reason)}</span>;
}
