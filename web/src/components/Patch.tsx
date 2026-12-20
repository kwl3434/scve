import { useI18n } from '../i18n';
import { navigate, pathFor } from '../router';
import { active, failed, includesFinding, ringName, statusText } from '../patch';
import type { Finding, Plan, PlanHost } from '../types';
import { Icon } from './Icon';

export function PlanLink({ id, host, group, timeline }: {
  id: number; host?: number; group?: string; timeline?: boolean;
}) {
  const { t } = useI18n();
  const param = host ? `${id}-${host}` : id;
  return <button className="btn btn-sm" onClick={() => navigate(pathFor('rollouts', param))}>
    {t(timeline ? 'timelines' : 'viewPlan')}{group ? ` · ${group}` : ''}<Icon name="chevRight" size={13} />
  </button>;
}

export function FindingPlans({ plans, findings }: { plans?: Plan[]; findings: Finding[] }) {
  const matches = plans?.filter(p => active(p) && findings.some(f => includesFinding(p, f)));
  return <>{matches?.map(p => <PlanLink key={p.id} id={p.id} group={p.group} />)}</>;
}

export function AutoUpdates({ names }: { names?: string[] }) {
  const { t } = useI18n();
  return <>{names?.map(name => name === 'unknown' ? t('locationUnknown') : name).join(', ') || t('dash')}</>;
}

export function StateBadge({ state }: { state: string }) {
  const { t } = useI18n();
  const [tone, icon] = ['halted', 'failed', 'lost', 'refused', 'rolled-back'].includes(state)
    ? ['urgent', state === 'rolled-back' ? 'rollback' : 'alert']
    : ['approved', 'done'].includes(state) ? ['ok', 'check']
    : ['paused', 'needs-approval'].includes(state) ? ['warn', 'clock']
    : ['running', 'sent'].includes(state) ? ['info', 'clock']
    : ['stopped', 'skipped', 'rejected', 'expired', 'superseded'].includes(state)
      ? ['neutral', 'slash'] : ['neutral', 'clock'];
  return <span className={`badge badge-${tone}`}><Icon name={icon} size={12} />{statusText(state, t)}</span>;
}

function RingStep({ plan, ring, hosts }: { plan: Plan; ring: number; hosts: PlanHost[] }) {
  const { t } = useI18n();
  const count = (state: string) => hosts.filter(h => h.state === state).length;
  const done = count('done');
  const skipped = count('skipped');
  const total = hosts.length;
  const finished = done + skipped;
  const pct = Math.round(100 * finished / total);
  const failure = hosts.find(failed);
  const members = new Set(hosts.map(h => h.host_id));
  const checked = new Set(plan.events?.filter(e => members.has(e.host_id) && e.step === 'checking' &&
    e.status === 'passed' && e.detail_key === 'patch.event.soak' && Number(e.params?.[0]) > 0).map(e => e.host_id));
  const state = failure ? 'failed' : finished === total ? (skipped === total ? 'skipped' : 'done')
    : count('running') || count('sent') ? 'running'
    : ['paused', 'stopped', 'halted', 'rejected', 'expired', 'superseded'].includes(plan.state) ? plan.state : 'pending';
  const tone = state === 'done' ? 'passed' : state === 'running' ? 'active' : state;
  return <div className={`ring-step is-${tone}`}>
    <div className="ring-step-head"><strong className="ring-step-title">{ringName(ring, t)}</strong>
      <StateBadge state={state} /></div>
    <div className="ring-step-counts">
      <strong>{t('ringCounts', { n: finished, total })}</strong><span>{pct}%</span>
    </div>
    <progress className="progress-track" aria-label={ringName(ring, t)} value={finished} max={total} />
    <div className="ring-step-health">
      <Icon name={failure ? 'alert' : done === total ? 'check' : 'clock'} size={13} />
      {failure ? `${failure.hostname} · ${statusText(failure.state, t)}` :
        checked.size ? t('ringChecks', { n: checked.size, total }) :
        t('ringSummary', { done, skipped, running: count('running') })}
    </div>
  </div>;
}

export function Rings({ plan, preview }: { plan: Plan; preview?: boolean }) {
  const { t } = useI18n();
  const rings = new Map<number, PlanHost[]>();
  for (const h of plan.hosts) {
    if (!rings.has(h.ring)) rings.set(h.ring, []);
    rings.get(h.ring)!.push(h);
  }
  return <div className={preview ? 'ring-plan-strip' : 'ring-stepper'}>
    {[...rings].sort(([a], [b]) => a - b).map(([ring, hosts]) => preview ?
      <div className="ring-plan-cell" key={ring}>
        <strong className="ring-plan-name">{ringName(ring, t)}</strong>
        <span className="ring-plan-count">{t('planHosts', { n: hosts.length })}</span>
        <span className="ring-plan-hosts">{hosts.slice(0, 3).map(h => h.hostname).join(', ')}</span>
      </div> : <RingStep key={ring} plan={plan} ring={ring} hosts={hosts} />)}
  </div>;
}
