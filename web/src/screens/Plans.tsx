import { useId, useState } from 'react';
import { useApi } from '../hooks';
import { useManager, useRole } from '../context';
import { useI18n } from '../i18n';
import { useHosts, useTeams, teamLabel } from '../lookups';
import { canWrite } from '../permissions';
import { formatUtc } from '../format';
import { navigate, pathFor } from '../router';
import { dayName, eventText, failed, hostEvents, includesFinding, planAudit, reasonText, ringName, rollbackInfo, statusText } from '../patch';
import type { Finding, Host, PatchPolicy, Plan } from '../types';
import { EmptyState, ErrorState, Loading, PageHeader, ReadOnlyNote } from '../components/ui';
import { Icon } from '../components/Icon';
import { FixBadge, KevBadge, PriorityBadge } from '../components/Badges';
import { PlanLink, Rings, StateBadge } from '../components/Patch';
import { PlanActions } from '../components/PatchActions';
import { HostTimeline } from '../components/HostTimeline';

type PlanProps = { plan: Plan; refresh: () => void };
const unique = (values: string[]) => [...new Set(values)].join(', ');

function Heading({ plan: p, from }: { plan: Plan; from?: string }) {
  const { t } = useI18n();
  return <div className="patch-heading">
    <div className="upgrade-badges">
      <PriorityBadge priority={p.priority} /><StateBadge state={p.state} />
      <span className="badge badge-neutral">{p.group || t('dash')}</span>
      <span className="mono small">{p.ecosystem}</span>
      <span className="muted small">#{p.id}</span>
    </div>
    <h2 className="approval-title">
      <span className="pkg-upgrade-chip" title={t('fixThreshold')}>{p.package}{from ? ' ' + from : ''} → {p.target_version}</span>
      {t('planHosts', { n: p.hosts.length })}
    </h2>
    {p.notes?.includes('plan.note.autoUpdates') && <div className="policy-rule-note">
      <Icon name="alert" size={15} />{t('plan.note.autoUpdates')}
    </div>}
    {p.approved_at && <span className="muted small">
      {t('approvedBy', { by: p.approved_by_kind === 'policy' ? t('navPolicy') : p.approved_by || t('dash'),
        time: formatUtc(p.approved_at) })}
    </span>}
    {p.start_after && <span className="small">{t('startAfter')} · {formatUtc(p.start_after)}</span>}
    {p.reason && <span className="small">{p.reason}</span>}
  </div>;
}

function CveList({ cves }: { cves: string[] }) {
  const { t } = useI18n();
  const [all, setAll] = useState(false);
  if (!cves.length) return <>{t('dash')}</>;
  const shown = cves.length > 4 && !all ? cves.slice(0, 3) : cves;
  return <div className="cve-link-list">
    {shown.map(id =>
      <button type="button" className="link-btn mono" key={id} onClick={() => navigate(pathFor('cve', id))}>{id}</button>)}
    {cves.length > 4 && <button type="button" className="btn btn-sm cve-toggle-btn" aria-expanded={all}
      onClick={() => setAll(v => !v)}>
      {all ? t('fewerCves') : t('moreCves', { n: cves.length - 3 })}
    </button>}
  </div>;
}

// On phones .approval-more is hidden until the card is open. What a person must
// know before approving stays outside it.
function ApprovalCard({ plan: p, members, risks, windowText, owner, reasonNote, reboot, tone, refresh }: {
  plan: Plan;
  members: Host[];
  risks: Finding[];
  windowText: string;
  owner: string;
  reasonNote: string;
  reboot: boolean;
  tone: string;
  refresh: () => void;
}) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const detailsId = useId();
  const cves = [...new Set(risks.map(f => f.cve_id))];
  return <article className={`approval-card is-${tone}${open ? ' is-open' : ''}`}>
    <div className="approval-card-body">
      <div className="approval-top">
        <Heading plan={p} from={unique(risks.map(f => f.installed_version))} />
        <div className="upgrade-badges">
          {risks.some(f => f.kev) && <KevBadge />}
          {[...new Set(risks.map(f => f.fix))].map(fix => <FixBadge key={fix} fix={fix} />)}
          {members.some(h => h.patch) && <span className="badge badge-neutral">
            {unique(members.flatMap(h => h.patch ? [h.patch.engine === 'none' ? t('noEngine') : h.patch.engine] : []))}
          </span>}
          {reboot && <span className="badge badge-warn">{t('rebootRequired')}</span>}
        </div>
      </div>
      {p.state === 'needs-approval' && <div className="policy-rule-note">
        <Icon name="info" />{reasonNote}
      </div>}
      <div className="approval-meta-grid">
        <div className="meta-item"><span className="meta-label">{t('window')}</span>{windowText}</div>
        <div className="meta-item approval-more"><span className="meta-label">{t('colOwner')}</span>{owner}</div>
        <div className="meta-item"><span className="meta-label">{t('relatedCves')}</span>
          <span className="approval-cve-count">{t('cveCount', { n: cves.length })}</span>
          <div className="approval-more" id={detailsId}><CveList cves={cves} /></div>
        </div>
        <div className="meta-item approval-more"><span className="meta-label">{t('impact')}</span>
          {unique(p.hosts.flatMap(h => h.targets?.map(v => v.name) ?? [])) || p.package}
        </div>
      </div>
      <div className="approval-more approval-extra">
        <Rings plan={p} preview />
        {p.hosts.some(h => h.targets?.length) && <details>
          <summary>{t('hostTargets')}</summary>
          {p.hosts.map(h => <div key={h.host_id} className="panel-item">
            <strong>{h.hostname}</strong>
            {h.targets?.map(v => <span className="mono small" key={v.name + ':' + v.arch}>
              {v.name}:{v.arch} → {v.version}
            </span>)}
            {h.reason && <span>{reasonText(h.reason, t)}</span>}
          </div>)}
        </details>}
      </div>
    </div>
    <div className="approval-footer">
      <div className="approval-footer-links">
        <button type="button" className="btn btn-sm approval-details-toggle"
          aria-expanded={open} aria-controls={detailsId} onClick={() => setOpen(v => !v)}>
          <span>{t('cardDetails')}</span>
          <Icon name={open ? 'chevUp' : 'chevDown'} size={14} />
        </button>
        <PlanLink id={p.id} />
      </div>
      <div className="approval-actions"><PlanActions plan={p} refresh={refresh} /></div>
    </div>
  </article>;
}

function Approvals({ plans, refresh }: { plans: Plan[]; refresh: () => void }) {
  const { t } = useI18n();
  const [filter, setFilter] = useState<'awaitingApproval' | 'prioUrgent' | 'rebootRequired' | 'decided'>('awaitingApproval');
  const hosts = useHosts();
  const teams = useTeams();
  const findings = useApi<Finding[]>('/findings.json?status=open', 30000);
  const policy = useApi<PatchPolicy>('/policy', 30000);
  const { holds } = useManager();
  const pending = plans.filter(p => p.state === 'needs-approval');
  const groups = {
    awaitingApproval: pending,
    prioUrgent: pending.filter(p => p.priority === 'urgent'),
    rebootRequired: pending.filter(p => p.hosts.some(h => hosts.byId.get(h.host_id)?.reboot_required)),
    decided: plans.filter(p => p.approved_at || p.state === 'rejected'),
  };
  const shown = groups[filter];
  return <>
    <div className="filter-pills approval-filter-pills">
      {(Object.keys(groups) as (keyof typeof groups)[]).map(key =>
        <button key={key} className="pill-btn" aria-pressed={filter === key} onClick={() => setFilter(key)}>
          {t(key)} ({groups[key].length})
        </button>)}
    </div>
    {[findings, policy, holds, hosts, teams].map((r, i) => r.error &&
      <ErrorState key={i} error={r.error} onRetry={r.reload} />)}
    <section className="approval-list">
      {!shown.length && <EmptyState>{t('emptyApprovals')}</EmptyState>}
      {shown.map(p => {
        const members = p.hosts.map(h => hosts.byId.get(h.host_id)).filter((h): h is Host => !!h);
        const risks = (findings.data ?? []).filter(f => includesFinding(p, f));
        const g = policy.data?.groups?.[p.group];
        const w = g?.window;
        const reboot = members.some(h => h.reboot_required);
        const held = holds.data?.some(x => x.package === p.package && p.hosts.some(h => h.host_id === x.host_id));
        const reasons = [
          (g?.by_priority?.[p.priority] ?? policy.data?.by_priority[p.priority]) === 'approval' && t('rulePriority'),
          members.some(h => h.patch?.stateful) && t('ruleStateful'),
          members.some(h => h.patch?.allow_patch === false) && t('ruleDisabled'),
          held && t('ruleHold'),
        ].filter(Boolean);
        const tone = p.state !== 'needs-approval' ? 'decided' : p.priority === 'urgent' ? 'urgent' : reboot ? 'reboot' : '';
        const windowText = w ? `${w.days.map(d => dayName(d, t)).join(', ')} · ${w.start}–${w.end} ${w.tz}`
          : policy.data ? t('anyTime') : t('dash');
        const owner = unique(members.map(h => teamLabel(h.owner_team_id, teams.names, t))) || t('dash');
        return <ApprovalCard key={p.id} plan={p} members={members} risks={risks} windowText={windowText}
          owner={owner} reasonNote={reasons.join(' ') || t('ruleReview')} reboot={reboot} tone={tone} refresh={refresh} />;
      })}
    </section>
  </>;
}

function Failure({ plan, detail }: { plan: Plan; detail: boolean }) {
  const { t } = useI18n();
  const evidence = useApi<Plan>(detail ? null : '/plans/' + plan.id);
  const host = plan.hosts.find(failed);
  const { failure, changes } = rollbackInfo(hostEvents(detail ? plan : evidence.data, host?.host_id ?? -1));
  return <div className="rollout-failure-box" role="alert">
    <Icon name="alert" />
    <div className="rollout-failure-text">
      <strong className="rollout-failure-title">
        {host ? t('ringHalted', { ring: ringName(host.ring, t), host: host.hostname }) : t('halted')}
      </strong>
      {host && <span className="rollout-failure-detail">
        {statusText(host.state, t)} · {plan.package} {host.state === 'rolled-back' && unique(changes.map(c => c.from))}
        {failure && ' · ' + eventText(failure, t)}
      </span>}
      {evidence.error && <button className="link-btn" onClick={evidence.reload}>
        {t('missingEvents')} {t('retry')}
      </button>}
      <div className="rollback-actions">
        <button className="btn btn-sm" onClick={() => navigate(pathFor('rollbacks'))}>{t('navRollbacks')}</button>
        {!detail && <PlanLink id={plan.id} host={host?.host_id} timeline />}
      </div>
    </div>
  </div>;
}

function RolloutCard({ plan, refresh, detail = false }: PlanProps & { detail?: boolean }) {
  const { t } = useI18n();
  const halted = plan.state === 'halted';
  return <article className={`rollout-card${halted ? ' is-failed' : ''}`}>
    <div className="rollout-card-head">
      <Heading plan={plan} />
      <div className="rollout-controls">
        {plan.hosts.some(h => h.reason === 'needs-import') &&
          <button className="btn btn-warn btn-sm" onClick={() => navigate(pathFor('repos'))}>{t('btnQueueImport')}</button>}
        <PlanActions plan={plan} refresh={refresh} />
        {!detail && !halted && <PlanLink id={plan.id} timeline />}
      </div>
    </div>
    <div className="rollout-card-body">
      <Rings plan={plan} />
      {halted && <Failure plan={plan} detail={detail} />}
    </div>
  </article>;
}

export function PlansScreen({ approvals = false }: { approvals?: boolean }) {
  const { t } = useI18n();
  const role = useRole();
  const { plans } = useManager();
  const [state, setState] = useState('');
  const [group, setGroup] = useState('');
  const all = plans.data ?? [];
  const statuses = [...new Set([...all.map(p => p.state), state].filter(Boolean))];
  const groups = [...new Set([...all.map(p => p.group), group].filter(Boolean))];
  const shown = all.filter(p => (!state || p.state === state) && (!group || p.group === group));
  return <>
    <PageHeader title={t(approvals ? 'navApprovals' : 'navRollouts')}
      subtitle={t(approvals ? 'approvalsHint' : 'rolloutsHint')}
      actions={<button className="btn" onClick={plans.reload}>{t('refreshPlans')}</button>} />
    {!canWrite(role) && <ReadOnlyNote />}
    {role === 'remediator' && <div className="policy-rule-note">{t('ownHostsOnly')}</div>}
    {plans.error ? <ErrorState error={plans.error} onRetry={plans.reload} /> : !plans.data ? <Loading /> :
      approvals ? <Approvals plans={all} refresh={plans.reload} /> : <>
        <div className="filter-pills">
          <select className="select-compact" aria-label={t('colState')} value={state} onChange={e => setState(e.target.value)}>
            <option value="">{t('allStates')}</option>
            {statuses.map(s =>
              <option key={s} value={s}>{statusText(s, t)}</option>)}
          </select>
          <select className="select-compact" aria-label={t('colGroup')} value={group} onChange={e => setGroup(e.target.value)}>
            <option value="">{t('allGroups')}</option>
            {groups.map(g => <option key={g}>{g}</option>)}
          </select>
        </div>
        <section className="rollout-list">
          {shown.map(p => <RolloutCard key={p.id} plan={p} refresh={plans.reload} />)}
          {!shown.length && <EmptyState>{t('emptyPlans')}</EmptyState>}
        </section>
      </>}
  </>;
}

export function RolloutDetail({ id }: { id: string }) {
  const { t } = useI18n();
  const match = /^(\d+)(?:-(\d+))?$/.exec(id);
  const detail = useApi<Plan>(match ? '/plans/' + match[1] : null, 10000);
  const { plans } = useManager();
  const p = detail.data;
  return <>
    <PageHeader title={t('rolloutDetail')} actions={<button className="btn" onClick={() => navigate(pathFor('rollouts'))}>
      <Icon name="chevLeft" size={14} />{t('navRollouts')}</button>} />
    {!match ? <EmptyState>{t('emptyPlans')}</EmptyState> :
      detail.error ? <ErrorState error={detail.error} onRetry={detail.reload} /> : !p ? <Loading /> : <>
        <RolloutCard plan={p} detail refresh={() => { detail.reload(); plans.reload(); }} />
        <HostTimeline plan={p} initial={Number(match[2])} />
        <details className="surface-card card-body">
          <summary>{t('navAudit')} ({p.audit?.length ?? 0})</summary>
          {p.audit?.map(a => <div className="panel-item break" key={a.id}>
            <span className="mono small">{formatUtc(a.time)} · {a.actor === 'system' ? t('auditSystem') : a.actor}</span>
            <span className="small">{planAudit(a, p, t)}</span>
          </div>)}
        </details>
      </>}
  </>;
}
