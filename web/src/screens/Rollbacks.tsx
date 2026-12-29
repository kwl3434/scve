import { useState } from 'react';
import { api } from '../api';
import { useManager, useRole, useToast } from '../context';
import { useApi } from '../hooks';
import { useI18n } from '../i18n';
import { useHosts, useTeams, teamLabel } from '../lookups';
import { canAdminister, canWrite } from '../permissions';
import { navigate, pathFor } from '../router';
import { eventText, eventTime, failed, hostEvents, reasonText, rollbackInfo, stepText } from '../patch';
import type { Hold, Host, Plan, PlanHost } from '../types';
import { EmptyState, ErrorState, Loading, Modal, PageHeader } from '../components/ui';
import { Icon } from '../components/Icon';
import { ExceptionModal } from '../components/ExceptionModal';
import { ActionDialog, PlanActions } from '../components/PatchActions';
import { PlanLink, StateBadge } from '../components/Patch';

interface RecordRow {
  plan?: Plan;
  member?: PlanHost;
  hold?: Hold;
}

// A cleared hold must not erase a historical rollback. Also retain holds whose
// original plan is unavailable, and distinguish failed/refused/lost from restored.
function records(plans: Plan[], holds: Hold[]) {
  const remaining = new Map(holds.map(h => [`${h.plan_id}/${h.host_id}`, h]));
  const rows: RecordRow[] = [];
  for (const plan of plans) {
    for (const member of plan.hosts.filter(failed)) {
      const key = `${plan.id}/${member.host_id}`;
      rows.push({ plan, member, hold: remaining.get(key) });
      remaining.delete(key);
    }
  }
  for (const hold of remaining.values()) rows.push({ hold });
  return rows.sort((a, b) => Number(!!b.hold) - Number(!!a.hold));
}

function RollbackRow({ row, host, owner, reload }: {
  row: RecordRow; host?: Host; owner: string; reload: () => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const role = useRole();
  const [action, setAction] = useState<'clear' | 'exception' | 'ticket'>();
  const { plan, member, hold } = row;
  const planId = plan?.id ?? hold?.plan_id;
  const id = member?.host_id ?? hold!.host_id;
  const detail = useApi<Plan>(planId ? '/plans/' + planId : null);
  const data = detail.data ?? plan;
  const hostname = member?.hostname || hold?.hostname || t('hostFallback', { id });
  const pkg = data?.package ?? hold!.package;
  // A halted job cannot be resumed. Only a new pending plan can be scheduled.
  const { plans } = useManager();
  const retry = hold && plans.data?.find(p => p.state === 'needs-approval' && p.id !== planId &&
    p.package === pkg && p.hosts.some(h => h.host_id === id && h.state === 'pending'));
  const state = member?.state || hold!.reason;
  const time = eventTime(hold?.created_at ?? member!.updated_at);
  const { failure, changes, seconds } = rollbackInfo(hostEvents(data, id));
  const cause = failure ? eventText(failure, t) : reasonText(member?.reason || '', t);
  const close = () => setAction(undefined);
  return <tr role="row">
    <th scope="row" role="rowheader" className="rollback-cell-host">
      <button className="link-btn mono" onClick={() => navigate(pathFor('assets', id))}>{hostname}</button>
      <div className="cell-sub">{[data?.group || host?.group, owner].filter(Boolean).join(' · ')}</div>
      <div className="cell-sub mono">{time}</div>
      {seconds !== undefined && <div className="cell-sub">{t('restoreTime', { seconds })}</div>}
    </th>
    <td role="cell" className="rollback-cell-pkg" data-label={t('versionChain')}><strong className="mono">{pkg}</strong>
      {changes.map(({ name, from, to }) => <div className="version-chain" key={name}>
        <span>{name}</span><span className="ver-pill">{from}</span> →
        <span className="ver-pill is-failed">{to}</span>
        {state === 'rolled-back' && <> → <span className="ver-pill is-restored">
          <Icon name="rollback" size={13} />{from}</span></>}
      </div>)}
      {!changes.length && member?.targets?.map(v =>
        <div key={v.name + v.arch} className="mono small">{v.name}:{v.arch} → {v.version}</div>)}
    </td>
    <td role="cell" className="rollback-cell-cause" data-label={t('failedCheck')}><div className="cause-summary">
      {failure && <span className="badge badge-urgent">{stepText(failure.step, t)}</span>}
      <span className="cause-output">{cause || t('dash')}</span>
      {detail.error && <ErrorState error={detail.error} onRetry={detail.reload} />}
    </div></td>
    <td role="cell" className="rollback-cell-status" data-label={t('colStatus')}>
      <StateBadge state={state} />
      <div className="cell-sub">{t(hold ? 'held' : 'holdCleared')}</div>
    </td>
    <td role="cell" className="rollback-cell-actions"><div className="rollback-actions">
      {retry && <PlanActions key={retry.id} retry plan={retry} refresh={reload} />}
      {hold && canAdminister(role) && <button className="btn btn-sm" onClick={() => setAction('clear')}>{t('clearHold')}</button>}
      {host && canWrite(role) && <button className="btn btn-sm" onClick={() => setAction('exception')}>{t('btnMarkException')}</button>}
      <button className="btn btn-sm" onClick={() => setAction('ticket')}>{t('draftTicket')}</button>
      {planId && <PlanLink id={planId} host={id} timeline />}
    </div>
    {action === 'clear' && hold && <ActionDialog title={t('clearHold')} danger
      description={t('clearHoldBody', { host: hostname, pkg })} confirm={t('clearHold')} close={close}
      submit={async () => {
        await api.del('/holds/' + hold.id);
        toast.show(t('holdCleared'));
        reload();
      }} />}
    {action === 'exception' && host && <ExceptionModal hosts={[host]} defaultHostId={id} onClose={close}
      onSaved={() => { close(); reload(); }} />}
    {action === 'ticket' && <Modal title={t('draftTicket')} onClose={close}>
      <p>{t('ticketHint')}</p>
      <textarea className="input-field full" aria-label={t('draftTicket')} rows={7}
        defaultValue={[`${hostname} · ${pkg}`, owner, time, cause, planId && '#' + planId].filter(Boolean).join('\n')} />
    </Modal>}
    </td>
  </tr>;
}

export function RollbacksScreen() {
  const { t } = useI18n();
  const { plans, holds } = useManager();
  const hosts = useHosts();
  const teams = useTeams();
  const [onlyHeld, setOnlyHeld] = useState(false);
  const [limit, setLimit] = useState(20);
  const rows = records(plans.data ?? [], holds.data ?? []).filter(row => !onlyHeld || row.hold);
  const reload = () => { holds.reload(); plans.reload(); };
  return <>
    <PageHeader title={t('navRollbacks')} subtitle={t('rollbackHint')}
      actions={<button className="btn" onClick={() => navigate(pathFor('approvals'))}>{t('reviewRetries')}</button>} />
    {plans.error || holds.error ? <ErrorState error={plans.error || holds.error} onRetry={reload} /> :
      !plans.data || !holds.data ? <Loading /> : <section className="surface-card">
        <div className="card-header">
          <label className="rollback-filter-check"><input type="checkbox" checked={onlyHeld} onChange={e => setOnlyHeld(e.target.checked)} /> {t('onlyHeld')}</label>
        </div>
        {!rows.length ? <EmptyState>{t('emptyRollbacks')}</EmptyState> : <div className="table-wrap rollback-table-wrap">
          <table className="data-table rollback-table" role="table">
            <thead role="rowgroup"><tr role="row"><th scope="col" role="columnheader">{t('colHost')}</th><th scope="col" role="columnheader">{t('versionChain')}</th><th scope="col" role="columnheader">{t('failedCheck')}</th>
              <th scope="col" role="columnheader">{t('colStatus')}</th><th scope="col" role="columnheader">{t('colAction')}</th></tr></thead>
            <tbody role="rowgroup">{rows.slice(0, limit).map(row => {
              const host = hosts.byId.get(row.member?.host_id ?? row.hold!.host_id);
              return <RollbackRow key={row.plan ? row.plan.id + '/' + row.member!.host_id : 'hold' + row.hold!.id}
                row={row} host={host} owner={host ? teamLabel(host.owner_team_id, teams.names, t) : ''} reload={reload} />;
            })}</tbody>
          </table>
        </div>}
        {rows.length > limit && <button className="btn" onClick={() => setLimit(limit + 20)}>{t('showMoreRows')}</button>}
      </section>}
  </>;
}
