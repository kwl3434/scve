import { useState } from 'react';
import { useI18n } from '../i18n';
import { eventText, eventTime, failed, hostEvents, reasonText, ringName, rollbackInfo, stepText } from '../patch';
import { navigate, pathFor } from '../router';
import type { JobEvent, Plan } from '../types';
import { AutoUpdates, StateBadge } from './Patch';
import { EmptyState } from './ui';
import { Icon } from './Icon';

function Timeline({ events }: { events: JobEvent[] }) {
  const { t } = useI18n();
  const { changes, seconds } = rollbackInfo(events);
  if (!events.length) return <EmptyState>{t('emptyTimeline')}</EmptyState>;
  return <ol className="host-timeline">
    {events.map((e, index) => {
      const rollback = e.step === 'rolled-back' || e.step.includes('rollback') || e.step === 'rolling-back';
      const bad = e.status === 'failed';
      const tone = bad ? 'failed' : rollback ? 'rollback' : e.status === 'passed' ? 'passed' :
        e.status === 'started' ? 'running' : 'skipped';
      const icon = bad ? 'alert' : rollback ? 'rollback' : e.status === 'passed' ? 'check' :
        e.status === 'started' ? 'clock' : 'slash';
      const detail = eventText(e, t);
      const check = e.step.includes('check') && e.step !== 'checking-before';
      return <li className={`tl-step is-${tone}`} key={index}>
        <span className="tl-marker"><Icon name={icon} size={14} /></span>
        <div className="tl-content">
          <div className="tl-head">
            <strong className="tl-title">{stepText(e.step, t)} · {reasonText('patch.status.' + e.status, t)}</strong>
            <time className="tl-time" dateTime={e.time}>{eventTime(e.time)}</time>
          </div>
          {detail && (check ? <div className="hc-grid">
            <span className={`hc-item ${bad ? 'is-fail' : 'is-pass'}`}><Icon name={icon} size={13} />{detail}</span>
          </div> : <div className={bad || !e.detail_key ? 'tl-output' : 'tl-detail'}>{detail}</div>)}
          {e.step === 'rolled-back' && e.status === 'passed' && <>
            {seconds !== undefined && <span>{t('restoreTime', { seconds })}</span>}
            {changes.map(c => <div key={c.name} className="mono small">{c.name} · {c.to} → {c.from}</div>)}
          </>}
        </div>
      </li>;
    })}
  </ol>;
}

export function HostTimeline({ plan, initial }: { plan: Plan; initial: number }) {
  const { t } = useI18n();
  const [ring, setRing] = useState('');
  const [selected, setSelected] = useState(initial);
  const hosts = plan.hosts.filter(h => !ring || String(h.ring) === ring);
  const host = hosts.find(h => h.host_id === selected) ?? hosts.find(failed) ?? hosts[0];
  return <div className="rollout-detail-grid">
    <section className="surface-card">
      <div className="card-header">
        <h2 className="card-title">{t('colHostsCount')}</h2>
        <select className="select-compact" value={ring} aria-label={t('ring')}
          onChange={e => setRing(e.target.value)}>
          <option value="">{t('allRings')}</option>
          {[...new Set(plan.hosts.map(h => h.ring))].map(r =>
            <option value={r} key={r}>{ringName(r, t)}</option>)}
        </select>
      </div>
      <div className="table-wrap">
        <table className="data-table">
          <thead><tr><th scope="col">{t('colHost')}</th><th scope="col">{t('ring')}</th><th scope="col">{t('colState')}</th></tr></thead>
          <tbody>{hosts.map(h => <tr key={h.host_id} onClick={() => setSelected(h.host_id)}
            className={`row-clickable ${host === h ? 'row-selected' : ''}`}>
            <th scope="row"><button className="link-btn mono" aria-pressed={host === h}
              onClick={() => setSelected(h.host_id)}>{h.hostname}</button></th>
            <td>{ringName(h.ring, t)}</td>
            <td><StateBadge state={h.state} /></td>
          </tr>)}</tbody>
        </table>
      </div>
    </section>
    {host && <section className="surface-card">
      <div className="card-header">
        <h2 className="card-title">{t('timeline')} · {host.hostname}</h2>
        <button className="link-btn" onClick={() => navigate(pathFor('assets', host.host_id))}>{t('navAssets')}</button>
      </div>
      <div className="card-body patch-heading">
        <div className="upgrade-badges">
          <StateBadge state={host.state} />
          {plan.holds?.some(h => h.host_id === host.host_id) &&
            <button className="link-btn" onClick={() => navigate(pathFor('rollbacks'))}>{t('held')}</button>}
          {host.tx_id && <span className="mono small">{host.tx_id}</span>}
        </div>
        {host.reason && <div>{reasonText(host.reason, t)}</div>}
        {!!host.auto_updates?.length && <div className="policy-rule-note">
          {t('autoUpdates')} · <span><AutoUpdates names={host.auto_updates} /></span></div>}
        {host.targets?.map(v => <div key={v.name + ':' + v.arch} className="mono small">
          {v.name}:{v.arch} → {v.version}</div>)}
        <Timeline events={hostEvents(plan, host.host_id)} />
      </div>
    </section>}
  </div>;
}
