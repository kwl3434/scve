import { useId, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api';
import { useManager, useRole, useToast } from '../context';
import { errorText } from '../format';
import { useApi } from '../hooks';
import { useI18n, type MessageKey } from '../i18n';
import { PRIORITY_KEYS } from '../keys';
import { dayName, days } from '../patch';
import { canAdminister } from '../permissions';
import type { GroupPolicy, HealthCheck, Host, Mode, PatchPolicy, Priority } from '../types';
import { ErrorState, FormError, Loading, PageHeader, ReadOnlyNote } from '../components/ui';
import { Icon } from '../components/Icon';

const defaults: PatchPolicy = {
  by_priority: { urgent: 'approval', high: 'approval', normal: 'off' },
  canary: 1, rings: [10, 50, 100], external: false,
};
const priorities: Priority[] = ['urgent', 'high', 'normal'];
const modes: Record<Mode, MessageKey> = { approval: 'manualMode', auto: 'autoMode', off: 'offMode' };
const kinds = ['unit', 'port', 'http', 'error_rate'] as const;
const split = (s: string) => s.split(',').map(x => x.trim());

function ModeSelect({ name, value, inherit, change }: {
  name: string; value?: Mode; inherit?: boolean; change: (mode?: Mode) => void;
}) {
  const { t } = useI18n();
  return <label className="policy-field-row">
    <span className="policy-field-title">{name}</span>
    <select className="select-compact" value={value ?? ''} aria-label={name}
      onChange={e => change((e.target.value || undefined) as Mode | undefined)}>
      {inherit && <option value="">{t('inherit')}</option>}
      {Object.entries(modes).map(([mode, key]) => <option key={mode} value={mode}>{t(key)}</option>)}
    </select>
  </label>;
}

function Checks({ checks = [], change, editable }: {
  checks?: HealthCheck[]; change: (checks: HealthCheck[]) => void; editable: boolean;
}) {
  const { t } = useI18n();
  return <div className="policy-checks-grid">
    {kinds.map(kind => {
      const matches = checks.map((c, index) => ({ c, index })).filter(({ c }) => c.kind === kind);
      const add = () => change([...checks, { kind }]);
      const field = kind === 'unit' ? 'unit' : kind === 'port' ? 'addr' : 'url';
      return <div key={kind} className="policy-check-box">
        <label className="policy-check-top"><input type="checkbox" checked={!!matches.length}
          onChange={e => e.target.checked ? add() : change(checks.filter(c => c.kind !== kind))} />{t(kind)}</label>
        {matches.map(({ c, index }) => {
          const update = (v: Partial<HealthCheck>) => change(checks.map((item, i) => i === index ? { ...item, ...v } : item));
          return <div key={index} className="form-field">
            <label>{t(field === 'unit' ? 'unitName' : field === 'addr' ? 'localPort' : 'localUrl')}
              <input type={field === 'url' ? 'url' : 'text'} className="input-field full" required
                value={c[field] ?? ''} onChange={e => update({ [field]: e.target.value })} />
            </label>
            {kind === 'error_rate' && <label>{t('maxPct')}
              <input className="input-field full" required type="number" min={0} max={100} step="any"
                value={c.max_pct ?? 0} onChange={e => update({ max_pct: Number(e.target.value) })} />
            </label>}
            {field === 'url' && <label><input type="checkbox" checked={!!c.insecure}
              onChange={e => update({ insecure: e.target.checked })} /> {t('insecureCheck')}</label>}
            {editable && matches.length > 1 && <button type="button" className="link-btn"
              onClick={() => change(checks.filter((_, i) => i !== index))}>{t('remove')}</button>}
          </div>;
        })}
        {editable && matches.length > 0 && <button type="button" className="link-btn" onClick={add}>{t('addCheck')}</button>}
      </div>;
    })}
  </div>;
}

function GroupRow({ name, group: override, change, editable }: {
  name: string; group?: GroupPolicy; change: (group?: GroupPolicy) => void; editable: boolean;
}) {
  const { t } = useI18n();
  const group = override ?? {};
  const w = group.window;
  const update = (v: GroupPolicy) => change({ ...group, ...v });
  const label = (key: MessageKey) => name + ' · ' + t(key);
  return <tr>
    <th scope="row">{name}
      {editable && override && <div><button type="button" className="link-btn"
        onClick={() => change()}>{t('resetGroup')}</button></div>}
    </th>
    <td>
      <label><input type="checkbox" aria-label={label('window')} checked={!!w}
        onChange={e => update({ window: e.target.checked ?
          { days: [...days], start: '22:00', end: '05:00', tz: 'UTC' } : undefined })} />
        {t(w ? 'window' : 'anyTime')}</label>
      {w && <div className="patch-heading">
        <div className="upgrade-badges">{days.map(day => <label key={day}>
          <input type="checkbox" aria-label={label(day)} checked={w.days.includes(day)}
            onChange={e => update({ window: { ...w, days: e.target.checked ?
              [...w.days, day] : w.days.filter(d => d !== day) } })} />{t(day)}</label>)}</div>
        {(['start', 'end', 'tz'] as const).map(k => <label key={k}>{t(k)}
          <input required aria-label={label(k)} className="input-field full" type={k === 'tz' ? 'text' : 'time'}
            value={w[k]} onChange={e => update({ window: { ...w, [k]: e.target.value } })} /></label>)}
      </div>}
    </td>
    <td>
      <label>{t('maxParallel')}<input className="input-field full" type="number" min={0} required
        aria-label={label('maxParallel')} value={group.max_parallel ?? 0}
        onChange={e => update({ max_parallel: Number(e.target.value) })} /></label>
      <label>{t('canaryHosts')}<input className="input-field full" aria-label={label('canaryHosts')}
        value={group.canary_hosts?.join(',') ?? ''}
        onChange={e => update({ canary_hosts: e.target.value ? e.target.value.split(',') : [] })} /></label>
    </td>
    <td>{priorities.map(pr => <ModeSelect key={pr} name={label(PRIORITY_KEYS[pr])} inherit
      value={group.by_priority?.[pr]} change={mode => update({ by_priority: { ...group.by_priority, [pr]: mode } })} />)}
      <details><summary>{t('healthChecks')} ({group.checks?.length ?? 0})</summary>
        <Checks checks={group.checks} editable={editable} change={checks => update({ checks })} />
      </details>
    </td>
  </tr>;
}

function PatchPolicyForm({ saved, onSave, hosts }: {
  saved: PatchPolicy; onSave: (p: PatchPolicy) => void; hosts: Host[];
}) {
  const { t } = useI18n();
  const editable = canAdminister(useRole());
  const toast = useToast();
  // Keep edits in memory across navigation, scoped to the signed-in session.
  const { policyDraft, setPolicyDraft } = useManager();
  const draft = policyDraft?.policy ?? saved;
  const rings = policyDraft?.rings ?? saved.rings.join(', ');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [newGroup, setNewGroup] = useState('');
  const list = useId();
  const edit = (policy: PatchPolicy, text: string) => {
    const unchanged = JSON.stringify(policy) === JSON.stringify(saved) && text === saved.rings.join(', ');
    setPolicyDraft(unchanged ? undefined : { policy, rings: text });
  };
  const update = (patch: Partial<PatchPolicy>) => edit({ ...draft, ...patch }, rings);
  const reset = (p: PatchPolicy) => {
    edit(p, p.rings.join(', '));
    setError('');
  };
  const names = [...new Set([...Object.keys(draft.groups ?? {}), ...hosts.map(h => h.group).filter(Boolean)])].sort();
  const groups = Object.entries(draft.groups ?? {});
  const dirty = !!policyDraft;
  const mode = (p: Priority) => t(modes[draft.by_priority[p]]);
  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (!editable || busy || !dirty) return;
    const percentages = split(rings).map(Number);
    if (percentages.length > 10 || percentages[percentages.length - 1] !== 100 ||
      percentages.some(n => !Number.isInteger(n) || n < 1 || n > 100)) {
      setError(t('invalidRings'));
      return;
    }
    if (groups.some(([, g]) => g.window && !g.window.days.length)) {
      setError(t('invalidDays'));
      return;
    }
    const policy = { ...draft, rings: percentages };
    if (draft.groups) policy.groups = Object.fromEntries(groups.map(([key, g]) =>
      [key, { ...g, canary_hosts: g.canary_hosts?.map(h => h.trim()).filter(Boolean) }]));
    setBusy(true);
    setError('');
    try {
      const result = await api.put<PatchPolicy>('/policy', policy);
      onSave(result);
      setPolicyDraft(undefined);
      toast.show(t('toastPolicySaved'));
    } catch (err) {
      setError(err instanceof ApiError && err.status === 400 ? t('invalidPolicy') : errorText(err, t));
    } finally {
      setBusy(false);
    }
  };
  const checksSummary = (checks?: HealthCheck[]) => checks?.map(c =>
    [t(c.kind), c.unit || c.addr || c.url, c.kind === 'error_rate' && (c.max_pct ?? 0) + '%',
      c.insecure && t('insecureCheck')].filter(Boolean).join(' ')).join(', ') || t('dash');
  return <form className="patch-form" onSubmit={save}>
    <PageHeader title={t('navPolicy')} actions={editable && <>
      <button type="button" className="btn" disabled={busy} onClick={() => reset(defaults)}>{t('resetPolicy')}</button>
      {dirty && <button type="button" className="btn" disabled={busy} onClick={() => reset(saved)}>{t('discardPolicy')}</button>}
      <button className="btn btn-primary" disabled={busy || !dirty}>{t(busy ? 'saving' : 'savePolicy')}</button>
    </>} />
    {!editable && <ReadOnlyNote />}
    <div className="policy-summary-banner" aria-live="polite">
      <div className="policy-summary-head">
        <strong className="policy-summary-label"><Icon name="info" />{t('policySummary')}</strong>
        <span className={dirty ? 'badge badge-warn' : 'badge badge-ok'}>{t(dirty ? 'unsaved' : 'policyActive')}</span>
      </div>
      <p className="policy-summary-text">{t('summaryText', {
        urgent: mode('urgent'), high: mode('high'), normal: mode('normal'), canary: draft.canary,
        rings, soak: draft.soak || '5m', source: t(draft.external ? 'externalAllowed' : 'internalOnly'),
      })}</p>
      <span>{t('healthChecks')} · {checksSummary(draft.checks)}</span>
      {groups.map(([name, g]) => <span key={name}>{name} · {[
        g.window ? `${g.window.days.map(d => dayName(d, t)).join(', ')} ${g.window.start}–${g.window.end} ${g.window.tz}` : t('anyTime'),
        t('parallelSummary', { n: g.max_parallel || t('unlimited') }), g.canary_hosts?.join(', '),
        ...priorities.map(pr => g.by_priority?.[pr] && t(PRIORITY_KEYS[pr]) + ' ' + t(modes[g.by_priority[pr]!])),
        !!g.checks?.length && checksSummary(g.checks),
      ].filter(Boolean).join(' · ')}</span>)}
    </div>
    <FormError message={error} />
    <fieldset className="patch-fields" disabled={!editable || busy}>
      <div className="policy-grid">
        <section className="surface-card">
          <div className="card-header"><h2 className="card-title">{t('priorityRules')}</h2></div>
          <div className="card-body policy-field-list">
            {priorities.map(pr => <ModeSelect key={pr} value={draft.by_priority[pr]} name={t(PRIORITY_KEYS[pr])}
              change={mode => update({ by_priority: { ...draft.by_priority, [pr]: mode } })} />)}
            <p className="form-hint">{t('priorityHint')}</p>
          </div>
        </section>
        <section className="surface-card">
          <div className="card-header"><h2 className="card-title">{t('ringSettings')}</h2></div>
          <div className="card-body policy-field-list">
            <label className="policy-field-row">{t('canaryCount')}
              <input className="input-sm" type="number" min={1} required value={draft.canary}
                onChange={e => update({ canary: Number(e.target.value) })} /></label>
            <label className="policy-field-row">{t('percentages')}
              <input className="input-sm" required value={rings} onChange={e => edit(draft, e.target.value)} /></label>
            <label className="policy-field-row">{t('soak')}
              <input className="input-sm" list={list} value={draft.soak ?? ''} placeholder="5m"
                onChange={e => update({ soak: e.target.value })} /></label>
            <datalist id={list}>{['5m','10m','15m','30m'].map(v => <option key={v}>{v}</option>)}</datalist>
            <label><input type="checkbox" checked={!!draft.external} onChange={e => update({ external: e.target.checked })} />
              {t('externalAllowed')}</label>
          </div>
        </section>
      </div>
      <section className="surface-card">
        <div className="card-header"><div><h2 className="card-title">{t('healthChecks')}</h2>
          <p className="card-subtitle">{t('checkHint')}</p></div></div>
        <div className="card-body"><Checks checks={draft.checks} change={checks => update({ checks })} editable={editable} /></div>
      </section>
      <section className="surface-card">
        <div className="card-header">
          <h2 className="card-title">{t('groupRules')}</h2>
          {editable && <div className="upgrade-badges">
            <input className="input-field" aria-label={t('newGroup')} placeholder={t('newGroup')}
              value={newGroup} onChange={e => setNewGroup(e.target.value)} />
            <button className="btn btn-sm" type="button" disabled={!newGroup.trim() || names.includes(newGroup.trim())}
              onClick={() => { update({ groups: { ...draft.groups, [newGroup.trim()]: {} } }); setNewGroup(''); }}>
              {t('addGroup')}</button>
          </div>}
        </div>
        <div className="table-wrap">
          <table className="data-table group-table">
            <thead><tr><th scope="col">{t('colGroup')}</th><th scope="col">{t('window')}</th><th scope="col">{t('colHostsCount')}</th><th scope="col">{t('priorityRules')}</th></tr></thead>
            <tbody>{names.map(name => <GroupRow key={name} name={name} editable={editable}
              group={Object.prototype.hasOwnProperty.call(draft.groups ?? {}, name) ? draft.groups![name] : undefined}
              change={g => {
                if (g) update({ groups: { ...draft.groups, [name]: g } });
                else {
                  const groups = { ...draft.groups };
                  delete groups[name];
                  update({ groups });
                }
              }} />)}</tbody>
          </table>
        </div>
      </section>
    </fieldset>
  </form>;
}

export function PatchPolicyScreen() {
  const policy = useApi<PatchPolicy>('/policy');
  const { hosts } = useManager();
  return policy.error ? <ErrorState error={policy.error} onRetry={policy.reload} /> : !policy.data ? <Loading /> : <>
    {hosts.error && <ErrorState error={hosts.error} onRetry={hosts.reload} />}
    <PatchPolicyForm saved={policy.data} onSave={policy.replace} hosts={hosts.data ?? []} />
  </>;
}
