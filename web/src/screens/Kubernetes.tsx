import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { api, ApiError } from '../api';
import { useManager, useRole, useSession, useToast } from '../context';
import { errorText, formatUtc, relativeTime } from '../format';
import { useApi } from '../hooks';
import { useI18n, type I18nValue, type MessageKey } from '../i18n';
import { GATEWAY_PROBLEM_KEYS, own } from '../keys';
import { deploymentResult, deployRefusal, kubeText, needsRepair, normalizeImage, overdue, repository, savedMisplaced, silent, stepName,
  durationMs, storeMisplaced, UNHEALTHY, undoRefusal, unfinished, validImage, type Target } from '../kubernetes';
import { eventTime } from '../patch';
import { canWrite } from '../permissions';
import { navigate, pathFor } from '../router';
import type { Cluster, Deployment } from '../types';
import { PrioCluster } from '../components/Badges';
import { Icon } from '../components/Icon';
import { ActionDialog } from '../components/PatchActions';
import { EmptyState, ErrorState, FormError, Loading, Modal, PageHeader, ReadOnlyNote } from '../components/ui';

const IDLE = 30000;
const WATCHING = 5000;
const ROWS = 50;
const HISTORY = 20;
const MAX_HISTORY = 1000;
const WAIT_MINUTES = [1, 5, 10, 20, 30, 60];
const SOAK_MINUTES = [0, 1, 5, 10, 30, 60];

const SETUP_COMMAND = 'sudo scve agent kubernetes --kubeconfig /etc/scve/kubeconfig';
const ALLOW_COMMAND = 'sudo scve agent allow-deploy on';

/** Two gateways can have the same host name and context. Only the id tells them apart. */
const gatewayName = (g: { host_id: number | null; hostname: string; context: string }, t: I18nValue['t']) =>
  [g.hostname, g.context, g.host_id && t('hostFallback', { id: g.host_id })].filter(Boolean).join(' · ');
const show = (id: number) => navigate(pathFor('kubernetes', id));

/** Asks every 5 seconds while a deployment is unfinished. */
function useWatched<T>(path: string | null, watch: (data: T) => boolean) {
  const [refresh, setRefresh] = useState(IDLE);
  const res = useApi<T>(path, refresh);
  const watching = res.data !== undefined && watch(res.data);
  useEffect(() => setRefresh(watching ? WATCHING : IDLE), [watching]);
  return res;
}

function Notice({ warn, children }: { warn?: boolean; children: ReactNode }) {
  return <div className={`status-banner data-notice${warn ? ' is-warn' : ''}`} role="status">
    <div className="banner-text"><Icon name={warn ? 'alert' : 'info'} size={15} /><div>{children}</div></div>
  </div>;
}

function Setup() {
  const { t } = useI18n();
  return <section className="surface-card">
    <div className="card-header"><h2 className="card-title">{t('kubeSetupTitle')}</h2></div>
    <div className="card-body patch-heading">
      <p className="modal-text">{t('kubeSetupBody')}</p>
      <span className="form-label">{t('kubeSetupRead')}</span>
      <code className="command-box">{SETUP_COMMAND}</code>
      <span className="form-label">{t('kubeSetupDeploy')}</span>
      <code className="command-box">{ALLOW_COMMAND}</code>
    </div>
  </section>;
}

function GatewayNotices({ cluster: c }: { cluster: Cluster }) {
  const { t } = useI18n();
  const quiet = silent(c);
  const problem = own(GATEWAY_PROBLEM_KEYS, c.problem);
  return <>
    {(quiet || c.problem) && <Notice warn>
      {quiet && <>
        <strong>{t('gatewaySilent', { host: c.hostname, time: formatUtc(c.reported_at) })}</strong>
        <p>{t('gatewaySilentHint')}</p>
      </>}
      {c.problem && <>
        <strong>{t('gatewayProblem', { host: c.hostname })}</strong>
        <p>{problem ? t(problem) : c.problem}</p>
      </>}
      <p>{c.listed_at ? t('kubeListAge', { time: formatUtc(c.listed_at), ago: relativeTime(c.listed_at, t) }) : t('kubeNoList')}</p>
    </Notice>}
    {!c.allow_deploy && <Notice>
      <strong>{t('deployOff', { host: c.hostname })}</strong>
      <p>{t('deployOffHint')}</p>
      <code className="command-box">{ALLOW_COMMAND}</code>
    </Notice>}
  </>;
}

function WorkloadAction({ cluster: c, workload: w, container, onDeploy }: Target & { onDeploy: (target: Target) => void }) {
  const { t } = useI18n();
  const writable = canWrite(useRole());
  const { stopped } = useManager();
  const running = w.deployment?.id;
  const refusal = w.refusal ? kubeText(w.refusal, t, w.params)
    : validImage(container.image) ? '' : kubeText('kube.reason.image', t, [container.image]);
  // The notices above say why nothing can start through this gateway.
  const closed = !writable || stopped || !c.allow_deploy || silent(c) || running;
  // A new image can be the repair of a workload that is not healthy.
  const deploy = !closed && (!refusal || w.refusal === UNHEALTHY) && <button className="btn btn-sm" aria-haspopup="dialog"
    onClick={() => onDeploy({ cluster: c, workload: w, container })}>{t('deployImage')}</button>;
  if (refusal || running) return <div className="cell-stack">
    {refusal && <span className="small secondary">{refusal}</span>}
    {running && <button className="link-btn" onClick={() => show(running)}>{t('deployInProgress', { id: running })}</button>}
    {deploy}
  </div>;
  return deploy || <>{t('dash')}</>;
}

function Workloads({ cluster: c, picker, onDeploy }: {
  cluster: Cluster; picker: ReactNode; onDeploy: (target: Target) => void;
}) {
  const { t } = useI18n();
  const [search, setSearch] = useState('');
  const [onlyFindings, setOnlyFindings] = useState(false);
  const [limit, setLimit] = useState(ROWS);
  const rows = c.workloads.flatMap(workload => workload.containers.map(container => ({ workload, container })));
  const affected = rows.filter(({ container: { findings: f } }) => f && f.urgent + f.high + f.normal > 0);
  const q = search.trim().toLowerCase();
  const shown = (onlyFindings ? affected : rows).filter(({ workload: w, container }) =>
    [w.namespace, w.kind, w.name, container.name, container.image].join(' ').toLowerCase().includes(q));
  return <section className="surface-card" aria-label={t('kubeWorkloads')}>
    <div className="card-header">
      <div>
        <h2 className="card-title">{t('kubeWorkloads')}</h2>
        <p className="card-subtitle">{gatewayName(c, t)}{c.listed_at && ' · ' + relativeTime(c.listed_at, t)}</p>
      </div>
      <div className="toolbar">
        <div className="toolbar-search">
          {picker}
          <input type="search" className="input-field" value={search} onChange={e => setSearch(e.target.value)}
            placeholder={t('kubeSearch')} aria-label={t('kubeSearch')} />
        </div>
        <div className="filter-pills">
          <button className="pill-btn" aria-pressed={!onlyFindings} onClick={() => setOnlyFindings(false)}>
            {t('filterAllAssets', { n: rows.length })}</button>
          <button className="pill-btn" aria-pressed={onlyFindings} onClick={() => setOnlyFindings(true)}>
            {t('kubeWithFindings', { n: affected.length })}</button>
        </div>
      </div>
      {rows.some(({ container }) => !container.findings) && <span className="form-hint">{t('kubeNotKnownHint')}</span>}
    </div>
    {!shown.length ? <EmptyState>{t(c.listed_at ? 'emptyWorkloads' : 'kubeNoList')}</EmptyState> : <div className="table-wrap">
      <table className="data-table kube-table">
        <thead><tr>
          <th scope="col">{t('kubeColWorkload')}</th><th scope="col">{t('kubeColNamespace')}</th>
          <th scope="col">{t('kubeColImage')}</th><th scope="col">{t('colOpenFindings')}</th>
          <th scope="col">{t('kubeColPods')}</th><th scope="col">{t('colAction')}</th>
        </tr></thead>
        <tbody>{shown.slice(0, limit).map(({ workload: w, container }) =>
          <tr key={[w.namespace, w.kind, w.name, container.name].join('/')}>
            <th scope="row">{w.name}<div className="cell-sub">{w.kind} · {container.name}</div></th>
            <td>{w.namespace}</td>
            <td className="mono kube-image">{container.image}</td>
            <td>{container.findings ? <PrioCluster {...container.findings} /> :
              <span className="badge badge-neutral"><Icon name="info" size={12} />{t('kubeNotKnown')}</span>}</td>
            <td className="num">{w.available} / {w.wanted}</td>
            <td className="kube-action"><WorkloadAction cluster={c} workload={w} container={container} onDeploy={onDeploy} /></td>
          </tr>)}</tbody>
      </table>
    </div>}
    {shown.length > limit && <button className="btn" onClick={() => setLimit(limit + ROWS)}>{t('showMoreRows')}</button>}
  </section>;
}

function DeployDialog({ target, clusters, onChecked, onClose, onFailed }: {
  target: Target; clusters: Cluster[]; onChecked: (list: Cluster[]) => void; onClose: () => void; onFailed: () => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const { stopped, rememberMisplaced } = useManager();
  // The stop can come while a request of the submission is on its way.
  const stop = useRef(stopped);
  stop.current = stopped;
  const id = useId();
  const { cluster, workload: w, container } = target;
  const [image, setImage] = useState(container.image);
  const [again, setAgain] = useState(false);
  const [confirmed, setConfirmed] = useState('');
  const [repair, setRepair] = useState(false);
  const [wait, setWait] = useState(10);
  const [soak, setSoak] = useState(5);
  const [comment, setComment] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const next = image.trim();
  const valid = validImage(next);
  const same = valid && normalizeImage(next) === normalizeImage(container.image);
  // The check mark counts for this one repository, not for a later input.
  const other = !again && valid && repository(next) !== repository(container.image) ? repository(next) : '';
  const refusal = deployRefusal(target, clusters, stopped, again);
  const broken = needsRepair(target, clusters);
  const ready = !refusal && (!broken || repair) && (again || (valid && !same && (!other || confirmed === other)));
  const hint = again ? '' : !valid ? t('deployImageInvalid') : same ? t('deployErrSame') : '';
  const cancel = () => { if (!busy) onClose(); };
  const failed = (message: string) => {
    setError(message);
    setBusy(false);
    onFailed();
  };

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy || !ready) return;
    setBusy(true);
    setError('');
    try {
      // The request names the gateway, not the cluster behind it. Ask now which
      // one that is: the list on the screen can be older.
      const latest = await api.get<Cluster[]>('/clusters');
      if (deployRefusal(target, latest, stop.current, again) || (needsRepair(target, latest) && !repair)) {
        onChecked(latest);
        setBusy(false);
        return;
      }
      const d = await api.post<Deployment>('/deployments', {
        host_id: cluster.host_id, namespace: w.namespace, kind: w.kind, name: w.name, container: container.name,
        expected: container.image, image: again ? '' : next, timeout: wait + 'm', soak: soak + 'm',
        comment: comment.trim(), other_repository: !!other, repair: needsRepair(target, latest),
      });
      if (d.context === cluster.context) {
        toast.show(t('deployStarted', { id: d.id }));
      } else {
        // Warn while cancellation is still pending. Keep the result across navigation.
        const wrong = { chosen: cluster.context, got: d.context };
        setError(t('deployWrongCluster', wrong) + ' ' + t('deployWrongCancelling'));
        const error = await api.post<Deployment>(`/deployments/${d.id}/cancel`, {}).then(() => undefined,
          (e: unknown) => e instanceof ApiError ? { status: e.status, code: e.message } : { status: 0, code: '' });
        rememberMisplaced(d.id, { ...wrong, error });
      }
      show(d.id);
    } catch (err) {
      failed(errorText(err, t));
    }
  }

  return <Modal title={`${t('deployImage')} · ${w.name}`} onClose={cancel} footer={<>
    <button type="button" className="btn" disabled={busy} onClick={cancel}>{t('modalCancel')}</button>
    <button type="submit" form={id} className="btn btn-primary" disabled={busy || !ready}>
      {t(busy ? 'saving' : 'deployNow')}
    </button>
  </>}>
    <form id={id} className="modal-body-form" onSubmit={submit} noValidate>
      <p className="modal-text">{t('deployExplain', { name: w.name })}</p>
      <div className="meta-item">
        <span className="meta-label">{t('deployCurrentImage')}</span>
        <span className="mono break">{container.image}</span>
        <span className="cell-sub">{gatewayName(cluster, t)} · {w.namespace} · {w.kind} · {container.name}</span>
      </div>
      <div className="form-field">
        <label className="form-label" htmlFor={id + '-image'}>{t('deployNewImage')}</label>
        <input id={id + '-image'} className="input-field full mono" value={again ? container.image : image}
          onChange={e => setImage(e.target.value)} disabled={busy || again} autoComplete="off" spellCheck={false}
          aria-invalid={!again && !valid} aria-describedby={hint ? id + '-hint' : undefined} />
        {hint && <span className="form-hint" id={id + '-hint'}>{hint}</span>}
      </div>
      {container.always && <label className="check-item">
        <input type="checkbox" checked={again} disabled={busy}
          onChange={e => { setAgain(e.target.checked); setError(''); }} />
        {t('deployAgain')}
      </label>}
      {other && <div className="secret-box">
        <span className="small">{t('deployOtherHint')}</span>
        <label className="check-item">
          <input type="checkbox" checked={confirmed === other} disabled={busy}
            onChange={e => setConfirmed(e.target.checked ? other : '')} />
          <span className="break">{t('deployOtherRepository', { repo: other })}</span>
        </label>
      </div>}
      {broken && !refusal && <div className="secret-box">
        <span className="small">{t('deployRepairHint')}</span>
        <label className="check-item">
          <input type="checkbox" checked={repair} disabled={busy} onChange={e => setRepair(e.target.checked)} />
          {t('deployRepair')}
        </label>
      </div>}
      <div className="form-grid">
        <div className="form-field">
          <label className="form-label" htmlFor={id + '-wait'}>{t('deployTimeout')}</label>
          <select id={id + '-wait'} className="select-compact" value={wait} disabled={busy} onChange={e => setWait(Number(e.target.value))}>
            {WAIT_MINUTES.map(n => <option key={n} value={n}>{t('minutesValue', { n })}</option>)}
          </select>
        </div>
        <div className="form-field">
          <label className="form-label" htmlFor={id + '-soak'}>{t('deploySoak')}</label>
          <select id={id + '-soak'} className="select-compact" value={soak} disabled={busy} onChange={e => setSoak(Number(e.target.value))}>
            {SOAK_MINUTES.map(n => <option key={n} value={n}>{t('minutesValue', { n })}</option>)}
          </select>
        </div>
      </div>
      <div className="form-field">
        <label className="form-label" htmlFor={id + '-note'}>{t('deployComment')}</label>
        <textarea id={id + '-note'} className="textarea-field" rows={2} value={comment} disabled={busy}
          onChange={e => setComment(e.target.value)} />
      </div>
      <FormError message={refusal && !busy ? t(refusal) : error} />
    </form>
  </Modal>;
}

function DeploymentBadge({ d }: { d: Deployment }) {
  const { t } = useI18n();
  const { tone, icon, label } = deploymentResult(d);
  return <span className={`badge badge-${tone}`}><Icon name={icon} size={12} />{t(label)}</span>;
}

/** The same image twice was a request for the same tag. Only "done" says that it was pulled. */
function sameTag(d: Deployment): MessageKey | null {
  if (d.action !== 'redeploy' || d.before_image !== d.image) return null;
  return d.state === 'done' ? 'deploySameTag' : 'deploySameTagAsked';
}

function Images({ d }: { d: Deployment }) {
  const { t } = useI18n();
  const again = sameTag(d);
  if (d.before_image === d.image) return <div className="version-chain">
    <span className="ver-pill">{d.image}</span>{again && t(again)}
  </div>;
  const mark = d.state !== 'rolled-back' ? '' : d.action === 'undo' ? ' is-restored' : ' is-failed';
  return <div className="version-chain">
    <span className="ver-pill">{d.before_image}</span> → <span className={'ver-pill' + mark}>{d.image}</span>
  </div>;
}

function History({ list, limit, onMore }: { list: Deployment[]; limit: number; onMore: () => void }) {
  const { t } = useI18n();
  return <section className="surface-card" aria-label={t('deployHistory')}>
    <div className="card-header"><h2 className="card-title">{t('deployHistory')}</h2></div>
    {!list.length ? <EmptyState>{t('emptyDeployments')}</EmptyState> : <div className="table-wrap">
      <table className="data-table kube-table">
        <thead><tr>
          <th scope="col">{t('kubeColWorkload')}</th><th scope="col">{t('kubeColImage')}</th>
          <th scope="col">{t('colStatus')}</th><th scope="col">{t('deployStartedBy')}</th>
        </tr></thead>
        <tbody>{list.map(d => <tr key={d.id}>
          <th scope="row">
            <button className="link-btn" onClick={() => show(d.id)}>#{d.id} · {d.name}</button>
            <div className="cell-sub">{d.namespace} · {gatewayName(d, t)}</div>
          </th>
          <td className="kube-image"><Images d={d} />
            {d.undo_of && <div className="cell-sub">{t('deployUndoOf', { id: d.undo_of })}</div>}</td>
          <td><DeploymentBadge d={d} /></td>
          <td>{d.created_by || t('dash')}<div className="cell-sub mono">{formatUtc(d.created_at)}</div></td>
        </tr>)}</tbody>
      </table>
    </div>}
    {list.length >= limit && limit < MAX_HISTORY &&
      <button className="btn" onClick={onMore}>{t('showMoreRows')}</button>}
  </section>;
}

export function KubernetesScreen() {
  const { t } = useI18n();
  const role = useRole();
  const { gatewayId, setGatewayId } = useManager();
  const [refresh, setRefresh] = useState(IDLE);
  const [limit, setLimit] = useState(HISTORY);
  const [target, setTarget] = useState<Target>();
  const clusters = useApi<Cluster[]>('/clusters', refresh);
  const history = useApi<Deployment[]>('/deployments?limit=' + limit, refresh);
  const list = clusters.data ?? [];

  // An unfinished deployment can be older than the loaded history. Then only its workload shows it.
  const watching = !!history.data?.some(unfinished) || list.some(c => c.workloads.some(w => w.deployment));
  useEffect(() => setRefresh(watching ? WATCHING : IDLE), [watching]);

  // Stay with the gateway on the screen. The order of the list can change, and a gateway can go away.
  const first = list[0]?.host_id;
  useEffect(() => {
    if (gatewayId === undefined && first !== undefined) setGatewayId(first);
  }, [gatewayId, first, setGatewayId]);
  const cluster = list.find(c => c.host_id === (gatewayId ?? first));
  const picker = (list.length > 1 || !cluster) &&
    <select className="select-compact" aria-label={t('kubeCluster')} value={cluster?.host_id ?? ''}
      onChange={e => setGatewayId(Number(e.target.value))}>
      {!cluster && <option value="" disabled>{t('kubeChooseCluster')}</option>}
      {list.map(c => <option key={c.host_id} value={c.host_id}>{gatewayName(c, t)}</option>)}
    </select>;

  return <>
    <PageHeader title={t('navKubernetes')} subtitle={t('kubeHint')} actions={
      <button className="btn" onClick={() => { clusters.reload(); history.reload(); }}>{t('refreshPlans')}</button>} />
    {!canWrite(role) && <ReadOnlyNote />}
    {clusters.error ? <ErrorState error={clusters.error} onRetry={clusters.reload} /> : !clusters.data && <Loading />}
    {clusters.data && !list.length && <Setup />}
    {!!list.length && !cluster && <>
      <Notice warn><strong>{t('kubeGatewayGone')}</strong></Notice>
      <div>{picker}</div>
    </>}
    {cluster && <>
      <GatewayNotices cluster={cluster} />
      <Workloads key={cluster.host_id} cluster={cluster} onDeploy={setTarget} picker={picker} />
    </>}
    {history.error && <ErrorState error={history.error} onRetry={history.reload} />}
    {history.data && <History list={history.data} limit={limit}
      onMore={() => setLimit(Math.min(limit + HISTORY, MAX_HISTORY))} />}
    {target && <DeployDialog target={target} clusters={list} onChecked={clusters.replace}
      onClose={() => setTarget(undefined)} onFailed={clusters.reload} />}
  </>;
}

function DeploymentActions({ d, reload }: { d: Deployment; reload: () => void }) {
  const { t } = useI18n();
  const toast = useToast();
  const { stopped } = useManager();
  const writable = canWrite(useRole());
  const [action, setAction] = useState<'undo' | 'cancel' | 'giveUp'>();
  const clusters = useWatched<Cluster[]>(writable && d.can_undo ? '/clusters' : null,
    list => undoRefusal(d, list, stopped) === 'deployUndoWait');
  const refusal = clusters.data && undoRefusal(d, clusters.data, stopped);
  const why = refusal ? t(refusal) : !clusters.data && clusters.error ? errorText(clusters.error, t) : '';
  const allowed = { undo: d.can_undo && refusal === '', cancel: d.state === 'sent', giveUp: overdue(d) };
  const close = () => setAction(undefined);
  if (!writable) return null;
  const end = async () => {
    await api.post<Deployment>(`/deployments/${d.id}/cancel`, {});
    toast.show(t('deployClosed', { id: d.id }));
    reload();
  };
  return <>
    {d.can_undo && why && <span className="small secondary kube-refusal">{why}</span>}
    {allowed.undo && <button className="btn btn-sm" onClick={() => setAction('undo')}>
      <Icon name="rollback" size={13} />{t('deployUndo')}</button>}
    {allowed.cancel && <button className="btn btn-sm btn-danger-text" onClick={() => setAction('cancel')}>{t('deployCancel')}</button>}
    {allowed.giveUp && <button className="btn btn-sm btn-danger-text" onClick={() => setAction('giveUp')}>{t('deployGiveUp')}</button>}
    {action === 'undo' && allowed.undo && <ActionDialog title={`${t('deployUndo')} · #${d.id}`}
      description={t('deployUndoBody', { name: d.name, image: d.before_image })}
      confirm={t('deployUndo')} reason="optional" close={close}
      submit={async comment => {
        const next = await api.post<Deployment>(`/deployments/${d.id}/undo`, { comment });
        toast.show(t('deployStarted', { id: next.id }));
        show(next.id);
      }} />}
    {action === 'cancel' && allowed.cancel && <ActionDialog title={`${t('deployCancel')} · #${d.id}`}
      description={t('deployCancelBody')} confirm={t('deployCancel')} danger close={close} submit={end} />}
    {action === 'giveUp' && allowed.giveUp && <ActionDialog title={`${t('deployGiveUp')} · #${d.id}`}
      description={t('deployGiveUpBody')} confirm={t('deployGiveUp')} danger close={close} submit={end} />}
  </>;
}

/** The current session can warn immediately, even while the detail is unavailable. */
function WrongCluster({ id, deployment }: { id: string; deployment?: Deployment }) {
  const { t } = useI18n();
  const { session } = useSession();
  const current = useManager().misplaced[id];
  useEffect(() => {
    if (current) storeMisplaced(session, Number(id), current);
  }, [session, id, current]);
  const wrong = current ?? (deployment && savedMisplaced(session, deployment));
  if (!wrong) return null;
  const state = deployment?.state;
  const { chosen, got, error } = wrong;
  const why = error ? errorText(new ApiError(error.status, error.code), t) : '';
  const cancelled = !why || state === 'cancelled';
  const ended = state && state !== 'sent' && state !== 'running';
  return <div className={cancelled ? 'status-banner is-warn' : 'rollout-failure-box'} role={cancelled ? 'status' : 'alert'}>
    <Icon name="alert" />
    <div className="rollout-failure-text">
      <strong>{t('deployWrongCluster', { got, chosen })}</strong>
      {cancelled ? <span>{t('deployWrongCancelled')}</span> : ended ? <span>{t('deployWrongEnded')}</span> : <>
        {state && <span>{t(state === 'sent' ? 'deployWrongWaiting' : 'deployWrongRunning', { got })}</span>}
        <span>{t('deployWrongNotCancelled', { error: why })}</span>
      </>}
    </div>
  </div>;
}

function Outcome({ d }: { d: Deployment }) {
  const { t } = useI18n();
  const { tone, icon, text } = deploymentResult(d);
  const bad = tone === 'urgent';
  return <div className={bad ? 'rollout-failure-box' : `status-banner${tone === 'ok' ? ' is-ok' : ''}`} role={bad ? 'alert' : 'status'}>
    <Icon name={icon} />
    <div className="rollout-failure-text">
      <strong>{t(text, { time: formatUtc(d.not_after), id: d.undone_by ?? '', n: d.ahead ?? 0 })}</strong>
      {d.reason && <span className="rollout-failure-detail">{kubeText(d.reason, t, d.params)}</span>}
      {d.notes?.map(note => <span className="rollout-failure-detail" key={note}>{kubeText(note, t)}</span>)}
      {d.state === 'rollback-failed' && <span className="rollout-failure-detail">{t('deployBackFailedHint')}</span>}
      {d.repair && d.reason === 'job.reason.malformed' && <span className="rollout-failure-detail">{t('deployRepairOld')}</span>}
    </div>
  </div>;
}

function Steps({ d }: { d: Deployment }) {
  const { t } = useI18n();
  const events = d.events ?? [];
  const steps = [
    { time: d.created_at, state: '', title: t('deployStepStarted', { by: d.created_by || t('dash') }), detail: '' },
    ...(d.started_at ? [{ time: d.started_at, state: '', title: t('deployStepClaimed'), detail: '' }] : []),
    // A reason is repeated in the steps that follow from it.
    ...events.map((e, i) => ({ time: e.time, state: e.state, title: stepName(e.state, t),
      detail: e.key && e.key !== events[i - 1]?.key ? kubeText(e.key, t, e.params) : '' })),
  ];
  return <ol className="host-timeline">
    {steps.map((step, i) => {
      const [tone, icon] = ['refused', 'rollback-failed'].includes(step.state) ? ['failed', 'alert']
        : unfinished(d) && i === steps.length - 1 ? ['running', 'clock']
        : d.action !== 'undo' && ['rolling-back', 'rolled-back'].includes(step.state) ? ['rollback', 'rollback']
        : ['passed', 'check'];
      return <li className={`tl-step is-${tone}`} key={i}>
        <span className="tl-marker"><Icon name={icon} size={14} /></span>
        <div className="tl-content">
          <div className="tl-head">
            <strong className="tl-title">{step.title}</strong>
            <time className="tl-time" dateTime={step.time}>{eventTime(step.time)}</time>
          </div>
          {step.detail && <div className="tl-detail">{step.detail}</div>}
        </div>
      </li>;
    })}
  </ol>;
}

export function DeploymentDetail({ id }: { id: string }) {
  const { t } = useI18n();
  // The API also takes seconds. Show those as they are.
  const minutes = (v: string) => {
    const n = durationMs(v) / 60_000;
    return Number.isInteger(n) ? t('minutesValue', { n }) : v;
  };
  const known = /^\d+$/.test(id);
  const detail = useWatched<Deployment>(known ? '/deployments/' + id : null, unfinished);
  const hidden = detail.error?.status === 403 || detail.error?.status === 404;
  const d = hidden ? undefined : detail.data;
  const host = d?.host_id;
  const again = d && sameTag(d);
  return <>
    <PageHeader title={t('deployDetail')} actions={<button className="btn" onClick={() => navigate(pathFor('kubernetes'))}>
      <Icon name="chevLeft" size={14} />{t('navKubernetes')}</button>} />
    {known && !hidden && <WrongCluster id={id} deployment={d} />}
    {!known && <EmptyState>{t('err404')}</EmptyState>}
    {detail.error ? <ErrorState error={detail.error} onRetry={detail.reload} /> : known && !d && <Loading />}
    {d && <>
      <article className={`rollout-card${deploymentResult(d).tone === 'urgent' ? ' is-failed' : ''}`}>
        <div className="rollout-card-head">
          <div className="patch-heading">
            <div className="upgrade-badges">
              <DeploymentBadge d={d} />
              <span className="muted small">#{d.id}</span>
              {d.undo_of && <button className="link-btn small" onClick={() => show(d.undo_of!)}>{t('deployUndoOf', { id: d.undo_of })}</button>}
              {d.undone_by && <button className="link-btn small" onClick={() => show(d.undone_by!)}>{t('deployUndoneBy', { id: d.undone_by })}</button>}
            </div>
            <h2 className="approval-title">{d.namespace} / {d.name}</h2>
            <span className="small muted">{d.kind} · {d.container}</span>
          </div>
          <div className="rollout-controls"><DeploymentActions d={d} reload={detail.reload} /></div>
        </div>
        <div className="rollout-card-body">
          <Outcome d={d} />
          <div className="kv-grid">
            <div className="meta-item"><span className="meta-label">{t('deployBefore')}</span>
              <span className="mono break">{d.before_image}</span></div>
            <div className="meta-item"><span className="meta-label">{t(d.action === 'undo' ? 'deployPutBack' : 'deployNewImage')}</span>
              <span className="mono break">{d.image}</span>
              {again && <span className="cell-sub">{t(again)}</span>}</div>
            <div className="meta-item"><span className="meta-label">{t('deployStartedBy')}</span>
              <span>{d.created_by || t('dash')} · {formatUtc(d.created_at)}</span></div>
            <div className="meta-item"><span className="meta-label">{t('deployGateway')}</span>
              {host ? <button className="link-btn" onClick={() => navigate(pathFor('assets', host))}>{gatewayName(d, t)}</button>
                : <span>{gatewayName(d, t)}</span>}</div>
            <div className="meta-item"><span className="meta-label">{t('deployWatch')}</span>
              <span>{t('deployWatchValue', { timeout: minutes(d.timeout), soak: minutes(d.soak) })}</span></div>
            {d.comment && <div className="meta-item"><span className="meta-label">{t('deployNote')}</span>
              <span className="break">{d.comment}</span></div>}
          </div>
        </div>
      </article>
      <section className="surface-card">
        <div className="card-header"><h2 className="card-title">{t('deploySteps')}</h2></div>
        <div className="card-body"><Steps d={d} /></div>
      </section>
    </>}
  </>;
}
