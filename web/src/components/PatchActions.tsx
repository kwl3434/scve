import { useState } from 'react';
import { api, ApiError } from '../api';
import { useRole, useToast } from '../context';
import { errorText } from '../format';
import { useI18n, type MessageKey } from '../i18n';
import { DEPLOY_ERROR_KEYS, own } from '../keys';
import { canWrite } from '../permissions';
import type { Plan, PlanState } from '../types';
import { FormError, Modal } from './ui';

type Action = 'approve' | 'schedule' | 'reject' | 'stop' | 'pause' | 'resume';
const actions: Partial<Record<PlanState, Action[]>> = {
  'needs-approval': ['approve', 'schedule', 'reject'],
  approved: ['pause', 'reject', 'stop'],
  running: ['pause', 'stop'],
  paused: ['resume', 'stop'],
  halted: ['stop'],
};

export function ActionDialog({ title, description, confirm, danger, reason, schedule, close, submit }: {
  title: string;
  description: string;
  confirm: string;
  danger?: boolean;
  reason?: 'required' | 'optional';
  schedule?: boolean;
  close: () => void;
  submit: (note: string, after?: string) => Promise<void>;
}) {
  const { t } = useI18n();
  const [note, setNote] = useState('');
  const [after, setAfter] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const when = Date.parse(after + 'Z');
  const invalid = (reason === 'required' && !note.trim()) || (schedule && !(when > Date.now()));
  const cancel = () => { if (!busy) close(); };
  async function save() {
    if (busy || invalid) return;
    setBusy(true);
    setError('');
    try {
      await submit(note.trim(), schedule ? new Date(when).toISOString() : undefined);
      close();
    } catch (e) {
      setError(e instanceof ApiError && e.status === 409 && !own(DEPLOY_ERROR_KEYS, e.message) ? t('planConflict') : errorText(e, t));
      setBusy(false);
    }
  }
  return (
    <Modal title={title} onClose={cancel} footer={<>
      <button className="btn" disabled={busy} onClick={cancel}>{t('modalCancel')}</button>
      <button className={danger ? 'btn btn-urgent' : 'btn btn-primary'} disabled={busy || invalid} onClick={save}>
        {busy ? t('saving') : confirm}
      </button>
    </>}>
      <p>{description}</p>
      {schedule && <div className="form-field">
        <div className="filter-pills">
          {[1, 24].map(hours => <button className="pill-btn" key={hours} disabled={busy}
            onClick={() => setAfter(new Date(Date.now() + hours * 3600000).toISOString().slice(0,16))}>
            {t('inHours', { hours })}
          </button>)}
        </div>
        <label className="form-label">{t('startAfter')}
          <input className="input-field full" type="datetime-local" required value={after}
            disabled={busy} onChange={e => setAfter(e.target.value)} />
        </label>
        {after && invalid && <FormError message={t('futureOnly')} />}
      </div>}
      {reason && <label className="form-label">{t(reason === 'required' ? 'modalReasonLabel' : 'optionalReason')}
        <textarea className="input-field full" rows={3} required={reason === 'required'}
          disabled={busy} value={note} onChange={e => setNote(e.target.value)} />
      </label>}
      <FormError message={error} />
    </Modal>
  );
}

const explanation: Record<Action, MessageKey> = {
  approve: 'approveBody', schedule: 'scheduleBody', reject: 'rejectBody',
  pause: 'pauseBody', resume: 'resumeBody', stop: 'stopBody',
};

export function PlanActions({ plan, refresh, retry = false }: { plan: Plan; refresh: () => void; retry?: boolean }) {
  const { t } = useI18n();
  const toast = useToast();
  const [action, setAction] = useState<Action>();
  const allowed = (actions[plan.state] ?? []).filter(a => !retry || a === 'schedule');
  const label = (a: Action) => t(retry ? 'scheduleRetry' : a);
  if (!canWrite(useRole())) return null;
  return <>
    {allowed.map(a => <button key={a} onClick={() => setAction(a)}
      className={`btn btn-sm ${a === 'approve' || a === 'resume' ? 'btn-primary' :
        a === 'reject' || a === 'stop' ? 'btn-danger-text' : ''}`}>{label(a)}</button>)}
    {action && allowed.includes(action) && <ActionDialog
      title={`${label(action)} · #${plan.id} · ${plan.package}`}
      description={t(retry ? 'retryPlanBody' : explanation[action], {
        id: plan.id, pkg: plan.package, n: plan.hosts.length, group: plan.group || t('dash'),
      })}
      confirm={t(action === 'schedule' ? 'approveScheduled' : action)}
      danger={action === 'stop' || action === 'reject'}
      reason={action === 'reject' ? 'required' : action === 'stop' ? 'optional' : undefined}
      schedule={action === 'schedule'} close={() => setAction(undefined)}
      submit={async (reason, start_after) => {
        const verb = action === 'schedule' ? 'approve' : action;
        const body = start_after ? { start_after } : reason ? { reason } : {};
        await api.post<Plan>(`/plans/${plan.id}/${verb}`, body);
        toast.show(t('planUpdated', { id: plan.id }));
        refresh();
      }} />}
  </>;
}
