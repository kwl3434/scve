import { useEffect, useId, useState, type FormEvent } from 'react';
import { api } from '../api';
import { useI18n } from '../i18n';
import { useRole, useToast } from '../context';
import { canAdminister } from '../permissions';
import { errorText, formatDateUtc } from '../format';
import type { ExceptionItem, Host } from '../types';
import { FormError, Modal } from './ui';

const DAY = 86400000;
const EXPIRY_CHOICES = [7, 14, 30, 90];

/** Adds a time-limited exception (POST /exceptions). */
export function ExceptionModal({
  cve,
  hosts,
  defaultHostId,
  onClose,
  onSaved,
}: {
  cve?: string;
  hosts: Host[];
  defaultHostId?: number | null;
  onClose: () => void;
  onSaved: (x: ExceptionItem) => void;
}) {
  const { t } = useI18n();
  const role = useRole();
  const toast = useToast();
  const admin = canAdminister(role);
  const formId = useId();
  const [cveId, setCveId] = useState(cve ?? '');
  const initialScope =
    defaultHostId !== undefined && defaultHostId !== null
      ? String(defaultHostId)
      : admin
        ? ''
        : hosts[0]
          ? String(hosts[0].id)
          : '';
  const [scope, setScope] = useState(initialScope);
  // Remediators must pick one of their hosts; the list may arrive after opening.
  useEffect(() => {
    if (!admin && scope === '' && hosts[0]) setScope(String(hosts[0].id));
  }, [admin, scope, hosts]);
  const [days, setDays] = useState(30);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const now = Date.now();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    const id = cveId.trim();
    if (!id || !reason.trim() || (!admin && scope === '')) {
      setError(t('err400'));
      return;
    }
    setBusy(true);
    setError('');
    try {
      const saved = await api.post<ExceptionItem>('/exceptions', {
        cve_id: id,
        host_id: scope === '' ? null : Number(scope),
        reason: reason.trim(),
        until: new Date(Date.now() + days * DAY).toISOString(),
      });
      toast.show(t('toastExceptionMarked', { cve: id }));
      onSaved(saved);
    } catch (err) {
      setError(errorText(err, t));
      setBusy(false);
    }
  };

  return (
    <Modal
      title={cve ? t('modalExceptionTitle', { cve }) : t('modalExceptionNewTitle')}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            {t('modalCancel')}
          </button>
          <button type="submit" form={formId} className="btn btn-primary" disabled={busy || !reason.trim() || !cveId.trim()}>
            {busy ? t('saving') : t('modalExceptionConfirm')}
          </button>
        </>
      }
    >
      <form id={formId} className="modal-body-form" onSubmit={submit} noValidate>
        <p className="modal-text">{t('modalExceptionBody')}</p>
        {!cve ? (
          <div className="form-field">
            <label className="form-label" htmlFor={`${formId}-cve`}>
              {t('modalCveLabel')}
            </label>
            <input
              id={`${formId}-cve`}
              className="input-field full mono"
              value={cveId}
              onChange={(e) => setCveId(e.target.value)}
              placeholder={t('cveSearchPlaceholder')}
              autoComplete="off"
              required
            />
          </div>
        ) : null}
        <div className="form-field">
          <label className="form-label" htmlFor={`${formId}-scope`}>
            {t('modalScopeLabel')}
          </label>
          <select
            id={`${formId}-scope`}
            className="select-compact"
            value={scope}
            onChange={(e) => setScope(e.target.value)}
          >
            {admin ? <option value="">{t('scopeAllHosts')}</option> : null}
            {hosts.map((h) => (
              <option key={h.id} value={String(h.id)}>
                {h.hostname}
              </option>
            ))}
          </select>
          {!admin ? <span className="form-hint">{t('scopeAllHostsAdminOnly')}</span> : null}
        </div>
        <div className="form-field">
          <label className="form-label" htmlFor={`${formId}-days`}>
            {t('modalExpiryLabel')}
          </label>
          <select
            id={`${formId}-days`}
            className="select-compact"
            value={String(days)}
            onChange={(e) => setDays(Number(e.target.value))}
          >
            {EXPIRY_CHOICES.map((d) => (
              <option key={d} value={String(d)}>
                {t('expiryDays', { days: d, date: formatDateUtc(now + d * DAY) })}
              </option>
            ))}
          </select>
        </div>
        <div className="form-field">
          <label className="form-label" htmlFor={`${formId}-reason`}>
            {t('modalReasonLabel')}
          </label>
          <textarea
            id={`${formId}-reason`}
            className="textarea-field"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder={t('modalReasonPlaceholder')}
            required
          />
        </div>
        <FormError message={error} />
      </form>
    </Modal>
  );
}
