import { useId, useState, type FormEvent } from 'react';
import { api, ApiError, setCsrfToken } from '../api';
import { useSession, useToast } from '../context';
import { errorText } from '../format';
import { useI18n } from '../i18n';
import type { Session } from '../types';
import { TwoFactorDialog } from './TwoFactor';
import { FormError, Modal } from './ui';

/** What the signed-in person can change about the own account. */
export function AccountDialog({ onClose }: { onClose: () => void }) {
  const { t } = useI18n();
  const { session } = useSession();
  const toast = useToast();
  const id = useId();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [repeat, setRepeat] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [twoFactor, setTwoFactor] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    if (next !== repeat) {
      setError(t('accountMismatch'));
      return;
    }
    setBusy(true);
    setError('');
    try {
      const s = await api.post<Session>('/me/password', { current, new: next });
      setCsrfToken(s.csrf_token);
      toast.show(t('accountPasswordChanged'));
      onClose();
    } catch (err) {
      if (err instanceof ApiError && err.message === 'wrong_password') setError(t('accountWrongPassword'));
      else setError(errorText(err, t));
      setBusy(false);
    }
  };

  const field = (name: string, label: string, value: string, set: (v: string) => void, complete: string, hint?: string) => (
    <div className="form-field">
      <label className="form-label" htmlFor={`${id}-${name}`}>
        {label}
      </label>
      <input
        id={`${id}-${name}`}
        className="input-field full"
        type="password"
        autoComplete={complete}
        value={value}
        onChange={(e) => set(e.target.value)}
        aria-describedby={hint ? `${id}-${name}-hint` : undefined}
        required
      />
      {hint ? (
        <span id={`${id}-${name}-hint`} className="form-hint">
          {hint}
        </span>
      ) : null}
    </div>
  );

  if (twoFactor) return <TwoFactorDialog onClose={onClose} />;

  return (
    <Modal
      title={t('accountTitle')}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            {t('modalCancel')}
          </button>
          <button type="submit" form={id} className="btn btn-primary" disabled={busy || !current || !next || !repeat}>
            {t('accountChangePassword')}
          </button>
        </>
      }
    >
      <section className="account-two-factor" aria-label={t('twoFactorTitle')}>
        <div>
          <strong>{t('twoFactorTitle')}</strong>
          <p className="form-hint">{t(session.two_factor ? 'twoFactorIsOn' : 'twoFactorIsOff')}</p>
        </div>
        <button type="button" className="btn btn-sm" onClick={() => setTwoFactor(true)}>
          {t(session.two_factor ? 'twoFactorTurnOff' : 'twoFactorTurnOn')}
        </button>
      </section>
      <form id={id} className="modal-body-form" onSubmit={submit} noValidate>
        {/* Password managers need the name to save the new password. */}
        <input type="text" autoComplete="username" value={session.name} readOnly hidden />
        {field('current', t('accountCurrent'), current, setCurrent, 'current-password')}
        {field('new', t('accountNew'), next, setNext, 'new-password', t('passwordRule'))}
        {field('repeat', t('accountRepeat'), repeat, setRepeat, 'new-password')}
        <p className="form-hint">{t('accountEffect')}</p>
        <FormError message={error} />
      </form>
    </Modal>
  );
}
