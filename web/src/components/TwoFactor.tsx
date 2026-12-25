import { useId, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api';
import { useSession, useToast } from '../context';
import { copyText, errorText } from '../format';
import { useI18n } from '../i18n';
import type { TwoFactorSetup } from '../types';
import { QrCode } from './QrCode';
import { FormError, Modal } from './ui';

export function CodeField({
  id,
  value,
  onChange,
  hint,
}: {
  id: string;
  value: string;
  onChange: (v: string) => void;
  hint: string;
}) {
  const { t } = useI18n();
  return (
    <div className="form-field">
      <label className="form-label" htmlFor={id}>
        {t('twoFactorCode')}
      </label>
      <input
        id={id}
        className="input-field full"
        autoComplete="one-time-code"
        autoCapitalize="none"
        spellCheck={false}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        aria-describedby={`${id}-hint`}
        autoFocus
        required
      />
      <span id={`${id}-hint`} className="form-hint">
        {hint}
      </span>
    </div>
  );
}

/** Turns two-factor sign-in on in three steps (password, app, recovery codes), or off. */
export function TwoFactorDialog({ onClose }: { onClose: () => void }) {
  const { t } = useI18n();
  const { session, update } = useSession();
  const toast = useToast();
  const id = useId();
  const [turnOff] = useState(session.two_factor === true);
  const [current, setCurrent] = useState('');
  const [code, setCode] = useState('');
  const [setup, setSetup] = useState<TwoFactorSetup | null>(null);
  const [recovery, setRecovery] = useState<string[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      if (turnOff) {
        await api.post('/me/two-factor/off', { current, code });
        update({ two_factor: false });
        toast.show(t('twoFactorTurnedOff'));
        onClose();
        return;
      }
      if (!setup) {
        setSetup(await api.post<TwoFactorSetup>('/me/two-factor', { current }));
        setCurrent('');
      } else {
        const done = await api.put<{ recovery_codes: string[] }>('/me/two-factor', { code });
        update({ two_factor: true });
        setRecovery(done.recovery_codes);
      }
    } catch (err) {
      if (err instanceof ApiError && err.message === 'wrong_password') setError(t('accountWrongPassword'));
      else setError(errorText(err, t));
    }
    setBusy(false);
  };

  if (recovery) {
    return (
      <Modal
        title={t('twoFactorTitle')}
        onClose={onClose}
        keepOpen
        footer={
          <>
            <button
              key="copy"
              type="button"
              className="btn"
              autoFocus
              onClick={async () => toast.show(t((await copyText(recovery.join('\n'))) ? 'copied' : 'copyFailed'))}
            >
              {t('copy')}
            </button>
            <button type="button" className="btn btn-primary" onClick={onClose}>
              {t('twoFactorSaved')}
            </button>
          </>
        }
      >
        <div className="modal-body-form">
          <p role="status">{t('twoFactorRecovery')}</p>
          <ul className="recovery-codes" aria-label={t('twoFactorRecoveryLabel')}>
            {recovery.map((c) => (
              <li key={c}>
                <code>{c}</code>
              </li>
            ))}
          </ul>
        </div>
      </Modal>
    );
  }

  return (
    <Modal
      title={t('twoFactorTitle')}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            {t('modalCancel')}
          </button>
          <button
            type="submit"
            form={id}
            className={`btn ${turnOff ? 'btn-urgent' : 'btn-primary'}`}
            disabled={busy || (setup ? !code : !current || (turnOff && !code))}
          >
            {turnOff ? t('twoFactorTurnOff') : setup ? t('twoFactorTurnOn') : t('twoFactorNext')}
          </button>
        </>
      }
    >
      <form id={id} className="modal-body-form" onSubmit={submit} noValidate>
        {setup ? (
          <>
            <p>{t('twoFactorScan')}</p>
            <QrCode rows={setup.qr} label={t('twoFactorQr')} />
            <p className="form-hint">
              {t('twoFactorManual')} <code className="setup-key">{setup.secret.match(/.{1,4}/g)?.join(' ')}</code>
            </p>
            <CodeField id={`${id}-code`} value={code} onChange={setCode} hint={t('twoFactorFirstCode')} />
          </>
        ) : (
          <>
            <p>{t(turnOff ? 'twoFactorOffIntro' : 'twoFactorIntro')}</p>
            <input type="text" autoComplete="username" value={session.name} readOnly hidden />
            <div className="form-field">
              <label className="form-label" htmlFor={`${id}-current`}>
                {t('accountCurrent')}
              </label>
              <input
                id={`${id}-current`}
                className="input-field full"
                type="password"
                autoComplete="current-password"
                value={current}
                onChange={(e) => setCurrent(e.target.value)}
                required
              />
            </div>
            {turnOff ? <CodeField id={`${id}-code`} value={code} onChange={setCode} hint={t('twoFactorCodeHint')} /> : null}
          </>
        )}
        <FormError message={error} />
      </form>
    </Modal>
  );
}
