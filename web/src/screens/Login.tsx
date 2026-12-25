import { useState, type FormEvent } from 'react';
import { api, ApiError } from '../api';
import { useI18n } from '../i18n';
import { errorText } from '../format';
import type { Theme } from '../theme';
import type { Session } from '../types';
import { TopControls } from '../components/Controls';
import { BrandMark } from '../components/Shell';
import { CodeField } from '../components/TwoFactor';
import { FormError } from '../components/ui';

export function LoginScreen({
  onSignedIn,
  theme,
  onToggleTheme,
}: {
  onSignedIn: (s: Session) => void;
  theme: Theme;
  onToggleTheme: () => void;
}) {
  const { t } = useI18n();
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [askCode, setAskCode] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      const s = await api.post<Session>('/session', askCode ? { name, password, code } : { name, password });
      setPassword('');
      onSignedIn(s);
    } catch (err) {
      const reason = err instanceof ApiError ? err.message : '';
      setCode('');
      if (reason === 'code_required') setAskCode(true);
      else if (reason === 'wrong_code') setError(t('twoFactorWrongCode'));
      else if (err instanceof ApiError && (err.status === 401 || err.status === 400)) {
        setAskCode(false);
        setError(t('loginFailed'));
      } else setError(errorText(err, t));
      setBusy(false);
    }
  };

  const fields = (
    <>
      <div className="form-field">
        <label className="form-label" htmlFor="login-name">
          {t('fieldName')}
        </label>
        <input
          id="login-name"
          className="input-field full"
          autoComplete="username"
          value={name}
          onChange={(e) => setName(e.target.value)}
          required
        />
      </div>
      <div className="form-field">
        <label className="form-label" htmlFor="login-password">
          {t('fieldPassword')}
        </label>
        <input
          id="login-password"
          className="input-field full"
          type="password"
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          required
        />
      </div>
    </>
  );

  return (
    <div className="login-page">
      <header className="login-top">
        <div className="mobile-brand login-brand" aria-hidden="true">
          <BrandMark size={22} />
          <span className="mobile-brand-name">
            scve <span className="brand-sub">manager</span>
          </span>
        </div>
        <div className="topbar-controls">
          <TopControls theme={theme} onToggleTheme={onToggleTheme} />
        </div>
      </header>
      <main className="login-main" id="main-content">
        <form className="surface-card login-card" onSubmit={submit} noValidate>
          <div className="login-head">
            <span className="brand-mark">
              <BrandMark size={28} />
            </span>
            <h1 className="page-title">{t(askCode ? 'twoFactorTitle' : 'loginTitle')}</h1>
            <p className="page-subtitle">{askCode ? name : t('loginSubtitle')}</p>
          </div>
          {askCode ? <CodeField id="login-code" value={code} onChange={setCode} hint={t('twoFactorCodeHint')} /> : fields}
          <FormError message={error} />
          <button
            type="submit"
            className="btn btn-primary btn-block login-submit"
            disabled={busy || !name || !password || (askCode && !code)}
          >
            {busy ? t('signingIn') : t('btnSignIn')}
          </button>
          {askCode ? (
            <button
              type="button"
              className="btn btn-block"
              onClick={() => {
                setAskCode(false);
                setPassword('');
                setError('');
              }}
            >
              {t('twoFactorBack')}
            </button>
          ) : null}
        </form>
      </main>
    </div>
  );
}
