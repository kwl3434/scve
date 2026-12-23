import { useState } from 'react';
import { api, ApiError } from '../api';
import { useRole } from '../context';
import { errorText } from '../format';
import type { Loaded } from '../hooks';
import { useI18n } from '../i18n';
import { canAdminister } from '../permissions';
import { navigate, pathFor } from '../router';
import type { VulnDB } from '../types';
import { Icon } from './Icon';
import { FormError } from './ui';

const SHOWN = 3;

/** Says why enrolled hosts are missing while the manager has no data for them. */
export function DataNotice({ vulndb }: { vulndb: Loaded<VulnDB> }) {
  const { t } = useI18n();
  const admin = canAdminister(useRole());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const waiting = vulndb.data?.waiting ?? [];
  const missing = vulndb.data?.missing ?? [];
  if (waiting.length === 0 && missing.length === 0) return null;

  const status = vulndb.data?.update_status;
  const running = status === 'queued' || status === 'running';
  const names = waiting.slice(0, SHOWN).map((w) => w.hostname).join(', ');
  const hosts = waiting.length > SHOWN ? t('waitingMore', { hosts: names, n: waiting.length - SHOWN }) : names;
  const needed = [...new Set(waiting.map((w) => w.ecosystem))];
  const ecosystems = [...new Set([...needed, ...missing])];

  const download = async () => {
    setBusy(true);
    setError('');
    try {
      await api.post('/vulndb/update', { ecosystems });
    } catch (e) {
      // 409: another update is already queued; the reload shows it.
      if (!(e instanceof ApiError && e.status === 409)) setError(errorText(e, t));
    } finally {
      setBusy(false);
      vulndb.reload();
    }
  };

  return (
    <div className="status-banner is-warn data-notice" role="status">
      <div className="banner-text">
        <Icon name={running ? 'clock' : 'alert'} size={15} />
        <div>
          {waiting.length > 0 ? (
            <>
              <strong>{t('waitingTitle', { hosts })}</strong>
              <p>{t('waitingBody', { ecosystems: needed.join(', ') })}</p>
            </>
          ) : null}
          {missing.length > 0 ? (
            <>
              <strong>{t('missingTitle')}</strong>
              <p>{t('missingBody', { ecosystems: missing.join(', ') })}</p>
            </>
          ) : null}
          {running ? <p>{t('waitingRunning')}</p> : null}
          {status === 'failed' ? <p>{t('waitingFailed')}</p> : null}
          {admin ? null : <p>{t('waitingAskAdmin')}</p>}
          <FormError message={error} />
        </div>
      </div>
      {admin && !running ? (
        <div className="card-actions">
          <button type="button" className="btn btn-sm btn-primary" disabled={busy} onClick={download}>
            <Icon name="download" size={14} />
            <span>{t('btnUpdateNow')}</span>
          </button>
          <button type="button" className="btn btn-sm" onClick={() => navigate(pathFor('admin', 'vulndb'))}>
            {t('importTitle')}
          </button>
        </div>
      ) : null}
    </div>
  );
}
