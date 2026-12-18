import { useState } from 'react';
import { api } from '../api';
import { useI18n } from '../i18n';
import { useApi } from '../hooks';
import { useRole, useToast } from '../context';
import { canWrite } from '../permissions';
import { navigate, pathFor } from '../router';
import { errorText, formatRemaining, formatUtc, parseTime } from '../format';
import { hostLabel, useHosts } from '../lookups';
import type { ExceptionItem } from '../types';
import { Icon } from '../components/Icon';
import { ExceptionModal } from '../components/ExceptionModal';
import { ConfirmModal, ErrorState, Loading, PageHeader, ReadOnlyNote } from '../components/ui';

export function ExceptionsScreen() {
  const { t } = useI18n();
  const role = useRole();
  const toast = useToast();
  const writable = canWrite(role);
  const list = useApi<ExceptionItem[]>('/exceptions');
  const hosts = useHosts();
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<ExceptionItem | null>(null);
  const [busy, setBusy] = useState(false);
  const [removeError, setRemoveError] = useState('');
  const now = Date.now();

  const items = [...(list.data ?? [])].sort(
    (a, b) => (parseTime(a.until) ?? 0) - (parseTime(b.until) ?? 0),
  );

  const remove = async () => {
    if (!removing) return;
    setBusy(true);
    setRemoveError('');
    try {
      await api.del(`/exceptions/${removing.id}`);
      toast.show(t('toastExceptionRemoved', { cve: removing.cve_id }));
      setRemoving(null);
      list.reload();
    } catch (err) {
      setRemoveError(errorText(err, t));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader
        title={t('exceptionsTitle')}
        subtitle={t('exceptionsSubtitle')}
        actions={
          writable ? (
            <button type="button" className="btn btn-primary" onClick={() => setAdding(true)}>
              <Icon name="plus" size={14} />
              <span>{t('btnAddException')}</span>
            </button>
          ) : undefined
        }
      />
      {!writable ? <ReadOnlyNote /> : null}
      <section className="surface-card" aria-label={t('exceptionsTitle')}>
        {list.error ? (
          <div className="card-body">
            <ErrorState error={list.error} onRetry={list.reload} />
          </div>
        ) : null}
        {list.loading && !list.data ? <Loading /> : null}
        {list.data ? (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t('colCve')}</th>
                  <th scope="col">{t('colScope')}</th>
                  <th scope="col">{t('colReason')}</th>
                  <th scope="col">{t('colUntil')}</th>
                  <th scope="col">{t('colCreatedBy')}</th>
                  <th scope="col">{t('colCreated')}</th>
                  {writable ? <th scope="col">{t('colAction')}</th> : null}
                </tr>
              </thead>
              <tbody>
                {items.length === 0 ? (
                  <tr>
                    <td colSpan={writable ? 7 : 6} className="empty-state">
                      {t('emptyExceptions')}
                    </td>
                  </tr>
                ) : (
                  items.map((x) => {
                    const until = parseTime(x.until);
                    const active = until !== null && until > now;
                    const soon = active && until !== null && until - now <= 86400000;
                    return (
                      <tr key={x.id}>
                        <th scope="row">
                          <button
                            type="button"
                            className="link-btn mono"
                            onClick={() => navigate(pathFor('cve', x.cve_id))}
                          >
                            {x.cve_id}
                          </button>
                        </th>
                        <td>
                          {x.host_id === null ? (
                            <span className="badge badge-info">
                              <Icon name="assets" size={12} />
                              <span>{t('scopeAllHosts')}</span>
                            </span>
                          ) : (
                            <button
                              type="button"
                              className="link-btn mono"
                              onClick={() => navigate(pathFor('assets', x.host_id as number))}
                            >
                              {hostLabel(x.host_id, hosts.byId, t)}
                            </button>
                          )}
                        </td>
                        <td>{x.reason}</td>
                        <td>
                          <div className="cell-stack">
                            <div className="mono tabular nowrap">{formatUtc(x.until)}</div>
                            {active && until !== null ? (
                              <span className={`badge ${soon ? 'badge-warn' : 'badge-neutral'}`}>
                                <Icon name="clock" size={12} />
                                <span>{t('endsIn', { time: formatRemaining(until - now, t) })}</span>
                              </span>
                            ) : (
                              <span className="badge badge-neutral">
                                <Icon name="slash" size={12} />
                                <span>{t('ended')}</span>
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="mono">{x.created_by}</td>
                        <td className="mono tabular muted">{formatUtc(x.created_at)}</td>
                        {writable ? (
                          <td>
                            <button type="button" className="btn btn-sm btn-danger-text" onClick={() => setRemoving(x)}>
                              {t('remove')}
                            </button>
                          </td>
                        ) : null}
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        ) : null}
      </section>

      {adding ? (
        <ExceptionModal
          hosts={hosts.data ?? []}
          onClose={() => setAdding(false)}
          onSaved={() => {
            setAdding(false);
            list.reload();
          }}
        />
      ) : null}
      {removing ? (
        <ConfirmModal
          title={t('removeExceptionTitle', { cve: removing.cve_id })}
          body={t('removeExceptionBody')}
          confirmLabel={t('remove')}
          danger
          busy={busy}
          error={removeError}
          onConfirm={remove}
          onClose={() => {
            setRemoving(null);
            setRemoveError('');
          }}
        />
      ) : null}
    </>
  );
}
