import { useState } from 'react';
import { useI18n } from '../i18n';
import { useApi } from '../hooks';
import { formatUtc } from '../format';
import { VIA_KEYS } from '../keys';
import type { AuditEvent } from '../types';
import { ErrorState, Loading, PageHeader } from '../components/ui';

const PAGE = 100;

export function AuditScreen() {
  const { t } = useI18n();
  const events = useApi<AuditEvent[]>('/audit');
  const [search, setSearch] = useState('');
  const [limit, setLimit] = useState(PAGE);
  const q = search.trim().toLowerCase();
  const all = events.data ?? [];
  const filtered = q
    ? all.filter((e) => [e.actor, e.action, e.target, e.detail ?? '', e.via].join(' ').toLowerCase().includes(q))
    : all;
  const shown = filtered.slice(0, limit);

  return (
    <>
      <PageHeader title={t('auditTitle')} subtitle={t('auditSubtitle')} />
      <section className="surface-card" aria-label={t('auditTitle')}>
        <div className="card-header">
          <div className="toolbar">
            <div className="toolbar-search">
              <input
                type="search"
                className="input-field"
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setLimit(PAGE);
                }}
                placeholder={t('searchAuditPlaceholder')}
                aria-label={t('searchAuditPlaceholder')}
              />
            </div>
            {events.data ? (
              <span className="muted small tabular">
                {shown.length} / {filtered.length}
              </span>
            ) : null}
          </div>
        </div>
        {events.error ? (
          <div className="card-body">
            <ErrorState error={events.error} onRetry={events.reload} />
          </div>
        ) : null}
        {events.loading && !events.data ? <Loading /> : null}
        {events.data ? (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t('colTime')}</th>
                  <th scope="col">{t('colActor')}</th>
                  <th scope="col">{t('colVia')}</th>
                  <th scope="col">{t('colEvent')}</th>
                  <th scope="col">{t('colTarget')}</th>
                  <th scope="col">{t('colDetail')}</th>
                </tr>
              </thead>
              <tbody>
                {shown.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="empty-state">
                      {t('emptyAudit')}
                    </td>
                  </tr>
                ) : (
                  shown.map((e) => (
                    <tr key={e.id}>
                      <th scope="row" className="mono tabular nowrap">
                        {formatUtc(e.time)}
                      </th>
                      <td className="mono">{e.actor}</td>
                      <td>
                        <span className="badge badge-neutral">{VIA_KEYS[e.via] ? t(VIA_KEYS[e.via]) : e.via}</span>
                      </td>
                      <td className="mono">{e.action}</td>
                      <td className="mono break">{e.target}</td>
                      <td className="small break">{e.detail || t('dash')}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        ) : null}
        {filtered.length > limit ? (
          <div className="card-body card-actions">
            <button type="button" className="btn" onClick={() => setLimit((n) => n + PAGE)}>
              {t('showMore')}
            </button>
          </div>
        ) : null}
      </section>
    </>
  );
}
