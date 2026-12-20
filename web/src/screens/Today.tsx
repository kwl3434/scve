import { useId, useMemo, useState } from 'react';
import { useI18n, type MessageKey } from '../i18n';
import { useApi } from '../hooks';
import { navigate, pathFor } from '../router';
import type { Screen } from '../permissions';
import type { Finding } from '../types';
import { useManager } from '../context';
import { buildUpgradeInfo, matchesSearch, sortUpgrades, upgradeKey } from '../upgrades';
import { Icon } from '../components/Icon';
import { useUpgradePlans } from '../components/UpgradePlan';
import { UpgradeRow } from '../components/UpgradeRow';
import { EmptyState, ErrorState, Loading, PageHeader } from '../components/ui';

type Tone = 'tone-urgent' | 'tone-warn' | 'tone-info' | 'tone-ok';

function StatCard({
  label,
  value,
  meta,
  tone,
  icon,
  action,
  onAction,
}: {
  label: string;
  value: number;
  meta: string;
  tone: Tone;
  icon: string;
  action: string;
  onAction: () => void;
}) {
  const labelId = useId();
  return (
    <article className={`stat-card ${tone}`} aria-labelledby={labelId}>
      <div>
        <div className="stat-top">
          <span className="stat-label" id={labelId}>
            {label}
          </span>
          <span className={`stat-icon ${tone}`}>
            <Icon name={icon} size={15} />
          </span>
        </div>
        <div className="stat-value-row">
          <span className="stat-value">{value}</span>
        </div>
        <div className="stat-meta">{meta}</div>
      </div>
      <button
        type="button"
        className={`btn${value === 0 ? '' : tone === 'tone-urgent' ? ' btn-urgent' : ' btn-primary'} btn-block`}
        onClick={onAction}
      >
        {action}
      </button>
    </article>
  );
}

type Filter = 'all' | 'kev' | 'import' | 'ready';

export function TodayScreen() {
  const { t } = useI18n();
  const { today, hosts, holds } = useManager();
  const urgent = useApi<Finding[]>('/findings.json?status=open&priority=urgent');
  const planData = useUpgradePlans(urgent.data);
  const [filter, setFilter] = useState<Filter>('all');
  const [search, setSearch] = useState('');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  const info = useMemo(() => buildUpgradeInfo(urgent.data), [urgent.data]);
  const all = useMemo(() => sortUpgrades(today.data?.urgent ?? [], info), [today.data, info]);

  const counts = today.data?.counts;
  const cards: {
    label: MessageKey;
    meta: MessageKey;
    action: MessageKey;
    value: number;
    tone: Tone;
    icon: string;
    to: Screen;
  }[] = counts
    ? [
        { label: 'statUrgent', meta: 'statUrgentMeta', action: 'statUrgentBtn', value: counts.urgent_open, tone: 'tone-urgent', icon: 'shieldAlert', to: 'upgrades' },
        { label: 'statPastDue', meta: 'statPastDueMeta', action: 'statPastDueBtn', value: counts.past_due, tone: 'tone-urgent', icon: 'alert', to: 'risk' },
        { label: 'statImport', meta: 'statImportMeta', action: 'statImportBtn', value: counts.waiting_import, tone: 'tone-warn', icon: 'download', to: 'repos' },
        ...(planData.plans.data && !planData.plans.error ? [{
          label: 'statApprovals', meta: 'statApprovalsMeta', action: 'statApprovalsBtn',
          value: planData.plans.data.filter(p => p.state === 'needs-approval').length,
          tone: 'tone-warn', icon: 'check', to: 'approvals',
        } as const] : []),
        ...(holds.data && !holds.error ? [{
          label: 'statRollbacks', meta: 'statRollbacksMeta', action: 'statRollbacksBtn',
          value: holds.data.length, tone: 'tone-urgent', icon: 'rollback', to: 'rollbacks',
        } as const] : []),
        { label: 'statExpiring', meta: 'statExpiringMeta', action: 'statExpiringBtn', value: counts.exceptions_expiring, tone: 'tone-info', icon: 'clock', to: 'exceptions' },
      ]
    : [];

  const isReady = (k: string) => info.get(k)?.dominantFix === 'fixable-internal';
  const isImport = (k: string) => info.get(k)?.dominantFix === 'needs-import';
  const n = {
    all: all.length,
    kev: all.filter((u) => info.get(upgradeKey(u))?.kev).length,
    import: all.filter((u) => isImport(upgradeKey(u))).length,
    ready: all.filter((u) => isReady(upgradeKey(u))).length,
  };
  const shown = all.filter((u) => {
    const k = upgradeKey(u);
    if (filter === 'kev' && !info.get(k)?.kev) return false;
    if (filter === 'import' && !isImport(k)) return false;
    if (filter === 'ready' && !isReady(k)) return false;
    return matchesSearch(u, search.trim());
  });
  const pills: { id: Filter; label: string }[] = [
    { id: 'all', label: t('filterAllUrgent', { n: n.all }) },
    { id: 'kev', label: t('filterKevOnly', { n: n.kev }) },
    { id: 'import', label: t('filterNeedsImport', { n: n.import }) },
    { id: 'ready', label: t('filterReadyPatch', { n: n.ready }) },
  ];

  return (
    <>
      <PageHeader title={t('todayTitle')} subtitle={t('todaySubtitle', { hosts: hosts.data?.length ?? 0 })} />
      {holds.error && <ErrorState error={holds.error} onRetry={holds.reload} />}
      {planData.plans.error && <ErrorState error={planData.plans.error} onRetry={planData.plans.reload} />}
      {today.error ? <ErrorState error={today.error} onRetry={today.reload} /> : null}
      {today.loading && !today.data ? <Loading /> : null}
      {counts ? (
        <section className="stat-grid" aria-label={t('todayTitle')}>
          {cards.map((c) => (
            <StatCard
              key={c.label}
              label={t(c.label)}
              value={c.value}
              meta={c.value > 0 ? t(c.meta) : t('statAllClear')}
              tone={c.value > 0 ? c.tone : 'tone-ok'}
              icon={c.icon}
              action={t(c.action)}
              onAction={() => navigate(pathFor(c.to) + (c.to === 'risk' ? '#past-due-section' : ''))}
            />
          ))}
        </section>
      ) : null}

      {today.data ? (
        <section className="surface-card" aria-labelledby="urgent-queue-heading">
          <div className="card-header">
            <div>
              <h2 className="card-title" id="urgent-queue-heading">
                {t('urgentListTitle')}
              </h2>
              <p className="card-subtitle">{t('urgentListSubtitle')}</p>
            </div>
            <input
              type="search"
              className="input-field"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t('searchUpgradePlaceholder')}
              aria-label={t('searchUpgradePlaceholder')}
            />
          </div>
          <div className="card-body filter-bar">
            <div className="filter-pills">
              {pills.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  className="pill-btn"
                  aria-pressed={filter === p.id}
                  onClick={() => setFilter(p.id)}
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>
          {urgent.error ? (
            <div className="card-body">
              <ErrorState error={urgent.error} onRetry={urgent.reload} />
            </div>
          ) : null}
          <div className="upgrade-list">
            {all.length === 0 ? (
              <EmptyState>{t('emptyUrgent')}</EmptyState>
            ) : shown.length === 0 ? (
              <EmptyState>{t('emptyUpgrades')}</EmptyState>
            ) : (
              shown.map((u) => {
                const k = upgradeKey(u);
                return (
                  <UpgradeRow
                    key={k}
                    upgrade={u}
                    planData={planData}
                    info={info.get(k)}
                    expanded={!!expanded[k]}
                    onToggle={() => setExpanded((e) => ({ ...e, [k]: !e[k] }))}
                  />
                );
              })
            )}
          </div>
        </section>
      ) : null}
    </>
  );
}
