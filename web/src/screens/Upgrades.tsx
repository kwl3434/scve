import { useMemo, useState } from 'react';
import { useI18n } from '../i18n';
import { useApi } from '../hooks';
import type { Finding, Priority, Upgrade } from '../types';
import { buildUpgradeInfo, matchesSearch, sortUpgrades, upgradeKey } from '../upgrades';
import { useUpgradePlans } from '../components/UpgradePlan';
import { UpgradeRow } from '../components/UpgradeRow';
import { EmptyState, ErrorState, Loading, PageHeader } from '../components/ui';

type Filter = 'all' | Priority;

export function UpgradesScreen() {
  const { t } = useI18n();
  const upgrades = useApi<Upgrade[]>('/upgrades');
  const open = useApi<Finding[]>('/findings.json?status=open');
  const planData = useUpgradePlans(open.data);
  const [filter, setFilter] = useState<Filter>('all');
  const [search, setSearch] = useState('');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  const info = useMemo(() => buildUpgradeInfo(open.data), [open.data]);
  const all = useMemo(() => sortUpgrades(upgrades.data ?? [], info), [upgrades.data, info]);
  const count = (p: Priority) => all.filter((u) => u.priority === p).length;
  const shown = all.filter((u) => (filter === 'all' || u.priority === filter) && matchesSearch(u, search.trim()));
  const pills: { id: Filter; label: string }[] = [
    { id: 'all', label: t('filterAllPriorities', { n: all.length }) },
    { id: 'urgent', label: t('filterUrgentOnly', { n: count('urgent') }) },
    { id: 'high', label: t('filterHighOnly', { n: count('high') }) },
    { id: 'normal', label: t('filterNormalOnly', { n: count('normal') }) },
  ];

  return (
    <>
      <PageHeader title={t('upgradesTitle')} subtitle={t('upgradesSubtitle')} />
      <section className="surface-card" aria-label={t('upgradesTitle')}>
        <div className="card-header">
          <div className="toolbar">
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
            <input
              type="search"
              className="input-field"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t('searchUpgradePlaceholder')}
              aria-label={t('searchUpgradePlaceholder')}
            />
          </div>
        </div>
        {upgrades.error ? (
          <div className="card-body">
            <ErrorState error={upgrades.error} onRetry={upgrades.reload} />
          </div>
        ) : null}
        {open.error ? (
          <div className="card-body">
            <ErrorState error={open.error} onRetry={open.reload} />
          </div>
        ) : null}
        {upgrades.loading && !upgrades.data ? <Loading /> : null}
        {upgrades.data ? (
          <div className="upgrade-list">
            {shown.length === 0 ? (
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
        ) : null}
      </section>
    </>
  );
}
