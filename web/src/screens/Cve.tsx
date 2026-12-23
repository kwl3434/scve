import { useId, useMemo, useState, type FormEvent } from 'react';
import { useI18n } from '../i18n';
import { useManager, useRole } from '../context';
import { useApi } from '../hooks';
import { canWrite } from '../permissions';
import { navigate, pathFor } from '../router';
import { parseTime, rank } from '../format';
import { FIX_KEYS } from '../keys';
import { teamLabel, useHosts, useTeams } from '../lookups';
import type { CveDetail, Finding, Fix, Priority } from '../types';
import { FindingPlans } from '../components/Patch';
import { Icon } from '../components/Icon';
import { DueBadge, EpssBadge, FixBadge, KevBadge, PlaceLine, PriorityBadge, StatusBadge } from '../components/Badges';
import { ExceptionModal } from '../components/ExceptionModal';
import { EmptyState, ErrorState, Loading, PageHeader } from '../components/ui';

interface CveSummary {
  id: string;
  priority: Priority;
  kev: boolean;
  epss: number;
  packages: string[];
  hosts: number;
}

function summarize(findings: Finding[]): CveSummary[] {
  const by = new Map<string, CveSummary & { hostSet: Set<number> }>();
  for (const f of findings) {
    if (f.priority === 'normal') continue;
    const id = f.cve_id || f.id;
    let s = by.get(id);
    if (!s) {
      s = { id, priority: f.priority, kev: false, epss: 0, packages: [], hosts: 0, hostSet: new Set() };
      by.set(id, s);
    }
    if (rank(f.priority) > rank(s.priority)) s.priority = f.priority;
    s.kev = s.kev || f.kev;
    s.epss = Math.max(s.epss, f.epss);
    if (!s.packages.includes(f.package)) s.packages.push(f.package);
    s.hostSet.add(f.host_id);
    s.hosts = s.hostSet.size;
  }
  return [...by.values()]
    .map(({ hostSet: _unused, ...rest }) => rest)
    .sort((a, b) => rank(b.priority) - rank(a.priority) || Number(b.kev) - Number(a.kev) || b.epss - a.epss);
}

function CvePicker({ initial }: { initial: string }) {
  const { t } = useI18n();
  const id = useId();
  const [value, setValue] = useState(initial);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const v = value.trim();
    if (v) navigate(pathFor('cve', v));
  };
  return (
    <form className="cve-switcher-form" onSubmit={submit} role="search">
      <label htmlFor={id} className="form-label">
        {t('cveSelectLabel')}
      </label>
      <input
        id={id}
        className="input-field mono"
        value={value}
        onChange={(e) => setValue(e.target.value)}
        placeholder={t('cveSearchPlaceholder')}
        autoComplete="off"
      />
      <button type="submit" className="btn btn-primary" disabled={!value.trim()}>
        {t('cveOpenBtn')}
      </button>
    </form>
  );
}

function CveIndex() {
  const { t } = useI18n();
  const open = useApi<Finding[]>('/findings.json?status=open');
  const list = useMemo(() => summarize(open.data ?? []), [open.data]);
  return (
    <>
      <PageHeader title={t('cveTitle')} subtitle={t('cvePickHint')} />
      <div className="cve-switcher-bar">
        <CvePicker initial="" />
      </div>
      <section className="surface-card" aria-labelledby="cve-open-list">
        <div className="card-header">
          <h2 className="card-title" id="cve-open-list">
            {t('cveOpenList')}
          </h2>
        </div>
        <div className="card-body">
          {open.error ? <ErrorState error={open.error} onRetry={open.reload} /> : null}
          {open.loading && !open.data ? <Loading /> : null}
          {open.data && list.length === 0 ? <EmptyState>{t('emptyUrgent')}</EmptyState> : null}
          {list.length > 0 ? (
            <div className="cve-pick-list">
              {list.map((c) => (
                <div key={c.id} className="mini-cve-card">
                  <div className="mini-cve-top">
                    <button type="button" className="link-btn mono" onClick={() => navigate(pathFor('cve', c.id))}>
                      {c.id}
                    </button>
                    <PriorityBadge priority={c.priority} />
                  </div>
                  <div className="upgrade-badges">
                    {c.kev ? <KevBadge short /> : null}
                    <EpssBadge epss={c.epss} />
                  </div>
                  <div className="muted mini-cve-meta">
                    {c.packages.join(', ')} · {c.hosts} {c.hosts === 1 ? t('hostSingular') : t('hostPlural')}
                  </div>
                </div>
              ))}
            </div>
          ) : null}
        </div>
      </section>
    </>
  );
}

type FixFilter = 'all' | Fix;

export function CveScreen({ cveId }: { cveId: string }) {
  if (!cveId) return <CveIndex />;
  return <CveView key={cveId} cveId={cveId} />;
}

function CveView({ cveId }: { cveId: string }) {
  const { t } = useI18n();
  const role = useRole();
  const writable = canWrite(role);
  const { plans } = useManager();
  const detail = useApi<CveDetail>(`/cves/${encodeURIComponent(cveId)}`);
  const hosts = useHosts();
  const teams = useTeams();
  const [fixFilter, setFixFilter] = useState<FixFilter>('all');
  const [modal, setModal] = useState(false);

  const findings = detail.data?.findings ?? [];
  const summary = useMemo(() => {
    let priority: Priority = 'normal';
    let kev = false;
    let epss = 0;
    let due: string | undefined;
    const packages: string[] = [];
    const fixed: string[] = [];
    const advisories: string[] = [];
    for (const f of findings) {
      if (rank(f.priority) > rank(priority)) priority = f.priority;
      kev = kev || f.kev;
      epss = Math.max(epss, f.epss);
      const d = parseTime(f.due);
      if (f.status === 'open' && d !== null && (due === undefined || d < Date.parse(due))) due = f.due;
      const pkg = f.source && f.source !== f.package ? `${f.package} (${f.source})` : f.package;
      if (!packages.includes(pkg)) packages.push(pkg);
      if (f.fixed_version && !fixed.includes(f.fixed_version)) fixed.push(f.fixed_version);
      for (const a of f.advisories ?? []) if (!advisories.includes(a)) advisories.push(a);
    }
    return { priority, kev, epss, due, packages, fixed, advisories };
  }, [findings]);

  const shown = findings.filter((f) => fixFilter === 'all' || f.fix === fixFilter);
  const affectedHosts = (detail.data?.hosts ?? [])
    .map((id) => hosts.byId.get(id))
    .filter((h): h is NonNullable<typeof h> => h !== undefined);
  const hostCount = detail.data?.hosts.length ?? 0;
  const filters: FixFilter[] = ['all', 'fixable-internal', 'fixable-external', 'needs-import', 'needs-rebuild', 'no-fix'];

  return (
    <>
      <div className="cve-switcher-bar">
        <button type="button" className="btn btn-sm" onClick={() => navigate(pathFor('today'))}>
          <Icon name="chevLeft" size={13} />
          <span>{t('btnBackToday')}</span>
        </button>
        <CvePicker initial={cveId} />
      </div>

      {detail.error ? (
        detail.error.status === 404 ? (
          <div className="surface-card">
            <EmptyState>{t('cveNotFound', { id: cveId })}</EmptyState>
          </div>
        ) : (
          <ErrorState error={detail.error} onRetry={detail.reload} />
        )
      ) : null}
      {detail.loading && !detail.data ? <Loading /> : null}

      {detail.data && !detail.error ? (
        <>
          <section className="surface-card cve-header-card" aria-labelledby="cve-id-heading">
            <div className="cve-id-row">
              <h1 className="cve-id-heading" id="cve-id-heading">
                {detail.data.id}
              </h1>
              <PriorityBadge priority={summary.priority} />
              {summary.kev ? <KevBadge /> : null}
              <EpssBadge epss={summary.epss} />
              {summary.due ? <DueBadge due={summary.due} /> : null}
            </div>
            <div className="cve-meta-grid">
              <div className="meta-item">
                <span className="meta-label">{t('cveMetaPackage')}</span>
                <span className="meta-value mono">{summary.packages.join(', ') || t('dash')}</span>
              </div>
              <div className="meta-item">
                <span className="meta-label">{t('cveMetaFixed')}</span>
                <span className="meta-value mono">{summary.fixed.join(', ') || t('noFixDash')}</span>
              </div>
              <div className="meta-item">
                <span className="meta-label">{t('cveMetaAffected')}</span>
                <span className="meta-value tabular">
                  {hostCount} {hostCount === 1 ? t('hostSingular') : t('hostPlural')}
                </span>
              </div>
              <div className="meta-item">
                <span className="meta-label">{t('cveMetaAdvisories')}</span>
                <div className="advisory-list">
                  {summary.advisories.length === 0 ? <span className="meta-value">{t('dash')}</span> : null}
                  {summary.advisories.map((a) => (
                    <span key={a} className="advisory-chip">
                      {a}
                    </span>
                  ))}
                </div>
              </div>
            </div>
            <div className="cve-action-bar">
              <FindingPlans plans={plans.data} findings={detail.data.findings ?? []} />
              <button className="btn" onClick={() => navigate(pathFor('upgrades'))}>{t('navUpgrades')}</button>
              {writable ? (
                <button type="button" className="btn" onClick={() => setModal(true)}>
                  <Icon name="clock" size={14} />
                  <span>{t('btnMarkException')}</span>
                </button>
              ) : null}
            </div>
          </section>

          <section className="surface-card" aria-labelledby="cve-affected-heading">
            <div className="card-header">
              <h2 className="card-title" id="cve-affected-heading">
                {t('cveAffectedTitle', { n: new Set(shown.map((f) => f.host_id)).size })}
              </h2>
              <div className="filter-pills">
                {filters.map((f) => (
                  <button
                    key={f}
                    type="button"
                    className="pill-btn"
                    aria-pressed={fixFilter === f}
                    onClick={() => setFixFilter(f)}
                  >
                    {f === 'all' ? t('filterAllPriorities', { n: findings.length }) : t(FIX_KEYS[f])}
                  </button>
                ))}
              </div>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">{t('colHost')}</th>
                    <th scope="col">
                      {t('colGroup')} / {t('colOwner')}
                    </th>
                    <th scope="col">{t('colPackage')}</th>
                    <th scope="col">{t('colInstalled')}</th>
                    <th scope="col">{t('colFixed')}</th>
                    <th scope="col">{t('colFixStatus')}</th>
                    <th scope="col">{t('colStatus')}</th>
                    <th scope="col">{t('colDue')}</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="empty-state">
                        {t('emptyAssets')}
                      </td>
                    </tr>
                  ) : (
                    shown.map((f) => {
                      const h = hosts.byId.get(f.host_id);
                      return (
                        <tr key={[f.host_id, f.place, f.container, f.location, f.ecosystem, f.package].join('|')}>
                          <th scope="row">
                            <button
                              type="button"
                              className="link-btn mono"
                              onClick={() => navigate(pathFor('assets', f.host_id))}
                            >
                              {h?.hostname ?? t('hostFallback', { id: f.host_id })}
                            </button>
                          </th>
                          <td>
                            <div>{h?.group || t('dash')}</div>
                            <div className="cell-sub">{teamLabel(h?.owner_team_id ?? null, teams.names, t)}</div>
                          </td>
                          <td>
                            <span className="mono">{f.package}</span>
                            <PlaceLine {...f} />
                          </td>
                          <td className="mono">{f.installed_version}</td>
                          <td className="mono">
                            {f.fixed_version || t('noFixDash')}
                            {f.update ? ` (${f.update})` : ''}
                          </td>
                          <td>
                            <FixBadge fix={f.fix} />
                          </td>
                          <td>
                            <StatusBadge status={f.status} />
                          </td>
                          <td>{f.status === 'open' ? <DueBadge due={f.due} /> : t('dash')}</td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </>
      ) : null}

      {modal && detail.data ? (
        <ExceptionModal
          cve={detail.data.id}
          hosts={affectedHosts}
          onClose={() => setModal(false)}
          onSaved={() => {
            setModal(false);
            detail.reload();
          }}
        />
      ) : null}
    </>
  );
}
