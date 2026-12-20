import { useEffect, useMemo, useState } from 'react';
import { api, API_BASE, ApiError } from '../api';
import { useI18n } from '../i18n';
import { useManager } from '../context';
import { useApi } from '../hooks';
import { navigate, pathFor } from '../router';
import type { Finding, Host, HostDetail, Repo, Upgrade } from '../types';
import { buildUpgradeInfo, upgradeKey } from '../upgrades';
import { Icon } from '../components/Icon';
import { KevBadge, LocationBadge, PriorityBadge } from '../components/Badges';
import { EmptyState, ErrorState, Loading, PageHeader } from '../components/ui';

/** Repositories are part of each host's inventory; read at most this many hosts. */
export const REPO_HOST_LIMIT = 50;

interface RepoRow {
  key: string;
  repo: Repo;
  hosts: number;
  enabledHosts: number;
}

function useReportedRepos(hosts: Host[] | undefined) {
  const [rows, setRows] = useState<RepoRow[] | undefined>(undefined);
  const [error, setError] = useState<ApiError | null>(null);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    if (!hosts) return;
    let alive = true;
    setError(null);
    const ids = hosts.slice(0, REPO_HOST_LIMIT).map((h) => h.id);
    Promise.all(ids.map((id) => api.get<HostDetail>(`/hosts/${id}`)))
      .then((details) => {
        if (!alive) return;
        const by = new Map<string, RepoRow>();
        for (const d of details) {
          const seen = new Set<string>();
          for (const r of d.repos ?? []) {
            const key = [r.kind, r.url, r.suite ?? '', (r.components ?? []).join(' ')].join('\u0000');
            if (seen.has(key)) continue;
            seen.add(key);
            let row = by.get(key);
            if (!row) {
              row = { key, repo: r, hosts: 0, enabledHosts: 0 };
              by.set(key, row);
            }
            row.hosts++;
            if (r.enabled) row.enabledHosts++;
          }
        }
        const order: Record<string, number> = { external: 0, unknown: 1, internal: 2 };
        setRows(
          [...by.values()].sort(
            (a, b) =>
              (order[a.repo.location] ?? 1) - (order[b.repo.location] ?? 1) ||
              b.hosts - a.hosts ||
              a.repo.url.localeCompare(b.repo.url),
          ),
        );
      })
      .catch((e: unknown) => {
        if (alive) setError(e instanceof ApiError ? e : new ApiError(0, 'network'));
      });
    return () => {
      alive = false;
    };
  }, [hosts, tick]);

  return { rows, error, reload: () => setTick((n) => n + 1) };
}

export function ReposScreen() {
  const { t } = useI18n();
  const { hosts } = useManager();
  const imports = useApi<Upgrade[]>('/imports');
  const open = useApi<Finding[]>('/findings.json?status=open&fix=needs-import');
  const repos = useReportedRepos(hosts.data);
  const info = useMemo(() => buildUpgradeInfo(open.data), [open.data]);
  const importList = imports.data ?? [];
  const hostTotal = hosts.data?.length ?? 0;

  return (
    <>
      <PageHeader title={t('reposTitle')} subtitle={t('reposSubtitle')} />

      <section className="surface-card" aria-labelledby="waiting-import-heading">
        <div className="card-header">
          <div>
            <h2 className="card-title" id="waiting-import-heading">
              {t('waitingImportTitle', { n: importList.length })}
            </h2>
            <p className="card-subtitle">{t('waitingImportSubtitle')}</p>
          </div>
          <a className="btn btn-primary" href={`${API_BASE}/imports.csv`} download="scve-imports.csv">
            <Icon name="download" size={15} />
            <span>{t('btnDownloadImportCsv')}</span>
          </a>
        </div>
        {imports.error ? (
          <div className="card-body">
            <ErrorState error={imports.error} onRetry={imports.reload} />
          </div>
        ) : null}
        {imports.loading && !imports.data ? <Loading /> : null}
        {imports.data ? (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t('colTargetPkg')}</th>
                  <th scope="col">{t('colEcosystem')}</th>
                  <th scope="col">{t('colFixes')}</th>
                  <th scope="col">{t('colHostsCount')}</th>
                </tr>
              </thead>
              <tbody>
                {importList.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="empty-state">
                      {t('emptyImports')}
                    </td>
                  </tr>
                ) : (
                  importList.map((u) => {
                    const k = upgradeKey(u);
                    const cves = u.cves ?? [];
                    const kev = info.get(k)?.kev;
                    return (
                      <tr key={k}>
                        <th scope="row">
                          <div className="mono">{u.package}</div>
                          <div className="mono cell-sub">→ {u.version || u.target_version}</div>
                        </th>
                        <td className="mono">{u.ecosystem}</td>
                        <td>
                          <div className="upgrade-badges">
                            <PriorityBadge priority={u.priority} />
                            {kev ? <KevBadge short /> : null}
                            {cves.length > 0 ? (
                              <button
                                type="button"
                                className="link-btn tabular"
                                onClick={() => navigate(pathFor('cve', cves[0]))}
                              >
                                {cves.length} {cves.length === 1 ? t('cveSingular') : t('cvePlural')}
                              </button>
                            ) : null}
                          </div>
                        </td>
                        <td className="num">{(u.hosts ?? []).length}</td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        ) : null}
      </section>

      <section className="surface-card" aria-labelledby="reported-repos-heading">
        <div className="card-header">
          <div>
            <h2 className="card-title" id="reported-repos-heading">
              {t('reposReportedTitle')}
            </h2>
            <p className="card-subtitle">{t('reposCollected', { n: Math.min(hostTotal, REPO_HOST_LIMIT) })}</p>
          </div>
        </div>
        {hostTotal > REPO_HOST_LIMIT ? (
          <div className="card-body">
            <div className="status-banner" role="note">
              <span className="banner-text">
                <Icon name="info" size={15} />
                <span>{t('reposTruncated', { n: REPO_HOST_LIMIT })}</span>
              </span>
            </div>
          </div>
        ) : null}
        {hosts.error ? (
          <div className="card-body">
            <ErrorState error={hosts.error} onRetry={hosts.reload} />
          </div>
        ) : null}
        {repos.error ? (
          <div className="card-body">
            <ErrorState error={repos.error} onRetry={repos.reload} />
          </div>
        ) : null}
        {!repos.rows && !repos.error && !hosts.error ? <Loading /> : null}
        {repos.rows && repos.rows.length === 0 ? <EmptyState>{t('emptyRepos')}</EmptyState> : null}
        {repos.rows && repos.rows.length > 0 ? (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t('colRepo')}</th>
                  <th scope="col">{t('colType')}</th>
                  <th scope="col">{t('colSuite')}</th>
                  <th scope="col">{t('colLocation')}</th>
                  <th scope="col">{t('colHostsCount')}</th>
                  <th scope="col">{t('colState')}</th>
                </tr>
              </thead>
              <tbody>
                {repos.rows.map((row) => (
                  <tr key={row.key}>
                    <th scope="row" className="mono break">
                      {row.repo.url}
                    </th>
                    <td>
                      <span className="badge badge-neutral mono">{row.repo.kind}</span>
                    </td>
                    <td className="mono">
                      {[row.repo.suite, ...(row.repo.components ?? [])].filter(Boolean).join(' ') || t('dash')}
                    </td>
                    <td>
                      <LocationBadge location={row.repo.location} />
                    </td>
                    <td className="num">{row.hosts}</td>
                    <td>
                      <span className={`badge ${row.enabledHosts > 0 ? 'badge-ok' : 'badge-neutral'}`}>
                        <Icon name={row.enabledHosts > 0 ? 'check' : 'slash'} size={12} />
                        <span>{row.enabledHosts > 0 ? t('enabled') : t('disabled')}</span>
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </section>
    </>
  );
}
