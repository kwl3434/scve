import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { api } from '../api';
import { useI18n } from '../i18n';
import { useApi } from '../hooks';
import { useManager, useRole, useToast } from '../context';
import { canAdminister, canWrite } from '../permissions';
import { navigate, pathFor } from '../router';
import { errorText, formatUtc, parseTime, rank, relativeTime } from '../format';
import { countsByHost, emptyCounts, isStale, teamLabel, useTeams } from '../lookups';
import type { Finding, Host, HostDetail } from '../types';
import { AutoUpdates, PlanLink } from '../components/Patch';
import { reasonText } from '../patch';
import { Icon } from '../components/Icon';
import {
  DueBadge,
  FixBadge,
  KevBadge,
  LocationBadge,
  PlaceLine, PrioCluster,
  PriorityBadge,
  StatusBadge,
} from '../components/Badges';
import {
  ConfirmModal,
  EmptyState,
  ErrorState,
  FormError,
  Loading,
  PageHeader,
  SidePanel,
  SortHeader,
} from '../components/ui';

type Filter = 'all' | 'urgent' | 'pastDue' | 'stale';
type SortKey = 'name' | 'group' | 'open' | 'seen';
type Sort = { key: SortKey; dir: 'ascending' | 'descending' };

export function AssetsScreen({ hostId }: { hostId: string }) {
  const { t } = useI18n();
  const { hosts } = useManager();
  const open = useApi<Finding[]>('/findings.json?status=open');
  const teams = useTeams();
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<Filter>('all');
  const [sort, setSort] = useState<Sort>({ key: 'open', dir: 'descending' });

  const counts = useMemo(() => countsByHost(open.data), [open.data]);
  const list = hosts.data ?? [];
  // A host that appears while this screen is open must not read as "0 open".
  const hostCount = hosts.data?.length;
  const knownHosts = useRef(hostCount);
  const reloadOpen = open.reload;
  useEffect(() => {
    if (knownHosts.current !== undefined && knownHosts.current !== hostCount) reloadOpen();
    knownHosts.current = hostCount;
  }, [hostCount, reloadOpen]);
  const now = Date.now();
  const enriched = list.map((h) => ({ host: h, c: counts.get(h.id) ?? emptyCounts(), stale: isStale(h.last_seen, now) }));
  const n = {
    all: enriched.length,
    urgent: enriched.filter((x) => x.c.urgent > 0).length,
    pastDue: enriched.filter((x) => x.c.pastDue > 0).length,
    stale: enriched.filter((x) => x.stale).length,
  };
  const q = search.trim().toLowerCase();
  const shown = enriched
    .filter((x) => {
      if (filter === 'urgent' && x.c.urgent === 0) return false;
      if (filter === 'pastDue' && x.c.pastDue === 0) return false;
      if (filter === 'stale' && !x.stale) return false;
      if (!q) return true;
      const hay = [x.host.hostname, x.host.os, x.host.group, x.host.ecosystem, teamLabel(x.host.owner_team_id, teams.names, t)]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    })
    .sort((a, b) => {
      const dir = sort.dir === 'ascending' ? 1 : -1;
      switch (sort.key) {
        case 'name':
          return a.host.hostname.localeCompare(b.host.hostname) * dir;
        case 'group':
          return (a.host.group || '').localeCompare(b.host.group || '') * dir;
        case 'seen':
          return ((parseTime(a.host.last_seen) ?? 0) - (parseTime(b.host.last_seen) ?? 0)) * dir;
        default:
          return (a.c.urgent - b.c.urgent || a.c.high - b.c.high || a.c.normal - b.c.normal) * dir;
      }
    });

  const onSort = (key: SortKey) =>
    setSort((s) =>
      s.key === key
        ? { key, dir: s.dir === 'ascending' ? 'descending' : 'ascending' }
        : { key, dir: key === 'name' || key === 'group' ? 'ascending' : 'descending' },
    );

  const pills: { id: Filter; label: string }[] = [
    { id: 'all', label: t('filterAllAssets', { n: n.all }) },
    { id: 'urgent', label: t('filterHasUrgent', { n: n.urgent }) },
    { id: 'pastDue', label: t('filterPastDueOnly', { n: n.pastDue }) },
    { id: 'stale', label: t('filterStale', { n: n.stale }) },
  ];
  const selected = hostId && /^\d+$/.test(hostId) ? Number(hostId) : null;

  return (
    <>
      <PageHeader title={t('assetsTitle')} subtitle={t('assetsSubtitle')} />
      <div className="summary-strip">
        <div className="summary-tile">
          <span className="summary-tile-label">{t('tileTotalHosts')}</span>
          <span className="summary-tile-value">{n.all}</span>
        </div>
        <div className="summary-tile">
          <span className="summary-tile-label">{t('tileUrgentHosts')}</span>
          <span className={`summary-tile-value ${n.urgent > 0 ? 'is-urgent' : 'is-ok'}`}>{n.urgent}</span>
        </div>
        <div className="summary-tile">
          <span className="summary-tile-label">{t('tilePastDueHosts')}</span>
          <span className={`summary-tile-value ${n.pastDue > 0 ? 'is-urgent' : 'is-ok'}`}>{n.pastDue}</span>
        </div>
        <div className="summary-tile">
          <span className="summary-tile-label">{t('tileStaleHosts')}</span>
          <span className="summary-tile-value">{n.stale}</span>
        </div>
      </div>

      <section className="surface-card" aria-label={t('assetsTitle')}>
        <div className="card-header">
          <div className="toolbar">
            <div className="toolbar-search">
              <input
                type="search"
                className="input-field"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t('searchAssetsPlaceholder')}
                aria-label={t('searchAssetsPlaceholder')}
              />
            </div>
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
        </div>
        {hosts.error ? (
          <div className="card-body">
            <ErrorState error={hosts.error} onRetry={hosts.reload} />
          </div>
        ) : null}
        {hosts.loading && !hosts.data ? <Loading /> : null}
        {hosts.data && hosts.data.length === 0 ? <EmptyState>{t('emptyHosts')}</EmptyState> : null}
        {hosts.data && hosts.data.length > 0 ? (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <SortHeader label={t('colHost')} sortKey="name" sort={sort} onSort={onSort} />
                  <th scope="col">{t('colOs')}</th>
                  <SortHeader label={t('colGroup')} sortKey="group" sort={sort} onSort={onSort} />
                  <th scope="col">{t('colOwner')}</th>
                  <SortHeader label={t('colOpenFindings')} sortKey="open" sort={sort} onSort={onSort} />
                  <SortHeader label={t('colLastSeen')} sortKey="seen" sort={sort} onSort={onSort} />
                  <th scope="col">{t('colAgent')}</th>
                </tr>
              </thead>
              <tbody>
                {shown.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="empty-state">
                      {t('emptyAssets')}
                    </td>
                  </tr>
                ) : (
                  shown.map(({ host: h, c, stale }) => (
                    <tr
                      key={h.id}
                      className={`row-clickable${selected === h.id ? ' row-selected' : ''}`}
                      onClick={() => navigate(pathFor('assets', h.id))}
                    >
                      <th scope="row">
                        <button
                          type="button"
                          className="link-btn mono"
                          aria-haspopup="dialog"
                          onClick={(e) => {
                            e.stopPropagation();
                            navigate(pathFor('assets', h.id));
                          }}
                        >
                          {h.hostname}
                        </button>
                      </th>
                      <td>{h.os || t('dash')}</td>
                      <td>{h.group || t('dash')}</td>
                      <td>{teamLabel(h.owner_team_id, teams.names, t)}</td>
                      <td>
                        <PrioCluster urgent={c.urgent} high={c.high} normal={c.normal} />
                        {c.pastDue > 0 ? (
                          <div className="cell-sub">
                            <span className="badge badge-urgent">
                              <Icon name="alert" size={11} />
                              <span>{t('filterPastDueOnly', { n: c.pastDue })}</span>
                            </span>
                          </div>
                        ) : null}
                      </td>
                      <td className="tabular">
                        {stale ? (
                          <span className="badge badge-warn">
                            <Icon name="clock" size={12} />
                            <span>{relativeTime(h.last_seen, t)}</span>
                          </span>
                        ) : (
                          <span className="muted">{relativeTime(h.last_seen, t)}</span>
                        )}
                      </td>
                      <td className="mono muted">{h.agent_version || t('dash')}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        ) : null}
      </section>

      {selected !== null ? (
        <HostPanel
          key={selected}
          hostId={selected}
          onClose={() => navigate(pathFor('assets'))}
          onChanged={hosts.reload}
          teams={teams.data ?? []}
          teamNames={teams.names}
        />
      ) : null}
    </>
  );
}

function HostPanel({
  hostId,
  onClose,
  onChanged,
  teams,
  teamNames,
}: {
  hostId: number;
  onClose: () => void;
  onChanged: () => void;
  teams: { id: number; name: string }[];
  teamNames: Map<number, string>;
}) {
  const { t } = useI18n();
  const role = useRole();
  const toast = useToast();
  const writable = canWrite(role);
  const admin = canAdminister(role);
  const detail = useApi<HostDetail>(`/hosts/${hostId}`);
  const groupId = useId();
  const teamId = useId();
  const [group, setGroup] = useState('');
  const [owner, setOwner] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleteError, setDeleteError] = useState('');

  const h = detail.data;
  useEffect(() => {
    if (h) {
      setGroup(h.group || '');
      setOwner(h.owner_team_id === null ? '' : String(h.owner_team_id));
    }
  }, [h]);

  const openFindings = (h?.findings ?? [])
    .filter((f) => f.status !== 'fixed')
    .sort((a, b) => rank(b.priority) - rank(a.priority) || Number(b.kev) - Number(a.kev) || b.epss - a.epss);
  const repos = h?.repos ?? [];
  const packages = h?.packages ?? [];
  const title = h?.hostname ?? t('hostFallback', { id: hostId });
  const dirty =
    !!h && (group !== (h.group || '') || (admin && owner !== (h.owner_team_id === null ? '' : String(h.owner_team_id))));

  const save = async () => {
    if (!h || busy) return;
    const body: { group?: string; owner_team_id?: number | null } = {};
    if (group !== (h.group || '')) body.group = group;
    if (admin && owner !== (h.owner_team_id === null ? '' : String(h.owner_team_id))) {
      body.owner_team_id = owner === '' ? null : Number(owner);
    }
    setBusy(true);
    setError('');
    try {
      await api.patch<Host>(`/hosts/${hostId}`, body);
      toast.show(t('toastHostSaved', { host: title }));
      detail.reload();
      onChanged();
    } catch (err) {
      setError(errorText(err, t));
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    setBusy(true);
    setDeleteError('');
    try {
      await api.del(`/hosts/${hostId}`);
      toast.show(t('toastHostDeleted', { host: title }));
      setConfirmDelete(false);
      onChanged();
      onClose();
    } catch (err) {
      setDeleteError(errorText(err, t));
      setBusy(false);
    }
  };

  return (
    <>
      <SidePanel
        title={title}
        subtitle={h ? `${h.os || h.ecosystem} · ${teamLabel(h.owner_team_id, teamNames, t)}` : undefined}
        onClose={onClose}
        footer={
          writable && h ? (
            <>
              <button type="button" className="btn btn-danger-text" onClick={() => setConfirmDelete(true)}>
                {t('btnDeleteHost')}
              </button>
              <button type="button" className="btn btn-primary" onClick={save} disabled={!dirty || busy}>
                {busy ? t('saving') : t('btnSaveHost')}
              </button>
            </>
          ) : undefined
        }
      >
        {detail.error ? <ErrorState error={detail.error} onRetry={detail.reload} /> : null}
        {detail.loading && !h ? <Loading /> : null}
        {h ? (
          <>
            <section>
              <h3 className="panel-section-title">{t('panelOverview')}</h3>
              <div className="kv-grid">
                <div className="meta-item">
                  <span className="meta-label">{t('colOs')}</span>
                  <span className="meta-value">{h.os || t('dash')}</span>
                </div>
                <div className="meta-item">
                  <span className="meta-label">{t('panelEcosystem')}</span>
                  <span className="meta-value mono">{h.ecosystem || t('dash')}</span>
                </div>
                <div className="meta-item">
                  <span className="meta-label">{t('panelLastSeen')}</span>
                  <span className="meta-value mono">{formatUtc(h.last_seen)}</span>
                </div>
                <div className="meta-item">
                  <span className="meta-label">{t('panelAgentVersion')}</span>
                  <span className="meta-value mono">{h.agent_version || t('dash')}</span>
                </div>
                <div className="meta-item">
                  <span className="meta-label">{t('colGroup')}</span>
                  <span className="meta-value">{h.group || t('dash')}</span>
                </div>
                <div className="meta-item">
                  <span className="meta-label">{t('colOwner')}</span>
                  <span className="meta-value">{teamLabel(h.owner_team_id, teamNames, t)}</span>
                </div>
                <div className="meta-item">
                  <span className="meta-label">{t('panelMachineId')}</span>
                  <span className="meta-value mono break">{h.machine_id || t('dash')}</span>
                </div>
              </div>
            </section>

            <section>
              <h3 className="panel-section-title">{t('patchInfo')}</h3>
              <div className="kv-grid">
                {([
                  ['allowPatch', h.patch?.allow_patch],
                  ['stateful', h.patch?.stateful],
                  ['rebootRequired', h.reboot_required],
                ] as const).map(([key, value]) => <div key={key} className="meta-item">
                  <span className="meta-label">{t(key)}</span>
                  <span className="meta-value">{t(value === undefined ? 'locationUnknown' : value ? 'yesValue' : 'noValue')}</span>
                </div>)}
                <div className="meta-item">
                  <span className="meta-label">{t('patchEngine')}</span>
                  <span className="meta-value mono">{h.patch?.engine === 'none' ? t('noEngine') : h.patch?.engine || t('dash')}</span>
                </div>
                <div className="meta-item">
                  <span className="meta-label">{t('autoUpdates')}</span>
                  <span className="meta-value mono"><AutoUpdates names={h.auto_updates} /></span>
                </div>
              </div>
              <p className="form-hint">{t('agentOnly')}</p>
              {!!h.auto_updates?.length && <div className="policy-rule-note">{t('plan.note.autoUpdates')}</div>}
              <h3 className="panel-section-title">{t('held')} ({h.holds?.length ?? 0})</h3>
              {h.holds?.map(x => <div className="panel-item" key={x.id}>
                <strong>{x.package} · {reasonText(x.reason, t)}</strong>
                <span>{formatUtc(x.created_at)}</span>
                {x.plan_id && <PlanLink id={x.plan_id} host={h.id} timeline />}
              </div>)}
              <div className="rollback-actions">
                <button className="btn btn-sm" onClick={() => navigate(pathFor('rollbacks'))}>{t('navRollbacks')}</button>
                <button className="btn btn-sm" onClick={() => navigate(pathFor('policy'))}>{t('navPolicy')}</button>
              </div>
            </section>

            {writable ? (
              <section>
                <h3 className="panel-section-title">{t('panelEditTitle')}</h3>
                <div className="form-grid">
                  <div className="form-field">
                    <label className="form-label" htmlFor={groupId}>
                      {t('fieldGroup')}
                    </label>
                    <input
                      id={groupId}
                      className="input-field full"
                      value={group}
                      onChange={(e) => setGroup(e.target.value)}
                    />
                  </div>
                  <div className="form-field">
                    <label className="form-label" htmlFor={teamId}>
                      {t('fieldOwnerTeam')}
                    </label>
                    <select
                      id={teamId}
                      className="select-compact"
                      value={owner}
                      onChange={(e) => setOwner(e.target.value)}
                      disabled={!admin}
                      aria-describedby={!admin ? `${teamId}-hint` : undefined}
                    >
                      <option value="">{t('noTeam')}</option>
                      {teams.map((team) => (
                        <option key={team.id} value={String(team.id)}>
                          {team.name}
                        </option>
                      ))}
                      {owner !== '' && !teams.some((team) => String(team.id) === owner) ? (
                        <option value={owner}>{teamLabel(Number(owner), teamNames, t)}</option>
                      ) : null}
                    </select>
                    {!admin ? (
                      <span className="form-hint" id={`${teamId}-hint`}>
                        {t('ownerOnlyAdmin')}
                      </span>
                    ) : null}
                  </div>
                </div>
                <FormError message={error} />
              </section>
            ) : null}

            <section>
              <h3 className="panel-section-title">{t('panelPackages', { n: openFindings.length })}</h3>
              {openFindings.length === 0 ? (
                <div className="status-banner is-ok">
                  <span className="banner-text">
                    <Icon name="check" size={15} />
                    <span>{t('panelNoFindings')}</span>
                  </span>
                </div>
              ) : (
                <div className="panel-list">
                  {openFindings.map((f) => (
                    <div key={[f.place, f.container, f.location, f.ecosystem, f.package, f.cve_id].join('|')} className="panel-item">
                      <div className="panel-item-row">
                        <button type="button" className="link-btn mono" onClick={() => navigate(pathFor('cve', f.cve_id))}>
                          {f.cve_id}
                        </button>
                        <div className="upgrade-badges">
                          <PriorityBadge priority={f.priority} />
                          {f.kev ? <KevBadge short /> : null}
                        </div>
                      </div>
                      <div className="mono small">
                        {f.package} {f.installed_version} → {f.fixed_version || t('noFixDash')}
                        {f.update ? ` (${f.update})` : ''}
                      </div>
                      <PlaceLine {...f} />
                      <div className="upgrade-badges">
                        <FixBadge fix={f.fix} />
                        <StatusBadge status={f.status} />
                        {f.status === 'open' ? <DueBadge due={f.due} /> : null}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>

            {h.containers?.length ? (
              <section>
                <h3 className="panel-section-title">{t('panelContainers', { n: h.containers.length })}</h3>
                <div className="panel-list">
                  {h.containers.map((c) => (
                    <div key={c.containers[0].id} className="panel-item">
                      <strong className="mono break">{c.name}</strong>
                      <div className="muted small break">
                        {c.containers.map((x) => [x.pod, x.name || x.id.slice(0, 12)].filter(Boolean).join('/')).join(', ')}
                      </div>
                      <div className="muted small">
                        {c.problem
                          ? t(c.problem === 'unsupported' ? 'containerUnsupported' : 'containerUnreadable')
                          : [c.os || t('containerNoOs'), t('containerCounts', { packages: c.packages, libraries: c.libraries })].join(' · ')}
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            ) : null}

            <section>
              <h3 className="panel-section-title">{t('panelRepos', { n: repos.length })}</h3>
              {repos.length === 0 ? (
                <p className="muted small">{t('panelNoRepos')}</p>
              ) : (
                <div className="panel-list">
                  {repos.map((r, i) => (
                    <div key={`${r.url}-${i}`} className="panel-item">
                      <div className="panel-item-row">
                        <span className="badge badge-neutral mono">{r.kind}</span>
                        <div className="upgrade-badges">
                          <LocationBadge location={r.location} />
                          <span className={`badge ${r.enabled ? 'badge-ok' : 'badge-neutral'}`}>
                            <Icon name={r.enabled ? 'check' : 'slash'} size={12} />
                            <span>{r.enabled ? t('enabled') : t('disabled')}</span>
                          </span>
                        </div>
                      </div>
                      <div className="mono small break">{r.url}</div>
                      {r.suite || (r.components && r.components.length) ? (
                        <div className="muted small mono">
                          {[r.suite, ...(r.components ?? [])].filter(Boolean).join(' ')}
                        </div>
                      ) : null}
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section>
              <details className="panel-details">
                <summary>{t('panelInstalled', { n: packages.length })}</summary>
                <ul className="pkg-list">
                  {packages.map((p, i) => (
                    <li key={`${p.name}-${p.arch ?? ''}-${i}`}>
                      <span>{p.name}</span>
                      <span className="muted">{p.version}</span>
                    </li>
                  ))}
                </ul>
              </details>
            </section>
          </>
        ) : null}
      </SidePanel>

      {confirmDelete ? (
        <ConfirmModal
          title={t('deleteHostTitle', { host: title })}
          body={t('deleteHostBody')}
          confirmLabel={t('btnDeleteHost')}
          danger
          busy={busy}
          error={deleteError}
          onConfirm={remove}
          onClose={() => setConfirmDelete(false)}
        />
      ) : null}
    </>
  );
}
