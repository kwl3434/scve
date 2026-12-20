import { useEffect, useId, useMemo, useState } from 'react';
import { useI18n } from '../i18n';
import { useApi } from '../hooks';
import { useRole } from '../context';
import { canReadAdminData } from '../permissions';
import { navigate, pathFor } from '../router';
import { formatHours, formatUtc } from '../format';
import { countsByHost, teamLabel, useHosts, useTeams } from '../lookups';
import { API_BASE } from '../api';
import { PRIORITY_KEYS } from '../keys';
import type { Finding, Priority, Settings, Trends } from '../types';
import { Icon } from '../components/Icon';
import { PriorityBadge } from '../components/Badges';
import { EmptyState, ErrorState, Loading, PageHeader } from '../components/ui';

const W = 720;
const H = 240;
const PAD = { top: 16, right: 18, bottom: 30, left: 44 };
const PRIORITIES: Priority[] = ['urgent', 'high', 'normal'];
const DAY = 86400000;

function niceMax(v: number): number {
  if (v <= 4) return 4;
  const pow = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) {
    if (m * pow >= v) return m * pow;
  }
  return 10 * pow;
}

type Day = Trends['daily'][number];

function LegendSwatch({ priority }: { priority: Priority }) {
  return (
    <svg className="legend-svg" width="24" height="12" viewBox="0 0 24 12" aria-hidden="true" focusable="false">
      <line className={`series-${priority}`} x1="1" y1="6" x2="23" y2="6" />
      {priority === 'urgent' ? (
        <polygon className="marker-urgent" points="12,2 16,6 12,10 8,6" />
      ) : priority === 'high' ? (
        <polygon className="marker-high" points="12,2 16,9.5 8,9.5" />
      ) : (
        <circle className="marker-normal" cx="12" cy="6" r="3.5" />
      )}
    </svg>
  );
}

function TrendChart({ daily, index, onIndex }: { daily: Day[]; index: number; onIndex: (i: number) => void }) {
  const { t } = useI18n();
  const count = daily.length;
  const plotW = W - PAD.left - PAD.right;
  const plotH = H - PAD.top - PAD.bottom;
  const max = niceMax(Math.max(1, ...daily.map((d) => Math.max(d.urgent, d.high, d.normal))));
  const xFor = (i: number) => PAD.left + (count <= 1 ? plotW / 2 : (i / (count - 1)) * plotW);
  const yFor = (v: number) => PAD.top + plotH - (v / max) * plotH;
  const line = (p: Priority) =>
    daily.map((d, i) => `${i === 0 ? 'M' : 'L'}${xFor(i).toFixed(1)},${yFor(d[p]).toFixed(1)}`).join(' ');
  const ticks = [0, max / 4, max / 2, (3 * max) / 4, max];
  const step = Math.max(1, Math.ceil(count / 6));
  const xTicks: number[] = [];
  for (let i = 0; i < count; i += step) xTicks.push(i);
  if (xTicks[xTicks.length - 1] !== count - 1) xTicks.push(count - 1);
  const sel = daily[index];
  const sx = xFor(index);
  const uy = yFor(sel.urgent);
  const hy = yFor(sel.high);
  const ny = yFor(sel.normal);
  const colW = count <= 1 ? plotW : plotW / (count - 1);
  const label = t('chartAria', {
    from: daily[0].date,
    to: daily[count - 1].date,
    date: sel.date,
    u: sel.urgent,
    h: sel.high,
    n: sel.normal,
  });

  return (
    <svg className="chart-svg" viewBox={`0 0 ${W} ${H}`} role="img" aria-label={label}>
      {ticks.map((v) => (
        <g key={v}>
          <line className="chart-grid-line" x1={PAD.left} x2={W - PAD.right} y1={yFor(v)} y2={yFor(v)} />
          <text x={PAD.left - 8} y={yFor(v) + 4} textAnchor="end">
            {Number.isInteger(v) ? v : v.toFixed(1)}
          </text>
        </g>
      ))}
      {xTicks.map((i) => (
        <text key={i} x={xFor(i)} y={H - 8} textAnchor="middle">
          {daily[i].date.slice(5)}
        </text>
      ))}
      <path className="series-normal" d={line('normal')} />
      <path className="series-high" d={line('high')} />
      <path className="series-urgent" d={line('urgent')} />
      <line className="chart-cursor" x1={sx} x2={sx} y1={PAD.top} y2={PAD.top + plotH} />
      <polygon className="marker-urgent" points={`${sx},${uy - 5} ${sx + 5},${uy} ${sx},${uy + 5} ${sx - 5},${uy}`} />
      <polygon className="marker-high" points={`${sx},${hy - 5} ${sx + 5},${hy + 4} ${sx - 5},${hy + 4}`} />
      <circle className="marker-normal" cx={sx} cy={ny} r={4.5} />
      {daily.map((d, i) => (
        <rect
          key={d.date}
          className="chart-hit"
          x={Math.max(PAD.left, xFor(i) - colW / 2)}
          y={PAD.top}
          width={colW}
          height={plotH}
          onMouseEnter={() => onIndex(i)}
          onClick={() => onIndex(i)}
        />
      ))}
    </svg>
  );
}

export function RiskScreen() {
  const { t } = useI18n();
  const role = useRole();
  const sliderId = useId();
  const trends = useApi<Trends>('/trends?days=30');
  const open = useApi<Finding[]>('/findings.json?status=open');
  const settings = useApi<Settings>(canReadAdminData(role) ? '/settings' : null);
  const hosts = useHosts();
  const teams = useTeams();
  const daily = trends.data?.daily ?? [];
  const [index, setIndex] = useState(-1);
  useEffect(() => {
    if (window.location.hash === '#past-due-section' && !open.loading && !trends.loading) {
      const section = document.getElementById('past-due-section');
      section?.focus({ preventScroll: true });
      section?.scrollIntoView?.();
    }
  }, [open.loading, trends.loading]);

  useEffect(() => {
    if (daily.length > 0) setIndex(daily.length - 1);
  }, [daily.length]);

  const idx = index >= 0 && index < daily.length ? index : daily.length - 1;
  const sel = idx >= 0 ? daily[idx] : undefined;

  const now = Date.now();
  const pastDue = useMemo(() => {
    const counts = countsByHost(open.data, now);
    return [...counts.entries()]
      .filter(([, c]) => c.pastDue > 0)
      .sort((a, b) => b[1].pastDue - a[1].pastDue || (a[1].oldestDue ?? 0) - (b[1].oldestDue ?? 0));
    // `now` changes every render; recompute only when the data changes.
  }, [open.data]);

  const policy = settings.data?.policy;
  const targetHours: Record<Priority, number | undefined> = {
    urgent: policy?.urgent_hours,
    high: policy?.high_hours,
    normal: policy?.normal_hours,
  };
  const mttr: Partial<Record<Priority, number>> = trends.data?.mean_time_to_fix_hours ?? {};

  return (
    <>
      <PageHeader
        title={t('riskTitle')}
        subtitle={t('riskSubtitle')}
        actions={
          <>
            <a className="btn btn-primary" href={`${API_BASE}/findings.csv`} download="scve-findings.csv">
              <Icon name="fileDown" size={15} />
              <span>{t('btnExportCsv')}</span>
            </a>
            <a className="btn" href={`${API_BASE}/findings.json`} download="scve-findings.json">
              <Icon name="fileDown" size={15} />
              <span>{t('btnExportJson')}</span>
            </a>
          </>
        }
      />

      <section className="surface-card" aria-labelledby="risk-chart-title">
        <div className="card-header">
          <div>
            <h2 className="card-title" id="risk-chart-title">
              {t('chartTitle')}
            </h2>
            <p className="card-subtitle">{t('chartSubtitle')}</p>
          </div>
          <div className="chart-legend">
            {PRIORITIES.map((p) => (
              <span key={p} className="legend-item">
                <span className={`legend-swatch is-${p}`}>
                  <LegendSwatch priority={p} />
                </span>
                <span>{t(PRIORITY_KEYS[p])}</span>
              </span>
            ))}
          </div>
        </div>
        <div className="card-body">
          {trends.error ? <ErrorState error={trends.error} onRetry={trends.reload} /> : null}
          {trends.loading && !trends.data ? <Loading /> : null}
          {trends.data && (!sel || daily.length === 0) ? <EmptyState>{t('chartEmpty')}</EmptyState> : null}
          {sel ? (
            <>
              <div className="chart-readout" aria-live="polite">
                <span className="readout-date">{sel.date}</span>
                <div className="readout-values">
                  {PRIORITIES.map((p) => (
                    <span key={p} className={`readout-value is-${p}`}>
                      <Icon name={p} size={10} />
                      <span>
                        {t(PRIORITY_KEYS[p])}: {sel[p]}
                      </span>
                    </span>
                  ))}
                  <span className="muted">{t('chartTotal', { n: sel.urgent + sel.high + sel.normal })}</span>
                </div>
              </div>
              <div className="chart-svg-wrap">
                <TrendChart daily={daily} index={idx} onIndex={setIndex} />
              </div>
              <div className="chart-scrubber">
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setIndex(Math.max(0, idx - 1))}
                  disabled={idx <= 0}
                  aria-label={t('chartPrevDay')}
                >
                  <Icon name="chevLeft" size={13} />
                </button>
                <label htmlFor={sliderId}>{t('chartScrubberLabel')}</label>
                <input
                  type="range"
                  id={sliderId}
                  min={0}
                  max={Math.max(0, daily.length - 1)}
                  value={idx}
                  aria-valuetext={sel.date}
                  onChange={(e) => setIndex(Number(e.target.value))}
                />
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setIndex(Math.min(daily.length - 1, idx + 1))}
                  disabled={idx >= daily.length - 1}
                  aria-label={t('chartNextDay')}
                >
                  <Icon name="chevRight" size={13} />
                </button>
                <span className="mono">{sel.date}</span>
              </div>
            </>
          ) : null}
        </div>
      </section>

      <section aria-labelledby="mttr-heading">
        <h2 className="card-title section-title" id="mttr-heading">
          {t('mttrTitle')}
        </h2>
        <div className="mttr-grid">
          {PRIORITIES.map((p) => {
            const value = mttr[p];
            const target = targetHours[p];
            const has = typeof value === 'number' && Number.isFinite(value);
            const over = has && target !== undefined && (value as number) > target;
            const pct = has && target ? Math.min(100, Math.round(((value as number) / target) * 100)) : 0;
            const fill = over ? 'is-urgent' : p === 'high' ? 'is-high' : 'is-ok';
            return (
              <article key={p} className="mttr-card">
                <div className="mttr-top">
                  <PriorityBadge priority={p} />
                  {has && target !== undefined ? (
                    over ? (
                      <span className="badge badge-warn">
                        <Icon name="clock" size={12} />
                        <span>{t('mttrOver')}</span>
                      </span>
                    ) : (
                      <span className="badge badge-ok">
                        <Icon name="check" size={12} />
                        <span>{t('mttrWithin')}</span>
                      </span>
                    )
                  ) : null}
                </div>
                <div className="mttr-figure">
                  <span className="mttr-number">{has ? formatHours(value as number, t) : t('dash')}</span>
                  {target !== undefined ? (
                    <span className="mttr-target">{t('mttrTarget', { target: formatHours(target, t) })}</span>
                  ) : null}
                </div>
                {has && target ? (
                  <div className="progress-track" aria-hidden="true">
                    <div className={`progress-fill ${fill}`} style={{ width: `${pct}%` }} />
                  </div>
                ) : null}
                {!has ? <div className="muted small">{t('mttrNoData')}</div> : null}
              </article>
            );
          })}
        </div>
      </section>

      <section className="surface-card" id="past-due-section" tabIndex={-1} aria-labelledby="past-due-heading">
        <div className="card-header">
          <div>
            <h2 className="card-title" id="past-due-heading">
              {t('pastDueTitle')}
            </h2>
            <p className="card-subtitle">{t('pastDueSubtitle')}</p>
          </div>
        </div>
        {open.error ? (
          <div className="card-body">
            <ErrorState error={open.error} onRetry={open.reload} />
          </div>
        ) : null}
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">{t('colHost')}</th>
                <th scope="col">{t('colGroup')}</th>
                <th scope="col">{t('colOwner')}</th>
                <th scope="col">{t('colPastDueCounts')}</th>
                <th scope="col">{t('colOldestOverdue')}</th>
                <th scope="col">{t('colAction')}</th>
              </tr>
            </thead>
            <tbody>
              {open.loading && !open.data ? (
                <tr>
                  <td colSpan={6} className="empty-state">
                    {t('loading')}
                  </td>
                </tr>
              ) : pastDue.length === 0 ? (
                <tr>
                  <td colSpan={6} className="empty-state">
                    {t('emptyPastDue')}
                  </td>
                </tr>
              ) : (
                pastDue.map(([hostId, c]) => {
                  const h = hosts.byId.get(hostId);
                  const days = c.oldestDue !== null ? Math.max(1, Math.ceil((now - c.oldestDue) / DAY)) : 0;
                  return (
                    <tr key={hostId}>
                      <th scope="row" className="mono">
                        {h?.hostname ?? t('hostFallback', { id: hostId })}
                      </th>
                      <td>{h?.group || t('dash')}</td>
                      <td>{teamLabel(h?.owner_team_id ?? null, teams.names, t)}</td>
                      <td>
                        <span className="badge badge-urgent tabular">
                          <Icon name="urgent" size={11} />
                          <span>{c.pastDue}</span>
                        </span>
                      </td>
                      <td className="tabular">
                        {t('overdueDays', { days })}
                        {c.oldestDue !== null ? (
                          <div className="cell-sub mono">{formatUtc(new Date(c.oldestDue).toISOString())}</div>
                        ) : null}
                      </td>
                      <td>
                        <button type="button" className="btn btn-sm" onClick={() => navigate(pathFor('assets', hostId))}>
                          {t('btnOpenAsset')}
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}
