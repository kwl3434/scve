import { useI18n } from '../i18n';
import { navigate, pathFor } from '../router';
import { epssPercent } from '../format';
import type { Upgrade } from '../types';
import type { UpgradeInfo } from '../upgrades';
import { DueBadge, EpssBadge, FixBadge, KevBadge, PriorityBadge } from './Badges';
import { Icon } from './Icon';
import { UpgradePlan, type useUpgradePlans } from './UpgradePlan';

export function UpgradeRow({
  upgrade: u,
  planData,
  info,
  expanded,
  onToggle,
}: {
  upgrade: Upgrade;
  planData: ReturnType<typeof useUpgradePlans>;
  info: UpgradeInfo | undefined;
  expanded: boolean;
  onToggle: () => void;
}) {
  const { t } = useI18n();
  const cves = u.cves ?? [];
  const hosts = u.hosts ?? [];
  const phrase = t('upgradeFixesPhrase', {
    cves: cves.length,
    cveWord: cves.length === 1 ? t('cveSingular') : t('cvePlural'),
    hosts: hosts.length,
    hostWord: hosts.length === 1 ? t('hostSingular') : t('hostPlural'),
  });
  const needsImport = info?.dominantFix === 'needs-import';

  return (
    <div className="upgrade-row">
      <div className="upgrade-main">
        <div className="upgrade-info">
          <div className="upgrade-badges">
            <PriorityBadge priority={u.priority} />
            {info?.kev ? <KevBadge /> : null}
            {info ? <EpssBadge epss={info.maxEpss} /> : null}
            {info ? <FixBadge fix={info.dominantFix} /> : null}
            {info?.earliestDue ? <DueBadge due={info.earliestDue} /> : null}
          </div>
          <h3 className="upgrade-headline">
            <span className="pkg-upgrade-chip">
              {u.package} → {u.target_version}
              {info?.updates.length ? ` (${info.updates.join(', ')})` : ''}
            </span>
            <span>{phrase}</span>
          </h3>
          <div className="upgrade-meta">
            {info && info.installed.length > 0 ? (
              <span>
                {t('installedLabel')} <span className="mono">{info.installed.slice(0, 3).join(', ')}</span>
                {info.installed.length > 3 ? ` +${info.installed.length - 3}` : ''}
              </span>
            ) : null}
            <span>
              {t('ecosystemLabel')} <strong className="mono">{u.ecosystem}</strong>
            </span>
            {u.place && u.where?.length ? (
              <span>
                {t(u.place === 'container' ? 'inContainer' : 'inApplication')}{' '}
                <strong className="mono break">{u.where.slice(0, 3).join(', ')}</strong>
                {u.where.length > 3 ? ` +${u.where.length - 3}` : ''}
              </span>
            ) : null}
            {info && info.maxEpss > 0 ? <span>{t('highestEpss', { pct: epssPercent(info.maxEpss) })}</span> : null}
          </div>
        </div>
        <div className="upgrade-actions">
          {needsImport ? (
            <button type="button" className="btn btn-warn btn-sm" onClick={() => navigate(pathFor('repos'))}>
              <Icon name="download" size={13} />
              <span>{t('btnQueueImport')}</span>
            </button>
          ) : null}
          <UpgradePlan upgrade={u} data={planData} />
          <button type="button" className="btn btn-sm" aria-expanded={expanded} onClick={onToggle}>
            <Icon name={expanded ? 'chevDown' : 'chevRight'} size={13} />
            <span>{expanded ? t('btnCollapse') : t('btnExpand', { n: cves.length })}</span>
          </button>
        </div>
      </div>
      {expanded ? (
        <div className="upgrade-detail">
          <div className="upgrade-cve-list">
            {cves.map((id) => {
              const c = info?.cves[id];
              return (
                <div key={id} className="mini-cve-card">
                  <div className="mini-cve-top">
                    <button type="button" className="link-btn mono" onClick={() => navigate(pathFor('cve', id))}>
                      {id}
                    </button>
                    {c ? c.kev ? <KevBadge short /> : <EpssBadge epss={c.epss} /> : null}
                  </div>
                  {c && c.advisories.length > 0 ? (
                    <div className="muted mini-cve-meta">{c.advisories.join(' · ')}</div>
                  ) : null}
                </div>
              );
            })}
          </div>
        </div>
      ) : null}
    </div>
  );
}
