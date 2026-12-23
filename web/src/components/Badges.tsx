import { useI18n } from '../i18n';
import { FIX_KEYS, LOCATION_KEYS, PRIORITY_KEYS, STATUS_KEYS } from '../keys';
import { dueInfo, epssPercent } from '../format';
import type { Fix, FindingStatus, Place, Priority } from '../types';
import { Icon } from './Icon';

// Every badge pairs color with an icon shape and a text label (never color alone).

export function PriorityBadge({ priority }: { priority: Priority | string }) {
  const { t } = useI18n();
  const p: Priority = priority === 'urgent' || priority === 'high' ? priority : 'normal';
  return (
    <span className={`badge badge-${p}`}>
      <Icon name={p} size={12} />
      <span>{t(PRIORITY_KEYS[p])}</span>
    </span>
  );
}

export function KevBadge({ short }: { short?: boolean }) {
  const { t } = useI18n();
  return (
    <span className="badge badge-kev">
      <Icon name="shieldAlert" size={12} />
      <span>{short ? t('badgeKevShort') : t('badgeKev')}</span>
    </span>
  );
}

export function EpssBadge({ epss }: { epss: number }) {
  const { t } = useI18n();
  const width = Math.max(4, Math.min(100, Math.round(epss * 100)));
  const tone = epss >= 0.5 ? '' : epss >= 0.1 ? ' is-mid' : ' is-low';
  return (
    <span className="badge badge-epss">
      <span>{t('badgeEpss', { pct: epssPercent(epss) })}</span>
      {epss >= 0.1 ? (
        <span className="epss-meter" aria-hidden="true">
          <span className={`epss-meter-fill${tone}`} style={{ width: `${width}%` }} />
        </span>
      ) : null}
    </span>
  );
}

const FIX_STYLE: Record<Fix, { cls: string; icon: string }> = {
  'fixable-internal': { cls: 'badge-ok', icon: 'check' },
  'fixable-external': { cls: 'badge-info', icon: 'external' },
  'needs-import': { cls: 'badge-warn', icon: 'download' },
  'needs-rebuild': { cls: 'badge-warn', icon: 'upgrades' },
  'no-fix': { cls: 'badge-neutral', icon: 'slash' },
};

export function FixBadge({ fix }: { fix: Fix | string }) {
  const { t } = useI18n();
  const f: Fix = (fix in FIX_STYLE ? fix : 'no-fix') as Fix;
  const s = FIX_STYLE[f];
  return (
    <span className={`badge ${s.cls}`}>
      <Icon name={s.icon} size={12} />
      <span>{t(FIX_KEYS[f])}</span>
    </span>
  );
}

/** Where a finding is, for everything but the packages of the host. */
export function PlaceLine({ place, container, location }: { place?: Place; container?: string; location?: string }) {
  const { t } = useI18n();
  if (!place) return null;
  return (
    <div className="muted small break">
      {t(place === 'container' ? 'inContainer' : 'inApplication')}{' '}
      <span className="mono">{[container, location].filter(Boolean).join(' · ')}</span>
    </div>
  );
}

export function StatusBadge({ status }: { status: FindingStatus | string }) {
  const { t } = useI18n();
  const st: FindingStatus = status === 'fixed' || status === 'exception' ? status : 'open';
  const cls = st === 'fixed' ? 'badge-ok' : st === 'exception' ? 'badge-info' : 'badge-neutral';
  const icon = st === 'fixed' ? 'check' : st === 'exception' ? 'info' : 'clock';
  return (
    <span className={`badge ${cls}`}>
      <Icon name={icon} size={12} />
      <span>{t(STATUS_KEYS[st])}</span>
    </span>
  );
}

export function LocationBadge({ location }: { location: string }) {
  const { t } = useI18n();
  const key = LOCATION_KEYS[location] ?? LOCATION_KEYS.unknown;
  const cls = location === 'internal' ? 'badge-ok' : location === 'external' ? 'badge-info' : 'badge-neutral';
  const icon = location === 'internal' ? 'check' : location === 'external' ? 'external' : 'info';
  return (
    <span className={`badge ${cls}`}>
      <Icon name={icon} size={12} />
      <span>{t(key)}</span>
    </span>
  );
}

export function DueBadge({ due }: { due: string | undefined }) {
  const { t } = useI18n();
  const info = dueInfo(due, t);
  if (!info) return null;
  return (
    <span className={`badge ${info.overdue ? 'badge-urgent' : 'badge-neutral'}`}>
      <Icon name={info.overdue ? 'alert' : 'clock'} size={12} />
      <span>{info.text}</span>
    </span>
  );
}

export function BoolBadge({ on, onLabel, offLabel }: { on: boolean; onLabel: string; offLabel: string }) {
  return (
    <span className={`badge ${on ? 'badge-ok' : 'badge-neutral'}`}>
      <Icon name={on ? 'check' : 'slash'} size={12} />
      <span>{on ? onLabel : offLabel}</span>
    </span>
  );
}

/** Urgent / high / normal open counts as a compact cluster with shapes. */
export function PrioCluster({ urgent, high, normal }: { urgent: number; high: number; normal: number }) {
  const { t } = useI18n();
  const items: [Priority, number][] = [
    ['urgent', urgent],
    ['high', high],
    ['normal', normal],
  ];
  return (
    <span className="prio-cluster" role="img" aria-label={t('openCountsAria', { u: urgent, h: high, n: normal })}>
      {items.map(([p, n]) => (
        <span key={p} className={`prio-chip is-${p}${n === 0 ? ' is-zero' : ''}`} aria-hidden="true">
          <Icon name={p} size={10} />
          {n}
        </span>
      ))}
    </span>
  );
}
