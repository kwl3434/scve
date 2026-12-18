import { useEffect, useRef, useState, type ReactNode } from 'react';
import { useI18n, type MessageKey } from '../i18n';
import { useSession } from '../context';
import { useApi } from '../hooks';
import { canView, asRole, type Screen } from '../permissions';
import { navigate, pathFor, type Route } from '../router';
import { ROLE_KEYS } from '../keys';
import { formatUtc, parseTime } from '../format';
import type { Theme } from '../theme';
import type { Today, VulnDB } from '../types';
import { Icon } from './Icon';
import { TopControls } from './Controls';
import { Modal } from './ui';

interface NavItem {
  screen: Screen;
  label: MessageKey;
  short: MessageKey;
  icon: string;
}

export const NAV_ITEMS: NavItem[] = [
  { screen: 'today', label: 'navToday', short: 'mobileToday', icon: 'today' },
  { screen: 'risk', label: 'navRisk', short: 'mobileRisk', icon: 'risk' },
  { screen: 'cve', label: 'navCve', short: 'mobileCve', icon: 'cve' },
  { screen: 'upgrades', label: 'navUpgrades', short: 'navUpgrades', icon: 'upgrades' },
  { screen: 'assets', label: 'navAssets', short: 'mobileAssets', icon: 'assets' },
  { screen: 'repos', label: 'navRepos', short: 'navRepos', icon: 'repos' },
  { screen: 'exceptions', label: 'navExceptions', short: 'navExceptions', icon: 'exceptions' },
  { screen: 'admin', label: 'navAdmin', short: 'navAdmin', icon: 'admin' },
  { screen: 'audit', label: 'navAudit', short: 'navAudit', icon: 'audit' },
];

const MOBILE_TABS: Screen[] = ['today', 'risk', 'cve', 'assets'];

// scve mark: a worker's hard hat over a shield with a check (docs/brand/mark.svg).
export function BrandMark({ size }: { size: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" aria-hidden="true" focusable="false">
      <path fill="currentColor" d="M28 12a4 4 0 0 1 8 0v1.2c8.2 1.4 14 6.5 14 12.8H14c0-6.3 5.8-11.4 14-12.8V12Z" />
      <rect x="8" y="25" width="48" height="6" rx="3" fill="currentColor" />
      <path
        fill="none"
        stroke="currentColor"
        strokeWidth="6"
        strokeLinecap="round"
        strokeLinejoin="round"
        d="M15 38c0 9.5 7.5 15 17 18.5 9.5-3.5 17-9 17-18.5"
      />
      <path
        fill="none"
        stroke="#14b8a6"
        strokeWidth="5.5"
        strokeLinecap="round"
        strokeLinejoin="round"
        d="M24.5 41.5L30 47l10.5-10.5"
      />
    </svg>
  );
}

function latestFeed(db: VulnDB | undefined): string | undefined {
  if (!db) return undefined;
  const times = [db.osv_updated_at, db.kev_updated_at, db.epss_updated_at].filter((x) => parseTime(x) !== null) as string[];
  if (times.length === 0) return undefined;
  return times.sort((a, b) => Date.parse(b) - Date.parse(a))[0];
}

export function Shell({
  route,
  theme,
  onToggleTheme,
  children,
}: {
  route: Route;
  theme: Theme;
  onToggleTheme: () => void;
  children: ReactNode;
}) {
  const { t } = useI18n();
  const { session, signOut } = useSession();
  const role = asRole(session.role);
  const today = useApi<Today>('/today');
  const vulndb = useApi<VulnDB>('/vulndb');
  const [moreOpen, setMoreOpen] = useState(false);
  const mainRef = useRef<HTMLElement>(null);
  const first = useRef(true);
  const reloadToday = today.reload;

  // Refresh badge counts and move focus to the new screen on navigation.
  useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    reloadToday();
    mainRef.current?.focus();
  }, [route.screen, reloadToday]);

  const items = NAV_ITEMS.filter((n) => canView(session.role, n.screen));
  const counts = today.data?.counts;
  const todayCount = counts ? counts.urgent_open + counts.past_due + counts.waiting_import + counts.exceptions_expiring : 0;
  const importCount = counts ? counts.waiting_import : 0;
  const badgeFor = (s: Screen): { n: number; cls: string } | null => {
    if (!counts) return null;
    if (s === 'today') return { n: todayCount, cls: todayCount > 0 ? 'is-urgent' : '' };
    if (s === 'repos') return { n: importCount, cls: importCount > 0 ? 'is-warn' : '' };
    return null;
  };

  const go = (s: Screen) => {
    setMoreOpen(false);
    navigate(pathFor(s));
  };

  const active = NAV_ITEMS.find((n) => n.screen === route.screen);
  const dbTime = latestFeed(vulndb.data);
  const roleLabel = role ? t(ROLE_KEYS[role]) : session.role;
  const moreItems = items.filter((n) => !MOBILE_TABS.includes(n.screen));
  const moreActive = moreItems.some((n) => n.screen === route.screen);

  return (
    <>
      <a href="#main-content" className="skip-link">
        {t('skipLink')}
      </a>
      <div className="app-shell">
        <aside className="sidebar" aria-label={t('navAriaPrimary')}>
          <div className="sidebar-brand">
            <div className="brand-mark">
              <BrandMark size={24} />
            </div>
            <div className="brand-text">
              <span className="brand-name">
                scve <span className="brand-sub">manager</span>
              </span>
              <span className="brand-role">{roleLabel}</span>
            </div>
          </div>
          <nav className="sidebar-nav" aria-label={t('navAriaMain')}>
            {items.map((item) => {
              const badge = badgeFor(item.screen);
              return (
                <button
                  key={item.screen}
                  type="button"
                  className="nav-item"
                  aria-current={route.screen === item.screen ? 'page' : undefined}
                  onClick={() => go(item.screen)}
                >
                  <Icon name={item.icon} size={16} />
                  <span className="nav-item-label">{t(item.label)}</span>
                  {badge ? <span className={`nav-badge ${badge.cls}`}>{badge.n}</span> : null}
                </button>
              );
            })}
          </nav>
          <div className="sidebar-footer">
            <div className="sidebar-status-row">
              {dbTime ? (
                <span className="sidebar-status-pill">
                  <Icon name="check" size={13} />
                  <span>{t('dbUpdated')}</span>
                </span>
              ) : (
                <span className="sidebar-status-pill is-warn">
                  <Icon name="alert" size={13} />
                  <span>{t('dbNotLoaded')}</span>
                </span>
              )}
              {dbTime ? <span className="mono tabular">{formatUtc(dbTime).slice(11)}</span> : null}
            </div>
            <div className="sidebar-status-row">
              <span>OSV · KEV · EPSS</span>
              <span className="mono tabular">{dbTime ? formatUtc(dbTime, false) : '—'}</span>
            </div>
            <div className="sidebar-status-row">
              <span className="sidebar-user" title={session.name}>
                {session.name}
              </span>
              <span>{roleLabel}</span>
            </div>
          </div>
        </aside>

        <div className="main-column">
          <header className="topbar">
            <div className="topbar-left">
              <div className="mobile-brand" aria-hidden="true">
                <BrandMark size={20} />
                <span className="mobile-brand-name">scve</span>
              </div>
              <div className="topbar-context">
                <strong>{active ? t(active.label) : ''}</strong>
                {route.screen === 'cve' && route.param ? (
                  <>
                    <span aria-hidden="true">/</span>
                    <span className="mono">{route.param}</span>
                  </>
                ) : null}
                {dbTime ? (
                  <>
                    <span aria-hidden="true">·</span>
                    <span className="mono muted">{formatUtc(dbTime)}</span>
                  </>
                ) : null}
              </div>
            </div>
            <div className="topbar-controls">
              <TopControls theme={theme} onToggleTheme={onToggleTheme} />
              <button type="button" className="btn-icon-text hide-mobile" onClick={signOut}>
                <Icon name="signOut" size={15} />
                <span>{t('signOut')}</span>
              </button>
            </div>
          </header>

          <main id="main-content" className="main-content" tabIndex={-1} ref={mainRef}>
            {children}
          </main>
        </div>
      </div>

      <nav className="mobile-nav" aria-label={t('navAriaMobile')}>
        {MOBILE_TABS.filter((s) => canView(session.role, s)).map((s) => {
          const item = NAV_ITEMS.find((n) => n.screen === s) as NavItem;
          const badge = s === 'today' && todayCount > 0 ? todayCount : 0;
          return (
            <button
              key={s}
              type="button"
              className="mobile-nav-item"
              aria-current={route.screen === s ? 'page' : undefined}
              onClick={() => go(s)}
            >
              <Icon name={item.icon} size={20} />
              <span className="mobile-nav-label">{t(item.short)}</span>
              {badge ? (
                <span className="mobile-nav-dot" aria-hidden="true">
                  {badge > 99 ? '99+' : badge}
                </span>
              ) : null}
            </button>
          );
        })}
        <button
          type="button"
          className="mobile-nav-item"
          aria-current={moreActive ? 'page' : undefined}
          aria-haspopup="dialog"
          onClick={() => setMoreOpen(true)}
        >
          <Icon name="more" size={20} />
          <span className="mobile-nav-label">{t('mobileMore')}</span>
          {importCount > 0 ? (
            <span className="mobile-nav-dot" aria-hidden="true">
              {importCount > 99 ? '99+' : importCount}
            </span>
          ) : null}
        </button>
      </nav>

      {moreOpen ? (
        <Modal title={t('moreTitle')} onClose={() => setMoreOpen(false)}>
          <div className="more-list">
            {moreItems.map((item) => {
              const badge = badgeFor(item.screen);
              return (
                <button
                  key={item.screen}
                  type="button"
                  className="nav-item"
                  aria-current={route.screen === item.screen ? 'page' : undefined}
                  onClick={() => go(item.screen)}
                >
                  <Icon name={item.icon} size={16} />
                  <span className="nav-item-label">{t(item.label)}</span>
                  {badge ? <span className={`nav-badge ${badge.cls}`}>{badge.n}</span> : null}
                </button>
              );
            })}
            <hr className="more-divider" />
            <button
              type="button"
              className="nav-item"
              onClick={() => {
                setMoreOpen(false);
                signOut();
              }}
            >
              <Icon name="signOut" size={16} />
              <span className="nav-item-label">{t('signOut')}</span>
            </button>
          </div>
        </Modal>
      ) : null}
    </>
  );
}
