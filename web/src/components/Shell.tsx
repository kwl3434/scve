import { useEffect, useRef, useState, type ReactNode } from 'react';
import { useI18n, type MessageKey } from '../i18n';
import { ManagerContext, useSession, type PolicyDraft } from '../context';
import { useApi } from '../hooks';
import { canView, asRole, type Screen } from '../permissions';
import { navigate, pathFor, type Route } from '../router';
import { ROLE_KEYS } from '../keys';
import type { Misplaced } from '../kubernetes';
import { formatUtc, parseTime } from '../format';
import type { Theme } from '../theme';
import type { Hold, Host, Plan, Today, VulnDB } from '../types';
import { AccountDialog } from './Account';
import { Icon } from './Icon';
import { TopControls } from './Controls';
import { DataNotice } from './DataNotice';
import { useEmergencyStop } from './EmergencyStop';
import { SidePanel } from './ui';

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
  { screen: 'approvals', label: 'navApprovals', short: 'mobileApprovals', icon: 'check' },
  { screen: 'rollouts', label: 'navRollouts', short: 'mobileRollouts', icon: 'upgrades' },
  { screen: 'rollbacks', label: 'navRollbacks', short: 'mobileRollbacks', icon: 'rollback' },
  { screen: 'kubernetes', label: 'navKubernetes', short: 'navKubernetes', icon: 'cluster' },
  { screen: 'assets', label: 'navAssets', short: 'mobileAssets', icon: 'assets' },
  { screen: 'repos', label: 'navRepos', short: 'navRepos', icon: 'repos' },
  { screen: 'policy', label: 'navPolicy', short: 'navPolicy', icon: 'admin' },
  { screen: 'upgrades', label: 'navUpgrades', short: 'navUpgrades', icon: 'upgrades' },
  { screen: 'exceptions', label: 'navExceptions', short: 'navExceptions', icon: 'exceptions' },
  { screen: 'admin', label: 'navAdmin', short: 'navAdmin', icon: 'admin' },
  { screen: 'audit', label: 'navAudit', short: 'navAudit', icon: 'audit' },
];

const NAV_GROUPS: { label: MessageKey; screens: Screen[] }[] = [
  { label: 'navGroupOverview', screens: ['today', 'risk', 'cve'] },
  { label: 'navGroupPatching', screens: ['approvals', 'rollouts', 'rollbacks', 'kubernetes'] },
  { label: 'navGroupInventory', screens: ['assets', 'repos', 'policy'] },
];
const MOBILE_TABS: Screen[] = ['today', 'approvals', 'rollouts', 'rollbacks'];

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
  const emergency = useEmergencyStop();
  const today = useApi<Today>('/today');
  const plans = useApi<Plan[]>('/plans', 15000);
  const holds = useApi<Hold[]>('/holds', 30000);
  const [policyDraft, setPolicyDraft] = useState<PolicyDraft>();
  const [gatewayId, setGatewayId] = useState<number>();
  const [misplaced, setMisplaced] = useState<Record<string, Misplaced>>({});
  const rememberMisplaced = (id: number, warning: Misplaced) => setMisplaced(prev => ({ ...prev, [id]: warning }));
  const vulndb = useApi<VulnDB>('/vulndb', 30000);
  // Hosts that waited for vulnerability data appear without a page reload.
  const [hostsExpected, setHostsExpected] = useState(false);
  const waiting = !!vulndb.data?.waiting?.length;
  useEffect(() => {
    if (waiting) setHostsExpected(true);
  }, [waiting]);
  const hosts = useApi<Host[]>('/hosts', hostsExpected ? 20000 : 0);
  const [moreOpen, setMoreOpen] = useState(false);
  const [accountOpen, setAccountOpen] = useState(false);
  const mainRef = useRef<HTMLElement>(null);
  const first = useRef(true);
  const reloadToday = today.reload;
  const reloadHosts = hosts.reload;
  const reloadPlans = plans.reload;
  const reloadHolds = holds.reload;
  const reloadVulndb = vulndb.reload;

  // A host that just appeared no longer waits and has its own findings.
  const hostCount = hosts.data?.length;
  const knownHosts = useRef(hostCount);
  useEffect(() => {
    if (knownHosts.current !== undefined && knownHosts.current !== hostCount) {
      reloadVulndb();
      reloadToday();
    }
    knownHosts.current = hostCount;
  }, [hostCount, reloadVulndb, reloadToday]);

  // Refresh badge counts and move focus to the new screen on navigation.
  useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    reloadToday();
    reloadHosts();
    reloadPlans();
    reloadHolds();
    mainRef.current?.focus();
  }, [route.screen, route.param, reloadToday, reloadHosts, reloadPlans, reloadHolds]);

  const items = NAV_ITEMS.filter((n) => canView(session.role, n.screen));
  const counts = today.data?.counts;
  const list = plans.error ? [] : plans.data ?? [];
  const pending = list.filter(p => p.state === 'needs-approval').length;
  const halted = list.filter(p => p.state === 'halted').length;
  const activeRollouts = halted + list.filter(p => p.state === 'running' || p.state === 'paused').length;
  const open = holds.error ? 0 : holds.data?.length ?? 0;
  const imports = counts?.waiting_import ?? 0;
  const todayCount = counts ? counts.urgent_open + counts.past_due + imports + counts.exceptions_expiring + pending + open : 0;
  const badges: Partial<Record<Screen, { n: number | '!'; cls: string; hint?: string }>> = {
    today: { n: todayCount, cls: 'is-urgent' },
    approvals: { n: pending, cls: 'is-info' },
    rollouts: { n: activeRollouts, cls: halted ? 'is-urgent' : 'is-info', hint: halted ? t('navHalted', { n: halted }) : undefined },
    rollbacks: { n: open, cls: 'is-urgent' },
    assets: { n: hosts.data?.length ?? 0, cls: '' },
    repos: { n: imports, cls: 'is-warn' },
    policy: { n: policyDraft ? '!' : 0, cls: 'is-warn', hint: t('unsaved') },
  };

  function badgeFor(screen: Screen, mobile = false) {
    const badge = badges[screen];
    if (!badge?.n) return null;
    const count = mobile && typeof badge.n === 'number' && badge.n > 99 ? '99+' : badge.n;
    return <>
      <span className={`${mobile ? 'mobile-nav-dot' : 'nav-badge'} ${badge.cls}`}
        title={badge.hint} aria-hidden={mobile || badge.n === '!'}>{count}</span>
      {badge.hint && <span className="sr-only">{badge.hint}</span>}
    </>;
  }

  const go = (s: Screen) => {
    setMoreOpen(false);
    navigate(pathFor(s));
  };

  const active = NAV_ITEMS.find((n) => n.screen === route.screen);
  const dbTime = latestFeed(vulndb.data);
  const roleLabel = role ? t(ROLE_KEYS[role]) : session.role;
  const moreItems = items.filter((n) => !MOBILE_TABS.includes(n.screen));
  const moreActive = moreItems.some((n) => n.screen === route.screen);
  const extra = items.filter(item => !NAV_GROUPS.some(group => group.screens.includes(item.screen)));

  const navButton = (item: NavItem) => (
    <button key={item.screen} type="button" className="nav-item"
      aria-current={route.screen === item.screen ? 'page' : undefined}
      onClick={() => go(item.screen)}>
      <Icon name={item.icon} size={16} />
      <span className="nav-item-label">{t(item.label)}</span>
      {badgeFor(item.screen)}
    </button>
  );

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
            {NAV_GROUPS.map(group => (
              <div className="nav-group" role="group" aria-label={t(group.label)} key={group.label}>
                <div className="nav-group-label">{t(group.label)}</div>
                {items.filter(item => group.screens.includes(item.screen)).map(navButton)}
              </div>
            ))}
            <div className="nav-extra">{extra.map(navButton)}</div>
          </nav>
          <div className="sidebar-footer">
            <div className="sidebar-status-row">
              {dbTime ? (
                <span className="sidebar-status-pill">
                  <Icon name="check" size={13} />
                  <span>{t('dbUpdated')}</span>
                </span>
              ) : !vulndb.data && !vulndb.error ? (
                <span className="sidebar-status-pill">{t('loading')}</span>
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
            <button type="button" className="sidebar-account" aria-haspopup="dialog" onClick={() => setAccountOpen(true)}>
              <Icon name="user" size={14} />
              <span className="sidebar-user" title={session.name}>
                {session.name}
              </span>
              <span>{t('accountTitle')}</span>
            </button>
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
              {emergency.button}
              <TopControls theme={theme} onToggleTheme={onToggleTheme} />
              <button type="button" className="btn-icon-text hide-mobile" onClick={signOut}>
                <Icon name="signOut" size={15} />
                <span>{t('signOut')}</span>
              </button>
            </div>
          </header>

          <main id="main-content" className="main-content" tabIndex={-1} ref={mainRef}>
            {emergency.banner}
            <DataNotice vulndb={vulndb} />
            <ManagerContext.Provider value={{ today, hosts, plans, holds, stopped: emergency.on,
              gatewayId, setGatewayId, misplaced, rememberMisplaced, policyDraft, setPolicyDraft }}>
              {children}
            </ManagerContext.Provider>
          </main>
        </div>
      </div>

      <nav className="mobile-nav" aria-label={t('navAriaMobile')}>
        {MOBILE_TABS.filter((s) => canView(session.role, s)).map((s) => {
          const item = NAV_ITEMS.find((n) => n.screen === s) as NavItem;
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
              {badgeFor(s, true)}
            </button>
          );
        })}
        <button
          type="button"
          className="mobile-nav-item"
          aria-current={moreActive ? 'page' : undefined}
          aria-haspopup="dialog"
          aria-expanded={moreOpen}
          onClick={() => setMoreOpen(true)}
        >
          <Icon name="more" size={20} />
          <span className="mobile-nav-label">{t('mobileMore')}</span>
          {badgeFor(policyDraft ? 'policy' : 'repos', true)}
        </button>
      </nav>

      {moreOpen ? (
        <SidePanel title={t('moreTitle')} onClose={() => setMoreOpen(false)}>
          <div className="more-list">
            {moreItems.filter(item => !extra.includes(item)).map(navButton)}
            <hr className="more-divider" />
            {extra.map(navButton)}
            <hr className="more-divider" />
            <button
              type="button"
              className="nav-item"
              onClick={() => {
                setMoreOpen(false);
                setAccountOpen(true);
              }}
            >
              <Icon name="user" size={16} />
              <span className="nav-item-label">{t('accountTitle')}</span>
            </button>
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
        </SidePanel>
      ) : null}
      {accountOpen ? <AccountDialog onClose={() => setAccountOpen(false)} /> : null}
    </>
  );
}
