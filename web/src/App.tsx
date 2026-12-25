import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { api, setCsrfToken, setUnauthorizedHandler } from './api';
import { I18nProvider, initialLang, isLang, storeLang, translate } from './i18n';
import { SessionContext, ToastProvider } from './context';
import { clearMisplaced } from './kubernetes';
import { applyTheme, initialTheme, storeTheme, type Theme } from './theme';
import { useRoute, type Route } from './router';
import { canView } from './permissions';
import type { Lang, Session } from './types';
import { Shell } from './components/Shell';
import { EmptyState } from './components/ui';
import { LoginScreen } from './screens/Login';
import { TodayScreen } from './screens/Today';
import { RiskScreen } from './screens/Risk';
import { CveScreen } from './screens/Cve';
import { UpgradesScreen } from './screens/Upgrades';
import { AssetsScreen } from './screens/Assets';
import { ReposScreen } from './screens/Repos';
import { ExceptionsScreen } from './screens/Exceptions';
import { AdminScreen } from './screens/Admin';
import { PlansScreen, RolloutDetail } from './screens/Plans';
import { RollbacksScreen } from './screens/Rollbacks';
import { DeploymentDetail, KubernetesScreen } from './screens/Kubernetes';
import { PatchPolicyScreen } from './screens/PatchPolicy';
import { AuditScreen } from './screens/Audit';

function ScreenFor({ route, role, lang }: { route: Route; role: string; lang: Lang }) {
  if (!canView(role, route.screen)) {
    return <EmptyState>{translate(lang, 'notAvailable')}</EmptyState>;
  }
  switch (route.screen) {
    case 'risk':
      return <RiskScreen />;
    case 'cve':
      return <CveScreen cveId={route.param} />;
    case 'upgrades':
      return <UpgradesScreen />;
    case 'approvals':
      return <PlansScreen key="approvals" approvals />;
    case 'rollouts':
      return route.param ? <RolloutDetail key={route.param} id={route.param} /> : <PlansScreen key="rollouts" />;
    case 'rollbacks':
      return <RollbacksScreen />;
    case 'kubernetes':
      return route.param ? <DeploymentDetail key={route.param} id={route.param} /> : <KubernetesScreen />;
    case 'policy':
      return <PatchPolicyScreen />;
    case 'assets':
      return <AssetsScreen hostId={route.param} />;
    case 'repos':
      return <ReposScreen />;
    case 'exceptions':
      return <ExceptionsScreen />;
    case 'admin':
      return <AdminScreen tab={route.param} />;
    case 'audit':
      return <AuditScreen />;
    default:
      return <TodayScreen />;
  }
}

export default function App() {
  const [lang, setLangState] = useState<Lang>(() => initialLang());
  const [theme, setTheme] = useState<Theme>(() => initialTheme());
  const [session, setSession] = useState<Session | null>(null);
  const [checking, setChecking] = useState(true);
  const route = useRoute();

  useEffect(() => {
    document.documentElement.lang = lang;
    document.title = translate(lang, 'appTitle');
  }, [lang]);

  useEffect(() => {
    applyTheme(theme);
  }, [theme]);

  const setLang = useCallback((l: Lang) => {
    setLangState(l);
    storeLang(l);
  }, []);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => {
      const next: Theme = prev === 'dark' ? 'light' : 'dark';
      storeTheme(next);
      return next;
    });
  }, []);

  const accept = useCallback((s: Session) => {
    setCsrfToken(s.csrf_token || '');
    setSession(s);
    // The profile language wins; otherwise keep the browser or manual choice.
    if (isLang(s.language)) setLangState(s.language);
  }, []);

  const endSession = useCallback(() => {
    clearMisplaced();
    setCsrfToken('');
    setSession(null);
  }, []);

  useEffect(() => {
    let alive = true;
    setUnauthorizedHandler(endSession);
    api
      .get<Session>('/me')
      .then((s) => {
        if (alive) accept(s);
      })
      .catch(() => {
        // Not signed in: show the login screen.
      })
      .finally(() => {
        if (alive) setChecking(false);
      });
    return () => {
      alive = false;
      setUnauthorizedHandler(null);
    };
  }, [accept, endSession]);

  const signOut = useCallback(() => {
    api
      .del('/session')
      .catch(() => undefined)
      .finally(endSession);
  }, [endSession]);

  const update = useCallback((change: Partial<Session>) => setSession((s) => (s ? { ...s, ...change } : s)), []);
  const sessionValue = useMemo(() => (session ? { session, signOut, update } : null), [session, signOut, update]);

  let body: ReactNode;
  if (checking) {
    body = (
      <div className="boot-state" role="status">
        {translate(lang, 'loading')}
      </div>
    );
  } else if (!sessionValue) {
    body = <LoginScreen onSignedIn={accept} theme={theme} onToggleTheme={toggleTheme} />;
  } else {
    body = (
      <SessionContext.Provider value={sessionValue}>
        <Shell key={sessionValue.session.name} route={route} theme={theme} onToggleTheme={toggleTheme}>
          <ScreenFor route={route} role={sessionValue.session.role} lang={lang} />
        </Shell>
      </SessionContext.Provider>
    );
  }

  return (
    <I18nProvider lang={lang} setLang={setLang}>
      <ToastProvider>{body}</ToastProvider>
    </I18nProvider>
  );
}
