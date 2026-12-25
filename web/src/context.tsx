import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import type { Loaded } from './hooks';
import type { Misplaced } from './kubernetes';
import type { Hold, Host, PatchPolicy, Plan, Session, Today } from './types';

export interface PolicyDraft {
  policy: PatchPolicy;
  rings: string;
}

// The rail, mobile tabs and lists share the same role-scoped responses.
interface ManagerData {
  today: Loaded<Today>;
  hosts: Loaded<Host[]>;
  plans: Loaded<Plan[]>;
  holds: Loaded<Hold[]>;
  /** The emergency stop is on. */
  stopped: boolean;
  /** The Kubernetes gateway on the screen, also after a look at a deployment. */
  gatewayId?: number;
  setGatewayId: (hostId: number) => void;
  misplaced: Record<string, Misplaced>;
  rememberMisplaced: (id: number, warning: Misplaced) => void;
  policyDraft?: PolicyDraft;
  setPolicyDraft: (draft?: PolicyDraft) => void;
}

export const ManagerContext = createContext<ManagerData | null>(null);

export function useManager() {
  const data = useContext(ManagerContext);
  if (!data) throw new Error('useManager outside ManagerContext');
  return data;
}

export interface SessionValue {
  session: Session;
  signOut: () => void;
  update: (change: Partial<Session>) => void;
}

export const SessionContext = createContext<SessionValue | null>(null);

export function useSession(): SessionValue {
  const v = useContext(SessionContext);
  if (!v) throw new Error('useSession outside SessionContext');
  return v;
}

export function useRole(): string {
  return useSession().session.role;
}

interface ToastValue {
  show: (message: string) => void;
}

const ToastContext = createContext<ToastValue>({ show: () => undefined });

export function useToast(): ToastValue {
  return useContext(ToastContext);
}

export function ToastProvider({ children }: { children: ReactNode }) {
  const [message, setMessage] = useState('');
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const show = useCallback((m: string) => {
    setMessage(m);
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => setMessage(''), 4200);
  }, []);
  useEffect(
    () => () => {
      if (timer.current) clearTimeout(timer.current);
    },
    [],
  );
  const value = useMemo(() => ({ show }), [show]);
  return (
    <ToastContext.Provider value={value}>
      {children}
      <div className="toast-region" role="status" aria-live="polite" aria-atomic="true">
        {message ? (
          <div className="toast">
            <svg width="15" height="15" viewBox="0 0 16 16" aria-hidden="true" focusable="false">
              <path
                d="M3.2 8.2L6.5 11.5L12.8 4.8"
                stroke="currentColor"
                strokeWidth="1.8"
                strokeLinecap="round"
                strokeLinejoin="round"
                fill="none"
              />
            </svg>
            <span>{message}</span>
          </div>
        ) : null}
      </div>
    </ToastContext.Provider>
  );
}
