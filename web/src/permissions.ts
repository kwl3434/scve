// What each role may see and do in the manager. The server enforces the same
// rules; hiding here only keeps the screen honest about what will work.
import type { Role } from './types';

export type Screen =
  | 'today'
  | 'risk'
  | 'cve'
  | 'upgrades'
  | 'approvals'
  | 'rollouts'
  | 'rollbacks'
  | 'kubernetes'
  | 'policy'
  | 'assets'
  | 'repos'
  | 'exceptions'
  | 'admin'
  | 'audit';

export function asRole(role: string): Role | null {
  return role === 'admin' || role === 'remediator' || role === 'auditor' ? role : null;
}

/** Admin screens and the audit log are for admins and auditors only. */
export function canView(role: string, screen: Screen): boolean {
  const r = asRole(role);
  if (!r) return false;
  if (screen === 'admin' || screen === 'audit') return r === 'admin' || r === 'auditor';
  return true;
}

/** Auditors are read-only everywhere. */
export function canWrite(role: string): boolean {
  return role === 'admin' || role === 'remediator';
}

/** Users, teams, tokens, settings, owner teams, fleet-wide exceptions, vulnerability data. */
export function canAdminister(role: string): boolean {
  return role === 'admin';
}

/** Remediators get 403 on teams, users, tokens and settings. */
export function canReadAdminData(role: string): boolean {
  return role === 'admin' || role === 'auditor';
}
