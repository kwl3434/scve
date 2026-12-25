import { useEffect, useId, useRef, useState, type FormEvent, type KeyboardEvent } from 'react';
import { api } from '../api';
import { LANGS, LANG_NAMES, isLang, useI18n, type MessageKey } from '../i18n';
import { useApi, type Loaded } from '../hooks';
import { useRole, useSession, useToast } from '../context';
import { canAdminister } from '../permissions';
import { navigate, pathFor } from '../router';
import { copyText, errorText, formatBytes, formatUtc, parseTime } from '../format';
import { ROLE_KEYS, SCOPE_KEYS, TARGET_KIND_KEYS, TOKEN_KIND_KEYS, UPDATE_STATUS_KEYS } from '../keys';
import { hostLabel, useHosts } from '../lookups';
import type {
  Discovery,
  Issued,
  Lang,
  NotificationTarget,
  Policy,
  Role,
  Settings,
  TargetKind,
  Team,
  TokenInfo,
  User,
  VulnDB,
} from '../types';
import { Icon } from '../components/Icon';
import { ConfirmModal, EmptyState, ErrorState, FormError, Loading, Modal, PageHeader, ReadOnlyNote } from '../components/ui';

type Tab = 'users' | 'teams' | 'tokens' | 'policy' | 'notifications' | 'vulndb';

const TABS: { id: Tab; label: MessageKey }[] = [
  { id: 'users', label: 'tabUsers' },
  { id: 'teams', label: 'tabTeams' },
  { id: 'tokens', label: 'tabTokens' },
  { id: 'policy', label: 'tabPolicy' },
  { id: 'notifications', label: 'tabNotifications' },
  { id: 'vulndb', label: 'tabVulndb' },
];

const ROLES: Role[] = ['admin', 'remediator', 'auditor'];

export function AdminScreen({ tab }: { tab: string }) {
  const { t } = useI18n();
  const role = useRole();
  const writable = canAdminister(role);
  const current: Tab = TABS.find((x) => x.id === tab)?.id ?? 'users';
  const refs = useRef<Record<string, HTMLButtonElement | null>>({});
  const baseId = useId();

  const select = (id: Tab, focus = false) => {
    navigate(pathFor('admin', id), true);
    if (focus) refs.current[id]?.focus();
  };

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const i = TABS.findIndex((x) => x.id === current);
    let next = -1;
    if (e.key === 'ArrowRight') next = (i + 1) % TABS.length;
    else if (e.key === 'ArrowLeft') next = (i - 1 + TABS.length) % TABS.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = TABS.length - 1;
    if (next >= 0) {
      e.preventDefault();
      select(TABS[next].id, true);
    }
  };

  return (
    <>
      <PageHeader title={t('adminTitle')} subtitle={t('adminSubtitle')} />
      {!writable ? <ReadOnlyNote /> : null}
      <section className="surface-card">
        <div className="tab-list" role="tablist" aria-label={t('adminTabsLabel')} onKeyDown={onKeyDown}>
          {TABS.map((x) => (
            <button
              key={x.id}
              ref={(el) => {
                refs.current[x.id] = el;
              }}
              type="button"
              role="tab"
              id={`${baseId}-tab-${x.id}`}
              aria-selected={current === x.id}
              aria-controls={`${baseId}-panel`}
              tabIndex={current === x.id ? 0 : -1}
              className="tab-btn"
              onClick={() => select(x.id)}
            >
              {t(x.label)}
            </button>
          ))}
        </div>
        <div className="tab-panel" role="tabpanel" id={`${baseId}-panel`} aria-labelledby={`${baseId}-tab-${current}`}>
          {current === 'users' ? <UsersTab writable={writable} /> : null}
          {current === 'teams' ? <TeamsTab writable={writable} /> : null}
          {current === 'tokens' ? <TokensTab writable={writable} /> : null}
          {current === 'policy' ? <PolicyTab writable={writable} /> : null}
          {current === 'notifications' ? <NotificationsTab writable={writable} /> : null}
          {current === 'vulndb' ? <VulndbTab writable={writable} /> : null}
        </div>
      </section>
    </>
  );
}

/* ------------------------------------------------------------------ Users */

function UsersTab({ writable }: { writable: boolean }) {
  const { t } = useI18n();
  const toast = useToast();
  const { session } = useSession();
  const users = useApi<User[]>('/users');
  const teams = useApi<Team[]>('/teams');
  const [editing, setEditing] = useState<User | 'new' | null>(null);
  const [removing, setRemoving] = useState<User | null>(null);
  const [busy, setBusy] = useState(false);
  const [removeError, setRemoveError] = useState('');
  const teamNames = new Map((teams.data ?? []).map((x) => [x.id, x.name] as [number, string]));

  const remove = async () => {
    if (!removing) return;
    setBusy(true);
    setRemoveError('');
    try {
      await api.del(`/users/${removing.id}`);
      toast.show(t('toastUserDeleted', { name: removing.name }));
      setRemoving(null);
      users.reload();
    } catch (err) {
      setRemoveError(errorText(err, t));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      {writable ? (
        <div className="card-body card-actions">
          <button type="button" className="btn btn-primary" onClick={() => setEditing('new')}>
            <Icon name="plus" size={14} />
            <span>{t('btnAddUser')}</span>
          </button>
        </div>
      ) : null}
      {users.error ? (
        <div className="card-body">
          <ErrorState error={users.error} onRetry={users.reload} />
        </div>
      ) : null}
      {users.loading && !users.data ? <Loading /> : null}
      {users.data ? (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">{t('colName')}</th>
                <th scope="col">{t('colRole')}</th>
                <th scope="col">{t('colLanguage')}</th>
                <th scope="col">{t('colTeams')}</th>
                <th scope="col">{t('colState')}</th>
                {writable ? <th scope="col">{t('colAction')}</th> : null}
              </tr>
            </thead>
            <tbody>
              {users.data.map((u) => {
                const self = session.id !== undefined && session.id === u.id;
                return (
                  <tr key={u.id}>
                    <th scope="row">
                      {u.name} {self ? <span className="muted small">{t('youLabel')}</span> : null}
                    </th>
                    <td>{ROLE_KEYS[u.role] ? t(ROLE_KEYS[u.role]) : u.role}</td>
                    <td>{isLang(u.language) ? LANG_NAMES[u.language] : t('langAuto')}</td>
                    <td>
                      {(u.team_ids ?? []).length === 0
                        ? t('dash')
                        : (u.team_ids ?? []).map((id) => teamNames.get(id) ?? t('teamFallback', { id })).join(', ')}
                    </td>
                    <td>
                      <span className={`badge ${u.disabled ? 'badge-neutral' : 'badge-ok'}`}>
                        <Icon name={u.disabled ? 'slash' : 'check'} size={12} />
                        <span>{u.disabled ? t('stateDisabled') : t('stateActive')}</span>
                      </span>
                      {u.two_factor ? <div className="muted small">{t('twoFactorTitle')}</div> : null}
                    </td>
                    {writable ? (
                      <td>
                        <div className="cell-actions">
                          <button type="button" className="btn btn-sm" onClick={() => setEditing(u)}>
                            {t('edit')}
                          </button>
                          {!self ? (
                            <button type="button" className="btn btn-sm btn-danger-text" onClick={() => setRemoving(u)}>
                              {t('remove')}
                            </button>
                          ) : null}
                        </div>
                      </td>
                    ) : null}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : null}

      {editing ? (
        <UserForm
          user={editing === 'new' ? null : editing}
          self={editing !== 'new' && session.id === editing.id}
          teams={teams.data ?? []}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            users.reload();
          }}
        />
      ) : null}
      {removing ? (
        <ConfirmModal
          title={t('deleteUserTitle', { name: removing.name })}
          body={t('deleteUserBody')}
          confirmLabel={t('remove')}
          danger
          busy={busy}
          error={removeError}
          onConfirm={remove}
          onClose={() => {
            setRemoving(null);
            setRemoveError('');
          }}
        />
      ) : null}
    </>
  );
}

function UserForm({
  user,
  self,
  teams,
  onClose,
  onSaved,
}: {
  user: User | null;
  self: boolean;
  teams: Team[];
  onClose: () => void;
  onSaved: () => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const id = useId();
  const [name, setName] = useState(user?.name ?? '');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<Role>(user?.role ?? 'remediator');
  const [language, setLanguage] = useState<'' | Lang>(user?.language ?? '');
  const [teamIds, setTeamIds] = useState<number[]>(user?.team_ids ?? []);
  const [disabled, setDisabled] = useState(user?.disabled ?? false);
  const [twoFactorOff, setTwoFactorOff] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const valid = name.trim() !== '' && (user !== null || password !== '');

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!valid || busy) return;
    setBusy(true);
    setError('');
    const body: Record<string, unknown> = {
      name: name.trim(),
      role,
      language,
      team_ids: teamIds,
      disabled,
    };
    if (password) body.password = password;
    if (twoFactorOff) body.two_factor = false;
    try {
      if (user) await api.patch(`/users/${user.id}`, body);
      else await api.post('/users', body);
      setPassword('');
      toast.show(t('toastUserSaved', { name: name.trim() }));
      onSaved();
    } catch (err) {
      setError(errorText(err, t));
      setBusy(false);
    }
  };

  const toggleTeam = (teamId: number) =>
    setTeamIds((ids) => (ids.includes(teamId) ? ids.filter((x) => x !== teamId) : [...ids, teamId]));

  return (
    <Modal
      title={user ? t('userFormTitleEdit', { name: user.name }) : t('userFormTitleNew')}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            {t('modalCancel')}
          </button>
          <button type="submit" form={id} className="btn btn-primary" disabled={!valid || busy}>
            {busy ? t('saving') : t('save')}
          </button>
        </>
      }
    >
      <form id={id} className="modal-body-form" onSubmit={submit} noValidate>
        <div className="form-field">
          <label className="form-label" htmlFor={`${id}-name`}>
            {t('fieldName')}
          </label>
          <input
            id={`${id}-name`}
            className="input-field full"
            value={name}
            onChange={(e) => setName(e.target.value)}
            autoComplete="off"
            required
          />
        </div>
        <div className="form-field">
          <label className="form-label" htmlFor={`${id}-password`}>
            {user ? t('fieldPasswordKeep') : t('fieldPassword')}
          </label>
          <input
            id={`${id}-password`}
            className="input-field full"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="new-password"
            aria-describedby={`${id}-password-hint`}
            required={!user}
          />
          <span id={`${id}-password-hint`} className="form-hint">
            {t('passwordRule')}
          </span>
        </div>
        <div className="form-grid">
          <div className="form-field">
            <label className="form-label" htmlFor={`${id}-role`}>
              {t('fieldRole')}
            </label>
            <select
              id={`${id}-role`}
              className="select-compact"
              value={role}
              disabled={self}
              onChange={(e) => setRole(e.target.value as Role)}
            >
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {t(ROLE_KEYS[r])}
                </option>
              ))}
            </select>
          </div>
          <div className="form-field">
            <label className="form-label" htmlFor={`${id}-lang`}>
              {t('fieldLanguage')}
            </label>
            <select
              id={`${id}-lang`}
              className="select-compact"
              value={language}
              onChange={(e) => setLanguage(isLang(e.target.value) ? e.target.value : '')}
            >
              <option value="">{t('langAuto')}</option>
              {LANGS.map((l) => (
                <option key={l} value={l} lang={l}>
                  {LANG_NAMES[l]}
                </option>
              ))}
            </select>
          </div>
        </div>
        {teams.length > 0 ? (
          <fieldset className="check-list">
            <legend className="form-label">{t('fieldTeams')}</legend>
            {teams.map((team) => (
              <label key={team.id} className="check-item">
                <input type="checkbox" checked={teamIds.includes(team.id)} onChange={() => toggleTeam(team.id)} />
                <span>{team.name}</span>
              </label>
            ))}
          </fieldset>
        ) : null}
        {!self ? (
          <label className="check-item">
            <input type="checkbox" checked={disabled} onChange={(e) => setDisabled(e.target.checked)} />
            <span>{t('fieldDisabled')}</span>
          </label>
        ) : null}
        {!self && user?.two_factor ? (
          <label className="check-item">
            <input type="checkbox" checked={twoFactorOff} onChange={(e) => setTwoFactorOff(e.target.checked)} />
            <span>{t('fieldTwoFactorOff')}</span>
          </label>
        ) : null}
        <FormError message={error} />
      </form>
    </Modal>
  );
}

/* ------------------------------------------------------------------ Teams */

function TeamsTab({ writable }: { writable: boolean }) {
  const { t } = useI18n();
  const toast = useToast();
  const teams = useApi<Team[]>('/teams');
  const settings = useApi<Settings>('/settings');
  const users = useApi<User[]>('/users');
  const [editing, setEditing] = useState<Team | 'new' | null>(null);
  const [removing, setRemoving] = useState<Team | null>(null);
  const [busy, setBusy] = useState(false);
  const [removeError, setRemoveError] = useState('');

  const members = (teamId: number) => (users.data ?? []).filter((u) => (u.team_ids ?? []).includes(teamId));

  const remove = async () => {
    if (!removing) return;
    setBusy(true);
    setRemoveError('');
    try {
      await api.del(`/teams/${removing.id}`);
      toast.show(t('toastTeamDeleted', { name: removing.name }));
      setRemoving(null);
      teams.reload();
      users.reload();
    } catch (err) {
      setRemoveError(errorText(err, t));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      {writable ? (
        <div className="card-body card-actions">
          <button type="button" className="btn btn-primary" onClick={() => setEditing('new')}>
            <Icon name="plus" size={14} />
            <span>{t('btnAddTeam')}</span>
          </button>
        </div>
      ) : null}
      {settings.data && !settings.data.notification_targets?.some((target) => target.kind === 'email') ? (
        <div className="card-body">
          <p className="status-banner is-warn" role="status">{t('emailTargetRequired')}</p>
        </div>
      ) : null}
      {teams.error ? (
        <div className="card-body">
          <ErrorState error={teams.error} onRetry={teams.reload} />
        </div>
      ) : null}
      {teams.loading && !teams.data ? <Loading /> : null}
      {teams.data && teams.data.length === 0 ? <EmptyState>{t('emptyTeams')}</EmptyState> : null}
      {teams.data && teams.data.length > 0 ? (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">{t('colName')}</th>
                <th scope="col">{t('colMembers')}</th>
                <th scope="col">{t('teamEmail')}</th>
                {writable ? <th scope="col">{t('colAction')}</th> : null}
              </tr>
            </thead>
            <tbody>
              {teams.data.map((team) => {
                const list = members(team.id);
                return (
                  <tr key={team.id}>
                    <th scope="row">{team.name}</th>
                    <td>
                      <span className="tabular">{list.length}</span>
                      {list.length > 0 ? <span className="muted small"> · {list.map((u) => u.name).join(', ')}</span> : null}
                    </td>
                    <td className="break">{team.email || t('dash')}</td>
                    {writable ? (
                      <td>
                        <div className="cell-actions">
                          <button type="button" className="btn btn-sm" onClick={() => setEditing(team)}>
                            {t('edit')}
                          </button>
                          <button type="button" className="btn btn-sm btn-danger-text" onClick={() => setRemoving(team)}>
                            {t('remove')}
                          </button>
                        </div>
                      </td>
                    ) : null}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : null}

      {editing ? (
        <TeamForm
          team={editing === 'new' ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            teams.reload();
          }}
        />
      ) : null}
      {removing ? (
        <ConfirmModal
          title={t('deleteTeamTitle', { name: removing.name })}
          body={t('deleteTeamBody')}
          confirmLabel={t('remove')}
          danger
          busy={busy}
          error={removeError}
          onConfirm={remove}
          onClose={() => {
            setRemoving(null);
            setRemoveError('');
          }}
        />
      ) : null}
    </>
  );
}

function OwnerEmailField({ label, hint, value, onChange, disabled }: {
  label: string;
  hint: string;
  value: string;
  onChange: (email: string) => void;
  disabled: boolean;
}) {
  const id = useId();
  return (
    <div className="form-field">
      <label className="form-label" htmlFor={id}>{label}</label>
      <input
        id={id}
        className="input-field full"
        type="email"
        autoComplete="off"
        disabled={disabled}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        aria-describedby={`${id}-hint`}
      />
      <span id={`${id}-hint`} className="muted small">{hint}</span>
    </div>
  );
}

function TeamForm({ team, onClose, onSaved }: { team: Team | null; onClose: () => void; onSaved: () => void }) {
  const { t } = useI18n();
  const toast = useToast();
  const id = useId();
  const [name, setName] = useState(team?.name ?? '');
  const [email, setEmail] = useState(team?.email ?? '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const n = name.trim();
    if (!n || busy) return;
    setBusy(true);
    setError('');
    try {
      const body = { name: n, email: email.trim() };
      if (team) await api.patch(`/teams/${team.id}`, body);
      else await api.post('/teams', body);
      toast.show(t('toastTeamSaved', { name: n }));
      onSaved();
    } catch (err) {
      setError(errorText(err, t));
      setBusy(false);
    }
  };

  return (
    <Modal
      title={team ? t('teamFormTitleEdit', { name: team.name }) : t('teamFormTitleNew')}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            {t('modalCancel')}
          </button>
          <button type="submit" form={id} className="btn btn-primary" disabled={!name.trim() || busy}>
            {busy ? t('saving') : t('save')}
          </button>
        </>
      }
    >
      <form id={id} className="modal-body-form" onSubmit={submit} noValidate>
        <div className="form-field">
          <label className="form-label" htmlFor={`${id}-name`}>
            {t('fieldName')}
          </label>
          <input
            id={`${id}-name`}
            className="input-field full"
            value={name}
            onChange={(e) => setName(e.target.value)}
            autoComplete="off"
            required
          />
        </div>
        <OwnerEmailField label={t('teamEmail')} hint={t('teamEmailHint')} value={email} onChange={setEmail} disabled={busy} />
        <FormError message={error} />
      </form>
    </Modal>
  );
}

/* ----------------------------------------------------------------- Tokens */

function TokensTab({ writable }: { writable: boolean }) {
  const { t } = useI18n();
  const toast = useToast();
  const tokens = useApi<TokenInfo[]>('/tokens');
  const users = useApi<User[]>('/users');
  const hosts = useHosts();
  const [form, setForm] = useState<'enroll' | 'api' | null>(null);
  const [issued, setIssued] = useState<{ kind: 'enroll' | 'api'; value: Issued } | null>(null);
  const [revoking, setRevoking] = useState<TokenInfo | null>(null);
  const [busy, setBusy] = useState(false);
  const [revokeError, setRevokeError] = useState('');
  const userNames = new Map((users.data ?? []).map((u) => [u.id, u.name] as [number, string]));

  const revoke = async () => {
    if (!revoking) return;
    setBusy(true);
    setRevokeError('');
    try {
      await api.del(`/tokens/${revoking.id}`);
      toast.show(t('toastTokenRevoked', { id: revoking.id }));
      setRevoking(null);
      tokens.reload();
    } catch (err) {
      setRevokeError(errorText(err, t));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      {writable ? (
        <div className="card-body card-actions">
          <button type="button" className="btn btn-primary" onClick={() => setForm('enroll')}>
            <Icon name="plus" size={14} />
            <span>{t('btnNewEnroll')}</span>
          </button>
          <button type="button" className="btn" onClick={() => setForm('api')}>
            <Icon name="plus" size={14} />
            <span>{t('btnNewApi')}</span>
          </button>
        </div>
      ) : null}
      {tokens.error ? (
        <div className="card-body">
          <ErrorState error={tokens.error} onRetry={tokens.reload} />
        </div>
      ) : null}
      {tokens.loading && !tokens.data ? <Loading /> : null}
      {tokens.data && tokens.data.length === 0 ? <EmptyState>{t('emptyTokens')}</EmptyState> : null}
      {tokens.data && tokens.data.length > 0 ? (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">#</th>
                <th scope="col">{t('colKind')}</th>
                <th scope="col">{t('colScope')}</th>
                <th scope="col">{t('colGroup')}</th>
                <th scope="col">{t('colHost')}</th>
                <th scope="col">{t('colCreatedBy')}</th>
                <th scope="col">{t('colExpires')}</th>
                <th scope="col">{t('colLastUsed')}</th>
                {writable ? <th scope="col">{t('colAction')}</th> : null}
              </tr>
            </thead>
            <tbody>
              {tokens.data.map((tok) => (
                <tr key={tok.id}>
                  <th scope="row" className="tabular">
                    {tok.id}
                  </th>
                  <td>{TOKEN_KIND_KEYS[tok.kind] ? t(TOKEN_KIND_KEYS[tok.kind]) : tok.kind}</td>
                  <td>{SCOPE_KEYS[tok.scope] ? t(SCOPE_KEYS[tok.scope]) : tok.scope}</td>
                  <td>{tok.group || t('dash')}</td>
                  <td className="mono">{tok.host_id !== null ? hostLabel(tok.host_id, hosts.byId, t) : t('dash')}</td>
                  <td>{tok.created_by !== null ? userNames.get(tok.created_by) ?? `#${tok.created_by}` : t('dash')}</td>
                  <td className="mono tabular">
                    {parseTime(tok.expires_at) !== null ? formatUtc(tok.expires_at) : t('noExpiry')}
                  </td>
                  <td className="mono tabular muted">{formatUtc(tok.last_used)}</td>
                  {writable ? (
                    <td>
                      <button type="button" className="btn btn-sm btn-danger-text" onClick={() => setRevoking(tok)}>
                        {t('btnRevoke')}
                      </button>
                    </td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}

      {form ? (
        <TokenForm
          kind={form}
          onClose={() => setForm(null)}
          onIssued={(value) => {
            setIssued({ kind: form, value });
            setForm(null);
            tokens.reload();
          }}
        />
      ) : null}
      {issued ? <IssuedModal kind={issued.kind} issued={issued.value} onClose={() => setIssued(null)} /> : null}
      {revoking ? (
        <ConfirmModal
          title={t('revokeTitle', { id: revoking.id })}
          body={t('revokeBody')}
          confirmLabel={t('btnRevoke')}
          danger
          busy={busy}
          error={revokeError}
          onConfirm={revoke}
          onClose={() => {
            setRevoking(null);
            setRevokeError('');
          }}
        />
      ) : null}
    </>
  );
}

function TokenForm({
  kind,
  onClose,
  onIssued,
}: {
  kind: 'enroll' | 'api';
  onClose: () => void;
  onIssued: (v: Issued) => void;
}) {
  const { t } = useI18n();
  const id = useId();
  const [group, setGroup] = useState('');
  const [email, setEmail] = useState('');
  const [scope, setScope] = useState<'read' | 'act'>('read');
  const [expiry, setExpiry] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    const body: Record<string, string> = { kind };
    if (kind === 'enroll') {
      if (group.trim()) body.group = group.trim();
      if (email.trim()) body.email = email.trim();
    } else {
      body.scope = scope;
      if (expiry) body.expires_at = `${expiry}T23:59:59Z`;
    }
    setBusy(true);
    setError('');
    try {
      const v = await api.post<Issued>('/tokens', body);
      onIssued(v);
    } catch (err) {
      setError(errorText(err, t));
      setBusy(false);
    }
  };

  return (
    <Modal
      title={kind === 'enroll' ? t('enrollFormTitle') : t('apiFormTitle')}
      onClose={() => { if (!busy) onClose(); }}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose} disabled={busy}>
            {t('modalCancel')}
          </button>
          <button type="submit" form={id} className="btn btn-primary" disabled={busy}>
            {busy && kind === 'enroll' && email.trim() ? t('sendingEmail') : t('create')}
          </button>
        </>
      }
    >
      <form id={id} className="modal-body-form" onSubmit={submit} noValidate>
        <p className="modal-text">{kind === 'enroll' ? t('enrollFormBody') : t('apiFormBody')}</p>
        {kind === 'enroll' ? (
          <>
            <div className="form-field">
              <label className="form-label" htmlFor={`${id}-group`}>
                {t('fieldGroupOptional')}
              </label>
              <input
                id={`${id}-group`}
                className="input-field full"
                value={group}
                disabled={busy}
                onChange={(e) => setGroup(e.target.value)}
                autoComplete="off"
              />
            </div>
            <OwnerEmailField label={t('sendToEmail')} hint={t('sendToEmailHint')} value={email} onChange={setEmail} disabled={busy} />
          </>
        ) : (
          <div className="form-grid">
            <div className="form-field">
              <label className="form-label" htmlFor={`${id}-scope`}>
                {t('fieldScope')}
              </label>
              <select
                id={`${id}-scope`}
                className="select-compact"
                value={scope}
                onChange={(e) => setScope(e.target.value === 'act' ? 'act' : 'read')}
              >
                <option value="read">{t('scopeRead')}</option>
                <option value="act">{t('scopeAct')}</option>
              </select>
            </div>
            <div className="form-field">
              <label className="form-label" htmlFor={`${id}-expiry`}>
                {t('fieldExpiry')}
              </label>
              <input
                id={`${id}-expiry`}
                className="input-field full"
                type="date"
                value={expiry}
                onChange={(e) => setExpiry(e.target.value)}
              />
            </div>
          </div>
        )}
        <FormError message={error} />
      </form>
    </Modal>
  );
}

function IssuedModal({ kind, issued, onClose }: { kind: 'enroll' | 'api'; issued: Issued; onClose: () => void }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  const command = `scve agent enroll --server ${window.location.origin} --token ${issued.token}`;
  return (
    <Modal
      title={t('issuedTitle')}
      onClose={onClose}
      footer={
        <button type="button" className="btn btn-primary" onClick={onClose}>
          {t('modalConfirm')}
        </button>
      }
    >
      {issued.emailed_to ? (
        <p className="status-banner is-ok break" role="status">{t('enrollEmailed', { email: issued.emailed_to })}</p>
      ) : null}
      <p className="modal-text">{t('issuedBody')}</p>
      <div className="secret-box">
        <span className="secret-value">{issued.token}</span>
        <div className="card-actions">
          <button
            type="button"
            className="btn btn-sm"
            onClick={async () => {
              setCopied(await copyText(issued.token));
            }}
          >
            <Icon name={copied ? 'check' : 'fileDown'} size={13} />
            <span>{copied ? t('copied') : t('copy')}</span>
          </button>
          {issued.expires_at ? (
            <span className="muted small">
              {t('colExpires')}: <span className="mono">{formatUtc(issued.expires_at)}</span>
            </span>
          ) : null}
        </div>
      </div>
      {kind === 'enroll' ? (
        <div className="form-field">
          <span className="form-label">{t('issuedEnrollHint')}</span>
          <code className="command-box">{command}</code>
        </div>
      ) : null}
    </Modal>
  );
}

/* ----------------------------------------------------------------- Policy */

function SettingsStatus({ settings }: { settings: Settings }) {
  const { t } = useI18n();
  const status = settings.update_status ?? '';
  return (
    <>
      {status ? (
        <div className={`status-banner ${status === 'failed' ? 'is-warn' : status === 'complete' ? 'is-ok' : ''}`} role="status">
          <span className="banner-text">
            <Icon name={status === 'failed' ? 'alert' : status === 'complete' ? 'check' : 'clock'} size={15} />
            <span>{t('updateStatus', { status: UPDATE_STATUS_KEYS[status] ? t(UPDATE_STATUS_KEYS[status]) : status })}</span>
          </span>
        </div>
      ) : null}
      {settings.rematch_error ? (
        <div className="status-banner is-warn" role="alert">
          <span className="banner-text">
            <Icon name="alert" size={15} />
            <span>{t('rematchError', { error: settings.rematch_error })}</span>
          </span>
        </div>
      ) : null}
    </>
  );
}

const POLICY_FIELDS: { key: keyof Policy; label: MessageKey; step: string; min: number; max: number }[] = [
  { key: 'high_epss', label: 'fieldHighEpss', step: '0.01', min: 0, max: 1 },
  { key: 'urgent_hours', label: 'fieldUrgentHours', step: '1', min: 1, max: 876000 },
  { key: 'high_hours', label: 'fieldHighHours', step: '1', min: 1, max: 876000 },
  { key: 'normal_hours', label: 'fieldNormalHours', step: '1', min: 1, max: 876000 },
];

/** Libraries and containers are only looked for when an administrator asks. */
function DiscoveryCard({ settings, writable }: { settings: Loaded<Settings>; writable: boolean }) {
  const { t } = useI18n();
  const toast = useToast();
  const id = useId();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const now = settings.data?.discovery;
  if (!now) return null;
  const change = async (next: Partial<Discovery>) => {
    setBusy(true);
    setError('');
    try {
      await api.patch<Settings>('/settings', { discovery: { ...now, ...next } });
      toast.show(t('toastDiscoverySaved'));
      settings.reload();
    } catch (err) {
      setError(errorText(err, t));
    } finally {
      setBusy(false);
    }
  };
  return (
    <section className="target-card" aria-labelledby={`${id}-title`}>
      <div>
        <h2 className="card-title" id={`${id}-title`}>{t('discoveryTitle')}</h2>
        <p className="card-subtitle">{t('discoveryBody')}</p>
      </div>
      {(['libraries', 'containers'] as const).map((key) => (
        <div key={key}>
          <label className="check-item">
            <input
              type="checkbox"
              checked={now[key]}
              disabled={!writable || busy}
              aria-describedby={`${id}-${key}`}
              onChange={(e) => change({ [key]: e.target.checked })}
            />
            <span>{t(key === 'libraries' ? 'discoverLibraries' : 'discoverContainers')}</span>
          </label>
          <p className="form-hint" id={`${id}-${key}`}>{t(key === 'libraries' ? 'discoverLibrariesHint' : 'discoverContainersHint')}</p>
        </div>
      ))}
      <FormError message={error} />
    </section>
  );
}

function PolicyTab({ writable }: { writable: boolean }) {
  const { t } = useI18n();
  const toast = useToast();
  const id = useId();
  const settings = useApi<Settings>('/settings');
  const [values, setValues] = useState<Record<keyof Policy, string> | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    const p = settings.data?.policy;
    if (p) {
      setValues({
        high_epss: String(p.high_epss),
        urgent_hours: String(p.urgent_hours),
        high_hours: String(p.high_hours),
        normal_hours: String(p.normal_hours),
      });
    }
  }, [settings.data]);

  const parsed = values
    ? POLICY_FIELDS.map((f) => {
        const n = Number(values[f.key]);
        const ok =
          values[f.key].trim() !== '' &&
          Number.isFinite(n) &&
          n >= f.min &&
          n <= f.max &&
          (f.key === 'high_epss' || Number.isInteger(n));
        return { key: f.key, n, ok };
      })
    : [];
  const valid = parsed.length > 0 && parsed.every((p) => p.ok);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!valid || busy) return;
    const policy = {} as Policy;
    for (const p of parsed) policy[p.key] = p.n;
    setBusy(true);
    setError('');
    try {
      await api.patch<Settings>('/settings', { policy });
      toast.show(t('toastPolicySaved'));
      settings.reload();
    } catch (err) {
      setError(errorText(err, t));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="card-body modal-body-form">
      {settings.error ? <ErrorState error={settings.error} onRetry={settings.reload} /> : null}
      {settings.loading && !settings.data ? <Loading /> : null}
      <DiscoveryCard settings={settings} writable={writable} />
      {settings.data && values ? (
        <form className="modal-body-form" onSubmit={submit} noValidate>
          <div>
            <h2 className="card-title">{t('policyTitle')}</h2>
            <p className="card-subtitle">{t('policyBody')}</p>
          </div>
          <SettingsStatus settings={settings.data} />
          <div className="form-grid">
            {POLICY_FIELDS.map((f) => {
              const bad = parsed.find((p) => p.key === f.key)?.ok === false;
              return (
                <div key={f.key} className="form-field">
                  <label className="form-label" htmlFor={`${id}-${f.key}`}>
                    {t(f.label)}
                  </label>
                  <input
                    id={`${id}-${f.key}`}
                    className="input-field full tabular"
                    type="number"
                    inputMode="decimal"
                    step={f.step}
                    min={f.min}
                    max={f.max}
                    value={values[f.key]}
                    readOnly={!writable}
                    aria-invalid={bad || undefined}
                    onChange={(e) => setValues({ ...values, [f.key]: e.target.value })}
                  />
                </div>
              );
            })}
          </div>
          <FormError message={error} />
          {writable ? (
            <div className="card-actions">
              <button type="submit" className="btn btn-primary" disabled={!valid || busy}>
                {busy ? t('saving') : t('save')}
              </button>
            </div>
          ) : null}
        </form>
      ) : null}
    </div>
  );
}

/* ---------------------------------------------------------- Notifications */

interface TargetDraft {
  kind: TargetKind;
  lang: Lang;
  url: string;
  daily_time: string;
  smtp: string;
  username: string;
  password: string;
  from: string;
  to: string;
}

type TextKey = 'url' | 'daily_time' | 'smtp' | 'username' | 'password' | 'from' | 'to';

function draftFrom(x: NotificationTarget): TargetDraft {
  return {
    kind: x.kind,
    lang: isLang(x.lang) ? x.lang : 'en',
    url: '',
    daily_time: x.daily_time ?? '',
    smtp: x.smtp ?? '',
    username: '',
    password: '',
    from: x.from ?? '',
    to: x.to ?? '',
  };
}

function cleanTarget(d: TargetDraft): NotificationTarget {
  const out: NotificationTarget = { kind: d.kind, lang: d.lang };
  if (d.daily_time.trim()) out.daily_time = d.daily_time.trim();
  if (d.kind === 'email') {
    out.smtp = d.smtp.trim();
    if (d.username) out.username = d.username;
    if (d.password) out.password = d.password;
    out.from = d.from.trim();
    out.to = d.to.trim();
  } else {
    out.url = d.url.trim();
  }
  return out;
}

const TARGET_KINDS: TargetKind[] = ['webhook', 'slack', 'email'];

function NotificationsTab({ writable }: { writable: boolean }) {
  const { t } = useI18n();
  const toast = useToast();
  const settings = useApi<Settings>('/settings');
  const [drafts, setDrafts] = useState<TargetDraft[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const targets = settings.data?.notification_targets ?? [];
  const failures = settings.data?.delivery_failures ?? [];

  const update = (i: number, patch: Partial<TargetDraft>) =>
    setDrafts((ds) => (ds ? ds.map((d, j) => (j === i ? { ...d, ...patch } : d)) : ds));

  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (!drafts || busy) return;
    setBusy(true);
    setError('');
    try {
      await api.patch<Settings>('/settings', { notification_targets: drafts.map(cleanTarget) });
      toast.show(t('toastTargetsSaved'));
      setDrafts(null);
      settings.reload();
    } catch (err) {
      setError(errorText(err, t));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="card-body">
      {settings.error ? <ErrorState error={settings.error} onRetry={settings.reload} /> : null}
      {settings.loading && !settings.data ? <Loading /> : null}
      {settings.data ? (
        <div className="modal-body-form">
          <div className="toolbar">
            <div>
              <h2 className="card-title">{t('notifTitle')}</h2>
              <p className="card-subtitle">{t('notifBody')}</p>
            </div>
            {writable && !drafts ? (
              <button type="button" className="btn btn-primary" onClick={() => setDrafts(targets.map(draftFrom))}>
                {t('btnEditTargets')}
              </button>
            ) : null}
          </div>

          {!drafts ? (
            targets.length === 0 ? (
              <EmptyState>{t('emptyTargets')}</EmptyState>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">#</th>
                      <th scope="col">{t('fieldKind')}</th>
                      <th scope="col">{t('fieldTargetLang')}</th>
                      <th scope="col">{t('colTarget')}</th>
                      <th scope="col">{t('colDailyTime')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {targets.map((x, i) => (
                      <tr key={i}>
                        <th scope="row" className="tabular">
                          {i + 1}
                        </th>
                        <td>{t(TARGET_KIND_KEYS[x.kind] ?? 'kindWebhook')}</td>
                        <td>{isLang(x.lang) ? LANG_NAMES[x.lang] : x.lang}</td>
                        <td className="mono">{x.kind === 'email' ? `${x.to ?? ''} (${x.smtp ?? ''})` : t('dash')}</td>
                        <td className="mono">{x.daily_time || t('dash')}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          ) : (
            <form className="modal-body-form" onSubmit={save} noValidate>
              {drafts.length === 0 ? <EmptyState>{t('emptyTargets')}</EmptyState> : null}
              {drafts.map((d, i) => (
                <TargetEditor key={i} index={i} draft={d} onChange={(p) => update(i, p)} onRemove={() => setDrafts(drafts.filter((_, j) => j !== i))} />
              ))}
              <div className="card-actions">
                <button
                  type="button"
                  className="btn"
                  onClick={() =>
                    setDrafts([
                      ...drafts,
                      { kind: 'webhook', lang: 'en', url: '', daily_time: '', smtp: '', username: '', password: '', from: '', to: '' },
                    ])
                  }
                >
                  <Icon name="plus" size={14} />
                  <span>{t('btnAddTarget')}</span>
                </button>
              </div>
              <FormError message={error} />
              <div className="card-actions">
                <button type="button" className="btn" onClick={() => { setDrafts(null); setError(''); }}>
                  {t('modalCancel')}
                </button>
                <button type="submit" className="btn btn-primary" disabled={busy}>
                  {busy ? t('saving') : t('save')}
                </button>
              </div>
            </form>
          )}

          <section aria-labelledby="delivery-failures">
            <h3 className="panel-section-title" id="delivery-failures">
              {t('failuresTitle')}
            </h3>
            {failures.length === 0 ? (
              <p className="muted small">{t('emptyFailures')}</p>
            ) : (
              <div className="panel-list">
                {failures.map((f, i) => (
                  <div key={i} className="status-banner is-warn">
                    <span className="banner-text">
                      <Icon name="alert" size={15} />
                      <span>
                        {t('failureRow', {
                          n: f.target + 1,
                          attempts: f.attempts,
                          time: formatUtc(new Date(f.retry_at * 1000).toISOString()),
                        })}
                      </span>
                    </span>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      ) : null}
    </div>
  );
}

function TargetEditor({
  index,
  draft: d,
  onChange,
  onRemove,
}: {
  index: number;
  draft: TargetDraft;
  onChange: (p: Partial<TargetDraft>) => void;
  onRemove: () => void;
}) {
  const { t } = useI18n();
  const id = useId();
  const field = (key: TextKey, label: MessageKey, type = 'text', mono = false) => (
    <div className="form-field">
      <label className="form-label" htmlFor={`${id}-${key}`}>
        {t(label)}
      </label>
      <input
        id={`${id}-${key}`}
        className={`input-field full${mono ? ' mono' : ''}`}
        type={type}
        value={d[key]}
        autoComplete={type === 'password' ? 'new-password' : 'off'}
        onChange={(e) => {
          const patch: Partial<TargetDraft> = {};
          patch[key] = e.target.value;
          onChange(patch);
        }}
      />
    </div>
  );
  return (
    <fieldset className="target-card">
      <legend className="sr-only">{t('targetN', { n: index + 1 })}</legend>
      <div className="target-card-head">
        <h4 className="card-title">{t('targetN', { n: index + 1 })}</h4>
        <button type="button" className="btn btn-sm btn-danger-text" onClick={onRemove}>
          {t('remove')}
        </button>
      </div>
      <div className="form-grid">
        <div className="form-field">
          <label className="form-label" htmlFor={`${id}-kind`}>
            {t('fieldKind')}
          </label>
          <select
            id={`${id}-kind`}
            className="select-compact"
            value={d.kind}
            onChange={(e) => onChange({ kind: e.target.value as TargetKind })}
          >
            {TARGET_KINDS.map((k) => (
              <option key={k} value={k}>
                {t(TARGET_KIND_KEYS[k])}
              </option>
            ))}
          </select>
        </div>
        <div className="form-field">
          <label className="form-label" htmlFor={`${id}-lang`}>
            {t('fieldTargetLang')}
          </label>
          <select
            id={`${id}-lang`}
            className="select-compact"
            value={d.lang}
            onChange={(e) => onChange({ lang: isLang(e.target.value) ? e.target.value : 'en' })}
          >
            {LANGS.map((l) => (
              <option key={l} value={l} lang={l}>
                {LANG_NAMES[l]}
              </option>
            ))}
          </select>
        </div>
      </div>
      {d.kind === 'email' ? (
        <div className="form-grid">
          {field('smtp', 'fieldSmtp', 'text', true)}
          {field('from', 'fieldFrom', 'email', true)}
          {field('to', 'fieldTo', 'email', true)}
          {field('username', 'fieldSmtpUser')}
          {field('password', 'fieldSmtpPassword', 'password')}
        </div>
      ) : (
        field('url', 'fieldUrl', 'url', true)
      )}
      {field('daily_time', 'fieldDailyTime', 'text', true)}
    </fieldset>
  );
}

/* ---------------------------------------------------- Vulnerability data */

function splitEcosystems(s: string): string[] {
  return s
    .split(',')
    .map((x) => x.trim())
    .filter(Boolean);
}

function VulndbTab({ writable }: { writable: boolean }) {
  const { t } = useI18n();
  const toast = useToast();
  const id = useId();
  const db = useApi<VulnDB>('/vulndb');
  const settings = useApi<Settings>('/settings');
  const [updateEcos, setUpdateEcos] = useState('');
  const [importEcos, setImportEcos] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState<'update' | 'import' | null>(null);
  const [updateError, setUpdateError] = useState('');
  const [importError, setImportError] = useState('');
  const fileRef = useRef<HTMLInputElement>(null);

  const feeds: { name: string; time: string | undefined }[] = [
    { name: 'OSV', time: db.data?.osv_updated_at },
    { name: 'KEV', time: db.data?.kev_updated_at },
    { name: 'EPSS', time: db.data?.epss_updated_at },
  ];
  const files = Object.entries(db.data?.files ?? {}).sort((a, b) => a[0].localeCompare(b[0]));

  const runUpdate = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy('update');
    setUpdateError('');
    try {
      const ecos = splitEcosystems(updateEcos);
      await api.post('/vulndb/update', ecos.length ? { ecosystems: ecos } : undefined);
      toast.show(t('toastUpdateQueued'));
      settings.reload();
    } catch (err) {
      setUpdateError(errorText(err, t));
    } finally {
      setBusy(null);
    }
  };

  const runImport = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    const ecos = splitEcosystems(importEcos);
    if (ecos.length === 0) {
      setImportError(t('ecosystemRequired'));
      return;
    }
    if (!file) {
      setImportError(t('fileRequired'));
      return;
    }
    setBusy('import');
    setImportError('');
    try {
      const form = new FormData();
      form.append('file', file);
      const query = ecos.map((x) => `ecosystem=${encodeURIComponent(x)}`).join('&');
      await api.post(`/vulndb/import?${query}`, form);
      toast.show(t('toastImportQueued'));
      setFile(null);
      if (fileRef.current) fileRef.current.value = '';
      db.reload();
      settings.reload();
    } catch (err) {
      setImportError(errorText(err, t));
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="card-body modal-body-form">
      <div className="toolbar">
        <div>
          <h2 className="card-title">{t('tabVulndb')}</h2>
          <p className="card-subtitle">{t('vulndbBody')}</p>
        </div>
        <button
          type="button"
          className="btn btn-sm"
          onClick={() => {
            db.reload();
            settings.reload();
          }}
        >
          {t('retry')}
        </button>
      </div>
      {settings.data ? <SettingsStatus settings={settings.data} /> : null}
      {db.error ? <ErrorState error={db.error} onRetry={db.reload} /> : null}
      {db.loading && !db.data ? <Loading /> : null}
      {db.data ? (
        <>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t('colFeed')}</th>
                  <th scope="col">{t('colUpdated')}</th>
                </tr>
              </thead>
              <tbody>
                {feeds.map((f) => (
                  <tr key={f.name}>
                    <th scope="row">{f.name}</th>
                    <td className="mono tabular">{formatUtc(f.time)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {files.length === 0 ? (
            <p className="muted small">{t('emptyFiles')}</p>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">{t('colFile')}</th>
                    <th scope="col">{t('colReleases')}</th>
                    <th scope="col">{t('colUpdated')}</th>
                    <th scope="col">{t('colSize')}</th>
                    <th scope="col">{t('colSha')}</th>
                  </tr>
                </thead>
                <tbody>
                  {files.map(([name, meta]) => (
                    <tr key={name}>
                      <th scope="row" className="mono break">
                        {name}
                      </th>
                      <td className="mono">{(meta.releases ?? []).join(', ') || t('dash')}</td>
                      <td className="mono tabular">{formatUtc(meta.fetched_at)}</td>
                      <td className="tabular nowrap">{formatBytes(meta.size)}</td>
                      <td className="mono small break" title={meta.sha256}>
                        {meta.sha256 ? `${meta.sha256.slice(0, 16)}…` : t('dash')}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      ) : null}

      {writable ? (
        <>
          <form className="target-card" onSubmit={runUpdate} noValidate>
            <h3 className="card-title">{t('btnUpdateNow')}</h3>
            <div className="form-field">
              <label className="form-label" htmlFor={`${id}-update-ecos`}>
                {t('fieldEcosystems')}
              </label>
              <input
                id={`${id}-update-ecos`}
                className="input-field full mono"
                value={updateEcos}
                onChange={(e) => setUpdateEcos(e.target.value)}
                placeholder="Debian:12, Rocky Linux:9"
                autoComplete="off"
              />
            </div>
            <FormError message={updateError} />
            <div className="card-actions">
              <button type="submit" className="btn btn-primary" disabled={busy !== null}>
                <Icon name="download" size={14} />
                <span>{busy === 'update' ? t('saving') : t('btnUpdateNow')}</span>
              </button>
            </div>
          </form>

          <form className="target-card" onSubmit={runImport} noValidate>
            <div>
              <h3 className="card-title">{t('importTitle')}</h3>
              <p className="card-subtitle">{t('importBody')}</p>
            </div>
            <div className="form-grid">
              <div className="form-field">
                <label className="form-label" htmlFor={`${id}-file`}>
                  {t('fieldArchive')}
                </label>
                <input
                  id={`${id}-file`}
                  ref={fileRef}
                  className="input-field full"
                  type="file"
                  accept=".zip,application/zip"
                  onChange={(e) => setFile(e.target.files && e.target.files[0] ? e.target.files[0] : null)}
                />
              </div>
              <div className="form-field">
                <label className="form-label" htmlFor={`${id}-import-ecos`}>
                  {t('colEcosystem')}
                </label>
                <input
                  id={`${id}-import-ecos`}
                  className="input-field full mono"
                  value={importEcos}
                  onChange={(e) => setImportEcos(e.target.value)}
                  placeholder="Debian:12"
                  autoComplete="off"
                />
              </div>
            </div>
            <FormError message={importError} />
            <div className="card-actions">
              <button type="submit" className="btn btn-primary" disabled={busy !== null}>
                <Icon name="upgrades" size={14} />
                <span>{busy === 'import' ? t('saving') : t('btnImport')}</span>
              </button>
            </div>
          </form>
        </>
      ) : null}
    </div>
  );
}
