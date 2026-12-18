import { useEffect, useId, useRef, type KeyboardEvent, type ReactNode, type RefObject } from 'react';
import { useI18n } from '../i18n';
import { errorText } from '../format';
import type { ApiError } from '../api';
import { Icon } from './Icon';

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  return (
    <div className="page-header">
      <div className="page-header-text">
        <h1 className="page-title">{title}</h1>
        {subtitle ? <p className="page-subtitle">{subtitle}</p> : null}
      </div>
      {actions ? <div className="page-header-actions">{actions}</div> : null}
    </div>
  );
}

export function EmptyState({ children }: { children: ReactNode }) {
  return <div className="empty-state">{children}</div>;
}

export function Loading() {
  const { t } = useI18n();
  return (
    <div className="empty-state" role="status">
      {t('loading')}
    </div>
  );
}

export function ErrorState({ error, onRetry }: { error: ApiError | null; onRetry?: () => void }) {
  const { t } = useI18n();
  return (
    <div className="status-banner is-warn" role="alert">
      <span className="banner-text">
        <Icon name="alert" size={15} />
        <span>{errorText(error, t)}</span>
      </span>
      {onRetry ? (
        <button type="button" className="btn btn-sm" onClick={onRetry}>
          {t('retry')}
        </button>
      ) : null}
    </div>
  );
}

/** Loading / error / content switch for one or more requests. */
export function LoadGate({
  loading,
  error,
  onRetry,
  children,
}: {
  loading: boolean;
  error: ApiError | null;
  onRetry?: () => void;
  children: () => ReactNode;
}) {
  if (error) return <ErrorState error={error} onRetry={onRetry} />;
  if (loading) return <Loading />;
  return <>{children()}</>;
}

export function FormError({ message }: { message: string }) {
  if (!message) return null;
  return (
    <div className="form-error" role="alert">
      <Icon name="alert" size={14} />
      <span>{message}</span>
    </div>
  );
}

export function ReadOnlyNote() {
  const { t } = useI18n();
  return (
    <div className="status-banner" role="note">
      <span className="banner-text">
        <Icon name="lock" size={15} />
        <span>{t('readOnlyNote')}</span>
      </span>
    </div>
  );
}

/**
 * An action that arrives in M3 (patching, blocking, auto-patch, rollback):
 * visible, disabled, and explained with a visible note.
 */
export function M3Action({ label, className = '', icon }: { label: string; className?: string; icon?: string }) {
  const { t } = useI18n();
  const noteId = useId();
  return (
    <span className="m3-action">
      <button type="button" className={`btn ${className}`} disabled aria-describedby={noteId}>
        {icon ? <Icon name={icon} size={13} /> : null}
        <span>{label}</span>
      </button>
      <span className="m3-note" id={noteId}>
        <Icon name="lock" size={12} />
        <span>{t('m3Note')}</span>
      </span>
    </span>
  );
}

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

/** Focus the first focusable element on open, trap Tab, restore focus on close. */
function useDialogFocus(ref: RefObject<HTMLElement>, initial?: RefObject<HTMLElement>) {
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    const target =
      initial?.current ?? ref.current?.querySelector<HTMLElement>(FOCUSABLE) ?? ref.current ?? null;
    target?.focus();
    return () => {
      if (previous && typeof previous.focus === 'function' && document.contains(previous)) previous.focus();
    };
    // Runs once per opened dialog.
  }, []);
}

function trapTab(e: KeyboardEvent<HTMLElement>, root: HTMLElement | null) {
  if (e.key !== 'Tab' || !root) return;
  const items = Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE));
  if (items.length === 0) return;
  const first = items[0];
  const last = items[items.length - 1];
  if (e.shiftKey && document.activeElement === first) {
    e.preventDefault();
    last.focus();
  } else if (!e.shiftKey && document.activeElement === last) {
    e.preventDefault();
    first.focus();
  }
}

export function Modal({
  title,
  onClose,
  children,
  footer,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
}) {
  const { t } = useI18n();
  const ref = useRef<HTMLDivElement>(null);
  const titleId = useId();
  useDialogFocus(ref);
  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === 'Escape') {
      e.stopPropagation();
      onClose();
      return;
    }
    trapTab(e, ref.current);
  };
  return (
    <>
      <div className="overlay-backdrop modal-backdrop" onClick={onClose} />
      <div
        ref={ref}
        className="modal-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        onKeyDown={onKeyDown}
      >
        <div className="modal-header">
          <h2 className="card-title" id={titleId}>
            {title}
          </h2>
          <button type="button" className="panel-close" onClick={onClose} aria-label={t('dialogClose')}>
            <Icon name="close" size={16} />
          </button>
        </div>
        <div className="modal-body">{children}</div>
        {footer ? <div className="modal-footer">{footer}</div> : null}
      </div>
    </>
  );
}

export function ConfirmModal({
  title,
  body,
  confirmLabel,
  danger,
  busy,
  error,
  onConfirm,
  onClose,
}: {
  title: string;
  body: string;
  confirmLabel: string;
  danger?: boolean;
  busy?: boolean;
  error?: string;
  onConfirm: () => void;
  onClose: () => void;
}) {
  const { t } = useI18n();
  return (
    <Modal
      title={title}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            {t('modalCancel')}
          </button>
          <button
            type="button"
            className={`btn ${danger ? 'btn-urgent' : 'btn-primary'}`}
            onClick={onConfirm}
            disabled={busy}
          >
            {confirmLabel}
          </button>
        </>
      }
    >
      <p className="modal-text">{body}</p>
      <FormError message={error ?? ''} />
    </Modal>
  );
}

export function SidePanel({
  title,
  subtitle,
  onClose,
  children,
  footer,
}: {
  title: string;
  subtitle?: ReactNode;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
}) {
  const { t } = useI18n();
  const ref = useRef<HTMLElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  const titleId = useId();
  useDialogFocus(ref, closeRef);
  const onKeyDown = (e: KeyboardEvent<HTMLElement>) => {
    if (e.key === 'Escape') {
      e.stopPropagation();
      onClose();
      return;
    }
    trapTab(e, ref.current);
  };
  return (
    <>
      <div className="overlay-backdrop" onClick={onClose} />
      <aside
        ref={ref}
        className="side-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        onKeyDown={onKeyDown}
      >
        <div className="panel-header">
          <div className="panel-heading">
            <h2 className="panel-title" id={titleId}>
              {title}
            </h2>
            {subtitle ? <p className="panel-subtitle">{subtitle}</p> : null}
          </div>
          <button ref={closeRef} type="button" className="panel-close" onClick={onClose} aria-label={t('panelClose')}>
            <Icon name="close" size={16} />
          </button>
        </div>
        <div className="panel-body">{children}</div>
        {footer ? <div className="panel-footer">{footer}</div> : null}
      </aside>
    </>
  );
}

/** A table header cell with a sort button and aria-sort. */
export function SortHeader<K extends string>({
  label,
  sortKey,
  sort,
  onSort,
}: {
  label: string;
  sortKey: K;
  sort: { key: K; dir: 'ascending' | 'descending' };
  onSort: (key: K) => void;
}) {
  const active = sort.key === sortKey;
  return (
    <th scope="col" aria-sort={active ? sort.dir : 'none'}>
      <button type="button" className="sort-btn" onClick={() => onSort(sortKey)}>
        <span>{label}</span>
        <span className={`sort-indicator${active ? ' is-active' : ''}`} aria-hidden="true">
          <Icon name={active ? (sort.dir === 'ascending' ? 'chevUp' : 'chevDown') : 'sort'} size={12} />
        </span>
      </button>
    </th>
  );
}
