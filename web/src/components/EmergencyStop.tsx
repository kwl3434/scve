import { useState } from 'react';
import { api } from '../api';
import { useRole } from '../context';
import { formatUtc } from '../format';
import { useApi } from '../hooks';
import { useI18n } from '../i18n';
import { canAdminister } from '../permissions';
import { ActionDialog } from './PatchActions';
import { Icon } from './Icon';

interface StopState { on: boolean; reason?: string; by?: string; at?: string }

export function useEmergencyStop() {
  const { t } = useI18n();
  const admin = canAdminister(useRole());
  const status = useApi<StopState>('/emergency-stop', 15000);
  const [target, setTarget] = useState<boolean>();
  const state = status.data;
  const label = t(state?.on ? 'releaseStop' : 'emergencyStop');
  return {
    on: !!state?.on,
    button: admin && state && (
      <button className="btn btn-sm emergency-control" aria-label={label} title={label}
        onClick={() => setTarget(!state.on)}>
        <Icon name="slash" size={16} /><span>{label}</span>
      </button>
    ),
    banner: <>
      {state?.on && <div className="rollout-failure-box" role="alert">
        <Icon name="alert" />
        <div className="rollout-failure-text">
          <strong>{t('stopActive')}</strong>
          <span>{t('emergencyBody')}</span>
          <span>{[state.by, formatUtc(state.at), state.reason].filter(Boolean).join(' · ')}</span>
        </div>
      </div>}
      {status.error && <div className="status-banner is-warn" role="alert">
        {t('stopUnknown')} <button className="btn btn-sm" onClick={status.reload}>{t('retry')}</button>
      </div>}
      {admin && target !== undefined && state?.on !== target && <ActionDialog
        title={label} description={t(target ? 'emergencyBody' : 'releaseBody')}
        confirm={label} danger reason="optional" close={() => setTarget(undefined)}
        submit={async reason => {
          const saved = await api.post<StopState>('/emergency-stop', { on: target, reason });
          status.replace(saved);
          status.reload();
        }} />}
    </>,
  };
}
