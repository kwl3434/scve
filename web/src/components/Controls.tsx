import { useId } from 'react';
import { LANGS, LANG_NAMES, isLang, useI18n } from '../i18n';
import type { Theme } from '../theme';
import { Icon } from './Icon';

/** Language select + theme toggle, shown in the top bar and on the login page. */
export function TopControls({ theme, onToggleTheme }: { theme: Theme; onToggleTheme: () => void }) {
  const { lang, setLang, t } = useI18n();
  const id = useId();
  const isDark = theme === 'dark';
  return (
    <>
      <div className="lang-control">
        <label htmlFor={id} className="sr-only">
          {t('langLabel')}
        </label>
        <select
          id={id}
          className="select-compact"
          value={lang}
          onChange={(e) => {
            if (isLang(e.target.value)) setLang(e.target.value);
          }}
        >
          {LANGS.map((l) => (
            <option key={l} value={l} lang={l}>
              {LANG_NAMES[l]}
            </option>
          ))}
        </select>
      </div>
      <button
        type="button"
        className="btn-icon-text"
        aria-pressed={isDark}
        aria-label={isDark ? t('themeSwitchToLight') : t('themeSwitchToDark')}
        onClick={onToggleTheme}
      >
        <Icon name={isDark ? 'sun' : 'moon'} size={15} />
        <span className="theme-label">{isDark ? t('themeLight') : t('themeDark')}</span>
      </button>
    </>
  );
}
