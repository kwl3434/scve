import { createContext, useCallback, useContext, useMemo, type ReactNode } from 'react';
import en from './locales/en.json';
import ko from './locales/ko.json';
import ja from './locales/ja.json';
import zhTW from './locales/zh-TW.json';
import type { Lang } from './types';

export type MessageKey = keyof typeof en;
export type Vars = Record<string, string | number>;

export const LANGS: readonly Lang[] = ['ko', 'en', 'ja', 'zh-TW'];
export const LANG_NAMES: Record<Lang, string> = { ko: '한국어', en: 'English', ja: '日本語', 'zh-TW': '繁體中文' };

export const messages: Record<Lang, Record<string, string>> = { en, ko, ja, 'zh-TW': zhTW };

const LANG_STORAGE_KEY = 'scve-lang';

export function isLang(v: unknown): v is Lang {
  return LANGS.some((l) => l === v);
}

export function translate(lang: Lang, key: MessageKey, vars?: Vars): string {
  const dict = messages[lang] || messages.en;
  const str = dict[key] !== undefined ? dict[key] : messages.en[key] !== undefined ? messages.en[key] : key;
  if (!vars) return str;
  return str.replace(/\{(\w+)\}/g, (_, k: string) => (vars[k] !== undefined ? String(vars[k]) : ''));
}

export function browserLang(): Lang {
  if (typeof navigator === 'undefined') return 'en';
  const list =
    navigator.languages && navigator.languages.length > 0 ? navigator.languages : [navigator.language];
  for (const l of list) {
    // Readers of Simplified Chinese get their next language.
    if (/^zh\b(?!.*-hans\b).*-(hant|tw|hk|mo)\b/i.test(l || '')) return 'zh-TW';
    const p = (l || '').toLowerCase().slice(0, 2);
    if (isLang(p)) return p;
  }
  return 'en';
}

export function storedLang(): Lang | null {
  try {
    const v = window.localStorage.getItem(LANG_STORAGE_KEY);
    return isLang(v) ? v : null;
  } catch {
    return null;
  }
}

export function storeLang(lang: Lang): void {
  try {
    window.localStorage.setItem(LANG_STORAGE_KEY, lang);
  } catch {
    // Storage may be unavailable; the choice still applies to this page.
  }
}

/** Profile language first, then a choice made on this browser, then the browser language. */
export function initialLang(profile?: string): Lang {
  if (isLang(profile)) return profile;
  return storedLang() ?? browserLang();
}

export interface I18nValue {
  lang: Lang;
  setLang: (lang: Lang) => void;
  t: (key: MessageKey, vars?: Vars) => string;
}

const I18nContext = createContext<I18nValue>({
  lang: 'en',
  setLang: () => undefined,
  t: (key, vars) => translate('en', key, vars),
});

export function I18nProvider({
  lang,
  setLang,
  children,
}: {
  lang: Lang;
  setLang: (lang: Lang) => void;
  children: ReactNode;
}) {
  const t = useCallback((key: MessageKey, vars?: Vars) => translate(lang, key, vars), [lang]);
  const value = useMemo(() => ({ lang, setLang, t }), [lang, setLang, t]);
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nValue {
  return useContext(I18nContext);
}
