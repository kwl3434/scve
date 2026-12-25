import { describe, expect, it, vi } from 'vitest';
import en from './locales/en.json';
import ko from './locales/ko.json';
import ja from './locales/ja.json';
import zhTW from './locales/zh-TW.json';
import { ALL_DYNAMIC_KEYS } from './keys';
import { browserLang, initialLang, translate } from './i18n';
import { eventText, stepText } from './patch';

// Fails when any locale misses a key, has an extra key, an empty value or a
// different set of {placeholders}, or when the code uses a key that no locale has.

const locales: Record<string, Record<string, string>> = { en, ko, ja, 'zh-TW': zhTW };
const enKeys = Object.keys(en).sort();

function placeholders(s: string): string[] {
  return (s.match(/\{(\w+)\}/g) ?? []).sort();
}

const sources = import.meta.glob('./**/*.{ts,tsx}', {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

function usedKeys(): Map<string, string> {
  const found = new Map<string, string>();
  const patterns = [
    /\bt\(\s*'([A-Za-z0-9_]+)'/g,
    /\btranslate\(\s*[\w.]+\s*,\s*'([A-Za-z0-9_]+)'/g,
    /\b(?:label|short|meta|action):\s*'([A-Za-z0-9_]+)'/g,
  ];
  for (const [file, text] of Object.entries(sources)) {
    if (/\.test\.tsx?$/.test(file) || file.includes('/test/')) continue;
    for (const re of patterns) {
      for (const m of text.matchAll(re)) found.set(m[1], file);
    }
  }
  return found;
}

describe('locales', () => {
  it('translates every agent refusal key and the job step in all locales', () => {
    const reasons = [
      'signature', 'machine-id', 'malformed', 'schema', 'id', 'replayed', 'not-yet-valid',
      'expired', 'lifetime', 'sources', 'soak', 'allow-patch-off', 'no-engine', 'replay-list', 'notStarted',
    ].map(suffix => 'job.reason.' + suffix);
    reasons.push('patch.invalidConfig', 'patch.reason.invalid-target', 'patch.reason.no-targets', 'patch.reason.check-not-allowed');
    for (const lang of ['en', 'ko', 'ja', 'zh-TW'] as const) {
      const t = translate.bind(null, lang);
      expect(stepText('job', t)).toBe(locales[lang]['patch.state.job']);
      for (const key of reasons) {
        const event = { host_id: 1, job_id: 'test', step: 'job', time: '', status: 'failed', detail_key: key };
        expect(eventText(event, t)).toBe(locales[lang][key]);
        expect(eventText(event, t)).not.toBe(key);
      }
    }
  });

  for (const lang of ['ko', 'ja', 'zh-TW']) {
    it(`${lang} has exactly the English keys`, () => {
      const keys = Object.keys(locales[lang]);
      const missing = enKeys.filter((k) => !(k in locales[lang]));
      const extra = keys.filter((k) => !(k in en));
      expect(missing, `missing in ${lang}.json`).toEqual([]);
      expect(extra, `not in en.json but in ${lang}.json`).toEqual([]);
    });

    it(`${lang} keeps the same placeholders`, () => {
      const wrong = enKeys.filter(
        (k) => k in locales[lang] && placeholders(locales[lang][k]).join() !== placeholders(locales.en[k]).join(),
      );
      expect(wrong, `placeholder mismatch in ${lang}.json`).toEqual([]);
    });
  }

  it('has no empty strings', () => {
    for (const [lang, dict] of Object.entries(locales)) {
      const empty = Object.entries(dict)
        .filter(([, v]) => typeof v !== 'string' || v.trim() === '')
        .map(([k]) => k);
      expect(empty, `empty values in ${lang}.json`).toEqual([]);
    }
  });

  it('has every key chosen at runtime (priorities, fixes, roles, errors, ...)', () => {
    for (const [lang, dict] of Object.entries(locales)) {
      const missing = ALL_DYNAMIC_KEYS.filter((k) => !(k in dict));
      expect(missing, `dynamic keys missing in ${lang}.json`).toEqual([]);
    }
  });

  it('has every key the code uses', () => {
    const used = usedKeys();
    expect(used.size).toBeGreaterThan(100);
    for (const [lang, dict] of Object.entries(locales)) {
      const missing = [...used.entries()].filter(([k]) => !(k in dict)).map(([k, file]) => `${k} (${file})`);
      expect(missing, `keys used in code but missing in ${lang}.json`).toEqual([]);
    }
  });
});

describe('translate', () => {
  it('fills placeholders by name so word order can differ per language', () => {
    expect(translate('en', 'upgradeFixesPhrase', { cves: 2, cveWord: 'CVEs', hosts: 3, hostWord: 'hosts' })).toBe(
      'fixes 2 CVEs on 3 hosts',
    );
    expect(translate('ko', 'cveNotFound', { id: 'CVE-2024-0001' })).toContain('CVE-2024-0001');
  });

  it('prefers the profile language, then a saved choice, then the browser', () => {
    window.localStorage.setItem('scve-lang', 'ja');
    expect(initialLang('ko')).toBe('ko');
    expect(initialLang('')).toBe('ja');
    window.localStorage.removeItem('scve-lang');
    expect(initialLang(undefined)).toBe('en');
    expect(initialLang('zh-TW')).toBe('zh-TW');
  });

  it('shows Traditional Chinese only to its readers', () => {
    const languages = vi.spyOn(window.navigator, 'languages', 'get');
    for (const [list, want] of [
      [['zh-TW', 'zh', 'en-US'], 'zh-TW'],
      [['zh-Hant-HK'], 'zh-TW'],
      [['zh-CN', 'zh', 'en'], 'en'],
      [['zh-Hans-HK', 'ja'], 'ja'],
      [['fr', 'zh-TW'], 'zh-TW'],
    ] as const) {
      languages.mockReturnValue(list);
      expect(browserLang(), list.join()).toBe(want);
    }
    languages.mockRestore();
  });
});
