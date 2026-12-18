import { afterEach, vi } from 'vitest';
import { cleanup } from '@testing-library/react';

// Some Node versions ship their own experimental Web Storage global, which
// shadows jsdom's and is undefined (or unusable) without --localstorage-file.
// Install a small in-memory Storage on both globalThis and window so tests and
// the app always see a working localStorage/sessionStorage.
class MemoryStorage {
  private data = new Map<string, string>();

  get length(): number {
    return this.data.size;
  }

  clear(): void {
    this.data.clear();
  }

  getItem(key: string): string | null {
    const v = this.data.get(String(key));
    return v === undefined ? null : v;
  }

  key(index: number): string | null {
    const keys = Array.from(this.data.keys());
    return index >= 0 && index < keys.length ? keys[index] : null;
  }

  removeItem(key: string): void {
    this.data.delete(String(key));
  }

  setItem(key: string, value: string): void {
    this.data.set(String(key), String(value));
  }
}

function installStorage(name: 'localStorage' | 'sessionStorage'): void {
  const storage = new MemoryStorage();
  const targets: object[] = [globalThis];
  if (typeof window !== 'undefined' && (window as unknown) !== globalThis) targets.push(window);
  for (const target of targets) {
    try {
      Object.defineProperty(target, name, {
        configurable: true,
        enumerable: true,
        get: () => storage,
      });
    } catch {
      // Not redefinable here; the other target still gets it.
    }
  }
}

installStorage('localStorage');
installStorage('sessionStorage');

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  try {
    window.localStorage.clear();
    window.sessionStorage.clear();
  } catch {
    // Storage unavailable; nothing to reset.
  }
  window.history.replaceState(null, '', '/');
});
