import type { ReactElement } from 'react';

// Inline SVG icons from the design prototype (air-gap safe, 16x16 grid).
// Priority shapes: diamond (urgent), triangle (high), circle (normal).

const S = { stroke: 'currentColor', fill: 'none' } as const;

const PATHS: Record<string, ReactElement> = {
  urgent: <polygon points="8,1.5 14.5,8 8,14.5 1.5,8" fill="currentColor" />,
  high: <polygon points="8,2 14.5,13.5 1.5,13.5" fill="currentColor" />,
  normal: <circle cx="8" cy="8" r="4.5" fill="currentColor" />,
  shieldAlert: (
    <>
      <path d="M8 1.5L13.5 3.8V8.2C13.5 11.3 11.2 13.7 8 14.7C4.8 13.7 2.5 11.3 2.5 8.2V3.8L8 1.5Z" {...S} strokeWidth="1.6" />
      <path d="M8 5.2V8.5M8 10.7H8.01" {...S} strokeWidth="1.7" strokeLinecap="round" />
    </>
  ),
  check: <path d="M3.2 8.2L6.5 11.5L12.8 4.8" {...S} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />,
  clock: (
    <>
      <circle cx="8" cy="8" r="6" {...S} strokeWidth="1.6" />
      <path d="M8 4.8V8.2L10.4 9.6" {...S} strokeWidth="1.6" strokeLinecap="round" />
    </>
  ),
  download: (
    <path d="M8 2.5V10M8 10L5 7M8 10L11 7M2.8 12.8H13.2" {...S} strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
  ),
  external: (
    <path
      d="M9.5 2.5H13.5V6.5M13.2 2.8L7.5 8.5M6.5 3.5H3.5C2.9 3.5 2.5 3.9 2.5 4.5V12.5C2.5 13.1 2.9 13.5 3.5 13.5H11.5C12.1 13.5 12.5 13.1 12.5 12.5V9.5"
      {...S}
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
  ),
  slash: (
    <>
      <circle cx="8" cy="8" r="6" {...S} strokeWidth="1.6" />
      <path d="M3.8 12.2L12.2 3.8" {...S} strokeWidth="1.6" strokeLinecap="round" />
    </>
  ),
  alert: (
    <>
      <path d="M8 2L14.5 13.2H1.5L8 2Z" {...S} strokeWidth="1.5" strokeLinejoin="round" />
      <path d="M8 6.2V9.3M8 11.2H8.01" {...S} strokeWidth="1.6" strokeLinecap="round" />
    </>
  ),
  rollback: (
    <path
      d="M3.5 6.5H10C12 6.5 13.5 8 13.5 10C13.5 12 12 13.5 10 13.5H6.5M3.5 6.5L6 4M3.5 6.5L6 9"
      {...S}
      strokeWidth="1.6"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
  ),
  today: (
    <>
      <rect x="2" y="3" width="12" height="11" rx="1.8" {...S} strokeWidth="1.5" />
      <path d="M5 1.8V4M11 1.8V4M2 6.5H14M5.5 10L7.2 11.7L10.8 8.3" {...S} strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
    </>
  ),
  risk: <path d="M2.2 12.8H13.8M3.5 10.5L6.5 7.2L9.2 9L12.8 4.2" {...S} strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />,
  cve: (
    <>
      <path d="M8 1.8L13.5 4.2V8.2C13.5 11.4 11.1 13.8 8 14.8C4.9 13.8 2.5 11.4 2.5 8.2V4.2L8 1.8Z" {...S} strokeWidth="1.5" />
      <circle cx="8" cy="8" r="2" fill="currentColor" />
    </>
  ),
  upgrades: (
    <>
      <path d="M8 11V2.8M8 2.8L4.8 6M8 2.8L11.2 6" {...S} strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M2.8 13.4H13.2" {...S} strokeWidth="1.6" strokeLinecap="round" />
    </>
  ),
  assets: (
    <>
      <rect x="2.2" y="2.5" width="11.6" height="4.5" rx="1.2" {...S} strokeWidth="1.5" />
      <rect x="2.2" y="9" width="11.6" height="4.5" rx="1.2" {...S} strokeWidth="1.5" />
      <circle cx="4.8" cy="4.75" r="0.9" fill="currentColor" />
      <circle cx="4.8" cy="11.25" r="0.9" fill="currentColor" />
    </>
  ),
  repos: (
    <>
      <path d="M2.5 5.2L8 2.5L13.5 5.2V10.8L8 13.5L2.5 10.8V5.2Z" {...S} strokeWidth="1.5" strokeLinejoin="round" />
      <path d="M2.5 5.2L8 8L13.5 5.2M8 8V13.5" {...S} strokeWidth="1.4" />
    </>
  ),
  cluster: (
    <>
      <path d="M8 1.8L13.5 5V11L8 14.2L2.5 11V5L8 1.8Z" {...S} strokeWidth="1.5" strokeLinejoin="round" />
      <circle cx="8" cy="8" r="1.9" {...S} strokeWidth="1.4" />
      <path d="M8 6.1V3.9M6.4 9L4.4 10.1M9.6 9L11.6 10.1" {...S} strokeWidth="1.4" strokeLinecap="round" />
    </>
  ),
  exceptions: (
    <path d="M3.5 14V2.5M3.5 3H12L10.4 5.9L12 8.8H3.5" {...S} strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
  ),
  admin: (
    <>
      <path d="M2.5 4.5H13.5M2.5 8H13.5M2.5 11.5H13.5" {...S} strokeWidth="1.4" strokeLinecap="round" />
      <circle cx="5.5" cy="4.5" r="1.4" fill="var(--bg-surface)" stroke="currentColor" strokeWidth="1.4" />
      <circle cx="10.5" cy="8" r="1.4" fill="var(--bg-surface)" stroke="currentColor" strokeWidth="1.4" />
      <circle cx="7" cy="11.5" r="1.4" fill="var(--bg-surface)" stroke="currentColor" strokeWidth="1.4" />
    </>
  ),
  audit: (
    <>
      <rect x="3" y="2" width="10" height="12" rx="1.5" {...S} strokeWidth="1.5" />
      <path d="M5.5 5.5H10.5M5.5 8H10.5M5.5 10.5H8.5" {...S} strokeWidth="1.4" strokeLinecap="round" />
    </>
  ),
  more: (
    <>
      <circle cx="3.5" cy="8" r="1.3" fill="currentColor" />
      <circle cx="8" cy="8" r="1.3" fill="currentColor" />
      <circle cx="12.5" cy="8" r="1.3" fill="currentColor" />
    </>
  ),
  user: (
    <>
      <circle cx="8" cy="5.2" r="2.7" {...S} strokeWidth="1.5" />
      <path d="M2.8 13.6C3.4 10.9 5.4 9.6 8 9.6S12.6 10.9 13.2 13.6" {...S} strokeWidth="1.5" strokeLinecap="round" />
    </>
  ),
  signOut: (
    <path
      d="M6 2.5H3.5C2.9 2.5 2.5 2.9 2.5 3.5V12.5C2.5 13.1 2.9 13.5 3.5 13.5H6M10.5 11L13.5 8L10.5 5M13.5 8H6"
      {...S}
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
  ),
  plus: <path d="M8 3V13M3 8H13" {...S} strokeWidth="1.7" strokeLinecap="round" />,
  sun: (
    <>
      <circle cx="8" cy="8" r="3.2" {...S} strokeWidth="1.5" />
      <path
        d="M8 1.6V3M8 13V14.4M1.6 8H3M13 8H14.4M3.5 3.5L4.5 4.5M11.5 11.5L12.5 12.5M12.5 3.5L11.5 4.5M4.5 11.5L3.5 12.5"
        {...S}
        strokeWidth="1.5"
        strokeLinecap="round"
      />
    </>
  ),
  moon: <path d="M12.8 9.8A5.5 5.5 0 0 1 6.2 3.2A5.5 5.5 0 1 0 12.8 9.8Z" {...S} strokeWidth="1.5" strokeLinejoin="round" />,
  close: <path d="M4 4L12 12M12 4L4 12" {...S} strokeWidth="1.7" strokeLinecap="round" />,
  chevDown: <path d="M4 6L8 10L12 6" {...S} strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />,
  chevUp: <path d="M4 10L8 6L12 10" {...S} strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />,
  sort: (
    <>
      <path d="M5 6.2L8 3.2L11 6.2" {...S} strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M5 9.8L8 12.8L11 9.8" {...S} strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
    </>
  ),
  chevRight: <path d="M6 4L10 8L6 12" {...S} strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />,
  chevLeft: <path d="M10 4L6 8L10 12" {...S} strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />,
  lock: (
    <>
      <rect x="3.5" y="7" width="9" height="6.5" rx="1.2" {...S} strokeWidth="1.5" />
      <path d="M5.5 7V5.2A2.5 2.5 0 0 1 10.5 5.2V7" {...S} strokeWidth="1.5" />
    </>
  ),
  fileDown: (
    <>
      <path d="M4 2H9.5L12.5 5V14H4V2Z" {...S} strokeWidth="1.5" strokeLinejoin="round" />
      <path d="M8.2 7.2V11.2M8.2 11.2L6.4 9.4M8.2 11.2L10 9.4" {...S} strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
    </>
  ),
  info: (
    <>
      <circle cx="8" cy="8" r="6" {...S} strokeWidth="1.5" />
      <path d="M8 7.3V11M8 5H8.01" {...S} strokeWidth="1.7" strokeLinecap="round" />
    </>
  ),
};

export type IconName = keyof typeof PATHS;

export function Icon({ name, size = 16 }: { name: string; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" aria-hidden="true" focusable="false">
      {PATHS[name] ?? null}
    </svg>
  );
}
