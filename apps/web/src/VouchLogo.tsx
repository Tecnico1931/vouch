import { useId } from 'react';

export function VouchLogoMark({ size = 36 }: { size?: number }) {
  const uid = useId().replace(/:/g, '');
  const gradId = `vouch-grad-${uid}`;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      aria-label="Vouch Logo"
      style={{ display: 'block', flexShrink: 0 }}
    >
      <defs>
        <linearGradient id={gradId} x1="6" y1="12" x2="58" y2="52" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#38bdf8" />
          <stop offset="52%" stopColor="#14b8a6" />
          <stop offset="100%" stopColor="#22c55e" />
        </linearGradient>
      </defs>
      <path
        d="M6 16H24.5L34.5 34.5L29.5 43.2L19.4 24H14.8L29.6 51H35.2L51.5 19H44.4L32.8 41.2L27.9 32.5L40.4 10H58L37.8 54.5C37.1 56 35.6 57 34 57H28.8C27.2 57 25.7 56 25 54.5L6 16Z"
        fill={`url(#${gradId})`}
      />
      <path
        d="M27.9 32.5L32.8 41.2L35.4 36.2L30.5 27.6L27.9 32.5Z"
        fill="#0c0f14"
        fillOpacity="0.22"
      />
    </svg>
  );
}
