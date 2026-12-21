export function Icon({
  name,
  size = 20,
}: {
  name:
    | 'repo'
    | 'runs'
    | 'code'
    | 'arrow'
    | 'github'
    | 'sun'
    | 'moon'
    | 'download'
    | 'branch'
    | 'check'
    | 'shield'
    | 'clock'
    | 'user'
    | 'logout'
    | 'spark'
    | 'lock'
    | 'search'
    | 'help'
    | 'crown'
    | 'credits'
    | 'bell'
    | 'bellOff';
  size?: number;
}) {
  const paths = {
    crown: 'm3 6 5 4 4-7 4 7 5-4-2 13H5L3 6Zm3 16h12',
    credits:
      'M20 8c0 3-16 3-16 0s16-3 16 0ZM4 8v5c0 3 16 3 16 0V8M4 13v5c0 3 16 3 16 0v-5',
    bell: 'M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M10 21h4',
    bellOff:
      'm3 3 18 18M6 6c0 1-1 2-1 5 0 4-2 4-2 6h13M10 21h4M9 3a6 6 0 0 1 9 5c0 2 .2 3.5.6 4.5',
    help: 'M9 9a3 3 0 0 1 6 0c0 2-3 2-3 4m0 3h.01M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0',
    repo: 'M4 3h14a2 2 0 0 1 2 2v16H6a2 2 0 0 1-2-2V3Zm0 14h16M8 7h8M8 10h5',
    runs: 'M8 4h12v16H8M4 8h8M4 12h8M4 16h8',
    code: 'm8 7-5 5 5 5m8-10 5 5-5 5m-3-13-2 16',
    arrow: 'M4 12h15m-6-6 6 6-6 6',
    github:
      'M9 19c-5 2-5-3-7-3m14 6v-4a3 3 0 0 0-.9-2.3c3-.3 6.1-1.5 6.1-6.8A5.3 5.3 0 0 0 19.7 5 4.9 4.9 0 0 0 19.6 1S18.4.7 15.5 2.6a14.7 14.7 0 0 0-7 0C5.6.7 4.4 1 4.4 1A4.9 4.9 0 0 0 4.3 5a5.3 5.3 0 0 0-1.4 3.7c0 5.3 3.1 6.5 6.1 6.8A3 3 0 0 0 8.1 18v4',
    sun: 'M12 3v1m0 16v1M3 12h1m16 0h1M5.6 5.6l.7.7m11.4 11.4.7.7M5.6 18.4l.7-.7M17.7 6.3l.7-.7M16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0',
    moon: 'M21 13A9 9 0 0 1 11 3a9 9 0 1 0 10 10',
    download: 'M12 3v12m-5-5 5 5 5-5M4 17v4h16v-4',
    branch:
      'M6 3v12a3 3 0 0 0 3 3h6M6 7a2 2 0 1 0 0-4 2 2 0 0 0 0 4m12 8a3 3 0 1 0 0 6 3 3 0 0 0 0-6M6 12h7a5 5 0 0 0 5-5V3',
    check: 'm5 12 4 4L19 6',
    shield: 'M12 3 3 7v5c0 5 9 9 9 9s9-4 9-9V7l-9-4Zm-4 9 3 3 5-6',
    clock: 'M12 8v5l3 2M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0',
    user: 'M20 21v-2a7 7 0 0 0-14 0v2M17 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0',
    logout: 'M9 3H4v18h5m5-14 5 5-5 5m-5-5h10',
    spark: 'm12 3 2.7 6.3L21 12l-6.3 2.7L12 21l-2.7-6.3L3 12l6.3-2.7L12 3',
    lock: 'M5 10h14v11H5V10Zm3 0V6a4 4 0 0 1 8 0v4',
    search: 'M21 21l-5-5M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0',
  };
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d={paths[name]} />
    </svg>
  );
}
