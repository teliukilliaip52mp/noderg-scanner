import type { NextConfig } from 'next';
import { fileURLToPath } from 'node:url';

const config: NextConfig = {
  serverExternalPackages: [
    'node-vulnerability-analyzer-prototype',
    'eslint',
    'eslint-plugin-security',
    '@typescript-eslint/parser',
    'typescript',
    'pg',
  ],
  poweredByHeader: false,
  webpack(config, { dev }) {
    if (dev) {
      const previous = config.watchOptions?.ignored;
      const runtimeData =
        /[\\/](?:\.data|\.tools|tmp|reports|output|coverage)(?:[\\/]|$)/;
      // Local PostgreSQL files and analyzer work files are runtime data, not source changes.
      config.watchOptions = {
        ...config.watchOptions,
        ignored:
          previous instanceof RegExp
            ? new RegExp(
                previous.source + '|' + runtimeData.source,
                previous.flags,
              )
            : runtimeData,
      };
    }
    return config;
  },
  outputFileTracingExcludes: {
    '/*': ['./.data/**/*', './.env*', '../../tmp/**/*'],
  },
  turbopack: { root: fileURLToPath(new URL('../..', import.meta.url)) },
};

export default config;
