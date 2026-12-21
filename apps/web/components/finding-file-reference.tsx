'use client';
import { useEffect, useRef, useState } from 'react';
import {
  githubFileUrl,
  repositoryFilePath,
  type GithubSource,
} from '../lib/github-links.ts';
import { useApp } from './provider.tsx';

export function FindingFileReference({
  file,
  line,
  column,
  source,
  actions = true,
}: {
  file: string;
  line?: number;
  column?: number;
  source?: GithubSource;
  actions?: boolean;
}) {
  const { tr } = useApp();
  const href = githubFileUrl(source, file, line);
  const path = repositoryFilePath(file);
  const [feedback, setFeedback] = useState<'copied' | 'copyFailed' | null>(
    null,
  );
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(
    () => () => {
      if (timer.current) clearTimeout(timer.current);
    },
    [],
  );
  async function copy(value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setFeedback('copied');
    } catch {
      setFeedback('copyFailed');
    }
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => setFeedback(null), 3000);
  }
  const label = file + (line ? ':' + line : '') + (column ? ':' + column : '');
  return (
    <span className="finding-file-reference">
      {href ? (
        <a
          href={href}
          target="_blank"
          rel="noopener noreferrer"
          className="finding-file-link"
          title={tr('openFileOnGithub')}
        >
          {label} <span aria-hidden="true">↗</span>
        </a>
      ) : (
        <span>{label}</span>
      )}
      {actions && source && path && (
        <span className="finding-file-actions">
          {href && (
            <button
              type="button"
              onClick={() => void copy(href)}
              title={tr('copyFileUrl')}
            >
              {tr('copyFileUrl')}
            </button>
          )}
          <button
            type="button"
            onClick={() => void copy(path)}
            title={tr('copyFilePath')}
          >
            {tr('copyFilePath')}
          </button>
          <span role="status" aria-live="polite">
            {feedback ? tr(feedback) : ''}
          </span>
        </span>
      )}
    </span>
  );
}
