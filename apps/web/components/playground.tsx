'use client';
import { useRef, useState } from 'react';
import type { ScanReport } from 'node-vulnerability-analyzer-prototype';
import { api, useApp } from './provider.tsx';
import { ReportView } from './report-view.tsx';
import { Icon } from './icons.tsx';
import { ExportMenu } from './export-menu.tsx';
import demoLock from '../fixtures/demo-lock.json';

const risky = `import { exec as runShell } from 'node:child_process';
import { template } from 'lodash';

export function handleRequest(input) {
  const parsed = eval(input.expression);
  const calculate = new Function('value', input.functionBody);
  runShell('echo ' + input.message);
  return template(input.page)({ result: calculate(parsed) });
}`;
const fixed = `import { execFile } from 'node:child_process';

export function handleRequest(input) {
  const parsed = JSON.parse(input.json);
  const calculate = (value) => Number(value) * 2;
  execFile(process.execPath, ['--version']);
  return { result: calculate(parsed.value) };
}`;
export function PlaygroundPage() {
  const { tr, error: translateError } = useApp();
  const [code, setCode] = useState(risky),
    [filename, setFilename] = useState('server.js'),
    [lockfile, setLockfile] = useState<unknown>(),
    [lockName, setLockName] = useState('');
  const [report, setReport] = useState<ScanReport | null>(null),
    [busy, setBusy] = useState(false),
    [error, setError] = useState('');
  const input = useRef<HTMLInputElement>(null);
  async function scan() {
    setBusy(true);
    setError('');
    setReport(null);
    try {
      setReport(
        await api<ScanReport>('/api/scan', {
          code,
          filename,
          ...(lockfile === undefined ? {} : { lockfile }),
        }),
      );
    } catch (error) {
      setError(error instanceof Error ? error.message : 'INTERNAL_ERROR');
    } finally {
      setBusy(false);
    }
  }
  async function upload(file?: File) {
    if (!file) return;
    setReport(null);
    setError('');
    try {
      if (file.size > 1024 * 1024) throw new Error('TOO_LARGE');
      setLockfile(JSON.parse(await file.text()));
      setLockName(file.name);
    } catch {
      setError('INVALID_INPUT');
      setLockfile(undefined);
      setLockName('');
    }
    if (input.current) input.current.value = '';
  }
  function chooseSample(value: string) {
    setCode(value);
    setReport(null);
    setError('');
  }
  return (
    <>
      <div className="page-heading">
        <div>
          <div className="eyebrow">NPM / AST / SCA</div>
          <h1>{tr('playgroundTitle')}</h1>
          <p>{tr('playgroundHint')}</p>
        </div>
      </div>
      <div className="playground-layout">
        <section className="panel playground-input">
          <div className="panel-heading">
            <Icon name="code" />
            <h2>{tr('inputCode')}</h2>
          </div>
          <div className="sample-buttons">
            <button
              disabled={busy}
              className="secondary-button"
              onClick={() => chooseSample(risky)}
            >
              {tr('risky')}
            </button>
            <button
              disabled={busy}
              className="secondary-button"
              onClick={() => chooseSample(fixed)}
            >
              {tr('fixed')}
            </button>
          </div>
          <div className="editor">
            <div className="editor-toolbar">
              <span className="editor-dots">
                <i />
                <i />
                <i />
              </span>
              <input
                aria-label={tr('filename')}
                value={filename}
                disabled={busy}
                onChange={(event) => {
                  setFilename(event.target.value);
                  setReport(null);
                }}
              />
              <span>UTF-8</span>
            </div>
            <textarea
              aria-label={tr('inputCode')}
              value={code}
              disabled={busy}
              spellCheck={false}
              onChange={(event) => {
                setCode(event.target.value);
                setReport(null);
              }}
            />
          </div>
          <div className="lock-actions">
            <input
              type="file"
              ref={input}
              accept=".json,application/json"
              hidden
              onChange={(event) => void upload(event.target.files?.[0])}
            />
            <button
              className="secondary-button"
              disabled={busy}
              onClick={() => input.current?.click()}
            >
              {tr('optionalLock')}
            </button>
            <button
              className="text-button"
              disabled={busy}
              onClick={() => {
                setLockfile(demoLock);
                setLockName('lodash 4.17.20');
                setReport(null);
              }}
            >
              {tr('demoLock')}
            </button>
          </div>
          {lockName && (
            <div className="lock-chip">
              {lockName}
              <button
                aria-label={tr('remove')}
                disabled={busy}
                onClick={() => {
                  setLockfile(undefined);
                  setLockName('');
                  setReport(null);
                }}
              >
                ×
              </button>
            </div>
          )}
          {error && (
            <div className="error-box" role="alert">
              {translateError(error)}
            </div>
          )}
          <button
            className="primary-button full"
            disabled={busy || !code.trim()}
            onClick={() => void scan()}
          >
            <Icon name="shield" size={18} />
            {tr(busy ? 'analyzing' : 'scanCode')}
            <Icon name="arrow" size={17} />
          </button>
          <p className="helper">{tr('scanNotice')}</p>
        </section>
        <section className="playground-results">
          {report ? (
            <>
              <div className="result-header">
                <h2>{tr('result')}</h2>
                <div className="button-row">
                  <ExportMenu
                    report={report}
                    json={report}
                    filename="noderg-report.json"
                  />
                </div>
              </div>
              <ReportView report={report} charts={false} />
            </>
          ) : (
            <div className="panel empty-state">
              <div className={'gate-icon ' + (busy ? 'pulse' : '')}>
                <Icon name="shield" size={38} />
              </div>
              <h2>{tr(busy ? 'analyzing' : 'readyTitle')}</h2>
              <p>{tr('readyHint')}</p>
            </div>
          )}
        </section>
      </div>
    </>
  );
}
