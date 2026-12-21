'use client';
import { useEffect, useRef, useState } from 'react';
import type { PdfReportInput } from '../lib/pdf-report.ts';
import { useApp } from './provider.tsx';
import { downloadJson } from './report-view.tsx';
import { Icon } from './icons.tsx';

export function ExportMenu({
  report,
  run,
  ai,
  json,
  filename,
}: Omit<PdfReportInput, 'locale'> & { json: unknown; filename: string }) {
  const { locale, tr } = useApp();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!open) return;
    const outside = (event: PointerEvent) => {
      if (!root.current?.contains(event.target as Node)) setOpen(false);
    };
    document.addEventListener('pointerdown', outside);
    return () => document.removeEventListener('pointerdown', outside);
  }, [open]);
  async function pdf() {
    setOpen(false);
    setBusy(true);
    setFailed(false);
    try {
      const { downloadReportPdf } = await import('../lib/pdf-report.ts');
      await downloadReportPdf({
        report,
        locale,
        ...(run ? { run } : {}),
        ...(ai ? { ai } : {}),
      });
    } catch {
      setFailed(true);
    } finally {
      setBusy(false);
      trigger.current?.focus();
    }
  }
  return (
    <div
      className="export-menu"
      ref={root}
      onKeyDown={(event) => {
        if (event.key === 'Escape') {
          setOpen(false);
          trigger.current?.focus();
        }
      }}
    >
      <button
        ref={trigger}
        type="button"
        className="secondary-button"
        aria-expanded={open}
        aria-controls="report-export-formats"
        disabled={busy}
        aria-busy={busy}
        onClick={() => setOpen(!open)}
      >
        <Icon name="download" size={16} />
        {tr(busy ? 'exportingPdf' : 'exportReport')}
        <span aria-hidden="true">⌄</span>
      </button>
      {open && (
        <div
          className="export-options"
          id="report-export-formats"
          role="group"
          aria-label={tr('exportFormat')}
        >
          <button type="button" onClick={() => void pdf()}>
            <strong>PDF</strong>
            <span>{tr('pdfFormatHint')}</span>
          </button>
          <button
            type="button"
            onClick={() => {
              downloadJson(json, filename);
              setOpen(false);
              trigger.current?.focus();
            }}
          >
            <strong>JSON</strong>
            <span>{tr('jsonFormatHint')}</span>
          </button>
        </div>
      )}
      {failed && (
        <p className="error-box" role="alert">
          {tr('pdfFailed')}
        </p>
      )}
    </div>
  );
}
