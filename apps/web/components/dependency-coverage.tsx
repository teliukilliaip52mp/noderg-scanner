'use client';
import { useState } from 'react';
import type { ScanReport } from 'node-vulnerability-analyzer-prototype';
import { useApp } from './provider.tsx';

type Lock = NonNullable<
  ScanReport['engines']['dependencies']['lockfiles']
>[number];
function LockInventory({ lock }: { lock: Lock }) {
  const { tr } = useApp();
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(0);
  const inventory = lock.inventory;
  const packages = (inventory?.packages ?? []).filter((pkg) =>
    (pkg.name + '@' + pkg.version + ' ' + pkg.paths.join(' '))
      .toLowerCase()
      .includes(query.trim().toLowerCase()),
  );
  const pages = Math.max(1, Math.ceil(packages.length / 25));
  const current = Math.min(page, pages - 1);
  return (
    <details className="dependency-lock">
      <summary>
        <code>{lock.file}</code>
        <span>{tr(lock.status === 'not-run' ? 'notRun' : lock.status)}</span>
        <span>
          {tr('dependencyChecked')}: {lock.packagesScanned} /{' '}
          {inventory?.packages.length ?? '—'}
        </span>
        {!!inventory?.skipped.length && (
          <span>
            {tr('dependencySkipped')}: {inventory.skipped.length}
          </span>
        )}
      </summary>
      <p>{lock.provider}</p>
      {!inventory && <p>{tr('dependencyInventoryUnavailable')}</p>}
      {!!inventory?.links.length && (
        <ul className="dependency-links">
          {inventory.links.map((link) => (
            <li key={link.path}>
              <code>{link.path}</code> → <code>{link.target}</code>
              <p>
                {link.coveredBy
                  ? tr('dependencyLinkCovered')
                  : tr('dependencyLinkMissing')}
                {link.coveredBy && (
                  <>
                    {' '}
                    <code>{link.coveredBy}</code>
                  </>
                )}
              </p>
            </li>
          ))}
        </ul>
      )}
      {!!inventory?.skipped.length && (
        <div className="dependency-skipped">
          <strong>{tr('dependencySkipped')}</strong>
          <p>{tr('dependencySkippedHint')}</p>
          <ul>
            {inventory.skipped.map((path) => (
              <li key={path}>
                <code>{path}</code>
              </li>
            ))}
          </ul>
        </div>
      )}
      {!!inventory?.packages.length && (
        <>
          <input
            aria-label={tr('dependencyInventorySearch')}
            placeholder={tr('dependencyInventorySearch')}
            value={query}
            onChange={(event) => {
              setQuery(event.target.value);
              setPage(0);
            }}
          />
          <div className="dependency-table-wrap">
            <table className="dependency-table">
              <thead>
                <tr>
                  <th>{tr('dependencyPackageVersion')}</th>
                  <th>{tr('dependencyTypeLabel')}</th>
                  <th>{tr('dependencyInstallPath')}</th>
                </tr>
              </thead>
              <tbody>
                {packages.slice(current * 25, (current + 1) * 25).map((pkg) => (
                  <tr key={pkg.name + '@' + pkg.version}>
                    <td>
                      <code>
                        {pkg.name}@{pkg.version}
                      </code>
                    </td>
                    <td>
                      {tr(
                        pkg.dependencyType === 'direct'
                          ? 'direct'
                          : pkg.dependencyType === 'transitive'
                            ? 'transitive'
                            : 'unknown',
                      )}
                    </td>
                    <td>
                      {pkg.paths.map((path) => (
                        <code key={path}>{path}</code>
                      ))}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="pagination">
            <button
              type="button"
              disabled={!current}
              onClick={() => setPage(current - 1)}
            >
              {tr('previous')}
            </button>
            <span>
              {packages.length} · {current + 1} / {pages}
            </span>
            <button
              type="button"
              disabled={current + 1 >= pages}
              onClick={() => setPage(current + 1)}
            >
              {tr('next')}
            </button>
          </div>
        </>
      )}
    </details>
  );
}

export function DependencyCoverage({
  engine,
}: {
  engine: ScanReport['engines']['dependencies'];
}) {
  const { tr } = useApp();
  if (engine.status === 'not-run' && !engine.lockfiles?.length) return null;
  return (
    <section className="panel dependency-coverage" id="dependency-coverage">
      <h2>{tr('dependencyInventoryTitle')}</h2>
      <p>{tr('dependencyInventoryHint')}</p>
      {engine.lockfiles?.length ? (
        engine.lockfiles.map((lock) => (
          <LockInventory key={lock.file} lock={lock} />
        ))
      ) : (
        <p>{tr('dependencyInventoryUnavailable')}</p>
      )}
    </section>
  );
}
