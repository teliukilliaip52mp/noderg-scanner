import { dirname, join, isAbsolute } from 'node:path/posix';
import type { ScanReport } from 'node-vulnerability-analyzer-prototype';

/** Resolve only archive-local links whose own lockfile was successfully checked.
 * Never read the host filesystem or send a local package name to the registry.
 */
export function reconcileDependencyLinks(
  engine: ScanReport['engines']['dependencies'],
  files: ReadonlyMap<string, string>,
) {
  const locks = engine.lockfiles ?? [];
  for (let pass = 0; pass < locks.length; pass++) {
    let changed = false;
    for (const lock of locks) {
      const inventory = lock.inventory;
      if (!inventory || lock.status !== 'partial') continue;
      for (const link of inventory.links) {
        if (link.coveredBy || !inventory.skipped.includes(link.path)) continue;
        if (isAbsolute(link.target) || /[\\:\0]/.test(link.target)) continue;
        const target = join(dirname(lock.file), link.target);
        if (target === '..' || target.startsWith('../')) continue;
        let manifest: { name?: unknown };
        try {
          manifest = JSON.parse(files.get(join(target, 'package.json')) ?? '');
        } catch {
          continue;
        }
        if (!manifest || manifest.name !== link.name) continue;
        const checked = locks.find(
          (candidate) =>
            candidate !== lock &&
            dirname(candidate.file) === target &&
            candidate.status === 'completed' &&
            candidate.inventory &&
            candidate.packagesScanned === candidate.inventory.packages.length,
        );
        if (!checked) continue;
        link.coveredBy = checked.file;
        inventory.skipped = inventory.skipped.filter(
          (path) => path !== link.path,
        );
        changed = true;
      }
      if (
        !inventory.skipped.length &&
        lock.packagesScanned === inventory.packages.length
      )
        lock.status = 'completed';
    }
    if (!changed) break;
  }
}
