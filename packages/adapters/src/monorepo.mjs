// Monorepo detection + main-app selection (2026-12-11, after the first real
// Docker run failed on Vibe Verdict itself: a workspace root was treated as
// plain `node index.js` and its orchestration build script blew up).
//
// Layouts recognised:
//   - npm/yarn workspaces (package.json `workspaces` array or {packages})
//   - pnpm workspaces (pnpm-workspace.yaml `packages:` list)
//   - conventional layout with no declaration: apps/*, packages/*,
//     services/*, plus common top-level app dirs (web/frontend/backend/…)
// Workspace globs: explicit paths and one `*` level (a trailing `/**` is
// treated as `/*`); `!` negations are ignored. Candidates are directories
// with their own package.json, wrangler config or Python markers.
//
// Main-app selection is deterministic, no silent magic. Candidates are
// sorted by (location, stack, name, path):
//   location: apps/ < services/ + top-level < packages/ + libs/
//   stack:    next < react-vite < cloudflare-worker < express
//             < flask/django/fastapi < node-with-entry < python-with-entry
//   name:     web/app/frontend/client/site < api/server/backend < other
// Pure libraries (no framework, no entry file, no start script — e.g. a
// packages/ui with only exports, or a CLI with only bin/test scripts) are
// skipped with a stated reason. A root that is itself a framework/Worker
// app always wins (single-app behaviour unchanged); a workspace root with
// only orchestration scripts is NEVER treated as a Node app.
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { WRANGLER_CONFIGS, detectStackInDir } from './detect.mjs';
import { findEntryFile } from './dockerfile.mjs';

const CONVENTIONAL_PARENTS = ['apps', 'packages', 'services'];
const TOP_LEVEL_APPS = ['web', 'frontend', 'backend', 'client', 'server', 'api', 'app'];
const PYTHON_MARKERS = ['requirements.txt', 'pyproject.toml', 'Pipfile', 'manage.py'];
// App paths end up in Dockerfile WORKDIR/COPY lines, so keep them boring.
const SAFE_REL = /^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/;
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', '.turbo', '.cache', 'coverage', 'docs', 'examples', 'e2e', 'test', 'tests', '__tests__']);

/** Parse the `packages:` list out of pnpm-workspace.yaml (no YAML dep). */
export function parsePnpmWorkspace(text = '') {
  const globs = [];
  let inPackages = false;
  for (const raw of String(text).split(/\r?\n/)) {
    if (/^packages\s*:/.test(raw)) { inPackages = true; continue; }
    if (!inPackages) continue;
    const item = raw.match(/^\s+-\s*['"]?([^'"#]+?)['"]?\s*(?:#.*)?$/);
    if (item) { globs.push(item[1].trim()); continue; }
    if (/^\S/.test(raw) && raw.trim()) break; // next top-level key
  }
  return globs;
}

function listDirs(dir) {
  try {
    return readdirSync(dir).filter((name) => {
      if (SKIP_DIRS.has(name) || name.startsWith('.')) return false;
      try { return statSync(join(dir, name)).isDirectory(); } catch { return false; }
    }).sort();
  } catch { return []; }
}

/** Expand workspace globs to relative dirs that exist (one `*` level). */
export function expandWorkspaceGlobs(rootDir, globs = []) {
  const dirs = new Set();
  for (const raw of globs) {
    const glob = String(raw).trim().replace(/^\.\//, '').replace(/\/+$/, '');
    if (!glob || glob.startsWith('!') || glob.includes('..')) continue;
    const star = glob.match(/^([^*]+)\/\*\*?$/);
    if (star) {
      for (const name of listDirs(join(rootDir, star[1]))) dirs.add(`${star[1]}/${name}`);
    } else if (!glob.includes('*')) {
      dirs.add(glob);
    } // mid-path globs (apps/*/web) are not expanded; conventional scan still runs
  }
  return [...dirs];
}

function hasAppMarker(absDir) {
  return existsSync(join(absDir, 'package.json'))
    || WRANGLER_CONFIGS.some((f) => existsSync(join(absDir, f)))
    || PYTHON_MARKERS.some((f) => existsSync(join(absDir, f)));
}

/**
 * Is a detected directory a runnable app, and if not, why not?
 * A Node entry only counts when the file is actually there (a library's
 * `main: dist/index.js` is not a server), and a start script always counts.
 */
export function classifyRunnable(detection) {
  const { stack, pkg, fileList = [] } = detection;
  const startScript = typeof pkg?.scripts?.start === 'string' && pkg.scripts.start.trim();
  const entry = pkg ? findEntryFile(pkg, fileList) : null;
  const entryExists = Boolean(entry && fileList.includes(entry));
  switch (stack) {
    case 'next': return { runnable: true, why: 'Next.js app' };
    case 'react-vite': return { runnable: true, why: 'Vite web app' };
    case 'cloudflare-worker': return { runnable: true, why: 'Cloudflare Worker app' };
    case 'flask': case 'django': case 'fastapi':
      return { runnable: true, why: `${stack} web app` };
    case 'express':
      return entryExists || startScript
        ? { runnable: true, why: `Express app (${entryExists ? entry : 'start script'})` }
        : { runnable: false, why: 'Express dependency but no entry file or start script' };
    case 'node':
      if (startScript) return { runnable: true, why: 'Node app (start script)' };
      // A package that publishes `exports` is a library even when its
      // src/index.* exists — that file is an API surface, not a server.
      if (pkg?.exports) return { runnable: false, why: 'library (package.json exports, no start script)' };
      return entryExists
        ? { runnable: true, why: `Node app (${entry})` }
        : { runnable: false, why: 'library/CLI: no framework, entry file or start script' };
    case 'python':
      return detection.python?.entry
        ? { runnable: true, why: `Python app (${detection.python.entry})` }
        : { runnable: false, why: 'Python package with no web framework or entry file' };
    default:
      return { runnable: false, why: `unsupported (${(detection.reasons ?? []).join('; ') || stack})` };
  }
}

const STACK_RANK = { next: 0, 'react-vite': 1, 'cloudflare-worker': 2, express: 3,
  django: 4, fastapi: 4, flask: 4, node: 5, python: 6 };

function locationRank(dir) {
  const top = dir.split('/')[0];
  if (top === 'apps') return 0;
  if (['packages', 'libs', 'shared'].includes(top)) return 2;
  return 1; // services/, top-level web/api/…, anything else
}

function nameRank(dir) {
  const name = dir.split('/').pop().toLowerCase();
  if (['web', 'app', 'frontend', 'client', 'site'].includes(name)) return 0;
  if (['api', 'server', 'backend'].includes(name)) return 1;
  return 2;
}

/** Deterministic main-app order; exported for tests. */
export function compareCandidates(a, b) {
  return locationRank(a.dir) - locationRank(b.dir)
    || (STACK_RANK[a.detection.stack] ?? 9) - (STACK_RANK[b.detection.stack] ?? 9)
    || nameRank(a.dir) - nameRank(b.dir)
    || a.dir.localeCompare(b.dir);
}

/**
 * Detect a whole repo: single app at the root, or a monorepo with a chosen
 * main app. Returns everything the sandbox plan and the job log need:
 * { mode, detection, appDir, installDir, workspace, packageManager,
 *   hasLockfile, monorepo, blockedReason, logLines }
 * appDir/installDir are '' for the repo root.
 */
export function detectRepo(rootDir) {
  const root = detectStackInDir(rootDir);
  const single = (detection = root) => ({
    mode: 'single', detection, appDir: '', installDir: '', workspace: false,
    packageManager: detection.packageManager, hasLockfile: Boolean(detection.hasLockfile),
    monorepo: null, blockedReason: null, logLines: [],
  });

  // Workspace declaration, if any.
  let type = null;
  let globs = [];
  const ws = root.pkg?.workspaces;
  if (Array.isArray(ws) && ws.length) { type = 'npm/yarn workspaces'; globs = ws; }
  else if (Array.isArray(ws?.packages) && ws.packages.length) { type = 'npm/yarn workspaces'; globs = ws.packages; }
  const pnpmYaml = join(rootDir, 'pnpm-workspace.yaml');
  if (existsSync(pnpmYaml)) {
    const parsed = parsePnpmWorkspace(readFileSync(pnpmYaml, 'utf8'));
    if (parsed.length) { type = 'pnpm workspaces'; globs = [...globs, ...parsed]; }
    else if (!type) type = 'pnpm workspaces';
  }
  const workspace = Boolean(type);

  // Candidate dirs: declared workspaces + conventional layout (union).
  const dirs = new Set(expandWorkspaceGlobs(rootDir, globs));
  for (const parent of CONVENTIONAL_PARENTS)
    for (const name of listDirs(join(rootDir, parent))) dirs.add(`${parent}/${name}`);
  for (const name of TOP_LEVEL_APPS)
    if (existsSync(join(rootDir, name))) dirs.add(name);

  const candidates = [...dirs].sort()
    .filter((dir) => SAFE_REL.test(dir) && !dir.split('/').includes('..'))
    .filter((dir) => {
      try { return statSync(join(rootDir, dir)).isDirectory() && hasAppMarker(join(rootDir, dir)); }
      catch { return false; }
    })
    .map((dir) => {
      const detection = detectStackInDir(join(rootDir, dir));
      return { dir, detection, ...classifyRunnable(detection) };
    });

  if (!type && candidates.length) type = 'conventional apps/packages layout';

  // A root that is itself a framework/Worker app keeps single-app behaviour,
  // even if packages/* libraries sit next to it.
  if (['next', 'react-vite', 'cloudflare-worker', 'express'].includes(root.stack)
      && classifyRunnable(root).runnable) return single();

  const runnable = candidates.filter((c) => c.runnable).sort(compareCandidates);
  if (!runnable.length) {
    if (classifyRunnable(root).runnable) return single();
    if (!candidates.length) return single(); // plain unsupported repo, old message
    const listing = candidates.map((c) => `${c.dir} (${c.detection.stack}: ${c.why})`).join('; ');
    return {
      ...single(),
      mode: 'monorepo',
      monorepo: { type, candidates: candidates.map(summarise), chosen: null,
        skipped: candidates.map(summarise) },
      blockedReason:
        `Monorepo detected (${type}) but no runnable web app was found. ` +
        `Looked at: ${listing}. Supported apps: Next.js, React+Vite, ` +
        'Cloudflare Worker (wrangler), Express/Node with an entry file or ' +
        'start script, Flask/Django/FastAPI. Static audit still covers the repo.',
      logLines: [`Monorepo detected (${type}); no runnable app found.`],
    };
  }

  const chosen = runnable[0];
  const skipped = candidates.filter((c) => c !== chosen);
  const isPython = Boolean(chosen.detection.python);
  // Workspaces hoist deps + lockfile to the root, so install there; a
  // conventional app without a workspace declaration installs in its own
  // dir (a root install would not fetch its dependencies).
  const installDir = isPython || !workspace ? chosen.dir : '';
  const installDetection = installDir ? chosen.detection : root;
  const logLines = [
    `Monorepo detected (${type}): ${candidates.length} candidate(s) — ` +
      candidates.map((c) => `${c.dir} [${c.detection.stack}]`).join(', '),
    `Chosen app: ${chosen.dir} (${chosen.why}; precedence: apps/ before packages/, ` +
      'then next > vite > worker > express > python > node, then web-like names)',
    ...skipped.map((c) => `Skipped ${c.dir}: ${c.runnable ? `runnable ${c.detection.stack}, but ${chosen.dir} wins the precedence above` : c.why}`),
  ];
  return {
    mode: 'monorepo',
    detection: chosen.detection,
    appDir: chosen.dir,
    installDir,
    workspace,
    packageManager: type === 'pnpm workspaces' && !installDir
      ? 'pnpm' : installDetection.packageManager,
    hasLockfile: Boolean(installDetection.hasLockfile),
    monorepo: {
      type,
      candidates: candidates.map(summarise),
      chosen: summarise(chosen),
      skipped: skipped.map(summarise),
    },
    blockedReason: null,
    logLines,
  };
}

function summarise(c) {
  return { dir: c.dir, stack: c.detection.stack, runnable: c.runnable, why: c.why };
}
