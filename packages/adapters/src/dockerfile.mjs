import { pythonDockerfile, pythonStartCommand } from './python.mjs';
export const INTERNAL_PORT = 3000;
const NODE_IMAGE = 'node:22-alpine';
// workerd (the Workers runtime) ships glibc Linux binaries only, so Worker
// apps get the Debian slim image instead of musl alpine.
const WORKER_IMAGE = 'node:22-slim';

// Installs always use --ignore-scripts (untrusted repo), so workerd/esbuild
// postinstall steps never ran. Their platform binaries are already on disk
// in the @cloudflare/@esbuild optional-dependency packages; copy them where
// the JS shims expect them. This executes NO repo or dependency code — it
// only copies files the package manager already downloaded. Best-effort:
// any layout it does not recognise is left alone and wrangler's own error
// is reported cleanly.
const WORKER_BINARY_FIXUP = [
  'RUN for f in $(find /app -maxdepth 8 -path \'*/node_modules/@cloudflare/workerd-linux-*/bin/workerd\' -type f 2>/dev/null); do',
  'd=$(dirname $(dirname $(dirname $(dirname "$f"))));',
  'if [ -d "$d/workerd/bin" ]; then cp "$f" "$d/workerd/bin/workerd" && chmod +x "$d/workerd/bin/workerd"; fi; done;',
  'for f in $(find /app -maxdepth 8 -path \'*/node_modules/@esbuild/linux-*/bin/esbuild\' -type f 2>/dev/null); do',
  'd=$(dirname $(dirname $(dirname $(dirname "$f"))));',
  'if [ -d "$d/esbuild/bin" ]; then cp "$f" "$d/esbuild/bin/esbuild" && chmod +x "$d/esbuild/bin/esbuild"; fi; done; true',
].join(' ');

const ENTRY_CANDIDATES = [
  'server.js',
  'index.js',
  'app.js',
  'src/server.js',
  'src/index.js',
  'src/app.js',
  'server.mjs',
  'index.mjs',
  'src/index.mjs',
];

function installCommand(packageManager, hasLockfile) {
  // --ignore-scripts: install-time scripts from an untrusted repo must not run
  // during the image build. Trade-off: native deps needing install scripts
  // may fail; that surfaces as a build/health failure in the report.
  if (packageManager === 'pnpm') {
    return hasLockfile
      ? 'corepack enable && pnpm install --frozen-lockfile --ignore-scripts'
      : 'corepack enable && pnpm install --ignore-scripts';
  }
  if (packageManager === 'yarn') {
    return hasLockfile
      ? 'corepack enable && yarn install --frozen-lockfile --ignore-scripts'
      : 'corepack enable && yarn install --ignore-scripts';
  }
  // BuildKit cache mount for the npm download cache only: repeat audits
  // reuse already-downloaded package tarballs (integrity-checked against
  // the lockfile by npm) instead of re-downloading every dependency when
  // the COPY layer changes. The cache holds no repo files and no env; the
  // sandbox image/container are still removed after every audit.
  return hasLockfile
    ? 'npm ci --ignore-scripts --cache /tmp/.npm-cache'
    : 'npm install --ignore-scripts --cache /tmp/.npm-cache';
}

/** RUN line for the dependency install, with the npm cache mount for npm. */
function installRunLine(packageManager, hasLockfile, installDir = '') {
  const mount = packageManager === 'npm'
    ? '--mount=type=cache,target=/tmp/.npm-cache '
    : '';
  const cmd = installCommand(packageManager, hasLockfile);
  return installDir ? `RUN ${mount}cd ${installDir} && ${cmd}` : `RUN ${mount}${cmd}`;
}

function runScriptCommand(packageManager, script) {
  if (packageManager === 'pnpm') return `pnpm run ${script}`;
  if (packageManager === 'yarn') return `yarn ${script}`;
  return `npm run ${script}`;
}

/** Pick a node entry file from pkg.main / known candidates, else null. */
export function findEntryFile(pkg, fileList = []) {
  const files = new Set(fileList);
  if (typeof pkg?.main === 'string' && pkg.main && !pkg.main.includes('..')) {
    return pkg.main.replace(/^\.\//, '');
  }
  return ENTRY_CANDIDATES.find((c) => files.has(c)) ?? null;
}

export function startCommandFor(stack, pkg = {}, fileList = [], packageManager = 'npm', { binPrefix = './node_modules/.bin/' } = {}) {
  switch (stack) {
    case 'next':
      return `${binPrefix}next start -H 0.0.0.0 -p ${INTERNAL_PORT}`;
    case 'react-vite':
      return `${binPrefix}vite preview --host 0.0.0.0 --port ${INTERNAL_PORT} --strictPort`;
    case 'cloudflare-worker':
      // Local simulation only: no Cloudflare login, no real bindings or
      // secrets (top-level config; D1/KV/Queues are local stand-ins or
      // absent, and app code must cope — Vibe Verdict's does). State goes
      // to tmpfs because the rootfs is read-only.
      return `${binPrefix}wrangler dev --local --port ${INTERNAL_PORT} --ip 0.0.0.0 --persist-to /tmp/wrangler-state`;
    case 'express':
    case 'node': {
      const entry = findEntryFile(pkg, fileList);
      if (entry) return `node ${entry}`;
      if (pkg?.scripts?.start) return runScriptCommand(packageManager, 'start');
      return 'node index.js';
    }
    default:
      return null;
  }
}

/**
 * Build the sandbox plan for a detected stack: Dockerfile text, start
 * command, and the fixed internal port. The host port is chosen by the
 * agent and published on 127.0.0.1 only.
 *
 * Monorepo options (from detectRepo): appDir is the chosen app ('' = root),
 * installDir is '' for a workspace-root install (deps/lockfile hoisted) or
 * the app dir for a standalone conventional app. The whole repo is copied
 * either way, so workspace sibling packages are present. Binaries resolve
 * via PATH (app .bin first, then root .bin) — never npx, so nothing is
 * downloaded at container start.
 */
export function planFor(detection, pkg = {}, fileList = [], options = {}) {
  const stack = detection?.stack ?? 'unknown';
  const appDir = options.appDir ?? '';
  const installDir = options.installDir ?? '';
  const none = (blockedReason = null) => ({
    stack, internalPort: INTERNAL_PORT, startCommand: null, buildCommand: null,
    dockerfile: null, appDir, tmpfs: [], blockedReason,
  });
  if (detection?.python) {
    const startCommand = pythonStartCommand(detection.python, INTERNAL_PORT);
    const dockerfile = pythonDockerfile(detection.python, INTERNAL_PORT, appDir);
    if (!dockerfile) return none();
    return { stack, internalPort: INTERNAL_PORT, startCommand, buildCommand: null,
      dockerfile, appDir, tmpfs: [], blockedReason: null,
      services: detection.services ?? [] };
  }
  const packageManager = options.packageManager ?? detection?.packageManager ?? 'npm';
  const hasLockfile = Boolean(options.hasLockfile ?? detection?.hasLockfile);
  const isWorker = stack === 'cloudflare-worker';
  if (isWorker) {
    const deps = { ...(pkg?.dependencies ?? {}), ...(pkg?.devDependencies ?? {}) };
    if (!Object.hasOwn(deps, 'wrangler')) {
      return none(
        `Cloudflare Worker app detected in ${appDir || 'the repo root'} ` +
        `(${detection.worker?.config ?? 'wrangler config'}), but "wrangler" is not in its ` +
        'dependencies, so the sandbox cannot run it locally. Add wrangler as a ' +
        'devDependency to enable Worker sandbox testing; static audit + deployed ' +
        'URL audit cover it meanwhile.');
    }
  }
  const binPrefix = appDir ? '' : './node_modules/.bin/';
  const startCommand = startCommandFor(stack, pkg, fileList, packageManager, { binPrefix });
  if (!startCommand) return none();
  // A Worker's build script is usually `wrangler deploy --dry-run` or a
  // typecheck — wrangler dev bundles it itself, so never run it here.
  const needsBuild = !isWorker
    && (stack === 'next' || stack === 'react-vite' || Boolean(pkg?.scripts?.build));
  const buildCommand = needsBuild && pkg?.scripts?.build
    ? runScriptCommand(packageManager, 'build')
    : needsBuild
      ? stack === 'next' ? `${binPrefix}next build` : `${binPrefix}vite build`
      : null;

  const lines = [
    '# Generated by vibe-agent (Vibe Verdict Phase 2). Do not edit; regenerated per run.',
    `FROM ${isWorker ? WORKER_IMAGE : NODE_IMAGE}`,
    'WORKDIR /app',
  ];
  if (isWorker) {
    // node:22-slim ships without CA certificates, and workerd refuses to
    // start ("No CA certificates were loaded from the system" — Bilal's
    // first real Worker sandbox run, 2026-12-12). The first fix used
    // apt-get, which then hung for 15+ minutes on apt mirrors on Bilal's
    // machine (2026-12-12 retest, spinner at 907s). Instead write the CA
    // bundle from Node's own bundled Mozilla roots (tls.rootCertificates,
    // as fresh as the base image): zero network, runs in well under a
    // second, and lands at the exact path workerd loads by default
    // (/etc/ssl/certs/ca-certificates.crt; SSL_CERT_FILE is also set
    // below). This runs only Node's standard library — no repo code.
    lines.push(
      'RUN mkdir -p /etc/ssl/certs && node -e "require(\'fs\').writeFileSync(' +
      '\'/etc/ssl/certs/ca-certificates.crt\', ' +
      'require(\'tls\').rootCertificates.join(\'\\n\') + \'\\n\')"',
    );
  }
  if (appDir) {
    // Monorepo: copy everything first (workspace install needs every
    // member manifest; sibling packages may be imported at build time).
    lines.push('COPY . .');
    lines.push(installRunLine(packageManager, hasLockfile, installDir));
    lines.push(`ENV PATH=/app/${appDir}/node_modules/.bin:/app/node_modules/.bin:$PATH`);
  } else {
    lines.push(
      'COPY package.json ./',
      // Lockfiles are copied when present in the staging context; the glob
      // keeps the build working when a repo has none.
      'COPY package-lock.json* pnpm-lock.yaml* yarn.lock* ./',
      installRunLine(packageManager, hasLockfile),
      'COPY . .',
    );
  }
  if (isWorker) lines.push(WORKER_BINARY_FIXUP);
  if (appDir) lines.push(`WORKDIR /app/${appDir}`);
  if (buildCommand) lines.push(`RUN ${buildCommand}`);
  lines.push(
    'ENV NODE_ENV=production',
    `ENV PORT=${INTERNAL_PORT}`,
    'ENV HOST=0.0.0.0',
    'ENV HOME=/tmp',
    ...(isWorker ? [
      // Point workerd/OpenSSL at the bundle written above, explicitly.
      'ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt',
      'ENV WRANGLER_SEND_METRICS=false',
      // wrangler/miniflare config + cache under tmpfs HOME, not the
      // read-only rootfs.
      'ENV XDG_CONFIG_HOME=/tmp/.config',
      'ENV XDG_CACHE_HOME=/tmp/.cache',
    ] : []),
    `EXPOSE ${INTERNAL_PORT}`,
    // Non-root inside the container; combined with --cap-drop=ALL,
    // --read-only and no-new-privileges at run time.
    'USER node',
    `CMD ["sh", "-c", ${JSON.stringify(startCommand)}]`,
    '',
  );
  return {
    stack,
    internalPort: INTERNAL_PORT,
    startCommand,
    buildCommand,
    dockerfile: lines.join('\n'),
    appDir,
    // wrangler dev writes its bundle/state under .wrangler in the app dir
    // and miniflare mkdirs node_modules/.mf (app dir and/or hoisted root);
    // the rootfs is read-only, so exactly those paths get a tmpfs
    // (Bilal's run died on mkdir '/app/apps/web/node_modules/.mf').
    tmpfs: isWorker ? [...new Set([
      `/app/${appDir ? `${appDir}/` : ''}.wrangler`,
      `/app/${appDir ? `${appDir}/` : ''}node_modules/.mf`,
      '/app/node_modules/.mf',
    ])] : [],
    // First wrangler/Next boot bundles the app; give health more room.
    healthTimeoutMs: isWorker ? 120_000 : stack === 'next' ? 90_000 : 60_000,
    blockedReason: null,
  };
}

/** Files that must never enter the sandbox image. */
export const DOCKERIGNORE = [
  '.git',
  'node_modules',
  '**/node_modules',
  '**/.wrangler',
  '.env',
  '.env.*',
  '!.env.example',
  '*.pem',
  '*.key',
  '.npmrc',
  '',
].join('\n');
