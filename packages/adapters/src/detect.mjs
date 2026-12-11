import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { detectPython } from './python.mjs';
import { detectServices } from './services.mjs';

export const STACKS = ['next', 'react-vite', 'cloudflare-worker', 'express', 'node', 'flask', 'django', 'fastapi', 'python', 'unknown'];

/** Wrangler config file names; presence means a Cloudflare Worker app. */
export const WRANGLER_CONFIGS = ['wrangler.toml', 'wrangler.jsonc', 'wrangler.json'];

function allDeps(pkg) {
  return {
    ...(pkg?.dependencies ?? {}),
    ...(pkg?.devDependencies ?? {}),
    ...(pkg?.peerDependencies ?? {}),
  };
}

export function detectPackageManager(fileList = [], pkg = {}) {
  const files = new Set(fileList);
  if (files.has('pnpm-lock.yaml')) return 'pnpm';
  if (files.has('yarn.lock')) return 'yarn';
  if (files.has('package-lock.json')) return 'npm';
  const declared = typeof pkg?.packageManager === 'string' ? pkg.packageManager.split('@')[0] : '';
  if (['npm', 'pnpm', 'yarn'].includes(declared)) return declared;
  return 'npm';
}

/**
 * Pure stack detection from a parsed package.json plus top-level file names.
 * Precedence: next > react-vite > express > node. A Next app that also uses
 * Express, or a Vite app with an Express API, is served by its framework
 * start command in this MVP.
 */
export function detectFromPackageJson(pkg, fileList = []) {
  const files = Array.isArray(fileList) ? fileList : [];
  const packageManager = detectPackageManager(files, pkg ?? {});
  const hasLockfile = files.some((f) =>
    ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock'].includes(f),
  );
  if (!pkg || typeof pkg !== 'object') {
    return {
      stack: 'unknown',
      confidence: 'none',
      reasons: ['no readable package.json'],
      packageManager,
      hasLockfile,
    };
  }
  const deps = allDeps(pkg);
  const services = detectServices(Object.keys(deps));
  const has = (name) => Object.hasOwn(deps, name);
  const reasons = [];

  if (has('next')) {
    reasons.push('dependency "next" present');
    return { stack: 'next', confidence: 'high', reasons, packageManager, hasLockfile, services };
  }
  if (has('vite') && has('react')) {
    reasons.push('dependencies "vite" and "react" present');
    return { stack: 'react-vite', confidence: 'high', reasons, packageManager, hasLockfile, services };
  }
  if (has('vite') || files.some((f) => /^vite\.config\./.test(f))) {
    reasons.push('vite present without a react dependency; served with vite preview');
    return { stack: 'react-vite', confidence: 'medium', reasons, packageManager, hasLockfile, services };
  }
  if (has('express')) {
    reasons.push('dependency "express" present');
    return { stack: 'express', confidence: 'high', reasons, packageManager, hasLockfile, services };
  }
  reasons.push('package.json present, no known framework dependency');
  return { stack: 'node', confidence: 'medium', reasons, packageManager, hasLockfile, services };
}

/** Read a repo directory (top level only) and detect its stack. */
export function detectStackInDir(dir) {
  let fileList = [];
  try {
    fileList = readdirSync(dir);
    // Include src/* names so entry detection can see src/index.js etc.
    if (fileList.includes('src')) {
      try {
        fileList.push(...readdirSync(join(dir, 'src')).map((f) => `src/${f}`));
      } catch { /* src is a file, ignore */ }
    }
  } catch {
    return {
      stack: 'unknown',
      confidence: 'none',
      reasons: [`cannot read directory: ${dir}`],
      packageManager: 'npm',
      hasLockfile: false,
      pkg: null,
      fileList,
    };
  }
  let pkg = null;
  const pkgPath = join(dir, 'package.json');
  if (existsSync(pkgPath)) {
    try {
      pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
    } catch {
      return {
        stack: 'unknown',
        confidence: 'none',
        reasons: ['package.json is not valid JSON'],
        packageManager: detectPackageManager(fileList, {}),
        hasLockfile: false,
        pkg: null,
        fileList,
      };
    }
  }
  if (!pkg) {
    let depsText = '';
    for (const f of ['requirements.txt', 'pyproject.toml', 'Pipfile']) {
      try { depsText += readFileSync(join(dir, f), 'utf8') + '\n'; } catch { /* absent */ }
    }
    const py = detectPython(fileList, depsText);
    if (py) return { stack: py.stack, confidence: py.confidence, reasons: py.reasons,
      packageManager: 'pip', hasLockfile: false, services: detectServices(py.deps), python: py, pkg: null, fileList };
  }
  const base = detectFromPackageJson(pkg, fileList);
  // A wrangler config is definitive: this is a Cloudflare Worker, NOT a
  // plain Node server. Treating it as `node index.js` produced the cryptic
  // first-real-run failure on Vibe Verdict itself (2026-12-11). Framework
  // apps that merely deploy via wrangler (Next/Vite) keep their framework,
  // which serves fine in the sandbox without workerd.
  const wranglerConfig = WRANGLER_CONFIGS.find((f) => fileList.includes(f)) ?? null;
  if (wranglerConfig && !['next', 'react-vite'].includes(base.stack)) {
    return {
      ...base,
      stack: 'cloudflare-worker',
      confidence: 'high',
      reasons: [`${wranglerConfig} present (Cloudflare Worker)`],
      worker: { config: wranglerConfig },
      pkg,
      fileList,
    };
  }
  return { ...base, pkg, fileList };
}
