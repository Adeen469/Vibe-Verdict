// Static checks for `vibe-agent audit`, run on the locally cloned repo.
// Ports the essential checks from apps/web/src/repo-audit.ts (which scans
// via the GitHub REST API): committed secrets patterns, .env files present,
// .gitignore covers .env, CI workflow present, LICENSE present, test script
// present, package.json validity / lockfile. The web audit caps content
// scans (platform subrequest limits); locally we scan up to 200 text files
// (256 KB each, key config/security files first) and say so in `limits`.
// No file contents are ever echoed in findings — only the file path and a
// redacted label, exactly like the web audit.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

export const MAX_STATIC_FILES = 200;
export const MAX_FILE_BYTES = 262_144;

const KEY_FILES = [
  'package.json', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml',
  '.gitignore', 'README.md', 'tsconfig.json', 'wrangler.toml', 'wrangler.jsonc',
  'Dockerfile', '.env.example', 'requirements.txt', 'pyproject.toml',
  'go.mod', 'Cargo.toml', 'LICENSE', 'LICENSE.md',
];

const SECRET_PATTERNS = [
  [/sk-[A-Za-z0-9]{20,}/, 'possible API secret key'],
  [/ghp_[A-Za-z0-9]{30,}/, 'possible GitHub token'],
  [/AKIA[0-9A-Z]{16}/, 'possible AWS access key'],
  [/-----BEGIN (RSA |EC )?PRIVATE KEY-----/, 'private key'],
  [/(?:api[_-]?key|secret|password)\s*[:=]\s*["'][^"']{8,}["']/i, 'hardcoded credential assignment'],
];

const TEXT_EXT = /\.(ts|tsx|js|jsx|mjs|cjs|json|md|toml|ya?ml|py|go|rs|java|rb|php|sh|html|css)$/i;
const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', '.next', '.turbo', '.cache', '.wrangler', 'coverage', 'vendor', '__pycache__']);

function listFiles(root) {
  const out = [];
  const walk = (dir, rel) => {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const p = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) continue;
        walk(join(dir, e.name), p);
      } else if (e.isFile()) {
        out.push(p);
      }
    }
  };
  walk(root, '');
  return out.sort();
}

function readText(root, rel) {
  try {
    const full = join(root, rel);
    if (statSync(full).size > MAX_FILE_BYTES) return null;
    return readFileSync(full, 'utf8');
  } catch { return null; }
}

/**
 * @returns {{findings: object[], limits: string[], scannedFiles: number, totalFiles: number}}
 * Finding shape matches the web audit: {category, severity, title, evidence, fix}.
 */
export function runStaticAudit(repoDir, { log = () => {} } = {}) {
  const findings = [];
  const limits = [];
  const add = (category, severity, title, evidence, fix) =>
    findings.push({ category, severity, title, evidence, fix });
  const files = listFiles(repoDir);
  const paths = new Set(files);

  const envFiles = files.filter((p) => /(^|\/)\.env(\..+)?$/.test(p) && !p.endsWith('.env.example'));
  if (envFiles.length) {
    add('Security', 'critical', 'Committed .env file', envFiles.slice(0, 3).join(', '),
      'Remove it, rotate every secret inside, and gitignore .env*.');
  }
  if (!paths.has('.gitignore')) {
    add('Security', 'medium', 'No .gitignore', 'Root .gitignore missing',
      'Add .gitignore covering .env*, node_modules, build output.');
  } else {
    const gi = readText(repoDir, '.gitignore') ?? '';
    if (!/\.env/.test(gi)) {
      add('Security', 'medium', '.gitignore does not cover .env', '.env not mentioned',
        'Add .env* to .gitignore (keep .env.example).');
    } else {
      add('Security', 'pass', '.gitignore covers env files', '.env pattern present', '');
    }
  }
  if (![...paths].some((p) => p.startsWith('.github/workflows/'))) {
    add('Code quality', 'low', 'No CI workflow', '.github/workflows missing',
      'Add CI: lint, typecheck, tests, secret scan on every push.');
  }
  if (![...paths].some((p) => /^readme(\.[^.]+)?$/i.test(p))) {
    add('Code quality', 'low', 'No README', 'README.md missing',
      'Add a README with setup and run instructions.');
  }
  if (!paths.has('LICENSE') && !paths.has('LICENSE.md')) {
    add('Legal', 'low', 'No LICENSE file', 'No license found',
      'Add a license if others may use this code.');
  }

  const pkgText = paths.has('package.json') ? readText(repoDir, 'package.json') : null;
  if (pkgText !== null) {
    try {
      const pkg = JSON.parse(pkgText);
      if (!pkg.scripts?.test) {
        add('Code quality', 'medium', 'No test script', 'package.json has no test script',
          'Add automated tests and a test script.');
      } else {
        add('Code quality', 'pass', 'Test script present', String(pkg.scripts.test).slice(0, 80), '');
      }
      const hasLock = ['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml'].some((l) => paths.has(l));
      if (!hasLock) {
        add('Security', 'low', 'No lockfile', 'No package lockfile committed',
          'Commit the lockfile so installs are reproducible.');
      }
    } catch {
      add('Code quality', 'medium', 'package.json is not valid JSON', 'Parse failed',
        'Fix package.json syntax.');
    }
  }

  // Secret-pattern scan: key files first, then the rest, capped.
  const textFiles = files.filter((p) => TEXT_EXT.test(p) || p.endsWith('.env.example'));
  const priority = (p) => {
    const key = KEY_FILES.indexOf(p);
    if (key >= 0) return key;
    if (p.startsWith('.github/workflows/')) return 100;
    return 400 + p.split('/').length;
  };
  const ranked = [...new Set([...KEY_FILES.filter((k) => paths.has(k)), ...textFiles])]
    .sort((a, b) => priority(a) - priority(b) || a.localeCompare(b));
  const toScan = ranked.slice(0, MAX_STATIC_FILES);
  if (ranked.length > toScan.length) {
    limits.push(`Static scan sampled ${toScan.length} of ${ranked.length} text files (key config/security files first); remaining files were listed but not content-scanned.`);
  } else {
    limits.push(`Static audit scanned ${toScan.length} text files on the local clone.`);
  }
  let secretHits = 0;
  for (const path of toScan) {
    if (path === '.gitignore') continue;
    const text = readText(repoDir, path);
    if (!text) continue;
    for (const [re, label] of SECRET_PATTERNS) {
      if (re.test(text)) {
        secretHits += 1;
        add('Security', 'critical', `Possible secret in ${path}`, `${label} (value redacted)`,
          'Revoke/rotate it, move it to env/secret storage, purge from history.');
        break; // one finding per file, like the web audit
      }
    }
  }
  if (!secretHits) {
    add('Security', 'pass', 'No secret patterns found in scanned files',
      `${toScan.length} files scanned (key files first)`, '');
  }
  log(`Static audit: ${findings.length} findings from ${toScan.length} scanned files.`);
  return { findings, limits, scannedFiles: toScan.length, totalFiles: files.length };
}
