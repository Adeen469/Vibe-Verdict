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

// Provider-format patterns capture the matched value so it can be
// classified. Real-looking values are ALWAYS critical — including in test
// files (no blanket test exemption; security first). Obvious fakes
// (test/fake/example/dummy/sandbox markers, sequential or repeated
// low-entropy bodies, short generic assignments) are downgraded to ONE
// aggregated low finding instead of 8 false criticals (Bilal's first real
// audit scored Security 0/100 on fake test credentials, 2026-12-12).
const SECRET_PATTERNS = [
  { re: /sk_(?:live|test)_[A-Za-z0-9]{16,}/g, label: 'possible Stripe secret key', provider: true },
  { re: /sk-[A-Za-z0-9]{20,}/g, label: 'possible API secret key', provider: true },
  { re: /ghp_[A-Za-z0-9]{30,}/g, label: 'possible GitHub token', provider: true },
  { re: /AKIA[0-9A-Z]{16}/g, label: 'possible AWS access key', provider: true },
  { re: /-----BEGIN (RSA |EC )?PRIVATE KEY-----/g, label: 'private key', provider: true },
  { re: /(?:api[_-]?key|secret|password)\s*[:=]\s*["']([^"']{8,})["']/gi, label: 'hardcoded credential assignment', provider: false },
];

const FAKE_MARKER = /test|fake|example|dummy|sample|placeholder|changeme|redacted|sandbox|your[-_]|xxxx|not[-_]?a[-_]?real|localhost/i;
const TEST_PATH = /(^|\/)(tests?|__tests__|fixtures?|specs?)(\/|$)|\.(test|spec)\.[a-z]+$/i;

function shannonEntropy(value) {
  const freq = {};
  for (const ch of value) freq[ch] = (freq[ch] ?? 0) + 1;
  return -Object.values(freq).reduce((sum, n) => {
    const p = n / value.length;
    return sum + p * Math.log2(p);
  }, 0);
}

/** Sequential digits/letters or one repeated character: a fixture, not a key. */
function isLowEntropyBody(value) {
  const body = value.replace(/^(sk-|sk_live_|sk_test_|ghp_)/, '');
  if (/^(.)\1+$/.test(body)) return true;
  if (/0123456789|1234567890|abcdefghij/.test(body)) return true;
  return shannonEntropy(body) < 3.4;
}

/**
 * Classify one matched value: 'critical' for real-looking secrets,
 * 'fixture' for obvious test/dummy values. Provider formats with a
 * high-entropy body stay critical even in test files; generic assignments
 * in test files are fixtures unless long + high-entropy + unmarked.
 */
export function classifySecretValue(value, { provider, path }) {
  if (/-----BEGIN/.test(value) || /^sk_live_/.test(value)) return 'critical';
  if (FAKE_MARKER.test(value)) return 'fixture';
  if (isLowEntropyBody(value)) return 'fixture';
  const entropy = shannonEntropy(value);
  if (provider) {
    if (/^(ghp_|AKIA)/.test(value)) return 'critical';
    // Mixed-case+digit high-entropy provider body = treat as real anywhere.
    return entropy >= 4.0 ? 'critical' : 'fixture';
  }
  if (TEST_PATH.test(path)) {
    return value.length >= 24 && entropy >= 4.5 ? 'critical' : 'fixture';
  }
  // Source code: short generic assignments are usually dummy/local values;
  // longer unmarked ones stay critical.
  return value.length < 16 ? 'fixture' : 'critical';
}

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
  const fixtureFiles = [];
  for (const path of toScan) {
    if (path === '.gitignore') continue;
    const text = readText(repoDir, path);
    if (!text) continue;
    let fileCritical = null;
    let fileFixture = false;
    for (const { re, label, provider } of SECRET_PATTERNS) {
      for (const match of text.matchAll(re)) {
        const value = match[1] ?? match[0];
        if (classifySecretValue(value, { provider, path }) === 'critical') {
          fileCritical = label;
          break;
        }
        fileFixture = true;
      }
      if (fileCritical) break;
    }
    if (fileCritical) {
      secretHits += 1;
      add('Security', 'critical', `Possible secret in ${path}`, `${fileCritical} (value redacted)`,
        'Revoke/rotate it, move it to env/secret storage, purge from history.');
    } else if (fileFixture) {
      fixtureFiles.push(path);
    }
  }
  if (fixtureFiles.length) {
    // Honest, aggregated: these look like test/dummy credentials, so they
    // are not counted as leaked secrets — but they are still named, and
    // the fix says to rotate if any of them is real.
    add('Security', 'low', 'Test/dummy credential values (not counted as secrets)',
      `${fixtureFiles.length} file(s) with obvious fake/test/sandbox values: ` +
      `${fixtureFiles.slice(0, 8).join(', ')}${fixtureFiles.length > 8 ? ', ...' : ''} (values redacted)`,
      'Confirm every one is fake; if any is real, revoke/rotate it and move it to env/secret storage.');
  }
  if (!secretHits) {
    add('Security', 'pass', 'No secret patterns found in scanned files',
      `${toScan.length} files scanned (key files first)`, '');
  }
  log(`Static audit: ${findings.length} findings from ${toScan.length} scanned files.`);
  return { findings, limits, scannedFiles: toScan.length, totalFiles: files.length };
}
