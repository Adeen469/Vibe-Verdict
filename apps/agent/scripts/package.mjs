#!/usr/bin/env node
// Package the agent for Windows/Linux (Phase 2). Produces dist/vibe-agent/
// preserving the monorepo-relative layout the CLI imports from, plus
// launchers and SHA-256 checksums. Requires Node >= 18 on the user machine
// and Docker for sandbox tests. Builds are UNSIGNED (zero budget): Windows
// SmartScreen may warn; checksums let users verify the download.
import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
export const PACKAGE_FILES = [
  'apps/agent/src', 'apps/agent/README.md', 'apps/agent/PAIRING.md',
  'packages/adapters/src', 'packages/test-runners/src', 'packages/report/src',
];
export const LAUNCHERS = {
  'vibe-agent.sh': '#!/bin/sh\nexec node "$(dirname "$0")/apps/agent/src/cli.mjs" "$@"\n',
  'vibe-agent.cmd': '@echo off\r\nnode "%~dp0apps\\agent\\src\\cli.mjs" %*\r\n',
};

export function buildPackage(outDir = join(root, 'dist', 'vibe-agent')) {
  rmSync(outDir, { recursive: true, force: true });
  for (const rel of PACKAGE_FILES) cpSync(join(root, rel), join(outDir, rel), { recursive: true });
  for (const [name, body] of Object.entries(LAUNCHERS)) writeFileSync(join(outDir, name), body);
  writeFileSync(join(outDir, 'INSTALL.md'), [
    '# vibe-agent (Windows / Linux)', '',
    'Requirements: Node.js >= 18, Docker (for complete sandbox testing).', '',
    '- Linux: `./vibe-agent.sh doctor`',
    '- Windows: `vibe-agent.cmd doctor`', '',
    'Log in from the CLI: `vibe-agent.cmd login` (Windows) or `./vibe-agent.sh login`',
    '(Linux) — it prints a code and a website link; authorize there with',
    'Google/GitHub. Then run `vibe-agent.cmd audit owner/repo` — the audit',
    'runs on your machine (Docker sandbox) and saves a terminal report + PDF.', '',
    '(`vibe-agent start` is the older polling mode: pair first, then leave',
    'that window open. The website no longer creates sandbox jobs.)', '',
    'Unsigned build: Windows SmartScreen may warn on first run.',
    'Verify files against SHA256SUMS before running.', '',
  ].join('\n'));
  const sums = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir).sort()) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) walk(p);
      else sums.push(`${createHash('sha256').update(readFileSync(p)).digest('hex')}  ${relative(outDir, p)}`);
    }
  };
  walk(outDir);
  writeFileSync(join(outDir, 'SHA256SUMS'), sums.join('\n') + '\n');
  return { outDir, files: sums.length };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { outDir, files } = buildPackage(process.argv[2]);
  console.log(`Packaged ${files} files -> ${outDir}`);
}
