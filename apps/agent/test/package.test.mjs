import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { buildPackage } from '../scripts/package.mjs';

test('package: launchers, layout, checksums', () => {
  const out = join(mkdtempSync(join(tmpdir(), 'vv-pkg-')), 'vibe-agent');
  const { files } = buildPackage(out);
  assert.ok(files > 10);
  assert.ok(existsSync(join(out, 'vibe-agent.sh')));
  assert.ok(existsSync(join(out, 'vibe-agent.cmd')));
  assert.ok(existsSync(join(out, 'apps/agent/src/cli.mjs')));
  assert.ok(existsSync(join(out, 'packages/adapters/src/python.mjs')));
  assert.match(readFileSync(join(out, 'SHA256SUMS'), 'utf8'), /^[0-9a-f]{64}  /m);
  assert.match(readFileSync(join(out, 'INSTALL.md'), 'utf8'), /Unsigned/);
});
