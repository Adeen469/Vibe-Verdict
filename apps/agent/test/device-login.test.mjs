import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { configPath, saveConfig } from '../src/config.mjs';
import { DEFAULT_SERVER, deviceLogin, logoutAgent, whoami } from '../src/device-login.mjs';

const TOKEN = 'agent-token-value-that-must-not-leak-1234';
const DEVICE = 'device-code-value-that-must-not-leak-1234';

function codeFetch(polls) {
  let calls = 0;
  return async (url, init) => {
    calls += 1;
    const u = String(url);
    if (u.endsWith('/api/auth/device/code')) {
      return { ok: true, status: 200, json: async () => ({
        device_code: DEVICE, user_code: 'ABCD-EFGH',
        verification_uri: 'https://example.com/device',
        verification_uri_complete: 'https://example.com/device?user_code=ABCD-EFGH',
        expires_in: 600, interval: 5,
      }) };
    }
    if (u.endsWith('/api/auth/device/token')) {
      const body = JSON.parse(init.body);
      assert.equal(body.device_code, DEVICE);
      const next = polls.shift() ?? { error: 'authorization_pending' };
      return { ok: !next.error, status: next.error ? 400 : 200, json: async () => next };
    }
    throw new Error(`unexpected URL ${u}`);
  };
}

test('device login: code -> pending -> token, stores token 0600, never returns/prints it', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-login-'));
  const logs = [];
  const sleeps = [];
  const result = await deviceLogin({
    server: 'https://example.com', homeDir: home,
    fetchImpl: codeFetch([{ error: 'authorization_pending' }, { agent_token: TOKEN }]),
    log: (m) => logs.push(m),
    sleep: async (ms) => { sleeps.push(ms); },
  });
  assert.ok(!JSON.stringify(result).includes(TOKEN), 'result must not contain the token');
  assert.ok(!JSON.stringify(result).includes(DEVICE), 'result must not contain the device code');
  assert.equal(result.server, 'https://example.com');
  const stored = JSON.parse(readFileSync(configPath(home), 'utf8'));
  assert.equal(stored.token, TOKEN);
  assert.equal(stored.server, 'https://example.com');
  assert.equal(statSync(configPath(home)).mode & 0o777, 0o600);
  const out = logs.join('\n');
  assert.match(out, /https:\/\/example\.com\/device\?user_code=ABCD-EFGH/);
  assert.match(out, /ABCD-EFGH/);
  assert.ok(!out.includes(TOKEN), 'logs must not contain the token');
  assert.ok(!out.includes(DEVICE), 'logs must not contain the device code');
  assert.deepEqual(sleeps, [5000, 5000]);
});

test('device login: slow_down increases the poll interval', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-login-'));
  const sleeps = [];
  await deviceLogin({
    server: 'https://example.com', homeDir: home,
    fetchImpl: codeFetch([{ error: 'slow_down' }, { agent_token: TOKEN }]),
    log: () => {},
    sleep: async (ms) => { sleeps.push(ms); },
  });
  assert.deepEqual(sleeps, [5000, 10000]); // no interval sent -> back off +5s
});

test('device login: slow_down with a server interval uses that interval', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-login-'));
  const sleeps = [];
  await deviceLogin({
    server: 'https://example.com', homeDir: home,
    fetchImpl: codeFetch([{ error: 'slow_down', interval: 5 }, { agent_token: TOKEN }]),
    log: () => {},
    sleep: async (ms) => { sleeps.push(ms); },
  });
  assert.deepEqual(sleeps, [5000, 5000]);
});

test('device login: wrong/expired code -> invalid_grant, clear message, nothing stored', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-login-'));
  await assert.rejects(
    deviceLogin({
      server: 'https://example.com', homeDir: home,
      fetchImpl: codeFetch([{ error: 'invalid_grant' }]),
      log: () => {}, sleep: async () => {},
    }),
    /expired or invalid/,
  );
  assert.equal(existsSync(configPath(home)), false);
});

test('device login: denied on the website -> clear message', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-login-'));
  await assert.rejects(
    deviceLogin({
      server: 'https://example.com', homeDir: home,
      fetchImpl: codeFetch([{ error: 'access_denied' }]),
      log: () => {}, sleep: async () => {},
    }),
    /denied/,
  );
});

test('device login: timeout when the user never authorizes', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-login-'));
  const fetchImpl = async (url) => {
    if (String(url).endsWith('/api/auth/device/code')) {
      return { ok: true, status: 200, json: async () => ({
        device_code: DEVICE, user_code: 'WXYZ-1234',
        verification_uri: 'https://example.com/device',
        expires_in: 10, interval: 5,
      }) };
    }
    return { ok: false, status: 400, json: async () => ({ error: 'authorization_pending' }) };
  };
  await assert.rejects(
    deviceLogin({
      server: 'https://example.com', homeDir: home, fetchImpl,
      log: () => {}, sleep: async () => {},
    }),
    /timed out/,
  );
});

test('device login: Ctrl-C (abort signal) cancels cleanly', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-login-'));
  const controller = new AbortController();
  controller.abort();
  const result = await deviceLogin({
    server: 'https://example.com', homeDir: home,
    fetchImpl: codeFetch([]), log: () => {}, sleep: async () => {},
    signal: controller.signal,
  });
  assert.deepEqual(result, { cancelled: true });
  assert.equal(existsSync(configPath(home)), false);
});

test('device login: default server is the qaengineer production URL', () => {
  assert.equal(DEFAULT_SERVER, 'https://vibe-verdict.qaengineer.workers.dev');
});

test('logout deletes the local token; whoami reports status without the token', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-login-'));
  saveConfig({ server: 'https://example.com', token: TOKEN, pairedAt: '2026-12-10T00:00:00.000Z' }, home);
  const logs = [];
  assert.equal(await whoami({
    homeDir: home, log: (m) => logs.push(m), errorLog: () => {},
    fetchImpl: async () => ({ ok: true, status: 200, json: async () => ({ ok: true, agent: true }) }),
  }), 0);
  assert.match(logs.join('\n'), /Logged in \(agent token valid\)/);
  assert.match(logs.join('\n'), /Paired: yes/);
  assert.ok(!logs.join('\n').includes(TOKEN));

  const out = [];
  const logged = await logoutAgent({
    homeDir: home, log: (m) => out.push(m),
    fetchImpl: async () => ({ ok: true, status: 200, json: async () => ({ ok: true }) }),
  });
  assert.equal(logged.removed, true);
  assert.equal(logged.revoked, true);
  assert.equal(existsSync(configPath(home)), false);
  assert.match(out.join('\n'), /revoked on the server/);

  const logs2 = [];
  assert.equal(await whoami({ homeDir: home, log: (m) => logs2.push(m) }), 2);
  assert.match(logs2.join('\n'), /Not logged in/);
});

test('whoami: rejected token (401) returns 1 with a clear message', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-login-'));
  saveConfig({ server: 'https://example.com', token: TOKEN }, home);
  const errs = [];
  assert.equal(await whoami({
    homeDir: home, log: () => {}, errorLog: (m) => errs.push(m),
    fetchImpl: async () => ({ ok: false, status: 401, json: async () => ({ error: 'Unauthorized' }) }),
  }), 1);
  assert.match(errs.join('\n'), /rejected \(401\)/);
  assert.ok(!errs.join('\n').includes(TOKEN));
});

test('login: already logged in with a valid token shows the user, no new device code', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-login-'));
  saveConfig({ server: 'https://example.com', token: TOKEN }, home);
  const logs = [];
  const calls = [];
  const result = await deviceLogin({
    server: 'https://example.com', homeDir: home,
    fetchImpl: async (url) => {
      calls.push(String(url));
      return { ok: true, status: 200, json: async () => ({
        ok: true, agent: true, user: { name: 'Bilal', email: 'bilal@example.com' },
      }) };
    },
    log: (m) => logs.push(m), sleep: async () => { throw new Error('must not poll'); },
  });
  assert.equal(result.alreadyLoggedIn, true);
  assert.deepEqual(calls, ['https://example.com/api/agent/whoami']);
  assert.match(logs.join('\n'), /Already logged in as Bilal \(bilal@example\.com\)/);
  assert.match(logs.join('\n'), /vibe-agent logout/);
  assert.equal(JSON.parse(readFileSync(configPath(home), 'utf8')).token, TOKEN);
  assert.ok(!logs.join('\n').includes(TOKEN));
});

test('login: valid token without user info falls back to "agent token valid"', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-login-'));
  saveConfig({ server: 'https://example.com', token: TOKEN }, home);
  const logs = [];
  const result = await deviceLogin({
    server: 'https://example.com', homeDir: home,
    fetchImpl: async () => ({ ok: true, status: 200, json: async () => ({ ok: true, agent: true }) }),
    log: (m) => logs.push(m), sleep: async () => {},
  });
  assert.equal(result.alreadyLoggedIn, true);
  assert.match(logs.join('\n'), /Already logged in \(agent token valid\)/);
});

test('login: rejected (401) token is cleared and the device flow starts', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-login-'));
  saveConfig({ server: 'https://example.com', token: 'stale-token-value-1234567890' }, home);
  const logs = [];
  const codeFlow = codeFetch([{ error: 'authorization_pending' }, { agent_token: TOKEN }]);
  const fetchImpl = async (url, init) => {
    const u = String(url);
    if (u.endsWith('/api/agent/whoami')) return { ok: false, status: 401, json: async () => ({ error: 'Unauthorized' }) };
    return codeFlow(url, init);
  };
  const result = await deviceLogin({
    server: 'https://example.com', homeDir: home, fetchImpl,
    log: (m) => logs.push(m), sleep: async () => {},
  });
  assert.equal(result.alreadyLoggedIn, undefined);
  assert.match(logs.join('\n'), /rejected by the server/);
  assert.equal(JSON.parse(readFileSync(configPath(home), 'utf8')).token, TOKEN);
});

test('login: unreachable whoami proceeds to the device flow, old token kept until replaced', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-login-'));
  saveConfig({ server: 'https://example.com', token: TOKEN }, home);
  const logs = [];
  const fetchImpl = async (url, init) => {
    const u = String(url);
    if (u.endsWith('/api/agent/whoami')) throw new Error('network down');
    return codeFetch([{ agent_token: TOKEN }])(url, init);
  };
  const result = await deviceLogin({
    server: 'https://example.com', homeDir: home, fetchImpl,
    log: (m) => logs.push(m), sleep: async () => {},
  });
  assert.equal(result.server, 'https://example.com');
  assert.match(logs.join('\n'), /Could not verify the saved login/);
});

test('login: token saved for a different server is not checked, flow starts', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-login-'));
  saveConfig({ server: 'https://other.example', token: TOKEN }, home);
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push(String(url));
    return codeFetch([{ agent_token: TOKEN }])(url, init);
  };
  await deviceLogin({
    server: 'https://example.com', homeDir: home, fetchImpl,
    log: () => {}, sleep: async () => {},
  });
  assert.ok(!calls.some((u) => u.endsWith('/api/agent/whoami')), 'whoami must not be called for another server');
  assert.equal(JSON.parse(readFileSync(configPath(home), 'utf8')).server, 'https://example.com');
});

test('whoami: prints the logged-in name from the server user object', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-login-'));
  saveConfig({ server: 'https://example.com', token: TOKEN }, home);
  const logs = [];
  assert.equal(await whoami({
    homeDir: home, log: (m) => logs.push(m), errorLog: () => {},
    fetchImpl: async () => ({ ok: true, status: 200, json: async () => ({
      ok: true, agent: true, user: { name: 'Bilal', email: 'bilal@example.com' },
    }) }),
  }), 0);
  assert.match(logs.join('\n'), /Logged in as Bilal \(bilal@example\.com\)/);
});

test('logout: revokes the token on the server and deletes the local copy', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-login-'));
  saveConfig({ server: 'https://example.com', token: TOKEN }, home);
  const calls = [];
  const logs = [];
  const out = await logoutAgent({
    homeDir: home, log: (m) => logs.push(m),
    fetchImpl: async (url, init) => {
      calls.push({ url: String(url), auth: init.headers.authorization });
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  });
  assert.deepEqual(out.removed, true);
  assert.equal(out.revoked, true);
  assert.deepEqual(calls, [{ url: 'https://example.com/api/agent/logout', auth: `Bearer ${TOKEN}` }]);
  assert.equal(existsSync(configPath(home)), false);
  assert.match(logs.join('\n'), /revoked on the server/);
  assert.ok(!logs.join('\n').includes(TOKEN));
});

test('logout: server already rejected the token (401) still clears it locally', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-login-'));
  saveConfig({ server: 'https://example.com', token: TOKEN }, home);
  const logs = [];
  const out = await logoutAgent({
    homeDir: home, log: (m) => logs.push(m),
    fetchImpl: async () => ({ ok: false, status: 401, json: async () => ({ error: 'Unauthorized' }) }),
  });
  assert.equal(out.removed, true);
  assert.equal(out.revoked, false);
  assert.equal(existsSync(configPath(home)), false);
  assert.match(logs.join('\n'), /already rejected/);
});

test('logout: server unreachable still deletes locally and warns', async () => {
  const home = mkdtempSync(join(tmpdir(), 'vv-login-'));
  saveConfig({ server: 'https://example.com', token: TOKEN }, home);
  const logs = [];
  const out = await logoutAgent({
    homeDir: home, log: (m) => logs.push(m),
    fetchImpl: async () => { throw new Error('network down'); },
  });
  assert.equal(out.removed, true);
  assert.equal(out.revoked, null);
  assert.equal(existsSync(configPath(home)), false);
  assert.match(logs.join('\n'), /could not be reached/);
});
