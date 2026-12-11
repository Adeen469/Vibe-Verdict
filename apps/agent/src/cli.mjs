#!/usr/bin/env node
import { pathToFileURL } from 'node:url';
import { runDoctor } from './doctor.mjs';
import { pairAgent } from './pair.mjs';
import { runSandbox } from './run.mjs';
import { startAgent } from './start.mjs';
import { execCapture } from './docker.mjs';
import { runBrowserChecks, runLighthouse } from '../../../packages/test-runners/src/browser.mjs';
import { DEFAULT_SERVER as LOGIN_DEFAULT_SERVER, deviceLogin, logoutAgent, whoami } from './device-login.mjs';
import { renderTerminalReport, runAudit } from './audit.mjs';
import { createProgress } from './progress.mjs';

const HELP = `vibe-agent — Vibe Verdict local agent

Usage:
  vibe-agent login [--server <url>]
      Log in from the CLI (device flow, like 'gh auth login'): prints a
      URL + code, you authorize on the website (Google/GitHub/email),
      the agent token is stored in ~/.vibe-verdict/agent.json (mode 0600)
      and never printed. If you are already logged in, it shows the
      logged-in user instead of starting a new login.
      Default server: ${LOGIN_DEFAULT_SERVER}
  vibe-agent logout
      Revoke the token on the server (POST /api/agent/logout) and delete
      the locally stored token. If the server cannot be reached, the
      local copy is still deleted and you are warned the old token may
      remain valid server-side until it expires or is revoked.
  vibe-agent whoami
      Check the stored token against the server (GET /api/agent/whoami)
      and print logged-in / paired status. The token is never printed.
  vibe-agent audit <owner/repo> [--server <url>] [--out-dir <dir>]
      Audit a GitHub repo locally: clone (depth 1) -> static audit ->
      Docker sandbox tests (monorepo + Cloudflare Worker supported).
      Prints the report in the terminal and saves
      vibe-verdict-report-<owner>-<repo>-<YYYY-MM-DD>.pdf + .json
      in the current directory (or --out-dir). Private repos need
      'vibe-agent login' + GitHub connected on the website.
  vibe-agent pair <6-digit-code> --server <url>
      Claim a pairing code from the Vibe Verdict website. The returned
      agent token is stored in ~/.vibe-verdict/agent.json (mode 0600)
      and never printed.
  vibe-agent doctor
      Check node and Docker availability.
  vibe-agent start  (legacy polling mode)
      Poll the paired server for sandbox jobs and run them locally.
      Leave this window open; Ctrl-C stops. Pair first (see above).
      New audits run locally with 'vibe-agent audit' instead.
  vibe-agent run <repo-path> [--port N] [--timeout SECONDS] [--check]
      Build and run the repo in a capped Docker sandbox (2 CPU, 4g RAM,
      256 PIDs, read-only rootfs, 127.0.0.1 only), wait for it to answer
      HTTP, then hold until Ctrl-C. --check cleans up right after the
      health check. Without Docker this exits nonzero: partial audit only.
  vibe-agent test <sandbox-url> [--lighthouse]
      Browser checks (Playwright if installed) and optional Lighthouse
      against a LOCAL sandbox URL only (127.0.0.1/localhost/private).
      Missing tools report Untested + reason, never a fake pass.
  vibe-agent --help
`;

function parseFlags(args, allowed) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg.startsWith('--')) {
      const name = arg.slice(2);
      if (!allowed.includes(name)) throw new Error(`unknown flag: --${name}`);
      if (name === 'check' || name === 'lighthouse') {
        flags[name] = true;
      } else {
        if (i + 1 >= args.length) throw new Error(`--${name} needs a value`);
        flags[name] = args[i + 1];
        i += 1;
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

export async function main(argv = process.argv.slice(2)) {
  const [command, ...rest] = argv;
  try {
    if (!command || command === '--help' || command === '-h' || command === 'help') {
      console.log(HELP);
      return command ? 0 : 2;
    }
    if (command === 'login') {
      const { flags } = parseFlags(rest, ['server']);
      const result = await deviceLogin({ server: flags.server ?? LOGIN_DEFAULT_SERVER });
      if (result.cancelled) {
        console.log('\nLogin cancelled.');
        return 130;
      }
      return 0;
    }
    if (command === 'logout') {
      if (rest.length) { console.error('Usage: vibe-agent logout'); return 2; }
      await logoutAgent();
      return 0;
    }
    if (command === 'whoami') {
      if (rest.length) { console.error('Usage: vibe-agent whoami'); return 2; }
      return await whoami();
    }
    if (command === 'audit') {
      const { positional, flags } = parseFlags(rest, ['server', 'out-dir']);
      if (positional.length !== 1) {
        console.error('Usage: vibe-agent audit <owner/repo> [--server <url>] [--out-dir <dir>]');
        return 2;
      }
      const out = await runAudit(positional[0], {
        server: flags.server ?? LOGIN_DEFAULT_SERVER,
        outDir: flags['out-dir'],
      });
      if (out.blocked) {
        console.error(`Audit blocked: ${out.reason}`);
        return 1;
      }
      console.log(renderTerminalReport(out.report));
      console.log(`\nPDF: ${out.pdfPath}\nJSON: ${out.jsonPath}`);
      return 0;
    }
    if (command === 'start') {
      if (rest.length) { console.error('Usage: vibe-agent start'); return 2; }
      return await startAgent();
    }
    if (command === 'doctor') {
      return await runDoctor();
    }
    if (command === 'pair') {
      const { positional, flags } = parseFlags(rest, ['server']);
      if (positional.length !== 1 || !flags.server) {
        console.error('Usage: vibe-agent pair <6-digit-code> --server <url>');
        return 2;
      }
      const result = await pairAgent({ code: positional[0], server: flags.server });
      console.log(`Paired with ${result.server}. Token stored in ${result.configPath} (not shown).`);
      return 0;
    }
    if (command === 'run') {
      const { positional, flags } = parseFlags(rest, ['port', 'timeout', 'check']);
      if (positional.length !== 1) {
        console.error('Usage: vibe-agent run <repo-path> [--port N] [--timeout SECONDS] [--check]');
        return 2;
      }
      await runSandbox({
        repoPath: positional[0],
        hostPort: flags.port === undefined ? 4173 : Number(flags.port),
        healthTimeoutMs: flags.timeout === undefined ? null : Number(flags.timeout) * 1000,
        checkOnly: Boolean(flags.check),
        progress: createProgress(),
      });
      return 0;
    }
    if (command === 'test') {
      const { positional, flags } = parseFlags(rest, ['lighthouse']);
      if (positional.length !== 1) {
        console.error('Usage: vibe-agent test <sandbox-url> [--lighthouse]');
        return 2;
      }
      let playwright = null;
      try { playwright = await import('playwright'); } catch { /* untested */ }
      const browser = await runBrowserChecks(positional[0], { playwright });
      console.log(JSON.stringify(browser, null, 2));
      if (flags.lighthouse) {
        const lh = await runLighthouse(positional[0], { exec: execCapture });
        console.log(JSON.stringify(lh, null, 2));
      }
      return 0;
    }
    console.error(`unknown command: ${command}\n\n${HELP}`);
    return 2;
  } catch (err) {
    console.error(err.message);
    return err.exitCode ?? 1;
  }
}

// Robust main-module check: `file://${process.argv[1]}` never matches on
// Windows (backslashes + drive letter), so the CLI silently did nothing.
export function isMainModule(url = import.meta.url, argv1 = process.argv[1]) {
  if (!argv1) return false;
  try {
    const windows = /^[a-zA-Z]:[\\/]/.test(argv1) || argv1.startsWith('\\\\');
    return url === pathToFileURL(argv1, windows ? { windows: true } : undefined).href;
  } catch {
    return false;
  }
}

if (isMainModule()) {
  process.exitCode = await main();
}
