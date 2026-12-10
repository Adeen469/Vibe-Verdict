import { scoreCategories } from "./scoring";
import type { AuditReport, Env, Finding } from "./types";

const WEIGHTS = { Security: 25, "Code quality": 7, Legal: 5, Functional: 20 };
const KEY_FILES = [
  "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
  ".gitignore", "README.md", "tsconfig.json", "wrangler.toml", "wrangler.jsonc",
  "Dockerfile", ".env.example", "requirements.txt", "pyproject.toml",
  "go.mod", "Cargo.toml", "LICENSE", "LICENSE.md",
];
const SECRET_PATTERNS: [RegExp, string][] = [
  [/sk-[A-Za-z0-9]{20,}/, "possible API secret key"],
  [/ghp_[A-Za-z0-9]{30,}/, "possible GitHub token"],
  [/AKIA[0-9A-Z]{16}/, "possible AWS access key"],
  [/-----BEGIN (RSA |EC )?PRIVATE KEY-----/, "private key"],
  [/(?:api[_-]?key|secret|password)\s*[:=]\s*["'][^"']{8,}["']/i, "hardcoded credential assignment"],
];

export function parseRepo(raw: string): { owner: string; repo: string } {
  let s = raw.trim().replace(/\.git$/, "");
  const m = s.match(/github\.com[/:]([\w.-]+)\/([\w.-]+)/) ?? s.match(/^([\w.-]+)\/([\w.-]+)$/);
  if (!m) throw new Error("Enter a GitHub repo as owner/repo or a github.com URL");
  const [, owner, repo] = m;
  if (owner === "." || owner === ".." || repo === "." || repo === ".." || owner.startsWith("-") || repo.startsWith("."))
    throw new Error("Enter a GitHub repo as owner/repo or a github.com URL");
  return { owner, repo };
}

export interface RepoAuditOpts {
  /** Logged-in user's GitHub OAuth token (private repos). Never logged. */
  githubToken?: string | null;
  fetchImpl?: typeof fetch;
}
async function gh(env: Env, path: string, opts: RepoAuditOpts = {}): Promise<Response> {
  const headers: Record<string, string> = {
    accept: "application/vnd.github+json",
    "user-agent": "VibeVerdict-Audit/0.1",
    "x-github-api-version": "2022-11-28",
  };
  const token = opts.githubToken ?? env.GITHUB_PAT;
  if (token) headers.authorization = `Bearer ${token}`;
  return (opts.fetchImpl ?? fetch)(`https://api.github.com${path}`, {
    headers, signal: AbortSignal.timeout(10_000),
  });
}

async function fileText(env: Env, owner: string, repo: string, path: string, opts: RepoAuditOpts = {}): Promise<string | null> {
  const res = await gh(env, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${path.split("/").map(encodeURIComponent).join("/")}`, opts);
  if (!res.ok) return null;
  const data = (await res.json()) as { content?: string; encoding?: string; size?: number };
  if (!data.content || (data.size ?? 0) > 262_144) return null;
  try { return atob(data.content.replace(/\n/g, "")); } catch { return null; }
}

export async function auditRepo(raw: string, env: Env, opts: RepoAuditOpts = {}): Promise<AuditReport> {
  const { owner, repo } = parseRepo(raw);
  const findings: Finding[] = [];
  const limits: string[] = [];
  const add = (category: string, severity: Finding["severity"], title: string, evidence: string, fix: string) =>
    findings.push({ category, severity, title, evidence, fix });

  const metaRes = await gh(env, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`, opts);
  if (metaRes.status === 404)
    throw new Error(opts.githubToken ? "Repo not found, or your GitHub account cannot access it" : "Repo not found (private repos need GitHub login)");
  if (!metaRes.ok) throw new Error(`GitHub API error (HTTP ${metaRes.status})`);
  const meta = (await metaRes.json()) as { default_branch: string; private: boolean };

  const treeRes = await gh(env, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/trees/${encodeURIComponent(meta.default_branch)}?recursive=1`, opts);
  const tree = treeRes.ok
    ? ((await treeRes.json()) as { tree: { path: string; type: string }[]; truncated?: boolean })
    : { tree: [], truncated: true };
  const files = tree.tree.filter((t) => t.type === "blob").map((t) => t.path);
  const paths = new Set(files);

  let toScan: string[];
  if (files.length > 100 || tree.truncated) {
    toScan = KEY_FILES.filter((k) => paths.has(k));
    limits.push(`Repo has ${files.length}${tree.truncated ? "+" : ""} files (>100): only top-level + key config files were audited.`);
  } else {
    toScan = files.filter((p) => /\.(ts|tsx|js|jsx|json|md|toml|ya?ml|py|go|rs|env\.example)$/i.test(p)).slice(0, 60);
    limits.push("Static audit via GitHub REST contents API; max 60 text files scanned.");
  }

  // Committed .env is critical regardless of scan set
  const envFiles = files.filter((p) => /(^|\/)\.env(\..+)?$/.test(p) && !p.endsWith(".env.example"));
  if (envFiles.length)
    add("Security", "critical", "Committed .env file", envFiles.slice(0, 3).join(", "), "Remove it, rotate every secret inside, and gitignore .env*.");
  if (!paths.has(".gitignore"))
    add("Security", "medium", "No .gitignore", "Root .gitignore missing", "Add .gitignore covering .env*, node_modules, build output.");
  else {
    const gi = await fileText(env, owner, repo, ".gitignore", opts);
    if (gi && !/\.env/.test(gi))
      add("Security", "medium", ".gitignore does not cover .env", ".env not mentioned", "Add .env* to .gitignore (keep .env.example).");
    else if (gi) add("Security", "pass", ".gitignore covers env files", ".env pattern present", "");
  }
  if (![...paths].some((p) => p.startsWith(".github/workflows/")))
    add("Code quality", "low", "No CI workflow", ".github/workflows missing", "Add CI: lint, typecheck, tests, secret scan on every push.");
  if (!paths.has("README.md"))
    add("Code quality", "low", "No README", "README.md missing", "Add a README with setup and run instructions.");
  if (!paths.has("LICENSE") && !paths.has("LICENSE.md"))
    add("Legal", "low", "No LICENSE file", "No license found", "Add a license if others may use this code.");

  const pkg = paths.has("package.json") ? await fileText(env, owner, repo, "package.json", opts) : null;
  if (pkg) {
    try {
      const j = JSON.parse(pkg) as { scripts?: Record<string, string>; dependencies?: object };
      if (!j.scripts?.test) add("Code quality", "medium", "No test script", "package.json has no test script", "Add automated tests and a test script.");
      else add("Code quality", "pass", "Test script present", j.scripts.test.slice(0, 80), "");
      const hasLock = ["package-lock.json", "yarn.lock", "pnpm-lock.yaml"].some((l) => paths.has(l));
      if (!hasLock) add("Security", "low", "No lockfile", "No package lockfile committed", "Commit the lockfile so installs are reproducible.");
    } catch {
      add("Code quality", "medium", "package.json is not valid JSON", "Parse failed", "Fix package.json syntax.");
    }
  }

  // Secret-pattern scan over the scan set (values never echoed)
  let secretHits = 0;
  for (const path of toScan) {
    if (path === ".gitignore") continue;
    const text = await fileText(env, owner, repo, path, opts);
    if (!text) continue;
    for (const [re, label] of SECRET_PATTERNS) {
      if (re.test(text)) {
        secretHits++;
        add("Security", "critical", `Possible secret in ${path}`, label + " (value redacted)", "Revoke/rotate it, move it to env/secret storage, purge from history.");
        break;
      }
    }
  }
  if (!secretHits) add("Security", "pass", "No secret patterns found in scanned files", `${toScan.length} files scanned`, "");
  add("Functional", "untested", "Runtime/functional tests not run in this static audit", "Local-agent sandbox exists (Phase 2 scaffold) but a real Docker run is not yet verified, so runtime behaviour is untested — no fake pass", "Run the local agent against a Docker sandbox once Docker verification is complete.");

  const { categories, score, verdict } = scoreCategories(findings, WEIGHTS);
  return {
    kind: "repo", target: `${owner}/${repo}`, phase: 1,
    scopeNote: "Static audit via GitHub REST API only. The project was not run — the local-agent sandbox exists as a Phase 2 scaffold, but a real Docker run is not yet verified, so runtime/browser/load results are untested.",
    score, verdict, categories, findings, limits,
    generatedAt: new Date().toISOString(),
  };
}
