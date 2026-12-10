// Email report via dedicated Gmail + App Password (Phase 6, budget 0, no
// paid domain). Workers has no SMTP library, so this speaks SMTP over
// cloudflare:sockets TCP + STARTTLS to smtp.gmail.com:587, AUTH LOGIN with
// GMAIL_USER / GMAIL_APP_PASSWORD secrets. Disabled with a clear reason
// until both secrets are set — never a fake success. The socket factory is
// injectable so the protocol logic is unit-testable without network.
import type { Env } from "./types";

export interface SocketLike {
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
  startTls(): SocketLike;
  close(): Promise<void>;
}
export type ConnectImpl = (addr: { hostname: string; port: number }) => SocketLike;

export function emailConfig(env: Env): { enabled: boolean; reason: string | null } {
  if (env.GMAIL_USER && env.GMAIL_APP_PASSWORD) return { enabled: true, reason: null };
  return {
    enabled: false,
    reason: "Email reports are not configured yet (missing secrets: " +
      "GMAIL_USER, GMAIL_APP_PASSWORD). See docs/SECRETS.md.",
  };
}

const b64 = (s: string) => btoa(String.fromCharCode(...new TextEncoder().encode(s)));
/** Header-injection guard: strip CR/LF from anything going into headers. */
const cleanHeader = (s: string) => s.replace(/[\r\n]+/g, " ").slice(0, 200);

export function buildMessage(from: string, to: string, subject: string, text: string): string {
  const body = text.replace(/\r?\n/g, "\r\n").replace(/^\./gm, ".."); // dot-stuffing
  return [
    `From: Vibe Verdict <${cleanHeader(from)}>`,
    `To: <${cleanHeader(to)}>`,
    `Subject: ${cleanHeader(subject)}`,
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=utf-8",
    "", body, ".",
  ].join("\r\n");
}

class SmtpSession {
  private reader: ReadableStreamDefaultReader<Uint8Array>;
  private writer: WritableStreamDefaultWriter<Uint8Array>;
  private buf = "";
  constructor(private socket: SocketLike) {
    this.reader = socket.readable.getReader();
    this.writer = socket.writable.getWriter();
  }
  /** Read one (possibly multiline) SMTP reply; returns its 3-digit code. */
  async readReply(): Promise<number> {
    for (;;) {
      const lines = this.buf.split("\r\n");
      // A reply ends with "NNN " (space); "NNN-" continues multiline.
      for (let i = 0; i < lines.length - 1; i++) {
        if (/^\d{3} /.test(lines[i]) || /^\d{3}$/.test(lines[i])) {
          const code = Number(lines[i].slice(0, 3));
          this.buf = lines.slice(i + 1).join("\r\n");
          return code;
        }
      }
      const { value, done } = await this.reader.read();
      if (done) throw new Error("SMTP connection closed");
      this.buf += new TextDecoder().decode(value);
    }
  }
  async cmd(line: string, expect: number[]): Promise<void> {
    await this.writer.write(new TextEncoder().encode(line + "\r\n"));
    const code = await this.readReply();
    if (!expect.includes(code)) throw new Error(`SMTP error ${code} (expected ${expect})`);
  }
  async upgradeTls(): Promise<SmtpSession> {
    this.reader.releaseLock(); this.writer.releaseLock();
    return new SmtpSession(this.socket.startTls());
  }
  async close() {
    try { this.reader.releaseLock(); this.writer.releaseLock(); } catch { /* noop */ }
    await this.socket.close().catch(() => {});
  }
}

async function defaultConnect(addr: { hostname: string; port: number }): Promise<SocketLike> {
  // Dynamic import: cloudflare:sockets only exists in the Workers runtime.
  const mod = (await import(/* @vite-ignore */ "cloudflare:sockets")) as
    { connect: ConnectImpl };
  return mod.connect(addr);
}

export async function sendEmail(
  env: Env, to: string, subject: string, text: string,
  connectImpl?: ConnectImpl,
): Promise<{ ok: true } | { ok: false; reason: string }> {
  const cfg = emailConfig(env);
  if (!cfg.enabled) return { ok: false, reason: cfg.reason! };
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(to))
    return { ok: false, reason: "Recipient email is invalid" };
  let session: SmtpSession | null = null;
  try {
    const socket = connectImpl
      ? connectImpl({ hostname: "smtp.gmail.com", port: 587 })
      : await defaultConnect({ hostname: "smtp.gmail.com", port: 587 });
    session = new SmtpSession(socket);
    if ((await session.readReply()) !== 220) throw new Error("SMTP greeting failed");
    await session.cmd("EHLO vibe-verdict", [250]);
    await session.cmd("STARTTLS", [220]);
    session = await session.upgradeTls();
    await session.cmd("EHLO vibe-verdict", [250]);
    await session.cmd("AUTH LOGIN", [334]);
    await session.cmd(b64(env.GMAIL_USER!), [334]);
    await session.cmd(b64(env.GMAIL_APP_PASSWORD!), [235]);
    await session.cmd(`MAIL FROM:<${env.GMAIL_USER}>`, [250]);
    await session.cmd(`RCPT TO:<${to}>`, [250, 251]);
    await session.cmd("DATA", [354]);
    await session.cmd(buildMessage(env.GMAIL_USER!, to, subject, text), [250]);
    await session.cmd("QUIT", [221]).catch(() => {});
    return { ok: true };
  } catch (e) {
    // Reason only — credentials are never included.
    return { ok: false, reason: `Email send failed: ${e instanceof Error ? e.message : "unknown error"}` };
  } finally {
    await session?.close().catch(() => {});
  }
}

export function reportEmailText(report: {
  target: string; score: number; verdict: string; scopeNote?: string;
  findings?: { severity: string; title: string }[];
}): string {
  const lines = [
    "Vibe Verdict audit report", "",
    `Target: ${report.target}`,
    `Score: ${report.score}/100 — ${report.verdict}`,
    ...(report.scopeNote ? ["", report.scopeNote] : []),
    "", "Findings:",
  ];
  for (const f of report.findings ?? [])
    if (f.severity !== "pass") lines.push(`- [${f.severity}] ${f.title}`);
  lines.push("", "Reports are private and auto-delete after 72 hours.");
  return lines.join("\n");
}
