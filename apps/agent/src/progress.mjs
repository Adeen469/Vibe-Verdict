// Visible progress for long waits (Docker build, health check, clone) so the
// terminal never looks stuck. Terminal-friendly: plain ASCII spinner on one
// line when stdout is a TTY (Windows CMD included); when output is piped or
// redirected, the same message is printed once and repeated as a status line
// every `statusIntervalMs` instead of rewriting lines. The spinner never
// hides real errors: callers stop() it before printing the real result or
// error, and the final report is printed normally afterwards.
export const SPINNER_FRAMES = ['|', '/', '-', '\\'];

export class Progress {
  constructor({
    write = (s) => process.stdout.write(s),
    enabled = process.stdout.isTTY === true,
    intervalMs = 250,
    statusIntervalMs = 10_000,
    now = () => Date.now(),
    setIntervalFn = setInterval,
    clearIntervalFn = clearInterval,
  } = {}) {
    this.write = write;
    this.enabled = enabled;
    this.intervalMs = intervalMs;
    this.statusIntervalMs = statusIntervalMs;
    this.now = now;
    this.setIntervalFn = setIntervalFn;
    this.clearIntervalFn = clearIntervalFn;
    this.message = '';
    this.startedAt = 0;
    this.frame = 0;
    this.timer = null;
    this.lastLineLength = 0;
    this.lastStatusAt = 0;
    this.running = false;
  }

  elapsedSeconds() {
    return Math.max(0, Math.floor((this.now() - this.startedAt) / 1000));
  }

  start(message) {
    this.stop();
    this.message = message;
    this.startedAt = this.now();
    this.frame = 0;
    this.lastStatusAt = this.startedAt;
    this.running = true;
    if (this.enabled) {
      this.timer = this.setIntervalFn(() => this.tick(), this.intervalMs);
      this.tick();
    } else {
      this.timer = this.setIntervalFn(() => this.tick(), this.statusIntervalMs);
      this.write(`${message}\n`);
    }
    return this;
  }

  update(message) {
    if (!this.running) return this;
    this.message = message;
    if (this.enabled) this.tick();
    return this;
  }

  tick() {
    if (!this.running) return;
    if (this.enabled) {
      const line = `${SPINNER_FRAMES[this.frame % SPINNER_FRAMES.length]} ${this.message} (${this.elapsedSeconds()}s)`;
      this.frame += 1;
      this.lastLineLength = line.length;
      this.write(`\r${line}`);
    } else if (this.now() - this.lastStatusAt >= this.statusIntervalMs) {
      this.lastStatusAt = this.now();
      this.write(`${this.message} (${this.elapsedSeconds()}s)\n`);
    }
  }

  stop(finalMessage = null) {
    if (this.timer !== null) {
      this.clearIntervalFn(this.timer);
      this.timer = null;
    }
    if (!this.running) return this;
    this.running = false;
    if (this.enabled && this.lastLineLength > 0) {
      this.write(`\r${' '.repeat(this.lastLineLength)}\r`);
      this.lastLineLength = 0;
    }
    if (finalMessage) this.write(`${finalMessage}\n`);
    return this;
  }
}

/** Create a progress indicator for interactive CLI use (TTY only). */
export function createProgress() {
  return process.stdout.isTTY === true ? new Progress() : null;
}
