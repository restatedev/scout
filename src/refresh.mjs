import { appendFileSync } from "node:fs";
import { join } from "node:path";
const MIN_REFRESH_DELAY_MS = 15e3;
const REFRESH_LEAD_SECS = 120;
const FAILURE_RETRY_MS = 3e4;
function computeNextRefreshDelayMs(expiresAtSec, nowMs = Date.now(), minDelayMs = MIN_REFRESH_DELAY_MS) {
  const remainingSec = Math.max(0, expiresAtSec - nowMs / 1e3);
  const lead = Math.min(REFRESH_LEAD_SECS, remainingSec * 0.3);
  const delayMs = Math.floor((remainingSec - lead) * 1e3);
  return Math.max(minDelayMs, delayMs);
}
class RefreshManager {
  logPath;
  timers = /* @__PURE__ */ new Map();
  stopped = false;
  constructor(sessionDir) {
    this.logPath = join(sessionDir, "wrapper.log");
  }
  log(message) {
    try {
      appendFileSync(this.logPath, `${(/* @__PURE__ */ new Date()).toISOString()} ${message}
`, { mode: 384 });
    } catch {
    }
  }
  register(task, minDelayMs = MIN_REFRESH_DELAY_MS) {
    this.schedule(task, task.initialExpiresAt, minDelayMs);
  }
  schedule(task, expiresAtSec, minDelayMs) {
    if (this.stopped) return;
    const delayMs = computeNextRefreshDelayMs(expiresAtSec, Date.now(), minDelayMs);
    this.log(`[refresh:${task.name}] scheduled in ${Math.round(delayMs / 1e3)}s (exp=${expiresAtSec})`);
    const timer = setTimeout(async () => {
      if (this.stopped) return;
      try {
        const nextExp = await task.refresh();
        this.log(`[refresh:${task.name}] refreshed ok (next exp=${nextExp})`);
        this.schedule(task, nextExp, minDelayMs);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        this.log(`[refresh:${task.name}] refresh failed (${msg}); retrying in ${FAILURE_RETRY_MS / 1e3}s`);
        if (!this.stopped) {
          const retry = setTimeout(() => {
            if (!this.stopped) this.schedule(task, Math.floor(Date.now() / 1e3), minDelayMs);
          }, FAILURE_RETRY_MS);
          retry.unref();
          this.timers.set(task.name, retry);
        }
      }
    }, delayMs);
    timer.unref();
    this.timers.set(task.name, timer);
  }
  stop() {
    this.stopped = true;
    for (const timer of this.timers.values()) {
      clearTimeout(timer);
    }
    this.timers.clear();
  }
}
export {
  RefreshManager,
  computeNextRefreshDelayMs
};
