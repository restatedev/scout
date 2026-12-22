import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { chmodSync, closeSync, mkdirSync, openSync, readSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
function execCmd(bin, args, opts = {}) {
  return new Promise((resolve) => {
    const child = spawn(bin, args, {
      env: opts.env ?? process.env,
      cwd: opts.cwd,
      stdio: ["ignore", "pipe", "pipe"],
      shell: false
    });
    let stdout = "";
    let stderr = "";
    let settled = false;
    let timer;
    const finish = (res) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      resolve(res);
    };
    if (opts.timeoutMs && opts.timeoutMs > 0) {
      timer = setTimeout(() => {
        child.kill("SIGKILL");
        finish({
          code: 124,
          stdout,
          stderr: `${stderr}
command timed out after ${opts.timeoutMs}ms`.trim()
        });
      }, opts.timeoutMs);
      timer.unref();
    }
    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", (err) => {
      finish({ code: 127, stdout, stderr: err.message });
    });
    child.on("close", (code) => {
      finish({ code: code ?? 1, stdout, stderr });
    });
  });
}
function atomicWriteFile(filePath, content, mode = 384) {
  mkdirSync(dirname(filePath), { recursive: true, mode: 448 });
  const tmpPath = `${filePath}.tmp.${process.pid}.${randomBytes(6).toString("hex")}`;
  writeFileSync(tmpPath, content, { mode, encoding: "utf8" });
  chmodSync(tmpPath, mode);
  renameSync(tmpPath, filePath);
}
function sha256Hex(text) {
  return createHash("sha256").update(text).digest("hex");
}
function readLineFromTerminal() {
  const fd = openSync("/dev/tty", "r");
  const byte = Buffer.alloc(1);
  let line = "";
  try {
    for (; ; ) {
      if (readSync(fd, byte, 0, 1, null) !== 1 || byte[0] === 10) break;
      if (byte[0] !== 13) line += byte.toString("utf8");
    }
  } finally {
    closeSync(fd);
  }
  return line;
}
function decodeJwtClaims(token) {
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new Error("token is not a 3-part JWT");
  }
  const payload = Buffer.from(parts[1], "base64url").toString("utf8");
  const parsed = JSON.parse(payload);
  if (typeof parsed !== "object" || parsed === null) {
    throw new Error("JWT payload is not an object");
  }
  return parsed;
}
function parseDurationSeconds(raw) {
  const trimmed = raw.trim();
  const match = /^([1-9][0-9]*)([smh]?)$/.exec(trimmed);
  if (!match) {
    throw new Error(`invalid duration "${raw}" (expected e.g. 15m, 1h, or 900)`);
  }
  const value = Number(match[1]);
  const unit = match[2];
  if (unit === "h") return value * 3600;
  if (unit === "m") return value * 60;
  return value;
}
function tomlString(value) {
  const escaped = value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n").replace(/\r/g, "\\r").replace(/\t/g, "\\t");
  return `"${escaped}"`;
}
function formatRemaining(expiresAtEpochSec, nowMs = Date.now()) {
  const diff = Math.max(0, Math.floor(expiresAtEpochSec - nowMs / 1e3));
  const hours = Math.floor(diff / 3600);
  const mins = Math.floor(diff % 3600 / 60);
  const secs = diff % 60;
  if (hours > 0) return `${hours}h${mins}m`;
  if (mins > 0) return `${mins}m${secs}s`;
  return `${secs}s`;
}
export {
  atomicWriteFile,
  decodeJwtClaims,
  execCmd,
  formatRemaining,
  parseDurationSeconds,
  readLineFromTerminal,
  sha256Hex,
  tomlString
};
