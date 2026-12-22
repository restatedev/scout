import { join } from "node:path";
import { atomicWriteFile, execCmd, parseDurationSeconds } from "./util.mjs";

const SERVICE_ACCOUNT_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MIN_GCP_DURATION_SECONDS = 60;
const MAX_GCP_DURATION_SECONDS = 43_200;

function parseGcpDurationSeconds(raw) {
  const seconds = parseDurationSeconds(raw);
  if (seconds < MIN_GCP_DURATION_SECONDS || seconds > MAX_GCP_DURATION_SECONDS) {
    throw new Error(
      `invalid --gcp-duration "${raw}" (${seconds}s; expected between ${MIN_GCP_DURATION_SECONDS}s and ${MAX_GCP_DURATION_SECONDS}s)`
    );
  }
  return seconds;
}

function validateGcpOptions(opts) {
  if (!opts.impersonateServiceAccount) {
    throw new Error("--gcp-impersonate requires a service account email");
  }
  if (!SERVICE_ACCOUNT_RE.test(opts.impersonateServiceAccount)) {
    throw new Error(
      `invalid --gcp-impersonate value "${opts.impersonateServiceAccount}" (expected a service account email)`
    );
  }
  parseGcpDurationSeconds(opts.duration);
}

async function resolveGcpProject(opts, hostEnv) {
  if (opts.project) return opts.project;
  const fromEnv = hostEnv.CLOUDSDK_CORE_PROJECT || hostEnv.GOOGLE_CLOUD_PROJECT || hostEnv.GCLOUD_PROJECT;
  if (fromEnv && fromEnv.trim()) return fromEnv.trim();
  const res = await execCmd(opts.gcloudBin, ["config", "get-value", "core/project", "--quiet"], {
    env: hostEnv,
    timeoutMs: 10_000
  });
  if (res.code === 0) {
    const val = res.stdout.trim();
    if (val && val !== "(unset)") return val;
  }
  return undefined;
}

async function impersonateGcpServiceAccount(opts, hostEnv) {
  validateGcpOptions(opts);
  const durationSeconds = parseGcpDurationSeconds(opts.duration);
  const args = [
    "auth",
    "print-access-token",
    `--impersonate-service-account=${opts.impersonateServiceAccount}`,
    `--lifetime=${durationSeconds}s`,
    "--quiet"
  ];
  const res = await execCmd(opts.gcloudBin, args, {
    env: hostEnv,
    timeoutMs: 25_000
  });
  if (res.code !== 0) {
    const detail = res.stderr.trim() || res.stdout.trim() || `exit code ${res.code}`;
    throw new Error(
      `gcloud auth print-access-token --impersonate-service-account=${opts.impersonateServiceAccount} failed: ${detail}`
    );
  }
  const token = res.stdout.trim();
  if (!token || /\s/.test(token)) {
    throw new Error("gcloud auth print-access-token returned an empty or malformed token");
  }
  const nowSec = Math.floor(Date.now() / 1000);
  const project = await resolveGcpProject(opts, hostEnv);
  return {
    method: "impersonate-service-account",
    serviceAccount: opts.impersonateServiceAccount,
    accessToken: token,
    expiresAt: nowSec + durationSeconds,
    durationSeconds,
    project
  };
}

function writeGcpAccessTokenFile(sessionDir, accessToken) {
  const tokenPath = join(sessionDir, "gcp", "access_token");
  atomicWriteFile(tokenPath, accessToken + "\n", 0o600);
  return tokenPath;
}

export {
  impersonateGcpServiceAccount,
  parseGcpDurationSeconds,
  resolveGcpProject,
  validateGcpOptions,
  writeGcpAccessTokenFile
};
