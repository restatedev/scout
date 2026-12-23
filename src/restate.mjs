import { join } from "node:path";
import { atomicWriteFile, decodeJwtClaims, execCmd, tomlString } from "./util.mjs";
const ENV_ID_RE = /^env_[0-9A-Za-z]+$/;
const SCOPE_SHORTHANDS = {
  read: ["environment:read"],
  invoke: ["environment:invoke"],
  operate: ["environment:operate"],
  deploy: ["environment:deploy"],
  admin: ["environment:admin"],
  rw: ["environment:read", "environment:invoke", "environment:operate", "environment:deploy"],
  dev: ["environment:read", "environment:invoke", "environment:operate", "environment:deploy"],
  "read-write": ["environment:read", "environment:invoke", "environment:operate", "environment:deploy"],
  all: ["environment:read", "environment:invoke", "environment:operate", "environment:deploy", "environment:admin"],
  full: ["environment:read", "environment:invoke", "environment:operate", "environment:deploy", "environment:admin"]
};
function resolveRestateScope(rawInput) {
  const rawList = Array.isArray(rawInput) ? rawInput : [rawInput];
  const tokens = rawList
    .flatMap((entry) => String(entry ?? "").split(/[\s,]+/))
    .map((s) => s.trim())
    .filter(Boolean);
  if (tokens.length === 0) {
    tokens.push("environment:read");
  }
  const expanded = [];
  const seen = new Set();
  for (const token of tokens) {
    const key = token.toLowerCase();
    const mapped = SCOPE_SHORTHANDS[key];
    if (mapped) {
      for (const s of mapped) {
        if (!seen.has(s)) {
          seen.add(s);
          expanded.push(s);
        }
      }
      continue;
    }
    if (token.includes(":")) {
      if (!seen.has(token)) {
        seen.add(token);
        expanded.push(token);
      }
      continue;
    }
    throw new Error(
      `unknown --scope "${token}" (use read, invoke, operate, deploy, admin, rw, dev, all, full, or explicit environment:<scope>)`
    );
  }
  return {
    scope: expanded.join(" "),
    scopes: expanded,
    isReadOnly: expanded.length === 1 && expanded[0] === "environment:read",
    hasAdmin: expanded.includes("environment:admin"),
    hasInvoke: expanded.includes("environment:invoke")
  };
}
function isReadOnlyRestateScope(scope) {
  const parts = String(scope ?? "").trim().split(/\s+/).filter(Boolean);
  return parts.length === 1 && parts[0] === "environment:read";
}
function agentProfileNameForScope(scope) {
  return isReadOnlyRestateScope(scope) ? "readonly" : "scoped";
}
function extractEnvField(raw) {
  if (typeof raw === "string") {
    if (ENV_ID_RE.test(raw)) return { id: raw };
    return { name: raw };
  }
  if (typeof raw === "object" && raw !== null) {
    const obj = raw;
    const id = typeof obj.id === "string" ? obj.id : void 0;
    const name = typeof obj.name === "string" ? obj.name : void 0;
    return { id, name };
  }
  return {};
}
function extractEnvIdFromAdminUrl(adminUrl) {
  try {
    const host = new URL(adminUrl).hostname;
    const firstLabel = host.split(".")[0];
    if (firstLabel && /^[0-9a-z]{16,}$/.test(firstLabel)) {
      return `env_${firstLabel}`;
    }
  } catch {
  }
  return void 0;
}
async function findUniqueProfileMatch(query, restateBin, hostEnv) {
  const listed = await execCmd(restateBin, ["profile", "list", "--json"], {
    env: hostEnv,
    timeoutMs: 15e3
  });
  if (listed.code !== 0) return null;
  let parsed;
  try {
    parsed = JSON.parse(listed.stdout);
  } catch {
    return null;
  }
  const profiles = Array.isArray(parsed.profiles) ? parsed.profiles : [];
  const lower = query.toLowerCase();
  const strong = [];
  const partial = [];
  for (const p of profiles) {
    const name = typeof p.name === "string" ? p.name : "";
    if (!name) continue;
    const envField = extractEnvField(p.environment);
    const segments = name.split("/");
    const tail = segments[segments.length - 1] ?? "";
    if (name === query || tail === query || envField.id === query || envField.name === query) {
      strong.push(name);
    } else if (name.toLowerCase().includes(lower) || envField.name && envField.name.toLowerCase().includes(lower)) {
      partial.push(name);
    }
  }
  const matches = strong.length > 0 ? strong : partial;
  if (matches.length === 1) return matches[0];
  if (matches.length > 1) {
    throw new Error(
      `ambiguous Restate profile/environment "${query}"; matches:
  - ${matches.join("\n  - ")}`
    );
  }
  return null;
}
async function resolveRestateTarget(opts, hostEnv) {
  if (opts.envId && opts.adminUrl) {
    if (!ENV_ID_RE.test(opts.envId)) {
      throw new Error(`invalid --env-id "${opts.envId}" (expected env_...)`);
    }
    return {
      profileName: opts.profile,
      envId: opts.envId,
      adminUrl: opts.adminUrl,
      ingressUrl: opts.ingressUrl
    };
  }
  let effectiveProfile = opts.profile;
  let res = await execCmd(
    opts.restateBin,
    [...effectiveProfile ? ["-p", effectiveProfile] : [], "profile", "describe", "--json"],
    { env: hostEnv, timeoutMs: 15e3 }
  );
  if (res.code !== 0 && effectiveProfile) {
    const matched = await findUniqueProfileMatch(effectiveProfile, opts.restateBin, hostEnv);
    if (matched) {
      effectiveProfile = matched;
      res = await execCmd(
        opts.restateBin,
        ["-p", effectiveProfile, "profile", "describe", "--json"],
        { env: hostEnv, timeoutMs: 15e3 }
      );
    }
  }
  if (res.code !== 0) {
    const detail = res.stderr.trim() || res.stdout.trim() || `exit code ${res.code}`;
    throw new Error(
      `failed to describe Restate profile${effectiveProfile ? ` "${effectiveProfile}"` : ""}: ${detail}`
    );
  }
  let parsed;
  try {
    parsed = JSON.parse(res.stdout);
  } catch {
    throw new Error(`unexpected non-JSON output from \`restate profile describe --json\``);
  }
  const profile = parsed.profile ?? parsed;
  const adminUrl = opts.adminUrl ?? (typeof profile.admin_base_url === "string" ? profile.admin_base_url : void 0);
  const ingressUrl = opts.ingressUrl ?? (typeof profile.ingress_base_url === "string" ? profile.ingress_base_url : void 0);
  const profileName = effectiveProfile ?? (typeof profile.name === "string" ? profile.name : void 0);
  const envField = extractEnvField(profile.environment);
  const envId = opts.envId ?? envField.id ?? (typeof profile.environment_id === "string" ? profile.environment_id : void 0) ?? (adminUrl ? extractEnvIdFromAdminUrl(adminUrl) : void 0);
  if (!adminUrl) {
    throw new Error(
      `profile "${profileName ?? "(default)"}" has no admin_base_url; pass --admin-url or select a Cloud profile with -p`
    );
  }
  if (!envId || !ENV_ID_RE.test(envId)) {
    throw new Error(
      `could not determine a Restate Cloud environment id from profile "${profileName ?? "(default)"}"; pass --env-id env_... or select a Cloud profile with -p`
    );
  }
  const accountField = extractEnvField(profile.account);
  return {
    profileName,
    envId,
    envName: envField.name,
    accountId: accountField.id ?? accountField.name,
    adminUrl,
    ingressUrl
  };
}
async function mintRestateSat(target, opts, hostEnv) {
  const effectiveProfile = target.profileName ?? opts.profile;
  const args = [
    ...effectiveProfile ? ["-p", effectiveProfile] : [],
    "cloud",
    "auth",
    "create-token",
    "--environment-id",
    target.envId,
    "--scope",
    opts.scope,
    "--duration",
    opts.duration,
    "--format",
    "json"
  ];
  if (opts.fromLogin) args.push("--from-login");
  if (opts.apiKeyFile) args.push("--api-key-file", opts.apiKeyFile);
  const res = await execCmd(opts.restateBin, args, { env: hostEnv, timeoutMs: 2e4 });
  if (res.code !== 0) {
    const detail = res.stderr.trim() || res.stdout.trim() || `exit code ${res.code}`;
    throw new Error(`failed to mint Restate SAT for ${target.envId}: ${detail}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(res.stdout);
  } catch {
    throw new Error(`unexpected non-JSON output from \`restate cloud auth create-token --format json\``);
  }
  const accessToken = typeof parsed.access_token === "string" ? parsed.access_token.trim() : "";
  if (accessToken.split(".").length !== 3) {
    throw new Error("STS response did not contain a valid JWT access_token");
  }
  const claims = decodeJwtClaims(accessToken);
  const nowSec = Math.floor(Date.now() / 1e3);
  const expiresIn = typeof parsed.expires_in === "number" ? parsed.expires_in : claims.exp ? Math.max(0, claims.exp - nowSec) : 0;
  const expiresAt = claims.exp ?? nowSec + expiresIn;
  const scope = typeof parsed.scope === "string" ? parsed.scope : typeof claims.scope === "string" ? claims.scope : opts.scope;
  if (expiresAt <= nowSec) {
    throw new Error("minted SAT is already expired");
  }
  return {
    accessToken,
    scope,
    expiresAt,
    expiresIn,
    jti: claims.jti,
    sub: claims.sub,
    accountId: claims.restate?.account_id,
    environmentIds: claims.restate?.environment_ids,
    claims
  };
}
const AGENT_PROFILE_NAME = "readonly";
function writeRestateSessionConfig(sessionDir, target, sat, includeIngress = false, profileName = agentProfileNameForScope(sat.scope)) {
  const configPath = join(sessionDir, "restate", "config.toml");
  const lines = [
    `[${profileName}]`,
    `admin_base_url = ${tomlString(target.adminUrl)}`
  ];
  if (includeIngress && target.ingressUrl) {
    lines.push(`ingress_base_url = ${tomlString(target.ingressUrl)}`);
  }
  lines.push(`bearer_token = ${tomlString(sat.accessToken)}`);
  lines.push("");
  lines.push("[global]");
  lines.push(`profile = ${tomlString(profileName)}`);
  lines.push("");
  atomicWriteFile(configPath, lines.join("\n"), 384);
  return configPath;
}
export {
  AGENT_PROFILE_NAME,
  agentProfileNameForScope,
  isReadOnlyRestateScope,
  mintRestateSat,
  resolveRestateScope,
  resolveRestateTarget,
  writeRestateSessionConfig
};
