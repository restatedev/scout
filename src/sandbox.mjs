import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { homedir, platform, tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { AWS_AGENT_PROFILE } from "./aws.mjs";
import { AGENT_PROFILE_NAME } from "./restate.mjs";
import { atomicWriteFile, execCmd, tomlString } from "./util.mjs";
function expandHome(p, home = homedir()) {
  if (p === "~") return home;
  if (p.startsWith("~/")) return join(home, p.slice(2));
  return resolve(p);
}
function defaultDeniedPaths(hostEnv, home = homedir()) {
  const candidates = [
    join(home, ".config", "restate"),
    join(home, "Library", "Application Support", "restate"),
    join(home, ".aws"),
    join(home, ".config", "gcloud"),
    join(home, ".azure"),
    join(home, ".kube"),
    join(home, ".ssh"),
    join(home, ".gnupg"),
    join(home, ".netrc")
  ];
  for (const key of [
    "RESTATE_CLI_CONFIG_HOME",
    "RESTATE_CLI_CONFIG",
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "CLOUDSDK_CONFIG",
    "KUBECONFIG"
  ]) {
    const val = hostEnv[key];
    if (!val) continue;
    for (const part of val.split(":")) {
      const trimmed = part.trim();
      if (trimmed) candidates.push(expandHome(trimmed, home));
    }
  }
  return Array.from(new Set(candidates));
}
function computeDeniedPaths(hostEnv, extraDeny, allowRead, home = homedir()) {
  const allowed = new Set(allowRead.map((p) => expandHome(p, home)));
  const combined = [
    ...defaultDeniedPaths(hostEnv, home),
    ...extraDeny.map((p) => expandHome(p, home))
  ];
  const expanded = [];
  for (const raw of combined) {
    if (allowed.has(raw)) continue;
    expanded.push(raw);
    try {
      const real = realpathSync(raw);
      if (real !== raw && !allowed.has(real)) {
        expanded.push(real);
      }
    } catch {
    }
  }
  return Array.from(new Set(expanded));
}
function realpathOrResolved(p) {
  try {
    return realpathSync(p);
  } catch {
    return resolve(p);
  }
}
function resolveBinOnPath(bin, hostEnv, cwd) {
  if (!bin) return void 0;
  if (bin === "~" || bin.startsWith("~/") || bin.includes("/") || /^[A-Za-z]:[\\/]/.test(bin)) {
    const expanded = expandHome(bin);
    return realpathOrResolved(resolve(cwd, expanded));
  }
  const pathEnv = hostEnv.PATH ?? "";
  for (const dir of pathEnv.split(":")) {
    if (!dir) continue;
    const candidate = join(resolve(cwd, dir), bin);
    if (existsSync(candidate)) return realpathOrResolved(candidate);
  }
  return void 0;
}
function resolveSandboxToolPaths(opts) {
  const restateBin = resolveBinOnPath(opts.restateBin, opts.hostEnv, opts.cwd);
  const awsBin = resolveBinOnPath(opts.awsBin, opts.hostEnv, opts.cwd);
  const gcloudBin = resolveBinOnPath(opts.gcloudBin, opts.hostEnv, opts.cwd);
  const execPath = realpathOrResolved(opts.execPath ?? process.execPath);
  const packageRoot = realpathOrResolved(opts.packageRoot ?? ".");
  const protectedPaths = [packageRoot];
  if (restateBin) protectedPaths.push(restateBin, dirname(restateBin));
  if (awsBin) protectedPaths.push(awsBin, dirname(awsBin));
  if (gcloudBin) protectedPaths.push(gcloudBin, dirname(gcloudBin));
  if (execPath) protectedPaths.push(execPath, dirname(execPath));
  return {
    restateBin,
    awsBin,
    gcloudBin,
    execPath,
    packageRoot,
    protectedPaths: Array.from(new Set(protectedPaths))
  };
}
function harnessWritablePaths(home, hostEnv) {
  const paths = [
    join(home, ".claude"),
    join(home, ".claude.json"),
    join(home, ".codex"),
    join(home, ".pi"),
    join(home, ".gemini"),
    join(home, ".config", "opencode"),
    join(home, ".cache"),
    join(home, "Library", "Caches")
  ];
  if (hostEnv?.CLAUDE_CONFIG_DIR) {
    paths.push(expandHome(hostEnv.CLAUDE_CONFIG_DIR, home));
  }
  if (hostEnv?.PI_CODING_AGENT_DIR) {
    paths.push(expandHome(hostEnv.PI_CODING_AGENT_DIR, home));
  }
  return Array.from(new Set(paths));
}
function defaultProtectedWriteDirs(home) {
  return [
    join(home, ".volta"),
    join(home, ".local", "bin"),
    join(home, "bin"),
    join(home, ".cargo", "bin"),
    "/opt/homebrew",
    "/usr/local/bin"
  ];
}
function collectProtectedPaths(spec) {
  const out = [...spec.protectedPaths ?? []];
  if (spec.packageRoot) out.push(spec.packageRoot);
  for (const p of [
    spec.restateBin,
    spec.resolvedRestateBin,
    spec.awsBin,
    spec.resolvedAwsBin,
    spec.gcloudBin,
    spec.resolvedGcloudBin,
    spec.execPath,
    process.execPath
  ]) {
    if (typeof p === "string" && p) out.push(p, dirname(p));
  }
  return Array.from(new Set(out));
}
function pathsOverlap(a, b) {
  return a === b || a.startsWith(b + "/") || b.startsWith(a + "/");
}
function sbplEscape(p) {
  return p.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}
function sbplPathMatchers(p) {
  const escaped = sbplEscape(p);
  return `(literal "${escaped}") (subpath "${escaped}")`;
}
function uniqueRealVariants(paths) {
  const out = /* @__PURE__ */ new Set();
  for (const p of paths) {
    out.add(p);
    try {
      out.add(realpathSync(p));
    } catch {
    }
  }
  return Array.from(out);
}
function sbplRegexEscape(p) {
  return p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/"/g, '\\"');
}
function buildSeatbeltProfile(spec, home = homedir()) {
  const lines = [
    "(version 1)",
    "(allow default)",
    "",
    ";; Deny reading or modifying host credential stores"
  ];
  for (const p of spec.deniedPaths) {
    lines.push(`(deny file-read* file-write* ${sbplPathMatchers(p)})`);
  }
  const allowWrite = (spec.allowWrite ?? []).map((p) => expandHome(p, home));
  const writableDirs = uniqueRealVariants([
    ...spec.readonlyCwd ? [] : [spec.cwd],
    tmpdir(),
    "/tmp",
    "/private/tmp",
    "/dev",
    ...harnessWritablePaths(home, spec.hostEnv),
    ...allowWrite
  ]);
  lines.push("");
  lines.push(";; Write confinement (default): allow writes only to workspace, temp, harness state, and --allow-write");
  lines.push("(deny file-write*)");
  for (const dir of writableDirs) {
    lines.push(`(allow file-write* ${sbplPathMatchers(dir)})`);
  }
  for (const homeVariant of uniqueRealVariants([home])) {
    lines.push(`(allow file-write* (regex #"^${sbplRegexEscape(homeVariant)}/\\.claude\\.json(\\..+)?$"))`);
  }
  const protectedPaths = uniqueRealVariants([
    ...spec.deniedPaths,
    ...uniqueRealVariants([spec.sessionDir]),
    ...collectProtectedPaths(spec),
    ...defaultProtectedWriteDirs(home)
  ]);
  lines.push("");
  lines.push(";; Explicitly protect credentials, session state, and host toolchain paths even when nested in writable roots");
  for (const p of protectedPaths) {
    lines.push(`(deny file-write* ${sbplPathMatchers(p)})`);
  }
  const sessionVariants = uniqueRealVariants([spec.sessionDir]);
  lines.push("");
  lines.push(";; Ephemeral session directory: readable by the agent, files immutable from inside the sandbox");
  for (const dir of sessionVariants) {
    lines.push(`(allow file-read* ${sbplPathMatchers(dir)})`);
    lines.push(`(deny file-write* ${sbplPathMatchers(dir)})`);
    lines.push(`(allow network-outbound (literal "${sbplEscape(join(dir, "credd.sock"))}"))`);
  }
  return lines.join("\n") + "\n";
}
function buildBwrapArgs(spec, command) {
  const args = [
    "--die-with-parent",
    "--unshare-pid",
    "--proc",
    "/proc",
    "--dev",
    "/dev",
    "--ro-bind",
    "/",
    "/"
  ];
  args.push("--tmpfs", "/tmp");
  const home = spec.home ?? homedir();
  const writableRoots = [];
  for (const p of harnessWritablePaths(home, spec.hostEnv)) {
    if (!existsSync(p)) continue;
    args.push("--bind", p, p);
    writableRoots.push(p);
  }
  for (const raw of spec.allowWrite ?? []) {
    const p = expandHome(raw, home);
    if (!existsSync(p)) continue;
    args.push("--bind", p, p);
    writableRoots.push(p);
  }
  if (!spec.readonlyCwd) {
    args.push("--bind", spec.cwd, spec.cwd);
    writableRoots.push(spec.cwd);
  }
  if (spec.gcpConfigDir && existsSync(spec.gcpConfigDir)) {
    args.push("--bind", spec.gcpConfigDir, spec.gcpConfigDir);
    writableRoots.push(spec.gcpConfigDir);
  }
  const writableVariants = uniqueRealVariants(writableRoots);
  const protectedCandidates = [
    ...collectProtectedPaths(spec),
    ...defaultProtectedWriteDirs(home)
  ];
  for (const protectedPath of protectedCandidates) {
    if (!existsSync(protectedPath)) continue;
    const variants = uniqueRealVariants([protectedPath]);
    if (!variants.some((v) => writableVariants.some((root) => pathsOverlap(v, root)))) continue;
    for (const p of variants) {
      args.push("--ro-bind", p, p);
    }
  }
  for (const p of spec.deniedPaths) {
    if (!existsSync(p)) continue;
    try {
      const st = lstatSync(p);
      if (st.isDirectory()) {
        args.push("--tmpfs", p);
      } else {
        args.push("--ro-bind", "/dev/null", p);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(`failed to mask denied path ${p}: ${msg}`);
    }
  }
  for (const dir of uniqueRealVariants([spec.sessionDir])) {
    args.push("--ro-bind", dir, dir);
  }
  args.push("--", ...command);
  return args;
}
async function resolveSandboxMode(requested) {
  if (requested === "none") return "none";
  if (requested === "harness") return "harness";
  const os = platform();
  const wantsSeatbelt = requested === "seatbelt" || (requested === "auto" || requested === "os") && os === "darwin";
  if (wantsSeatbelt) {
    const probe = await execCmd("/usr/bin/sandbox-exec", [
      "-p",
      "(version 1)(allow default)",
      "/usr/bin/true"
    ]);
    if (probe.code === 0) return "seatbelt";
    const detail = probe.stderr.trim() || `exit code ${probe.code}`;
    throw new Error(
      `cannot enable macOS Seatbelt sandbox (${detail}). macOS does not allow nested sandbox-exec profiles; use --sandbox harness (for pi/claude guards) or --sandbox none if an outer boundary already isolates credentials.`
    );
  }
  const wantsBwrap = requested === "bwrap" || (requested === "auto" || requested === "os") && os === "linux";
  if (wantsBwrap) {
    const probe = await execCmd("bwrap", ["--version"]);
    if (probe.code === 0) return "bwrap";
    throw new Error(
      `bubblewrap (bwrap) is not installed or unavailable (${probe.stderr.trim() || probe.code}). Install bwrap, use --sandbox harness, or pass --sandbox none.`
    );
  }
  throw new Error(
    `no supported OS sandbox for platform "${os}" (requested "${requested}"). Use --sandbox harness or --sandbox none.`
  );
}
function prepareSandboxLaunch(spec, command) {
  if (spec.mode === "none" || spec.mode === "harness") {
    return {
      mode: spec.mode,
      bin: command[0],
      args: command.slice(1),
      deniedPaths: []
    };
  }
  if (spec.mode === "seatbelt") {
    const profileContent = buildSeatbeltProfile(spec);
    const profilePath = join(spec.sessionDir, "sandbox.sb");
    atomicWriteFile(profilePath, profileContent, 0o600);
    return {
      mode: "seatbelt",
      bin: "/usr/bin/sandbox-exec",
      args: ["-f", profilePath, "--", ...command],
      profilePath,
      profileContent,
      deniedPaths: spec.deniedPaths
    };
  }
  return {
    mode: "bwrap",
    bin: "bwrap",
    args: buildBwrapArgs(spec, command),
    deniedPaths: spec.deniedPaths
  };
}
const PI_GUARD_PACKAGES = {
  sandbox: "@erichll/pi-sandbox",
  "permission-system": "@gotgenes/pi-permission-system"
};
const AWS_DIR_DENY_RE = /^(~|\*{1,2})\/\.aws(\/\*{1,2})?$/;
const RESTATE_DIR_DENY_RE = /^(~|\*{1,2})\/\.config\/restate(\/\*{1,2})?$/;
const GCLOUD_DIR_DENY_RE = /^(~|\*{1,2})\/\.config\/gcloud(\/\*{1,2})?$/;
function readJsonQuiet(filePath) {
  try {
    return JSON.parse(readFileSync(filePath, "utf8"));
  } catch {
    return null;
  }
}
function preflightHarnessGuards(command, opts) {
  if (command.length === 0) return [];
  const tool = basename(command[0]);
  if (tool !== "pi" && tool !== "claude" && tool !== "agy" && tool !== "antigravity") return [];
  const home = opts.home ?? homedir();
  const piDir = opts.hostEnv.PI_CODING_AGENT_DIR ? resolve(opts.hostEnv.PI_CODING_AGENT_DIR) : join(home, ".pi", "agent");
  const claudeDir = opts.hostEnv.CLAUDE_CONFIG_DIR ? resolve(opts.hostEnv.CLAUDE_CONFIG_DIR) : join(home, ".claude");
  const agySettingsPath = join(home, ".gemini", "antigravity-cli", "settings.json");
  const results = [];
  if (tool === "pi") {
    const settings = readJsonQuiet(join(piDir, "settings.json"));
    const installed = Array.isArray(settings?.packages) ? settings.packages.map(String) : [];
    for (const pkg of Object.values(PI_GUARD_PACKAGES)) {
      const present = installed.some((entry) => {
        const clean = entry.replace(/^npm:/, "");
        return clean === pkg || clean.startsWith(`${pkg}@`);
      });
      results.push({ ok: present, detail: `${pkg} is in pi installed packages` });
    }
    const sandboxConfigs = [
      join(piDir, "extensions/pi-sandbox/config.json"),
      join(opts.cwd, ".pi/extensions/pi-sandbox/config.json")
    ];
    const strict = sandboxConfigs.some(
      (f) => readJsonQuiet(f)?.network?.strictAllowlist === true
    );
    results.push({
      ok: strict,
      detail: "pi-sandbox has network.strictAllowlist enabled"
    });
    const permConfigs = [
      join(piDir, "extensions/pi-permission-system/config.json"),
      join(piDir, "extensions/pi-permission-system/config.local.json"),
      join(opts.cwd, ".pi/extensions/pi-permission-system/config.json"),
      join(opts.cwd, ".pi/extensions/pi-permission-system/config.local.json")
    ];
    const permMaps = permConfigs.map((f) => readJsonQuiet(f)?.permission?.path).filter((m) => Boolean(m && typeof m === "object"));
    const homePrefix = new RegExp(`^${home.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?=/|$)`);
    const hasDenyMatching = (re) => permMaps.some(
      (map) => Object.entries(map).some(([pattern, rule]) => {
        const action = typeof rule === "string" ? rule : typeof rule === "object" && rule !== null ? rule.action : void 0;
        return action === "deny" && re.test(pattern.replace(homePrefix, "~"));
      })
    );
    if (opts.hasRestate) {
      results.push({
        ok: hasDenyMatching(RESTATE_DIR_DENY_RE),
        detail: 'pi-permission-system denies ~/.config/restate (e.g. "~/.config/restate/**": "deny")'
      });
    }
    if (opts.hasAws) {
      results.push({
        ok: hasDenyMatching(AWS_DIR_DENY_RE),
        detail: 'pi-permission-system denies ~/.aws (e.g. "~/.aws/**": "deny")'
      });
    }
    if (opts.hasGcp) {
      results.push({
        ok: hasDenyMatching(GCLOUD_DIR_DENY_RE),
        detail: 'pi-permission-system denies ~/.config/gcloud (e.g. "~/.config/gcloud/**": "deny")'
      });
    }
    results.push({
      ok: !command.includes("--no-extensions") && !command.includes("-ne"),
      detail: "pi is not started with --no-extensions"
    });
    const provider = sandboxConfigs.map((f) => readJsonQuiet(f)?.subagents?.provider).find((v) => typeof v === "string");
    const contained = provider === "builtin" || provider === "pi-subagents";
    results.push({
      ok: contained,
      warn: false,
      detail: `pi-sandbox subagent provider is ${provider ?? "unset"} (${contained ? "contained" : "subagents run outside sandbox"})`
    });
  }
  if (tool === "claude") {
    const userSettings = readJsonQuiet(join(claudeDir, "settings.json"));
    const projectSettings = readJsonQuiet(join(opts.cwd, ".claude", "settings.json"));
    const localSettings = readJsonQuiet(join(opts.cwd, ".claude", "settings.local.json"));
    let sandboxEnabled = userSettings?.sandbox?.enabled === true;
    if (typeof projectSettings?.sandbox?.enabled === "boolean") {
      sandboxEnabled = projectSettings.sandbox.enabled;
    }
    if (typeof localSettings?.sandbox?.enabled === "boolean") {
      sandboxEnabled = localSettings.sandbox.enabled;
    }
    for (let i = 1; i < command.length; i++) {
      const arg = command[i];
      if (arg === "--settings" || arg.startsWith("--settings=")) {
        const raw = arg === "--settings" ? command[++i] : arg.slice("--settings=".length);
        let parsed = null;
        if (raw) {
          try {
            parsed = JSON.parse(raw);
          } catch {
            parsed = readJsonQuiet(raw);
          }
        }
        if (typeof parsed?.sandbox?.enabled === "boolean") {
          sandboxEnabled = parsed.sandbox.enabled;
        }
      }
    }
    const bypass = command.includes("--dangerously-skip-permissions");
    results.push({
      ok: sandboxEnabled && !bypass,
      warn: false,
      detail: bypass
        ? "Claude Code started with --dangerously-skip-permissions"
        : "Claude Code sandbox.enabled is true in effective settings.json"
    });
  }
  if (tool === "agy" || tool === "antigravity") {
    const settings = readJsonQuiet(agySettingsPath);
    let sandboxEnabled = settings?.enableTerminalSandbox === true;
    for (let i = 1; i < command.length; i++) {
      const arg = command[i];
      if (arg === "--sandbox") {
        sandboxEnabled = true;
      } else if (arg === "--no-sandbox") {
        sandboxEnabled = false;
      } else if (arg === "--settings" || arg.startsWith("--settings=")) {
        const raw = arg === "--settings" ? command[++i] : arg.slice("--settings=".length);
        try {
          const parsed = raw ? JSON.parse(raw) : null;
          if (typeof parsed?.enableTerminalSandbox === "boolean") {
            sandboxEnabled = parsed.enableTerminalSandbox;
          }
        } catch {
          sandboxEnabled = false;
        }
      }
    }
    results.push({
      ok: sandboxEnabled,
      warn: false,
      detail: "Antigravity CLI enableTerminalSandbox is true in effective settings (not disabled via --settings/--no-sandbox)"
    });
  }
  return results;
}
const SCRUB_ENV_EXACT = /* @__PURE__ */ new Set([
  "RESTATE_AUTH_TOKEN",
  "RESTATE_API_KEY",
  "RESTATE_PROFILE",
  "RESTATE_ENVIRONMENT",
  "RESTATE_ADMIN_URL",
  "RESTATE_INGRESS_URL",
  "RESTATE_HOST",
  "RESTATE_HOST_SCHEME",
  "RESTATE_CLI_CONFIG",
  "RESTATE_CLI_CONFIG_HOME",
  "GOOGLE_APPLICATION_CREDENTIALS",
  "GOOGLE_OAUTH_ACCESS_TOKEN",
  "CLOUDSDK_CONFIG",
  "CLOUDSDK_AUTH_ACCESS_TOKEN",
  "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE"
]);
const KEEP_AWS_ENV = /* @__PURE__ */ new Set(["AWS_CA_BUNDLE"]);
const KEEP_LLM_PROVIDER_KEYS = /* @__PURE__ */ new Set([
  "ANTHROPIC_API_KEY",
  "OPENAI_API_KEY",
  "GEMINI_API_KEY",
  "GOOGLE_API_KEY",
  "OPENROUTER_API_KEY",
  "AI_GATEWAY_API_KEY",
  "VERCEL_AI_GATEWAY_API_KEY",
  "DEEPSEEK_API_KEY",
  "XAI_API_KEY",
  "GROQ_API_KEY",
  "MISTRAL_API_KEY"
]);
const ALLOWED_ENV_EXACT = /* @__PURE__ */ new Set([
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "SHELL",
  "TERM",
  "COLORTERM",
  "LANG",
  "TZ",
  "TMPDIR",
  "EDITOR",
  "VISUAL",
  "NO_COLOR",
  "FORCE_COLOR",
  "CLICOLOR",
  "CLICOLOR_FORCE",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "NO_PROXY",
  "http_proxy",
  "https_proxy",
  "no_proxy",
  "ALL_PROXY",
  "all_proxy",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "NODE_EXTRA_CA_CERTS",
  "AWS_CA_BUNDLE",
  "SSH_TTY",
  "TERM_PROGRAM",
  "TERM_PROGRAM_VERSION",
  "WT_SESSION",
  "XDG_CACHE_HOME",
  "XDG_CONFIG_HOME",
  "XDG_DATA_HOME",
  "XDG_STATE_HOME",
  "XDG_RUNTIME_DIR"
]);
const FORBIDDEN_PASS_ENV_EXACT = /* @__PURE__ */ new Set([
  "RESTATE_AUTH_TOKEN",
  "RESTATE_API_KEY",
  "AWS_ACCESS_KEY_ID",
  "AWS_SECRET_ACCESS_KEY",
  "AWS_SESSION_TOKEN",
  "AWS_SECURITY_TOKEN",
  "AWS_PROFILE",
  "AWS_DEFAULT_PROFILE",
  "AWS_WEB_IDENTITY_TOKEN_FILE",
  "AWS_ROLE_ARN",
  "AWS_ROLE_SESSION_NAME",
  "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
  "AWS_CONTAINER_CREDENTIALS_FULL_URI",
  "AWS_CONTAINER_AUTHORIZATION_TOKEN",
  "GOOGLE_APPLICATION_CREDENTIALS",
  "GOOGLE_OAUTH_ACCESS_TOKEN",
  "CLOUDSDK_CONFIG",
  "CLOUDSDK_AUTH_ACCESS_TOKEN",
  "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE"
]);
const SECRET_NAME_RE = /(TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY|API_KEY|ACCESS_KEY|_KEY$)/i;
const AWS_KEY_ID_VALUE_RE = /\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b/;
const RESTATE_API_KEY_VALUE_RE = /\bkey_[0-9A-Za-z]{8,}\.[0-9A-Za-z]{20,}\b/;
const JWT_VALUE_RE = /\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/;
const PROXY_ENV_NAMES = /* @__PURE__ */ new Set([
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "ALL_PROXY",
  "http_proxy",
  "https_proxy",
  "all_proxy"
]);
function hasProxyCredentials(value) {
  const trimmed = value.trim();
  if (!trimmed) return false;
  try {
    const u = new URL(trimmed.includes("://") ? trimmed : `http://${trimmed}`);
    if (u.username || u.password) return true;
  } catch {
    if (/@/.test(trimmed)) return true;
  }
  return false;
}
function hasForbiddenCredentialValue(value, name) {
  if (name && PROXY_ENV_NAMES.has(name) && hasProxyCredentials(value)) {
    return true;
  }
  return AWS_KEY_ID_VALUE_RE.test(value) || RESTATE_API_KEY_VALUE_RE.test(value) || JWT_VALUE_RE.test(value);
}
function isForbiddenPassEnvName(name) {
  if (FORBIDDEN_PASS_ENV_EXACT.has(name)) return true;
  const upper = name.toUpperCase();
  return (upper.startsWith("AWS_") && upper !== "AWS_CA_BUNDLE") || upper.startsWith("CLOUDSDK_");
}
function isAllowlistedEnvName(name) {
  return ALLOWED_ENV_EXACT.has(name) || name.startsWith("LC_") || KEEP_LLM_PROVIDER_KEYS.has(name);
}
function buildChildEnv(hostEnv, sessionDir, opts) {
  const childEnv = {};
  const droppedCredVars = [];
  const droppedSecretVars = [];
  const passEnv = new Set(opts.passEnv ?? []);
  const keepSecrets = Boolean(opts.keepSecrets);
  for (const [k, v] of Object.entries(hostEnv)) {
    if (v === void 0) continue;
    const valueUnsafe = hasForbiddenCredentialValue(v, k);
    if (keepSecrets) {
      if (SCRUB_ENV_EXACT.has(k) || k.startsWith("AWS_") && !KEEP_AWS_ENV.has(k) || k.startsWith("CLOUDSDK_") || valueUnsafe) {
        droppedCredVars.push(k);
        continue;
      }
      childEnv[k] = v;
      continue;
    }
    if (isAllowlistedEnvName(k)) {
      if (valueUnsafe) {
        droppedCredVars.push(k);
        continue;
      }
      childEnv[k] = v;
      continue;
    }
    if (passEnv.has(k)) {
      if (isForbiddenPassEnvName(k) || valueUnsafe) {
        droppedCredVars.push(k);
        continue;
      }
      childEnv[k] = v;
      continue;
    }
    if (SECRET_NAME_RE.test(k) || valueUnsafe) {
      if (valueUnsafe) droppedCredVars.push(k);
      else droppedSecretVars.push(k);
    }
  }
  if (hostEnv.PI_CODING_AGENT_DIR) {
    childEnv.PI_CODING_AGENT_DIR = resolve(hostEnv.PI_CODING_AGENT_DIR);
  }
  if (hostEnv.CLAUDE_CONFIG_DIR) {
    childEnv.CLAUDE_CONFIG_DIR = resolve(hostEnv.CLAUDE_CONFIG_DIR);
  }
  childEnv.RESTATE_SCOUT_SESSION = join(sessionDir, "session.json");
  childEnv.RESTATE_SCOUT_CONTEXT = join(sessionDir, "context.md");
  if (opts.restateEnabled) {
    childEnv.RESTATE_CLI_CONFIG_HOME = join(sessionDir, "restate");
    childEnv.RESTATE_PROFILE = opts.restateProfileName ?? AGENT_PROFILE_NAME;
    if (opts.restateReadOnly !== false) {
      childEnv.RESTATE_SCOUT_READONLY = "1";
    }
  }
  if (opts.awsEnabled) {
    childEnv.AWS_SHARED_CREDENTIALS_FILE = join(sessionDir, "aws", "credentials");
    childEnv.AWS_CONFIG_FILE = join(sessionDir, "aws", "config");
    childEnv.AWS_PROFILE = AWS_AGENT_PROFILE;
    childEnv.AWS_DEFAULT_PROFILE = AWS_AGENT_PROFILE;
    childEnv.AWS_EC2_METADATA_DISABLED = "true";
    childEnv.AWS_PAGER = "";
    if (opts.creddSocketPath) {
      childEnv.RESTATE_SCOUT_CREDD_SOCKET = opts.creddSocketPath;
    }
    if (opts.awsRegion) {
      childEnv.AWS_REGION = opts.awsRegion;
      childEnv.AWS_DEFAULT_REGION = opts.awsRegion;
    }
  }
  if (opts.gcpEnabled) {
    childEnv.CLOUDSDK_AUTH_ACCESS_TOKEN_FILE = join(sessionDir, "gcp", "access_token");
    if (opts.gcpConfigDir) {
      childEnv.CLOUDSDK_CONFIG = opts.gcpConfigDir;
    }
    childEnv.CLOUDSDK_CORE_DISABLE_PROMPTS = "1";
    childEnv.CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK = "true";
    childEnv.CLOUDSDK_CORE_DISABLE_USAGE_REPORTING = "true";
    if (opts.gcpProject) {
      childEnv.CLOUDSDK_CORE_PROJECT = opts.gcpProject;
      childEnv.GOOGLE_CLOUD_PROJECT = opts.gcpProject;
      childEnv.GCLOUD_PROJECT = opts.gcpProject;
    }
  }
  return { env: childEnv, droppedCredVars, droppedSecretVars };
}
const CODEX_NON_AGENT_SUBCOMMANDS = /* @__PURE__ */ new Set([
  "login",
  "logout",
  "mcp",
  "plugin",
  "completion",
  "update",
  "doctor",
  "features",
  "help",
  "--help",
  "-h",
  "--version",
  "-V"
]);
const PI_NON_AGENT_SUBCOMMANDS = /* @__PURE__ */ new Set([
  "install",
  "remove",
  "uninstall",
  "update",
  "list",
  "config",
  "auth",
  "mcp",
  "--help",
  "-h",
  "--version",
  "-v"
]);
const CLAUDE_NON_AGENT_SUBCOMMANDS = /* @__PURE__ */ new Set([
  "auth",
  "doctor",
  "install",
  "mcp",
  "plugin",
  "plugins",
  "setup-token",
  "update",
  "upgrade",
  "--help",
  "-h",
  "--version",
  "-v"
]);
const AGY_NON_AGENT_SUBCOMMANDS = /* @__PURE__ */ new Set([
  "acp",
  "agent",
  "agents",
  "changelog",
  "conversations",
  "help",
  "install",
  "login",
  "logout",
  "mcp",
  "mic-serve",
  "models",
  "plugin",
  "plugins",
  "remote-control",
  "update",
  "usage",
  "--help",
  "-h",
  "--version",
  "-v"
]);
function adaptHarnessCommand(command, opts) {
  if (command.length === 0) return { command, notes: [] };
  const bin = basename(command[0]);
  const rest = command.slice(1);
  const first = rest[0];
  const injected = [];
  const notes = [];
  if (bin === "pi" && (!first || !PI_NON_AGENT_SUBCOMMANDS.has(first))) {
    if (opts.injectContext) {
      if (opts.contextPath) {
        injected.push("--append-system-prompt", opts.contextPath);
      }
      if (opts.skillDir && existsSync(opts.skillDir) && !rest.includes("--no-skills") && !rest.includes("-ns")) {
        injected.push("--skill", opts.skillDir);
      }
      if (injected.length > 0) {
        notes.push("injected session context and diagnosing-restate-cloud skill into pi");
      }
    }
    if (opts.sandboxMode === "seatbelt" && !rest.includes("--no-extensions") && !rest.includes("-ne")) {
      const piDir = process.env.PI_CODING_AGENT_DIR ? resolve(process.env.PI_CODING_AGENT_DIR) : join(homedir(), ".pi", "agent");
      const settings = readJsonQuiet(join(piDir, "settings.json"));
      const installed = Array.isArray(settings?.packages) ? settings.packages.map(String) : [];
      const hasPiSandbox = installed.some((e) => {
        const clean = e.replace(/^npm:/, "");
        return clean === PI_GUARD_PACKAGES.sandbox || clean.startsWith(`${PI_GUARD_PACKAGES.sandbox}@`);
      });
      if (hasPiSandbox) {
        notes.push(
          "pi has @erichll/pi-sandbox installed (macOS disallows nested Seatbelt); if bash fails, pass --no-extensions to pi or use --sandbox harness"
        );
      }
    }
    return { command: [command[0], ...injected, ...rest], notes };
  }
  if (bin === "claude" && (!first || !CLAUDE_NON_AGENT_SUBCOMMANDS.has(first))) {
    if (opts.adaptHarness && opts.sandboxMode === "seatbelt") {
      const hasSettings = rest.some((a) => a === "--settings" || a.startsWith("--settings="));
      if (!hasSettings) {
        injected.push("--settings", '{"sandbox":{"enabled":false}}');
        notes.push(
          "passed `--settings '{\"sandbox\":{\"enabled\":false}}'` to claude (macOS disallows nested Seatbelt; outer sandbox protects host credentials)"
        );
      }
    }
    if (opts.injectContext && opts.contextText) {
      injected.push("--append-system-prompt", opts.contextText);
      notes.push("injected session context into claude (--append-system-prompt)");
    }
    return { command: [command[0], ...injected, ...rest], notes };
  }
  if (bin === "codex" && (!first || !CODEX_NON_AGENT_SUBCOMMANDS.has(first))) {
    if (opts.adaptHarness && opts.sandboxMode === "seatbelt") {
      const alreadySpecified = rest.some(
        (a) => a === "-s" || a === "--sandbox" || a.startsWith("--sandbox=") || a === "--dangerously-bypass-approvals-and-sandbox"
      );
      if (!alreadySpecified) {
        injected.push("-s", "danger-full-access");
        notes.push(
          "added `-s danger-full-access` to codex (macOS disallows nested Seatbelt; outer sandbox protects host credentials)"
        );
      }
    }
    if (opts.injectContext && opts.contextText) {
      injected.push("-c", `developer_instructions=${tomlString(opts.contextText)}`);
      notes.push("injected session context into codex (-c developer_instructions)");
    }
    return { command: [command[0], ...injected, ...rest], notes };
  }
  if ((bin === "agy" || bin === "antigravity") && (!first || !AGY_NON_AGENT_SUBCOMMANDS.has(first))) {
    if (opts.adaptHarness && opts.sandboxMode === "seatbelt") {
      const hasSettings = rest.some((a) => a === "--settings" || a.startsWith("--settings="));
      const hasSandbox = rest.includes("--sandbox");
      if (!hasSettings && !hasSandbox) {
        injected.push("--settings", '{"enableTerminalSandbox":false}');
        notes.push(
          "passed `--settings '{\"enableTerminalSandbox\":false}'` to agy (macOS disallows nested Seatbelt; outer sandbox protects host credentials)"
        );
      } else if (hasSandbox) {
        notes.push(
          "agy --sandbox inside outer macOS Seatbelt may fail to nest; consider --sandbox harness instead"
        );
      }
    }
    if (opts.injectContext && opts.agyContextDir) {
      injected.push("--add-dir", opts.agyContextDir);
      notes.push("injected session AGENTS.md and diagnosing-restate-cloud skill into agy (--add-dir)");
    }
    return { command: [command[0], ...injected, ...rest], notes };
  }
  return { command, notes };
}
export {
  adaptHarnessCommand,
  buildBwrapArgs,
  buildChildEnv,
  buildSeatbeltProfile,
  computeDeniedPaths,
  defaultDeniedPaths,
  expandHome,
  preflightHarnessGuards,
  prepareSandboxLaunch,
  resolveSandboxMode,
  resolveSandboxToolPaths
};
