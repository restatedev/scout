import { spawn } from "node:child_process";
import { appendFileSync, constants as fsConstants, mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { constants as osConstants, homedir, tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  acquireAwsSession,
  loadAwsPolicyOnce,
  resolveAwsGrantMethod,
  validateAwsOptions,
  writeAwsCredentialProcessConfig
} from "./aws.mjs";
import { stageAgyContextDir, writeSessionContext } from "./context.mjs";
import { LocalCredd } from "./credd.mjs";
import {
  impersonateGcpServiceAccount,
  validateGcpOptions,
  writeGcpAccessTokenFile
} from "./gcp.mjs";
import { RefreshManager } from "./refresh.mjs";
import {
  agentProfileNameForScope,
  mintRestateSat,
  resolveRestateScope,
  resolveRestateTarget,
  writeRestateSessionConfig
} from "./restate.mjs";
import {
  adaptHarnessCommand,
  buildBwrapArgs,
  buildChildEnv,
  buildSeatbeltProfile,
  computeDeniedPaths,
  expandHome,
  preflightHarnessGuards,
  prepareSandboxLaunch,
  resolveSandboxMode,
  resolveSandboxToolPaths
} from "./sandbox.mjs";
import { atomicWriteFile, formatRemaining } from "./util.mjs";
const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const AWS_CREDS_CLIENT = join(ROOT, "bin", "restate-scout-aws-creds");
const SKILL_DIR = join(ROOT, "skill", "diagnosing-restate-cloud");
const DEFAULT_LEDGER = join(homedir(), ".local", "share", "restate-scout", "ledger.jsonl");
const HELP = `restate-scout (@restatedev/scout) \u2014 launch any AI harness with scoped Restate Cloud (+ optional AWS/GCP) access

Usage:
  restate-scout [options] -- <harness> [harness-args...]

Examples:
  restate-scout --env prod -- claude
  restate-scout --env dev --scope rw -- claude
  restate-scout --env prod --aws-profile dev --aws-readonly-policy -- claude
  restate-scout --env prod --gcp-impersonate ops-ro@my-proj.iam.gserviceaccount.com -- claude
  restate-scout --no-restate --aws-role arn:aws:iam::123456789012:role/Infra --aws-policy pol.json -- pi
  restate-scout -p prod --sandbox harness -- pi
  restate-scout --print-sandbox

Restate options:
  -p, --profile <name>         Host Restate profile or short env name (e.g. prod)
      --env <name|id>          Alias for -p (matches short env names or profile names)
      --env-id <env_...>       Override target environment ID
      --admin-url <url>        Override target admin API URL
      --ingress-url <url>      Override target ingress API URL (auto-enables ingress in profile)
      --scope <scope>          STS scope(s) to mint, repeatable or comma/space-separated
                               (default: read / environment:read). Shorthands:
                                 read, invoke, operate, deploy, admin
                                 rw | dev  -> read + invoke + operate + deploy (no admin)
                                 all | full -> all scopes including environment:admin
      --duration <ttl>         SAT lifetime, e.g. 15m, 1h, 24h (default: 15m; API keys up to 24h)
      --no-restate             Skip Restate Cloud (AWS/GCP-only scoped session)
      --no-refresh             Do not refresh tokens in the background / on-demand
      --from-login             Force WorkOS login source (passes --from-login to restate CLI)
      --api-key-file <path>    Mint SAT from an environment API key file (auto-hidden from sandbox)
      --include-ingress        Also write ingress_base_url (auto-enabled for invoke/rw/all/--ingress-url)

Optional scoped AWS access (served via in-process Unix socket credential_process):
      --aws-profile <name>     Export this profile's temporary session as-is (no narrowing).
                               Pair with --aws-readonly-policy, --aws-policy, or --aws-duration
                               to downscope in-place via sts:GetScopedCredentials (no extra IAM role!)
      --aws-readonly-policy    Narrow with the built-in read-only diagnostics inline policy
      --aws-policy <file>      Narrow with a custom inline STS policy JSON (<=2048 chars; hashed)
      --aws-role <arn>         Assume a separate IAM role via sts:AssumeRole
      --aws-source-profile <p> Alias for --aws-profile
      --aws-region <region>    AWS region (auto-detected from profile if omitted)
      --aws-policy-arn <arn>   Managed session policy ARN to narrow --aws-role (repeatable)
      --aws-session-name <n>   RoleSessionName for sts assume-role
      --aws-source-identity <s> SourceIdentity stamped into CloudTrail (with --aws-role)
      --aws-mfa-serial <arn>   Prompt on /dev/tty for MFA token code (with --aws-role)
      --aws-external-id <id>   ExternalId for sts assume-role
      --aws-duration <ttl>     Scoped/assumed AWS session duration (default: 15m)

Optional scoped GCP access (short-lived impersonated service account token):
      --gcp-impersonate <sa>   Impersonate a GCP service account via gcloud auth print-access-token
                               (token written to read-only session file & auto-refreshed)
      --gcp-project <id>       GCP project ID (auto-detected from host gcloud config if omitted)
      --gcp-duration <ttl>     Impersonated token lifetime, 60s..12h (default: 15m)

Sandbox, context & hygiene options:
      --sandbox <mode>         auto | os | seatbelt | bwrap | harness | none (default: auto)
                                 os/seatbelt/bwrap: write-confined kernel sandbox hides host credentials
                                   Linux bwrap: PID namespace + read-only root; masks existing denied paths only
                                 harness: fail-closed pi/claude/agy guard pre-flight without nested Seatbelt
      --strict-writes          Compatibility flag (OS sandbox write confinement is always enabled)
      --allow-write <path>     Allow writes to an additional path inside the OS sandbox (repeatable)
      --readonly-cwd           Do not grant write access to the current directory in the OS sandbox
      --deny-read <path>       Additional credential path to deny reading (repeatable)
      --allow-read <path>      Remove a path from the default denied credential list (repeatable)
      --no-adapt-harness       Do not add macOS Seatbelt compatibility flags (e.g. codex -s)
      --no-inject-context      Do not inject session briefing / skill into pi, claude, codex, or agy
      --pass-env <VAR>         Forward an additional ambient env var into the harness (repeatable)
      --keep-secrets           Forward all non-credential env vars (denylist escape hatch)
      --dry-run                Show what would be minted/assumed and exit without calling STS
      --check                  Run harness pre-flight checks and exit
      --force                  Launch even if a harness pre-flight guard check fails
      --no-ledger              Do not append session metadata to ~/.local/share/restate-scout/ledger.jsonl
      --ledger <path>          Override audit ledger path
      --print-sandbox          Print the resolved OS sandbox rules and exit
      --keep-session-dir       Keep ephemeral session dir after exit (for debugging)
      --restate-bin <path>     Path to restate CLI binary (default: $RESTATE_BIN or "restate")
      --aws-bin <path>         Path to aws CLI binary (default: $AWS_BIN or "aws")
      --gcloud-bin <path>      Path to gcloud CLI binary (default: $GCLOUD_BIN or "gcloud")
  -h, --help                   Show this help
`;
function parseCliArgs(argv) {
  const opts = {
    noRestate: false,
    scopes: [],
    duration: "15m",
    refresh: true,
    fromLogin: false,
    includeIngress: false,
    awsPolicyArns: [],
    awsReadonlyPolicy: false,
    awsDuration: "15m",
    awsDurationExplicit: false,
    gcpDuration: "15m",
    sandbox: "auto",
    strictWrites: false,
    allowWrite: [],
    readonlyCwd: false,
    denyRead: [],
    allowRead: [],
    passEnv: [],
    adaptHarness: true,
    injectContext: true,
    keepSecrets: false,
    ledgerPath: DEFAULT_LEDGER,
    noLedger: false,
    dryRun: false,
    check: false,
    force: false,
    printSandbox: false,
    keepSessionDir: false,
    restateBin: process.env.RESTATE_BIN ?? "restate",
    awsBin: process.env.AWS_BIN ?? "aws",
    gcloudBin: process.env.GCLOUD_BIN ?? "gcloud",
    help: false,
    command: []
  };
  let i = 0;
  const needValue = (flag) => {
    const val = argv[++i];
    if (val === void 0) throw new Error(`missing value for ${flag}`);
    return val;
  };
  while (i < argv.length) {
    const arg = argv[i];
    if (arg === "--") {
      opts.command = argv.slice(i + 1);
      break;
    }
    if (!arg.startsWith("-")) {
      opts.command = argv.slice(i);
      break;
    }
    switch (arg) {
      case "-h":
      case "--help":
        opts.help = true;
        break;
      case "-p":
      case "--profile":
      case "--env":
        opts.profile = needValue(arg);
        break;
      case "--env-id":
        opts.envId = needValue(arg);
        break;
      case "--admin-url":
        opts.adminUrl = needValue(arg);
        break;
      case "--ingress-url":
        opts.ingressUrl = needValue(arg);
        break;
      case "--scope":
        opts.scopes.push(needValue(arg));
        break;
      case "--duration":
        opts.duration = needValue(arg);
        break;
      case "--no-restate":
        opts.noRestate = true;
        break;
      case "--no-refresh":
        opts.refresh = false;
        break;
      case "--from-login":
        opts.fromLogin = true;
        break;
      case "--api-key-file":
        opts.apiKeyFile = needValue(arg);
        break;
      case "--include-ingress":
        opts.includeIngress = true;
        break;
      case "--aws-role":
        opts.awsRole = needValue(arg);
        break;
      case "--aws-profile":
      case "--aws-source-profile":
        opts.awsProfile = needValue(arg);
        break;
      case "--aws-region":
        opts.awsRegion = needValue(arg);
        break;
      case "--aws-policy":
        opts.awsPolicy = needValue(arg);
        break;
      case "--aws-policy-arn":
        opts.awsPolicyArns.push(needValue(arg));
        break;
      case "--aws-readonly-policy":
        opts.awsReadonlyPolicy = true;
        break;
      case "--aws-session-name":
        opts.awsSessionName = needValue(arg);
        break;
      case "--aws-source-identity":
        opts.awsSourceIdentity = needValue(arg);
        break;
      case "--aws-mfa-serial":
        opts.awsMfaSerial = needValue(arg);
        break;
      case "--aws-external-id":
        opts.awsExternalId = needValue(arg);
        break;
      case "--aws-duration":
        opts.awsDuration = needValue(arg);
        opts.awsDurationExplicit = true;
        break;
      case "--gcp-impersonate":
        opts.gcpImpersonate = needValue(arg);
        break;
      case "--gcp-project":
        opts.gcpProject = needValue(arg);
        break;
      case "--gcp-duration":
        opts.gcpDuration = needValue(arg);
        break;
      case "--sandbox": {
        const mode = needValue(arg);
        if (mode !== "auto" && mode !== "os" && mode !== "seatbelt" && mode !== "bwrap" && mode !== "harness" && mode !== "none") {
          throw new Error(
            `invalid --sandbox mode "${mode}" (expected auto|os|seatbelt|bwrap|harness|none)`
          );
        }
        opts.sandbox = mode;
        break;
      }
      case "--strict-writes":
        opts.strictWrites = true;
        break;
      case "--allow-write":
        opts.allowWrite.push(needValue(arg));
        break;
      case "--readonly-cwd":
        opts.readonlyCwd = true;
        break;
      case "--pass-env":
        opts.passEnv.push(needValue(arg));
        break;
      case "--deny-read":
        opts.denyRead.push(needValue(arg));
        break;
      case "--allow-read":
        opts.allowRead.push(needValue(arg));
        break;
      case "--no-adapt-harness":
        opts.adaptHarness = false;
        break;
      case "--no-inject-context":
        opts.injectContext = false;
        break;
      case "--keep-secrets":
        opts.keepSecrets = true;
        break;
      case "--dry-run":
        opts.dryRun = true;
        break;
      case "--check":
        opts.check = true;
        break;
      case "--force":
        opts.force = true;
        break;
      case "--no-ledger":
        opts.noLedger = true;
        break;
      case "--ledger":
        opts.ledgerPath = needValue(arg);
        break;
      case "--print-sandbox":
        opts.printSandbox = true;
        break;
      case "--keep-session-dir":
        opts.keepSessionDir = true;
        break;
      case "--restate-bin":
        opts.restateBin = needValue(arg);
        break;
      case "--aws-bin":
        opts.awsBin = needValue(arg);
        break;
      case "--gcloud-bin":
        opts.gcloudBin = needValue(arg);
        break;
      default:
        throw new Error(`unknown option: ${arg}`);
    }
    i++;
  }
  return opts;
}
function writeSessionMetadata(sessionDir, meta) {
  atomicWriteFile(join(sessionDir, "session.json"), JSON.stringify(meta, null, 2) + "\n", 384);
}
function appendLedger(ledgerPath, entry) {
  mkdirSync(dirname(ledgerPath), { recursive: true, mode: 448 });
  appendFileSync(ledgerPath, JSON.stringify(entry) + "\n", {
    mode: 384,
    flag: fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_APPEND
  });
}
async function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.help) {
    process.stdout.write(HELP);
    process.exit(0);
  }
  const cwd = process.cwd();
  const hostEnv = { ...process.env };
  const hasRestate = !opts.noRestate;
  const hasAws = Boolean(opts.awsRole || opts.awsProfile);
  const hasGcp = Boolean(opts.gcpImpersonate);
  if (opts.apiKeyFile === "-") {
    throw new Error(
      "--api-key-file '-' (stdin) is not supported; pass a key file path or set $RESTATE_API_KEY in the host environment"
    );
  }
  const resolvedApiKeyFile = opts.apiKeyFile ? expandHome(opts.apiKeyFile) : void 0;
  const resolvedScope = hasRestate ? resolveRestateScope(opts.scopes) : null;
  const effectiveIncludeIngress = Boolean(opts.includeIngress || opts.ingressUrl || resolvedScope?.hasInvoke);
  const deniedPathsSet = new Set(computeDeniedPaths(hostEnv, opts.denyRead, opts.allowRead));
  if (resolvedApiKeyFile) {
    deniedPathsSet.add(resolvedApiKeyFile);
    try {
      deniedPathsSet.add(realpathSync(resolvedApiKeyFile));
    } catch {
    }
  }
  const deniedPaths = Array.from(deniedPathsSet);
  const toolPaths = resolveSandboxToolPaths({
    hostEnv,
    cwd,
    restateBin: opts.restateBin,
    awsBin: opts.awsBin,
    gcloudBin: opts.gcloudBin,
    packageRoot: ROOT
  });
  let sessionDir;
  let gcpConfigDir;
  let refreshManager;
  let credd;
  let child = null;
  let childRunning = false;
  let shuttingDown = false;
  let killEscalationTimer = null;
  const signalExitCodes = { SIGINT: 130, SIGTERM: 143, SIGHUP: 129 };
  const stopBackgroundServices = () => {
    refreshManager?.stop();
    credd?.stop();
  };
  const cleanup = () => {
    stopBackgroundServices();
    if (!opts.keepSessionDir) {
      if (sessionDir) {
        try {
          rmSync(sessionDir, { recursive: true, force: true });
        } catch {
        }
      }
      if (gcpConfigDir) {
        try {
          rmSync(gcpConfigDir, { recursive: true, force: true });
        } catch {
        }
      }
    }
  };
  const signalChild = (signal) => {
    if (!child || !child.pid) return;
    if (!process.stdin.isTTY) {
      try {
        process.kill(-child.pid, signal);
        return;
      } catch {
      }
    }
    try {
      child.kill(signal);
    } catch {
    }
  };
  const handleSignal = (signal) => {
    if (signal === "SIGINT" && process.stdin.isTTY && childRunning) {
      return;
    }
    if (shuttingDown) return;
    if (!childRunning) {
      cleanup();
      process.exit(signalExitCodes[signal] ?? 1);
    }
    shuttingDown = true;
    stopBackgroundServices();
    signalChild(signal);
    if (killEscalationTimer) clearTimeout(killEscalationTimer);
    killEscalationTimer = setTimeout(() => {
      if (child && childRunning) {
        signalChild("SIGKILL");
      }
    }, 5e3);
    killEscalationTimer.unref();
  };
  const onSigInt = () => handleSignal("SIGINT");
  const onSigTerm = () => handleSignal("SIGTERM");
  const onSigHup = () => handleSignal("SIGHUP");
  process.on("SIGINT", onSigInt);
  process.on("SIGTERM", onSigTerm);
  process.on("SIGHUP", onSigHup);
  if (opts.printSandbox) {
    const mode = await resolveSandboxMode(opts.sandbox);
    const previewDir = join(tmpdir(), "restate-scout-preview");
    const spec = {
      mode,
      sessionDir: previewDir,
      cwd,
      deniedPaths,
      strictWrites: opts.strictWrites,
      allowWrite: opts.allowWrite,
      readonlyCwd: opts.readonlyCwd,
      protectedPaths: toolPaths.protectedPaths,
      hostEnv
    };
    const cmd = opts.command.length > 0 ? opts.command : ["<harness>"];
    process.stdout.write(`Sandbox mode: ${mode}
`);
    process.stdout.write(`Denied paths (${deniedPaths.length}):
`);
    for (const p of deniedPaths) process.stdout.write(`  - ${p}
`);
    if (mode === "seatbelt") {
      process.stdout.write(`
--- Seatbelt SBPL ---
${buildSeatbeltProfile(spec)}`);
    } else if (mode === "bwrap") {
      process.stdout.write(`
--- bwrap command ---
bwrap ${buildBwrapArgs(spec, cmd).join(" ")}
`);
    }
    process.exit(0);
  }
  if (opts.command.length === 0) {
    process.stderr.write("error: missing harness command. Pass `-- <command> [args...]` (or --help).\n");
    process.exit(2);
  }
  if (!opts.check && !hasRestate && !hasAws && !hasGcp) {
    process.stderr.write("error: nothing to grant (--no-restate requires --aws-role, --aws-profile, or --gcp-impersonate).\n");
    process.exit(2);
  }
  const awsOpts = hasAws ? {
    awsBin: opts.awsBin,
    roleArn: opts.awsRole,
    sourceProfile: opts.awsProfile,
    region: opts.awsRegion,
    duration: opts.awsDuration,
    durationExplicit: opts.awsDurationExplicit,
    sessionName: opts.awsSessionName,
    sourceIdentity: opts.awsSourceIdentity,
    mfaSerial: opts.awsMfaSerial,
    policyFile: opts.awsPolicy,
    policyArns: opts.awsPolicyArns,
    useBuiltinReadonlyPolicy: opts.awsReadonlyPolicy,
    externalId: opts.awsExternalId
  } : void 0;
  let loadedAwsPolicy = {};
  if (awsOpts) {
    validateAwsOptions(awsOpts);
    loadedAwsPolicy = loadAwsPolicyOnce(awsOpts);
  }
  const gcpOpts = hasGcp ? {
    gcloudBin: opts.gcloudBin,
    impersonateServiceAccount: opts.gcpImpersonate,
    project: opts.gcpProject,
    duration: opts.gcpDuration
  } : void 0;
  if (gcpOpts) {
    validateGcpOptions(gcpOpts);
  }
  if (opts.check || opts.sandbox === "harness") {
    const checks = preflightHarnessGuards(opts.command, {
      hasRestate,
      hasAws,
      hasGcp,
      hostEnv,
      cwd
    });
    for (const c of checks) {
      const tag = c.ok ? "ok" : c.warn ? "warning" : "REFUSED";
      process.stderr.write(`restate-scout: ${tag}: ${c.detail}
`);
    }
    if (checks.length === 0) {
      const tool = basename(opts.command[0] ?? "");
      process.stderr.write(`restate-scout: REFUSED: --sandbox harness has no preflight guards for command "${tool}"\n`);
    }
    const ok = checks.length > 0 && checks.every((c) => c.ok || c.warn);
    if (opts.check) process.exit(ok ? 0 : 1);
    if (!ok && !opts.force) {
      if (checks.length === 0) {
        throw new Error(
          `--sandbox harness does not support command "${basename(opts.command[0] ?? "")}" (no preflight guards available). Use --sandbox os, --sandbox none, or --force.`
        );
      }
      throw new Error("a harness guard is open or unconfirmed. Fix it, use --sandbox os, or pass --force.");
    }
  }
  const sandboxMode = await resolveSandboxMode(opts.sandbox);
  if (opts.dryRun) {
    process.stderr.write(`restate-scout: dry run (sandbox=${sandboxMode})
`);
    if (hasRestate && resolvedScope) {
      process.stderr.write(
        `  restate: profile=${opts.profile ?? "(active)"} env=${opts.envId ?? "(from profile)"} scope=${resolvedScope.scope} duration=${opts.duration}${effectiveIncludeIngress ? " ingress=enabled" : ""}
`
      );
    }
    if (awsOpts) {
      const method = resolveAwsGrantMethod(awsOpts);
      if (method === "assume-role") {
        process.stderr.write(
          `  aws: assume-role ${awsOpts.roleArn}${awsOpts.sourceProfile ? ` via ${awsOpts.sourceProfile}` : ""} duration=${awsOpts.duration}${loadedAwsPolicy.policySha256 ? ` policySha256=${loadedAwsPolicy.policySha256.slice(0, 12)}` : ""}
`
        );
      } else if (method === "get-scoped-credentials") {
        process.stderr.write(
          `  aws: get-scoped-credentials profile=${awsOpts.sourceProfile} duration=${awsOpts.duration}${loadedAwsPolicy.policySha256 ? ` policySha256=${loadedAwsPolicy.policySha256.slice(0, 12)}` : ""}
`
        );
      } else {
        process.stderr.write(
          `  aws: export temporary credentials (unscoped) from profile ${awsOpts.sourceProfile}
`
        );
      }
    }
    if (gcpOpts) {
      process.stderr.write(
        `  gcp: impersonate ${gcpOpts.impersonateServiceAccount}${gcpOpts.project ? ` project=${gcpOpts.project}` : ""} duration=${gcpOpts.duration}
`
      );
    }
    process.stderr.write(`  command: ${opts.command.join(" ")}
`);
    process.exit(0);
  }
  const mintOpts = hasRestate && resolvedScope ? {
    restateBin: opts.restateBin,
    profile: opts.profile,
    envId: opts.envId,
    adminUrl: opts.adminUrl,
    ingressUrl: opts.ingressUrl,
    scope: resolvedScope.scope,
    duration: opts.duration,
    fromLogin: opts.fromLogin,
    apiKeyFile: resolvedApiKeyFile,
    includeIngress: effectiveIncludeIngress
  } : void 0;
  let target;
  let currentSat;
  if (mintOpts) {
    target = await resolveRestateTarget(mintOpts, hostEnv);
    currentSat = await mintRestateSat(target, mintOpts, hostEnv);
  }
  let currentAws;
  if (awsOpts) {
    if (!awsOpts.sessionDescription && target) {
      awsOpts.sessionDescription = `restate-scout: ${target.envId}${target.envName ? ` (${target.envName})` : ""} scoped diagnostics`;
    }
    currentAws = await acquireAwsSession(awsOpts, loadedAwsPolicy, hostEnv);
  }
  let currentGcp;
  if (gcpOpts) {
    currentGcp = await impersonateGcpServiceAccount(gcpOpts, hostEnv);
  }
  sessionDir = mkdtempSync(join(tmpdir(), "restate-scout-"));
  if (currentGcp) {
    gcpConfigDir = mkdtempSync(join(tmpdir(), "restate-scout-gcloud-"));
  }
  const createdAt = (/* @__PURE__ */ new Date()).toISOString();
  refreshManager = new RefreshManager(sessionDir);
  try {
    const restateProfileName = currentSat ? agentProfileNameForScope(currentSat.scope) : "readonly";
    const restateReadOnly = currentSat ? restateProfileName === "readonly" : true;
    if (target && currentSat) {
      writeRestateSessionConfig(sessionDir, target, currentSat, effectiveIncludeIngress, restateProfileName);
    }
    if (currentGcp) {
      writeGcpAccessTokenFile(sessionDir, currentGcp.accessToken);
    }
    const awsMethod = awsOpts ? resolveAwsGrantMethod(awsOpts) : void 0;
    const awsCanRefresh = Boolean(
      opts.refresh && awsOpts && (awsMethod === "get-scoped-credentials" || awsMethod === "assume-role" && !awsOpts.mfaSerial)
    );
    const policyKind = loadedAwsPolicy.policyKind ?? "none";
    const awsHasScopePolicy = policyKind !== "none";
    const buildMeta = () => ({
      version: 1,
      createdAt,
      updatedAt: (/* @__PURE__ */ new Date()).toISOString(),
      sandboxMode,
      ...target && currentSat ? {
        restate: {
          envId: target.envId,
          envName: target.envName,
          accountId: currentSat.accountId ?? target.accountId,
          hostProfile: target.profileName,
          adminUrl: target.adminUrl,
          scope: currentSat.scope,
          jti: currentSat.jti,
          sub: currentSat.sub,
          expiresAt: new Date(currentSat.expiresAt * 1e3).toISOString(),
          autoRefresh: opts.refresh
        }
      } : {},
      ...currentAws && awsOpts ? {
        aws: {
          method: currentAws.method,
          roleArn: awsOpts.roleArn,
          sourceProfile: awsOpts.sourceProfile,
          assumedRoleArn: currentAws.assumedRoleArn,
          scopedSessionId: currentAws.scopedSessionId,
          sessionName: currentAws.sessionName,
          region: currentAws.region,
          policySha256: currentAws.policySha256,
          policyKind,
          delivery: "credd-socket",
          expiresAt: new Date(currentAws.expiresAt * 1e3).toISOString(),
          autoRefresh: awsCanRefresh
        }
      } : {},
      ...currentGcp && gcpOpts ? {
        gcp: {
          method: currentGcp.method,
          serviceAccount: currentGcp.serviceAccount,
          project: currentGcp.project,
          delivery: "access-token-file",
          expiresAt: new Date(currentGcp.expiresAt * 1e3).toISOString(),
          autoRefresh: opts.refresh
        }
      } : {}
    });
    if (currentAws && awsOpts) {
      const activeAwsOpts = awsOpts;
      credd = new LocalCredd(sessionDir, {
        initial: currentAws,
        refresh: awsCanRefresh ? async () => acquireAwsSession(activeAwsOpts, loadedAwsPolicy, hostEnv) : void 0,
        onRefreshed: (next) => {
          currentAws = next;
          writeSessionMetadata(sessionDir, buildMeta());
        }
      });
      await credd.start();
      const extraAwsAliases = [hostEnv.AWS_PROFILE, hostEnv.AWS_DEFAULT_PROFILE].filter(
        (v) => Boolean(v)
      );
      writeAwsCredentialProcessConfig(
        sessionDir,
        AWS_CREDS_CLIENT,
        credd.socketPath,
        currentAws.region,
        extraAwsAliases
      );
    }
    writeSessionMetadata(sessionDir, buildMeta());
    const { contextPath, content: contextText } = writeSessionContext(sessionDir, {
      sandboxMode,
      ...target && currentSat ? {
        restate: {
          target,
          sat: currentSat,
          autoRefresh: opts.refresh,
          profileName: restateProfileName,
          includeIngress: effectiveIncludeIngress
        }
      } : {},
      ...currentAws && awsOpts ? {
        aws: {
          creds: currentAws,
          roleArn: awsOpts.roleArn,
          sourceProfile: awsOpts.sourceProfile,
          policyKind,
          autoRefresh: awsCanRefresh
        }
      } : {},
      ...currentGcp ? {
        gcp: {
          creds: currentGcp,
          autoRefresh: opts.refresh
        }
      } : {}
    });
    const agyContextDir = stageAgyContextDir(
      sessionDir,
      contextText,
      hasRestate ? SKILL_DIR : void 0
    );
    if (opts.refresh && mintOpts && target && currentSat) {
      const activeTarget = target;
      const activeMintOpts = mintOpts;
      refreshManager.register({
        name: "restate-sat",
        initialExpiresAt: currentSat.expiresAt,
        refresh: async () => {
          currentSat = await mintRestateSat(activeTarget, activeMintOpts, hostEnv);
          writeRestateSessionConfig(sessionDir, activeTarget, currentSat, effectiveIncludeIngress, restateProfileName);
          writeSessionMetadata(sessionDir, buildMeta());
          return currentSat.expiresAt;
        }
      });
    }
    if (opts.refresh && gcpOpts && currentGcp) {
      const activeGcpOpts = gcpOpts;
      refreshManager.register({
        name: "gcp-token",
        initialExpiresAt: currentGcp.expiresAt,
        refresh: async () => {
          currentGcp = await impersonateGcpServiceAccount(activeGcpOpts, hostEnv);
          writeGcpAccessTokenFile(sessionDir, currentGcp.accessToken);
          writeSessionMetadata(sessionDir, buildMeta());
          return currentGcp.expiresAt;
        }
      });
    }
    const adapted = adaptHarnessCommand(opts.command, {
      sandboxMode,
      adaptHarness: opts.adaptHarness,
      injectContext: opts.injectContext,
      contextPath,
      contextText,
      skillDir: hasRestate ? SKILL_DIR : void 0,
      agyContextDir
    });
    const launch = prepareSandboxLaunch(
      {
        mode: sandboxMode,
        sessionDir,
        cwd,
        deniedPaths,
        strictWrites: opts.strictWrites,
        allowWrite: opts.allowWrite,
        readonlyCwd: opts.readonlyCwd,
        protectedPaths: toolPaths.protectedPaths,
        gcpConfigDir,
        hostEnv
      },
      adapted.command
    );
    const { env: childEnv, droppedCredVars, droppedSecretVars } = buildChildEnv(
      hostEnv,
      sessionDir,
      {
        restateEnabled: Boolean(target && currentSat),
        restateProfileName,
        restateReadOnly,
        awsEnabled: Boolean(currentAws),
        awsRegion: currentAws?.region,
        creddSocketPath: credd?.socketPath,
        gcpEnabled: Boolean(currentGcp),
        gcpConfigDir,
        gcpProject: currentGcp?.project,
        keepSecrets: opts.keepSecrets,
        passEnv: opts.passEnv
      }
    );
    if (!opts.noLedger) {
      appendLedger(opts.ledgerPath, {
        at: createdAt,
        sandboxMode,
        command: basename(opts.command[0]),
        restate: target && currentSat ? {
          envId: target.envId,
          hostProfile: target.profileName ?? null,
          scope: currentSat.scope,
          jti: currentSat.jti ?? null,
          expiresAt: new Date(currentSat.expiresAt * 1e3).toISOString()
        } : null,
        aws: currentAws && awsOpts ? {
          method: currentAws.method,
          role: awsOpts.roleArn ?? null,
          profile: awsOpts.sourceProfile ?? null,
          scopedSessionId: currentAws.scopedSessionId ?? null,
          sessionName: currentAws.sessionName ?? null,
          sourceIdentity: awsOpts.sourceIdentity ?? null,
          assumedArn: currentAws.assumedRoleArn ?? null,
          policySha256: currentAws.policySha256 ?? null,
          policyKind,
          expiresAt: new Date(currentAws.expiresAt * 1e3).toISOString()
        } : null,
        gcp: currentGcp ? {
          method: currentGcp.method,
          serviceAccount: currentGcp.serviceAccount,
          project: currentGcp.project ?? null,
          expiresAt: new Date(currentGcp.expiresAt * 1e3).toISOString()
        } : null
      });
    }
    const bannerLines = [
      `\u250C\u2500 restate-scout (${sandboxMode} sandbox) \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500`
    ];
    if (target && currentSat) {
      bannerLines.push(
        `\u2502 Restate : ${target.envId}${target.envName ? ` (${target.envName})` : ""}  scope=${currentSat.scope}  ttl=${formatRemaining(currentSat.expiresAt)}${opts.refresh ? " (auto-refresh)" : ""}`
      );
      bannerLines.push(`\u2502 Admin   : ${target.adminUrl}`);
      if (!restateReadOnly) {
        const hasAdmin = currentSat.scope.split(/\s+/).includes("environment:admin");
        bannerLines.push(
          `\u2502 WARNING : non-read-only scope requested (${currentSat.scope})${hasAdmin ? " — includes environment:admin" : ""}`
        );
      }
    }
    if (currentAws && awsOpts) {
      const scopeTag = currentAws.method === "get-scoped-credentials" ? "GetScopedCredentials (narrowed)" : currentAws.method === "assume-role" ? awsHasScopePolicy ? "AssumeRole (narrowed)" : "AssumeRole" : "unscoped export";
      bannerLines.push(
        `\u2502 AWS     : ${currentAws.assumedRoleArn ?? awsOpts.roleArn ?? awsOpts.sourceProfile}  [${scopeTag}]  ttl=${formatRemaining(currentAws.expiresAt)} (credd socket${awsCanRefresh ? ", auto-refresh" : ""})`
      );
      if (currentAws.method === "export-credentials" && currentAws.assumedRoleArn && /AdministratorAccess|PowerUser|Admin/i.test(currentAws.assumedRoleArn)) {
        bannerLines.push(
          `\u2502 WARNING : --aws-profile exported a broad/admin role with no narrowing; add --aws-readonly-policy or --aws-policy <file> to narrow via GetScopedCredentials`
        );
      }
    }
    if (currentGcp) {
      bannerLines.push(
        `\u2502 GCP     : ${currentGcp.serviceAccount}${currentGcp.project ? ` (project=${currentGcp.project})` : ""}  [impersonated SA]  ttl=${formatRemaining(currentGcp.expiresAt)} (token file${opts.refresh ? ", auto-refresh" : ""})`
      );
    }
    if (droppedCredVars.length > 0) {
      bannerLines.push(`\u2502 Scrubbed: ${droppedCredVars.join(", ")}`);
    }
    if (droppedSecretVars.length > 0) {
      bannerLines.push(`\u2502 Secrets : dropped ${droppedSecretVars.join(", ")} (--keep-secrets to keep)`);
    }
    for (const note of adapted.notes) {
      bannerLines.push(`\u2502 Harness : ${note}`);
    }
    bannerLines.push(`\u2502 Command : ${opts.command.join(" ")}`);
    bannerLines.push(`\u2514\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500`);
    process.stderr.write(bannerLines.join("\n") + "\n");
    const exitCode = await new Promise((resolveExit) => {
      child = spawn(launch.bin, launch.args, {
        env: childEnv,
        cwd,
        stdio: "inherit",
        shell: false,
        detached: !process.stdin.isTTY
      });
      childRunning = true;
      let settled = false;
      const finish = (code) => {
        if (settled) return;
        settled = true;
        childRunning = false;
        child = null;
        if (killEscalationTimer) {
          clearTimeout(killEscalationTimer);
          killEscalationTimer = null;
        }
        resolveExit(code);
      };
      child.on("error", (err) => {
        process.stderr.write(`restate-scout: failed to launch ${launch.bin}: ${err.message}
`);
        finish(127);
      });
      child.on("close", (code, signal) => {
        if (signal) {
          const sigNum = osConstants.signals[signal] ?? 0;
          finish(128 + sigNum);
        } else {
          finish(code ?? 1);
        }
      });
    });
    cleanup();
    process.exit(exitCode);
  } catch (err) {
    cleanup();
    throw err;
  }
}
main().catch((err) => {
  const msg = err instanceof Error ? err.message : String(err);
  process.stderr.write(`restate-scout: ${msg}
`);
  process.exit(1);
});
