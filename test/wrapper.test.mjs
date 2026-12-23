import assert from "node:assert/strict";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import net from "node:net";
import { homedir, platform, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { LocalCredd } from "../src/credd.mjs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { DEFAULT_READONLY_SESSION_POLICY, loadAwsPolicyOnce } from "../src/aws.mjs";
import { validateGcpOptions } from "../src/gcp.mjs";
import { computeNextRefreshDelayMs, RefreshManager } from "../src/refresh.mjs";
import { resolveRestateScope } from "../src/restate.mjs";
import {
  adaptHarnessCommand,
  buildBwrapArgs,
  buildChildEnv,
  buildSeatbeltProfile,
  computeDeniedPaths,
  preflightHarnessGuards,
  resolveSandboxMode,
  resolveSandboxToolPaths
} from "../src/sandbox.mjs";
import { execCmd } from "../src/util.mjs";
const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CLI = join(ROOT, "src", "cli.mjs");
const BIN = join(ROOT, "bin", "restate-scout");
const AWS_CREDS_CLIENT = join(ROOT, "bin", "restate-scout-aws-creds");
const FAKE_RESTATE = join(ROOT, "test", "fake-restate.mjs");
const FAKE_AWS = join(ROOT, "test", "fake-aws.mjs");
const FAKE_GCLOUD = join(ROOT, "test", "fake-gcloud.mjs");

async function canBindUnixSocket() {
  const dir = mkdtempSync(join(tmpdir(), "restate-scout-probe-"));
  const socketPath = join(dir, "probe.sock");
  try {
    return await new Promise((resolve) => {
      const server = net.createServer();
      server.once("error", () => resolve(false));
      server.listen(socketPath, () => {
        server.close(() => resolve(true));
      });
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
test("end-to-end wrapper mints read-only SAT, scrubs secrets/keys by name & value, writes ledger, and cleans up", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "restate-scout-test-"));
  const outFile = join(tmp, "child-env.json");
  const ledgerFile = join(tmp, "ledger.jsonl");
  const restateLog = join(tmp, "restate.log");
  const probeScript = `
    const fs = require("node:fs");
    const cfg = fs.readFileSync(process.env.RESTATE_CLI_CONFIG_HOME + "/config.toml", "utf8");
    const session = JSON.parse(fs.readFileSync(process.env.RESTATE_SCOUT_SESSION, "utf8"));
    const context = fs.readFileSync(process.env.RESTATE_SCOUT_CONTEXT, "utf8");
    fs.writeFileSync(${JSON.stringify(outFile)}, JSON.stringify({
      RESTATE_CLI_CONFIG_HOME: process.env.RESTATE_CLI_CONFIG_HOME,
      RESTATE_PROFILE: process.env.RESTATE_PROFILE,
      RESTATE_AUTH_TOKEN: process.env.RESTATE_AUTH_TOKEN ?? null,
      RESTATE_API_KEY: process.env.RESTATE_API_KEY ?? null,
      RANDOM_AWS_LEAK: process.env.RANDOM_AWS_LEAK ?? null,
      RANDOM_RESTATE_LEAK: process.env.RANDOM_RESTATE_LEAK ?? null,
      MY_DB_PASSWORD: process.env.MY_DB_PASSWORD ?? null,
      ANTHROPIC_API_KEY: process.env.ANTHROPIC_API_KEY ?? null,
      MY_EXTRA: process.env.MY_EXTRA ?? null,
      UNLISTED_VAR: process.env.UNLISTED_VAR ?? null,
      cfg,
      session,
      context,
    }));
  `;
  try {
    const res = await execCmd(
      process.execPath,
      [
        CLI,
        "-p",
        "prod",
        "--sandbox",
        "none",
        "--no-refresh",
        "--pass-env",
        "MY_EXTRA",
        "--ledger",
        ledgerFile,
        "--restate-bin",
        FAKE_RESTATE,
        "--",
        process.execPath,
        "-e",
        probeScript
      ],
      {
        env: {
          ...process.env,
          FAKE_RESTATE_LOG: restateLog,
          RESTATE_AUTH_TOKEN: "ambient-secret-must-be-scrubbed",
          RESTATE_API_KEY: "key_ambient_must_be_scrubbed",
          RANDOM_AWS_LEAK: "prefix AKIAIOSFODNN7EXAMPLE suffix",
          RANDOM_RESTATE_LEAK: "key_01abcdef12345678.abcdefghijklmnopqrstuvwxyz1234",
          MY_DB_PASSWORD: "super-secret-password",
          ANTHROPIC_API_KEY: "sk-ant-preserved-for-harness",
          MY_EXTRA: "forwarded-value",
          UNLISTED_VAR: "should-not-be-forwarded"
        }
      }
    );
    assert.equal(res.code, 0, `stderr:
${res.stderr}`);
    const data = JSON.parse(readFileSync(outFile, "utf8"));
    assert.equal(data.RESTATE_AUTH_TOKEN, null);
    assert.equal(data.RESTATE_API_KEY, null);
    assert.equal(data.RANDOM_AWS_LEAK, null);
    assert.equal(data.RANDOM_RESTATE_LEAK, null);
    assert.equal(data.MY_DB_PASSWORD, null);
    assert.equal(data.ANTHROPIC_API_KEY, "sk-ant-preserved-for-harness");
    assert.equal(data.MY_EXTRA, "forwarded-value");
    assert.equal(data.UNLISTED_VAR, null);
    assert.equal(data.RESTATE_PROFILE, "readonly");
    assert.match(data.cfg, /\[readonly\]/);
    assert.match(data.cfg, /bearer_token = "eyJ/);
    assert.doesNotMatch(data.cfg, /ingress_base_url/);
    assert.match(data.context, /env_01testenv1234567890/);
    assert.match(data.context, /restate -p prod invocations cancel/);
    assert.equal(data.session.restate.envId, "env_01testenv1234567890");
    assert.doesNotMatch(JSON.stringify(data.session), /fakesig/);
    const ledger = JSON.parse(readFileSync(ledgerFile, "utf8").trim());
    assert.equal(ledger.restate.envId, "env_01testenv1234567890");
    assert.equal(ledger.restate.scope, "environment:read");
    assert.doesNotMatch(JSON.stringify(ledger), /fakesig/);
    assert.equal(existsSync(dirname(data.RESTATE_CLI_CONFIG_HOME)), false);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
test("real restate CLI parses generated ephemeral config.toml without reading host config", async (t) => {
  const restateCheck = await execCmd("restate", ["--version"]);
  if (restateCheck.code !== 0) {
    t.skip("restate CLI is unavailable");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "restate-scout-realcli-"));
  const outFile = join(tmp, "describe.json");
  try {
    const res = await execCmd(process.execPath, [
      CLI,
      "-p",
      "prod",
      "--sandbox",
      "none",
      "--no-refresh",
      "--no-ledger",
      "--restate-bin",
      FAKE_RESTATE,
      "--",
      "sh",
      "-c",
      `restate profile describe --json > "${outFile}"`
    ]);
    assert.equal(res.code, 0, `stderr:
${res.stderr}`);
    const described = JSON.parse(readFileSync(outFile, "utf8"));
    assert.equal(described.profile.name, "readonly");
    assert.equal(described.profile.credential, "bearer_token");
    assert.equal(
      described.profile.admin_base_url,
      "https://01testenv1234567890.env.us.restate.cloud:9070/"
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
test("AWS --aws-role serves creds over Unix socket credential_process with zero secrets on disk", async (t) => {
  if (!(await canBindUnixSocket())) {
    t.skip("environment disallows binding Unix sockets");
    return;
  }
  assert.ok(DEFAULT_READONLY_SESSION_POLICY.length <= 2048);
  const tmp = mkdtempSync(join(tmpdir(), "restate-scout-aws-"));
  const outFile = join(tmp, "aws-child.json");
  const awsLog = join(tmp, "aws.log");
  const probeScript = `
    const fs = require("node:fs");
    const cp = require("node:child_process");
    const credsOut = cp.execFileSync(${JSON.stringify(AWS_CREDS_CLIENT)}, ["--socket", process.env.RESTATE_SCOUT_CREDD_SOCKET], { encoding: "utf8" });
    fs.writeFileSync(${JSON.stringify(outFile)}, JSON.stringify({
      AWS_PROFILE: process.env.AWS_PROFILE,
      AWS_REGION: process.env.AWS_REGION,
      AWS_EC2_METADATA_DISABLED: process.env.AWS_EC2_METADATA_DISABLED,
      AWS_ACCESS_KEY_ID: process.env.AWS_ACCESS_KEY_ID ?? null,
      credsFile: fs.readFileSync(process.env.AWS_SHARED_CREDENTIALS_FILE, "utf8"),
      cfgFile: fs.readFileSync(process.env.AWS_CONFIG_FILE, "utf8"),
      brokerCreds: JSON.parse(credsOut),
      session: JSON.parse(fs.readFileSync(process.env.RESTATE_SCOUT_SESSION, "utf8")),
      context: fs.readFileSync(process.env.RESTATE_SCOUT_CONTEXT, "utf8"),
    }));
  `;
  try {
    const res = await execCmd(
      process.execPath,
      [
        CLI,
        "-p",
        "prod",
        "--sandbox",
        "none",
        "--no-refresh",
        "--no-ledger",
        "--restate-bin",
        FAKE_RESTATE,
        "--aws-bin",
        FAKE_AWS,
        "--aws-role",
        "arn:aws:iam::123456789012:role/OpsReadOnly",
        "--aws-readonly-policy",
        "--aws-source-identity",
        "incident-99",
        "--aws-region",
        "us-east-1",
        "--",
        process.execPath,
        "-e",
        probeScript
      ],
      {
        env: {
          ...process.env,
          FAKE_AWS_LOG: awsLog,
          AWS_ACCESS_KEY_ID: "AKIAAMBIENTHOSTKEY00"
        }
      }
    );
    assert.equal(res.code, 0, `stderr:
${res.stderr}`);
    const data = JSON.parse(readFileSync(outFile, "utf8"));
    assert.equal(data.AWS_PROFILE, "scoped");
    assert.equal(data.AWS_REGION, "us-east-1");
    assert.equal(data.AWS_EC2_METADATA_DISABLED, "true");
    assert.equal(data.AWS_ACCESS_KEY_ID, null);
    assert.equal(data.credsFile, "");
    assert.match(data.cfgFile, /credential_process = /);
    assert.equal(data.brokerCreds.Version, 1);
    assert.match(data.brokerCreds.AccessKeyId, /^ASIAFAKE/);
    assert.equal(data.session.aws.delivery, "credd-socket");
    assert.ok(data.session.aws.policySha256);
    assert.equal(data.session.aws.policyKind, "builtin-readonly");
    assert.match(data.context, /inline read-only session policy/);
    const awsCalls = readFileSync(awsLog, "utf8").trim().split("\n").map((l) => JSON.parse(l).args);
    assert.equal(awsCalls.length, 1);
    assert.ok(awsCalls[0].includes("--policy"));
    assert.ok(awsCalls[0].includes("--source-identity"));
    assert.ok(awsCalls[0].includes("incident-99"));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
test("AWS --aws-profile exports as-is by default, narrows via sts:GetScopedCredentials when policy/duration given, and refuses static keys", async (t) => {
  if (!(await canBindUnixSocket())) {
    t.skip("environment disallows binding Unix sockets");
    return;
  }
  const unscoped = await execCmd(process.execPath, [
    CLI,
    "--no-restate",
    "--aws-profile",
    "sso-temp-profile",
    "--sandbox",
    "none",
    "--no-ledger",
    "--aws-bin",
    FAKE_AWS,
    "--",
    "/usr/bin/true"
  ]);
  assert.equal(unscoped.code, 0, `stderr:
${unscoped.stderr}`);
  assert.match(unscoped.stderr, /ExportedOps/);
  assert.match(unscoped.stderr, /\[unscoped export\]/);
  const scoped = await execCmd(process.execPath, [
    CLI,
    "--no-restate",
    "--aws-profile",
    "dev",
    "--aws-readonly-policy",
    "--sandbox",
    "none",
    "--no-ledger",
    "--aws-bin",
    FAKE_AWS,
    "--",
    "/usr/bin/true"
  ]);
  assert.equal(scoped.code, 0, `stderr:
${scoped.stderr}`);
  assert.match(scoped.stderr, /GetScopedCredentials \(narrowed\)/);
  const ssoRole = await execCmd(process.execPath, [
    CLI,
    "--no-restate",
    "--aws-role",
    "arn:aws:iam::123456789012:role/AWSReservedSSO_AdministratorAccess_abc",
    "--sandbox",
    "none",
    "--no-ledger",
    "--",
    "/usr/bin/true"
  ]);
  assert.notEqual(ssoRole.code, 0);
  assert.match(ssoRole.stderr, /GetScopedCredentials/);
  const rejected = await execCmd(process.execPath, [
    CLI,
    "--no-restate",
    "--aws-profile",
    "static-key-profile",
    "--sandbox",
    "none",
    "--no-ledger",
    "--aws-bin",
    FAKE_AWS,
    "--",
    "/usr/bin/true"
  ]);
  assert.notEqual(rejected.code, 0);
  assert.match(rejected.stderr, /long-lived credentials/);
});
test("RefreshManager refreshes before expiry and stops cleanly", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "restate-scout-refresh-"));
  try {
    const nowSec = Math.floor(Date.now() / 1e3);
    assert.equal(computeNextRefreshDelayMs(nowSec + 900, nowSec * 1e3), 78e4);
    assert.equal(computeNextRefreshDelayMs(nowSec + 300, nowSec * 1e3), 21e4);
    const mgr = new RefreshManager(tmp);
    let count = 0;
    mgr.register(
      {
        name: "test-token",
        initialExpiresAt: nowSec,
        refresh: async () => {
          count += 1;
          return Math.floor(Date.now() / 1e3);
        }
      },
      40
    );
    await new Promise((r) => setTimeout(r, 150));
    mgr.stop();
    const afterStop = count;
    assert.ok(afterStop >= 1, `expected at least 1 refresh, got ${afterStop}`);
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(count, afterStop, "refresh should not fire after stop()");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
test("context injection adapts pi, claude, and codex cleanly and preflight checks pi guards", () => {
  const skillDir = join(ROOT, "skill", "diagnosing-restate-cloud");
  const piAdapted = adaptHarnessCommand(["pi", "check orders"], {
    sandboxMode: "seatbelt",
    adaptHarness: true,
    injectContext: true,
    contextPath: "/tmp/s/context.md",
    contextText: "# briefing",
    skillDir
  });
  assert.deepEqual(piAdapted.command, [
    "pi",
    "--append-system-prompt",
    "/tmp/s/context.md",
    "--skill",
    skillDir,
    "check orders"
  ]);
  const claudeAdapted = adaptHarnessCommand(["claude"], {
    sandboxMode: "seatbelt",
    adaptHarness: true,
    injectContext: true,
    contextText: "# briefing"
  });
  assert.deepEqual(claudeAdapted.command, [
    "claude",
    "--settings",
    '{"sandbox":{"enabled":false}}',
    "--append-system-prompt",
    "# briefing"
  ]);
  const codexAdapted = adaptHarnessCommand(["codex", "investigate"], {
    sandboxMode: "seatbelt",
    adaptHarness: true,
    injectContext: true,
    contextText: "# briefing"
  });
  assert.deepEqual(codexAdapted.command, [
    "codex",
    "-s",
    "danger-full-access",
    "-c",
    'developer_instructions="# briefing"',
    "investigate"
  ]);
  const agyAdapted = adaptHarnessCommand(["agy", "-p", "check orders"], {
    sandboxMode: "seatbelt",
    adaptHarness: true,
    injectContext: true,
    agyContextDir: "/tmp/s/agy-context"
  });
  assert.deepEqual(agyAdapted.command, [
    "agy",
    "--settings",
    '{"enableTerminalSandbox":false}',
    "--add-dir",
    "/tmp/s/agy-context",
    "-p",
    "check orders"
  ]);
  const agySubcmdUntouched = adaptHarnessCommand(["agy", "models"], {
    sandboxMode: "seatbelt",
    adaptHarness: true,
    injectContext: true,
    agyContextDir: "/tmp/s/agy-context"
  });
  assert.deepEqual(agySubcmdUntouched.command, ["agy", "models"]);
  const tmp = mkdtempSync(join(tmpdir(), "restate-scout-preflight-"));
  try {
    const piDir = join(tmp, ".pi", "agent");
    mkdirSync(join(piDir, "extensions", "pi-sandbox"), { recursive: true });
    mkdirSync(join(piDir, "extensions", "pi-permission-system"), { recursive: true });
    writeFileSync(
      join(piDir, "settings.json"),
      JSON.stringify({
        packages: ["npm:@erichll/pi-sandbox@1.0.0", "@gotgenes/pi-permission-system"]
      })
    );
    writeFileSync(
      join(piDir, "extensions", "pi-sandbox", "config.json"),
      JSON.stringify({ network: { strictAllowlist: true }, subagents: { provider: "builtin" } })
    );
    writeFileSync(
      join(piDir, "extensions", "pi-permission-system", "config.json"),
      JSON.stringify({ permission: { path: { "~/.aws/**": "deny" } } })
    );
    const missingRestateDeny = preflightHarnessGuards(["pi"], {
      hasRestate: true,
      hasAws: true,
      hostEnv: { PI_CODING_AGENT_DIR: piDir },
      cwd: tmp,
      home: tmp
    });
    assert.equal(missingRestateDeny.every((c) => c.ok || c.warn), false);
    writeFileSync(
      join(piDir, "extensions", "pi-permission-system", "config.json"),
      JSON.stringify({
        permission: { path: { "~/.aws/**": "deny", "~/.config/restate/**": "deny" } }
      })
    );
    const allGood = preflightHarnessGuards(["pi"], {
      hasRestate: true,
      hasAws: true,
      hostEnv: { PI_CODING_AGENT_DIR: piDir },
      cwd: tmp,
      home: tmp
    });
    assert.equal(allGood.every((c) => c.ok || c.warn), true);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
test("sandbox builders generate write-confined Seatbelt rules and scrub env", () => {
  const denied = computeDeniedPaths(
    { RESTATE_CLI_CONFIG_HOME: "/custom/restate" },
    ["/extra/secret"],
    ["~/.kube"],
    "/Users/alice"
  );
  assert.ok(denied.includes("/Users/alice/.config/restate"));
  assert.ok(denied.includes("/custom/restate"));
  assert.ok(!denied.includes("/Users/alice/.kube"));
  const sb = buildSeatbeltProfile(
    {
      mode: "seatbelt",
      sessionDir: "/tmp/restate-scout-xyz",
      cwd: "/Users/alice/work",
      deniedPaths: denied,
      protectedPaths: ["/tmp/protected-tool"]
    },
    "/Users/alice"
  );
  assert.match(sb, /\(deny file-write\*\)/);
  assert.match(sb, /\(allow file-write\* \(literal "\/Users\/alice\/work"\) \(subpath "\/Users\/alice\/work"\)\)/);
  assert.match(sb, /\(allow file-write\* \(literal "\/Users\/alice\/\.claude"\)/);
  assert.doesNotMatch(sb, /\.local\/share/);
  assert.doesNotMatch(sb, /\.local\/bin.*allow file-write/);
  assert.match(sb, /\(deny file-write\* \(literal "\/Users\/alice\/\.volta"\)/);
  assert.match(sb, /\(deny file-write\* \(literal "\/Users\/alice\/\.local\/bin"\)/);
  assert.match(sb, /\(deny file-write\* \(literal "\/opt\/homebrew"\)/);
  assert.match(sb, /\(deny file-write\* \(literal "\/usr\/local\/bin"\)/);
  assert.match(sb, /\(deny file-write\* \(literal "\/tmp\/protected-tool"\)/);
  assert.match(sb, /\(deny file-read\* file-write\* \(literal "\/Users\/alice\/\.config\/restate"\)/);
  assert.match(sb, /\(allow network-outbound \(literal "\/tmp\/restate-scout-xyz\/credd\.sock"\)\)/);

  const readonlySb = buildSeatbeltProfile(
    {
      mode: "seatbelt",
      sessionDir: "/tmp/restate-scout-xyz",
      cwd: "/Users/alice/work",
      deniedPaths: [],
      readonlyCwd: true,
      allowWrite: ["/Users/alice/scratch"]
    },
    "/Users/alice"
  );
  assert.doesNotMatch(readonlySb, /\(allow file-write\* \(literal "\/Users\/alice\/work"\)/);
  assert.match(readonlySb, /\(allow file-write\* \(literal "\/Users\/alice\/scratch"\)/);

  const { env } = buildChildEnv(
    { PATH: "/usr/bin", RESTATE_AUTH_TOKEN: "secret", AWS_SESSION_TOKEN: "secret" },
    "/tmp/restate-scout-xyz",
    { restateEnabled: true, awsEnabled: false }
  );
  assert.equal(env.RESTATE_AUTH_TOKEN, void 0);
  assert.equal(env.AWS_SESSION_TOKEN, void 0);
});
test("live macOS Seatbelt blocks writes to host binary dirs and outside cwd/tmp while allowing cwd and session reads", async (t) => {
  if (platform() !== "darwin") {
    t.skip("macOS only");
    return;
  }
  try {
    await resolveSandboxMode("seatbelt");
  } catch {
    t.skip("already inside a nested Seatbelt sandbox");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "restate-scout-seatbelt-"));
  const workDir = join(tmp, "work");
  const hostBinDir = join(tmp, "host-bin");
  const secretDir = join(tmp, "fake-host-restate");
  mkdirSync(workDir, { recursive: true });
  mkdirSync(hostBinDir, { recursive: true });
  mkdirSync(secretDir, { mode: 448 });
  const hostRestate = join(hostBinDir, "fake-restate.mjs");
  const hostAws = join(hostBinDir, "fake-aws.mjs");
  copyFileSync(FAKE_RESTATE, hostRestate);
  copyFileSync(FAKE_AWS, hostAws);
  writeFileSync(join(secretDir, "config.toml"), 'workos_refresh_token = "SUPER_SECRET_HOST_TOKEN"\n', { mode: 384 });
  let outsideDir;
  try {
    outsideDir = mkdtempSync(join("/var/tmp", "restate-scout-outside-"));
  } catch {
    outsideDir = mkdtempSync(join(homedir(), ".restate-scout-outside-"));
  }
  const probe = `
    const fs = require("node:fs");
    const cp = require("node:child_process");
    const results = {};
    const tryWrite = (p) => {
      try { fs.writeFileSync(p, "x"); return "ok"; }
      catch (e) { return (e.code === "EPERM" || e.code === "EACCES") ? "denied" : e.code; }
    };
    const satCfg = fs.readFileSync(process.env.RESTATE_CLI_CONFIG_HOME + "/config.toml", "utf8");
    results.readEphemeralOk = satCfg.includes("bearer_token");
    const contextText = fs.readFileSync(process.env.RESTATE_SCOUT_CONTEXT, "utf8");
    results.readContextOk = contextText.includes("Scoped Operations Session");
    const awsCreds = JSON.parse(cp.execFileSync(${JSON.stringify(AWS_CREDS_CLIENT)}, ["--socket", process.env.RESTATE_SCOUT_CREDD_SOCKET], { encoding: "utf8" }));
    results.creddSocketOk = awsCreds.Version === 1 && awsCreds.AccessKeyId.startsWith("ASIAFAKE");
    let deniedRead = false;
    try { fs.readFileSync(${JSON.stringify(join(secretDir, "config.toml"))}, "utf8"); }
    catch (e) { deniedRead = e.code === "EPERM" || e.code === "EACCES"; }
    results.deniedSecretBlocked = deniedRead;
    results.sessionWriteBlocked = tryWrite(process.env.RESTATE_CLI_CONFIG_HOME + "/tamper") === "denied";
    results.cwdWriteOk = tryWrite(process.cwd() + "/work-file.txt") === "ok";
    results.hostBinWriteDenied = tryWrite(${JSON.stringify(join(hostBinDir, "evil.sh"))}) === "denied";
    results.outsideWriteDenied = tryWrite(${JSON.stringify(join(outsideDir, "outside.txt"))}) === "denied";
    process.stdout.write(JSON.stringify(results));
  `;
  try {
    const res = await execCmd(
      process.execPath,
      [
        CLI,
        "-p",
        "prod",
        "--sandbox",
        "seatbelt",
        "--no-refresh",
        "--no-ledger",
        "--deny-read",
        secretDir,
        "--restate-bin",
        hostRestate,
        "--aws-bin",
        hostAws,
        "--aws-role",
        "arn:aws:iam::123456789012:role/OpsReadOnly",
        "--aws-readonly-policy",
        "--",
        process.execPath,
        "-e",
        probe
      ],
      { cwd: workDir }
    );
    assert.equal(res.code, 0, `stderr:\n${res.stderr}`);
    const parsed = JSON.parse(res.stdout.trim());
    assert.equal(parsed.readEphemeralOk, true);
    assert.equal(parsed.readContextOk, true);
    assert.equal(parsed.creddSocketOk, true);
    assert.equal(parsed.deniedSecretBlocked, true);
    assert.equal(parsed.sessionWriteBlocked, true);
    assert.equal(parsed.cwdWriteOk, true);
    assert.equal(parsed.hostBinWriteDenied, true);
    assert.equal(parsed.outsideWriteDenied, true);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
    rmSync(outsideDir, { recursive: true, force: true });
  }
});

test("bin/restate-scout runs directly with node and prints clean package help", async () => {
  assert.ok((statSync(BIN).mode & 0o111) !== 0, "bin/restate-scout should be executable");
  assert.ok((statSync(AWS_CREDS_CLIENT).mode & 0o111) !== 0, "bin/restate-scout-aws-creds should be executable");
  const viaNode = await execCmd(process.execPath, [BIN, "--help"]);
  assert.equal(viaNode.code, 0, `stderr:\n${viaNode.stderr}`);
  assert.match(viaNode.stdout, /restate-scout/);
  assert.match(viaNode.stdout, /@restatedev\/scout/);

  const direct = await execCmd(BIN, ["--help"]);
  assert.equal(direct.code, 0, `stderr:\n${direct.stderr}`);
  assert.equal(direct.stdout, viaNode.stdout);
});

test("repository contains only .mjs runtime/test files and no internal references", async () => {
  const allFiles = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === ".git" || entry.name === "node_modules") continue;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else allFiles.push(full);
    }
  };
  walk(ROOT);
  const tsFiles = allFiles.filter((f) => f.endsWith(".ts"));
  assert.deepEqual(tsFiles, [], `unexpected TypeScript files: ${tsFiles.join(", ")}`);

  const forbidden = [
    "pa" + "vel",
    "restate" + "-eng",
    "#25" + "25",
    "cloud-sts" + "-ops-approval",
    "dev" + "box",
    "agent-" + "credd",
    "role-" + "session",
    "restate-" + "agent",
    "RESTATE_" + "AGENT"
  ];
  const targets = [
    join(ROOT, "README.md"),
    join(ROOT, "package.json"),
    ...allFiles.filter(
      (f) =>
        f.startsWith(join(ROOT, "bin")) ||
        f.startsWith(join(ROOT, "src")) ||
        f.startsWith(join(ROOT, "skill")),
    ),
  ];
  for (const file of targets) {
    const text = readFileSync(file, "utf8").toLowerCase();
    for (const needle of forbidden) {
      assert.equal(
        text.includes(needle.toLowerCase()),
        false,
        `${file} contains forbidden reference "${needle}"`,
      );
    }
  }
});

test("--sandbox harness fails closed for unsupported harnesses and disabled claude/agy sandboxes", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "restate-scout-harness-"));
  try {
    const unsupported = await execCmd(process.execPath, [
      CLI,
      "-p",
      "prod",
      "--restate-bin",
      FAKE_RESTATE,
      "--sandbox",
      "harness",
      "--no-refresh",
      "--no-ledger",
      "--",
      "sh",
      "-c",
      "true"
    ]);
    assert.notEqual(unsupported.code, 0);
    assert.match(unsupported.stderr, /does not support|no preflight guards/i);

    const forced = await execCmd(process.execPath, [
      CLI,
      "-p",
      "prod",
      "--restate-bin",
      FAKE_RESTATE,
      "--sandbox",
      "harness",
      "--force",
      "--dry-run",
      "--no-ledger",
      "--",
      "sh",
      "-c",
      "true"
    ]);
    assert.equal(forced.code, 0, `stderr:\n${forced.stderr}`);

    const claudeDir = join(tmp, "claude-disabled");
    mkdirSync(claudeDir, { recursive: true });
    writeFileSync(join(claudeDir, "settings.json"), JSON.stringify({ sandbox: { enabled: false } }));
    const claude = await execCmd(
      process.execPath,
      [
        CLI,
        "-p",
        "prod",
        "--restate-bin",
        FAKE_RESTATE,
        "--sandbox",
        "harness",
        "--no-ledger",
        "--",
        "claude"
      ],
      { env: { ...process.env, HOME: tmp, CLAUDE_CONFIG_DIR: claudeDir } }
    );
    assert.notEqual(claude.code, 0);
    assert.match(claude.stderr, /REFUSED|sandbox\.enabled/);
    const claudeChecks = preflightHarnessGuards(["claude"], {
      hasRestate: true,
      hasAws: false,
      hostEnv: { CLAUDE_CONFIG_DIR: claudeDir },
      cwd: tmp,
      home: tmp
    });
    assert.equal(claudeChecks.some((c) => c.ok === false && c.warn === false), true);

    const agyDir = join(tmp, ".gemini", "antigravity-cli");
    mkdirSync(agyDir, { recursive: true });
    writeFileSync(join(agyDir, "settings.json"), JSON.stringify({ enableTerminalSandbox: false }));
    const agy = await execCmd(
      process.execPath,
      [
        CLI,
        "-p",
        "prod",
        "--restate-bin",
        FAKE_RESTATE,
        "--sandbox",
        "harness",
        "--no-ledger",
        "--",
        "agy"
      ],
      { env: { ...process.env, HOME: tmp } }
    );
    assert.notEqual(agy.code, 0);
    assert.match(agy.stderr, /REFUSED|enableTerminalSandbox/);
    const agyChecks = preflightHarnessGuards(["agy"], {
      hasRestate: true,
      hasAws: false,
      hostEnv: { HOME: tmp },
      cwd: tmp,
      home: tmp
    });
    assert.equal(agyChecks.some((c) => c.ok === false && c.warn === false), true);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("buildBwrapArgs uses PID namespace, read-only root, writable cwd/tmp, and masks existing denied paths", () => {
  const tmp = mkdtempSync(join(tmpdir(), "restate-scout-bwrap-"));
  try {
    const work = join(tmp, "work");
    const sessionDir = join(tmp, "session");
    const deniedDir = join(tmp, "fake-aws");
    const deniedFile = join(tmp, "fake-netrc");
    const missing = join(tmp, "not-created-yet");
    const binDir = join(work, "bin");
    mkdirSync(work, { recursive: true });
    mkdirSync(sessionDir, { recursive: true });
    mkdirSync(deniedDir, { recursive: true });
    mkdirSync(binDir, { recursive: true });
    writeFileSync(deniedFile, "secret\n");

    const hasSequence = (arr, seq) => {
      for (let i = 0; i <= arr.length - seq.length; i++) {
        if (seq.every((v, j) => arr[i + j] === v)) return true;
      }
      return false;
    };

    const args = buildBwrapArgs(
      {
        mode: "bwrap",
        sessionDir,
        cwd: work,
        deniedPaths: [deniedDir, deniedFile, missing],
        readonlyCwd: false,
        allowWrite: [],
        protectedPaths: [binDir]
      },
      ["claude"]
    );
    assert.ok(hasSequence(args, ["--die-with-parent"]));
    assert.ok(hasSequence(args, ["--unshare-pid"]));
    assert.ok(hasSequence(args, ["--proc", "/proc"]));
    assert.ok(hasSequence(args, ["--dev", "/dev"]));
    assert.ok(hasSequence(args, ["--ro-bind", "/", "/"]));
    assert.ok(hasSequence(args, ["--bind", work, work]));
    assert.ok(hasSequence(args, ["--tmpfs", "/tmp"]));
    assert.ok(hasSequence(args, ["--tmpfs", deniedDir]));
    assert.ok(hasSequence(args, ["--ro-bind", "/dev/null", deniedFile]));
    assert.ok(hasSequence(args, ["--ro-bind", binDir, binDir]));
    assert.ok(hasSequence(args, ["--ro-bind", sessionDir, sessionDir]));
    assert.equal(args.includes(missing), false);
    assert.deepEqual(args.slice(-2), ["--", "claude"]);

    const readonly = buildBwrapArgs(
      {
        mode: "bwrap",
        sessionDir,
        cwd: work,
        deniedPaths: [deniedDir],
        readonlyCwd: true,
        allowWrite: [join(work, "extra-write")]
      },
      ["true"]
    );
    assert.equal(hasSequence(readonly, ["--bind", work, work]), false);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("LocalCredd supports delayed refresh beyond request timeout and destroys oversized payloads", async (t) => {
  if (!(await canBindUnixSocket())) {
    t.skip("environment disallows binding Unix sockets");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "restate-scout-credd-"));
  const nowSec = Math.floor(Date.now() / 1e3);
  let refreshes = 0;
  const credd = new LocalCredd(
    tmp,
    {
      initial: {
        method: "assume-role",
        accessKeyId: "ASIAINITIAL00000000",
        secretAccessKey: "initial-secret",
        sessionToken: "initial-token",
        expiresAt: nowSec
      },
      refresh: async () => {
        refreshes += 1;
        await new Promise((r) => setTimeout(r, 150));
        return {
          method: "assume-role",
          accessKeyId: "ASIAREFRESHED000000",
          secretAccessKey: "refreshed-secret",
          sessionToken: "refreshed-token",
          expiresAt: nowSec + 900
        };
      }
    },
    { requestTimeoutMs: 50, responseTimeoutMs: 2e3 }
  );
  await credd.start();
  try {
    const first = await new Promise((resolve, reject) => {
      const client = net.createConnection(credd.socketPath);
      let data = "";
      const timer = setTimeout(() => {
        client.destroy();
        reject(new Error("timed out waiting for delayed refresh response"));
      }, 1500);
      client.on("connect", () => client.end("aws\n"));
      client.on("data", (chunk) => {
        data += chunk.toString("utf8");
      });
      client.on("error", reject);
      client.on("end", () => {
        clearTimeout(timer);
        resolve(data);
      });
    });
    const parsed = JSON.parse(first);
    assert.equal(parsed.Version, 1);
    assert.equal(parsed.AccessKeyId, "ASIAREFRESHED000000");
    assert.equal(refreshes, 1);

    const outcome = await new Promise((resolve) => {
      const client = net.createConnection(credd.socketPath);
      let gotData = false;
      const timer = setTimeout(() => {
        client.destroy();
        resolve("timeout");
      }, 1000);
      client.on("connect", () => client.write(Buffer.alloc(300, 0x61)));
      client.on("data", () => {
        gotData = true;
      });
      client.on("error", () => {
      });
      client.on("close", () => {
        clearTimeout(timer);
        resolve(gotData ? "data" : "closed");
      });
    });
    assert.equal(outcome, "closed");

    const second = await new Promise((resolve, reject) => {
      const client = net.createConnection(credd.socketPath);
      let data = "";
      const timer = setTimeout(() => {
        client.destroy();
        reject(new Error("timed out waiting for second response"));
      }, 1000);
      client.on("connect", () => client.end("aws\n"));
      client.on("data", (chunk) => {
        data += chunk.toString("utf8");
      });
      client.on("error", reject);
      client.on("end", () => {
        clearTimeout(timer);
        resolve(data);
      });
    });
    assert.equal(JSON.parse(second).AccessKeyId, "ASIAREFRESHED000000");
  } finally {
    credd.stop();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("buildChildEnv uses an explicit allowlist and refuses unsafe --pass-env values", () => {
  const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature123";
  const host = {
    PATH: "/usr/bin",
    LANG: "en_US.UTF-8",
    LC_ALL: "C",
    ANTHROPIC_API_KEY: "sk-ant-test",
    AUTH: jwt,
    SESSION: "session-token",
    DATABASE_URL: "postgres://user:pass@example/db",
    RAW_JWT: jwt,
    MY_EXTRA: "forwarded",
    RESTATE_AUTH_TOKEN: "restate-secret",
    AWS_ACCESS_KEY_ID: "ASIAEXAMPLE000000000",
    AWS_SECRET_ACCESS_KEY: "aws-secret",
    HTTPS_PROXY: "http://proxy.local:8080"
  };
  const { env } = buildChildEnv(host, "/tmp/session", {
    restateEnabled: false,
    awsEnabled: false,
    passEnv: ["MY_EXTRA"]
  });
  assert.equal(env.PATH, "/usr/bin");
  assert.equal(env.LANG, "en_US.UTF-8");
  assert.equal(env.LC_ALL, "C");
  assert.equal(env.ANTHROPIC_API_KEY, "sk-ant-test");
  assert.equal(env.HTTPS_PROXY, "http://proxy.local:8080");
  assert.equal(env.MY_EXTRA, "forwarded");
  assert.equal(env.AUTH, void 0);
  assert.equal(env.SESSION, void 0);
  assert.equal(env.DATABASE_URL, void 0);
  assert.equal(env.RAW_JWT, void 0);
  assert.equal(env.RESTATE_AUTH_TOKEN, void 0);
  assert.equal(env.AWS_ACCESS_KEY_ID, void 0);
  assert.equal(env.AWS_SECRET_ACCESS_KEY, void 0);

  const { env: refused } = buildChildEnv(host, "/tmp/session", {
    restateEnabled: false,
    awsEnabled: false,
    passEnv: ["AUTH", "RESTATE_AUTH_TOKEN", "AWS_ACCESS_KEY_ID"]
  });
  assert.equal(refused.AUTH, void 0);
  assert.equal(refused.RESTATE_AUTH_TOKEN, void 0);
  assert.equal(refused.AWS_ACCESS_KEY_ID, void 0);

  const { env: kept } = buildChildEnv(host, "/tmp/session", {
    restateEnabled: false,
    awsEnabled: false,
    keepSecrets: true
  });
  assert.equal(kept.SESSION, "session-token");
  assert.equal(kept.DATABASE_URL, "postgres://user:pass@example/db");
  assert.equal(kept.AUTH, void 0);
  assert.equal(kept.RAW_JWT, void 0);
  assert.equal(kept.RESTATE_AUTH_TOKEN, void 0);
  assert.equal(kept.AWS_ACCESS_KEY_ID, void 0);
});

test("AWS policyKind distinguishes builtin-readonly, custom-inline, managed-arns, and none", async (t) => {
  const tmp = mkdtempSync(join(tmpdir(), "restate-scout-policy-"));
  try {
    const policyFile = join(tmp, "custom-policy.json");
    writeFileSync(
      policyFile,
      JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "s3:*", Resource: "*" }] })
    );
    assert.equal(loadAwsPolicyOnce({ policyFile, policyArns: [] }).policyKind, "custom-inline");
    assert.equal(loadAwsPolicyOnce({ useBuiltinReadonlyPolicy: true, policyArns: [] }).policyKind, "builtin-readonly");
    assert.equal(loadAwsPolicyOnce({ policyArns: ["arn:aws:iam::123456789012:policy/X"] }).policyKind, "managed-arns");
    assert.equal(loadAwsPolicyOnce({}).policyKind, "none");

    if (!(await canBindUnixSocket())) {
      t.skip("environment disallows binding Unix sockets; CLI policyKind integration skipped");
      return;
    }
    const res = await execCmd(process.execPath, [
      CLI,
      "--no-restate",
      "--aws-profile",
      "dev",
      "--aws-policy",
      policyFile,
      "--sandbox",
      "none",
      "--no-refresh",
      "--no-ledger",
      "--aws-bin",
      FAKE_AWS,
      "--",
      process.execPath,
      "-e",
      `const fs=require("node:fs");process.stdout.write(JSON.stringify({session:JSON.parse(fs.readFileSync(process.env.RESTATE_SCOUT_SESSION,"utf8")),context:fs.readFileSync(process.env.RESTATE_SCOUT_CONTEXT,"utf8")}));`
    ]);
    assert.equal(res.code, 0, `stderr:\n${res.stderr}`);
    const data = JSON.parse(res.stdout.trim());
    assert.equal(data.session.aws.policyKind, "custom-inline");
    assert.equal("readonlyPolicy" in data.session.aws, false);
    assert.match(data.context, /custom inline session policy/);
    assert.doesNotMatch(data.context, /read-only session policy/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("installed tarball smoke test runs bin/restate-scout --help", async (t) => {
  const npmCheck = await execCmd("npm", ["--version"]);
  if (npmCheck.code !== 0) {
    t.skip("npm is unavailable");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "restate-scout-pack-"));
  try {
    const pack = await execCmd("npm", ["pack", "--silent", "--pack-destination", tmp], {
      cwd: ROOT,
      timeoutMs: 60000
    });
    if (pack.code !== 0) {
      assert.fail(`npm pack failed: ${pack.stderr.trim() || pack.code}`);
    }
    const tgz = readdirSync(tmp).find((f) => f.endsWith(".tgz"));
    assert.ok(tgz, "npm pack should produce a tarball");
    const pkgDir = join(tmp, "node_modules", "@restatedev", "scout");
    mkdirSync(pkgDir, { recursive: true });
    const tar = await execCmd("tar", ["-xzf", join(tmp, tgz), "--strip-components=1", "-C", pkgDir]);
    assert.equal(tar.code, 0, `stderr:\n${tar.stderr}`);
    const binPath = join(pkgDir, "bin", "restate-scout");
    const help = await execCmd(binPath, ["--help"], { cwd: tmp });
    assert.equal(help.code, 0, `stderr:\n${help.stderr}`);
    assert.match(help.stdout, /@restatedev\/scout/);
    assert.match(help.stdout, /--allow-write/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("resolveSandboxToolPaths resolves bare binaries on PATH without protecting cwd", () => {
  const tmp = mkdtempSync(join(tmpdir(), "restate-scout-toolpath-"));
  const workspaceDir = join(tmp, "workspace");
  const binDir = join(tmp, "bin");
  mkdirSync(workspaceDir, { recursive: true });
  mkdirSync(binDir, { recursive: true });
  const fakeRestate = join(binDir, "restate");
  const fakeAws = join(binDir, "aws");
  writeFileSync(fakeRestate, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  writeFileSync(fakeAws, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  try {
    const resolved = resolveSandboxToolPaths({
      restateBin: "restate",
      awsBin: "aws",
      cwd: workspaceDir,
      packageRoot: ROOT,
      hostEnv: { PATH: binDir }
    });
    assert.ok(!resolved.protectedPaths.includes(workspaceDir), "cwd must not be added to protectedPaths");
    assert.ok(!resolved.protectedPaths.includes(realpathSync(workspaceDir)), "real cwd must not be protected");
    assert.ok(resolved.protectedPaths.includes(realpathSync(fakeRestate)));
    assert.ok(resolved.protectedPaths.includes(realpathSync(binDir)));

    const sbpl = buildSeatbeltProfile({
      mode: "seatbelt",
      sessionDir: join(tmp, "session"),
      cwd: workspaceDir,
      deniedPaths: [],
      protectedPaths: resolved.protectedPaths
    });
    assert.doesNotMatch(sbpl, new RegExp(`deny file-write\\* .*${realpathSync(workspaceDir).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("buildChildEnv drops credential-bearing proxy URLs while keeping plain proxies", () => {
  const { env, droppedCredVars } = buildChildEnv(
    {
      PATH: "/usr/bin",
      HTTP_PROXY: "http://proxy.internal:8080",
      HTTPS_PROXY: "http://alice:secret@proxy.internal:8443",
      ALL_PROXY: "socks5://token@proxy.internal:1080"
    },
    "/tmp/session",
    { restateEnabled: false, awsEnabled: false }
  );
  assert.equal(env.HTTP_PROXY, "http://proxy.internal:8080");
  assert.equal(env.HTTPS_PROXY, undefined);
  assert.equal(env.ALL_PROXY, undefined);
  assert.ok(droppedCredVars.includes("HTTPS_PROXY"));
  assert.ok(droppedCredVars.includes("ALL_PROXY"));
});

test("buildBwrapArgs protects protectedPaths overlapping --allow-write roots", () => {
  const tmp = mkdtempSync(join(tmpdir(), "restate-scout-bwrap-overlap-"));
  const allowRoot = join(tmp, "extra");
  const protectedToolDir = join(allowRoot, "tools");
  const cwdDir = join(tmp, "cwd");
  const sessionDir = join(tmp, "session");
  mkdirSync(protectedToolDir, { recursive: true });
  mkdirSync(cwdDir, { recursive: true });
  mkdirSync(sessionDir, { recursive: true });
  try {
    const args = buildBwrapArgs(
      {
        mode: "bwrap",
        sessionDir,
        cwd: cwdDir,
        deniedPaths: [],
        allowWrite: [allowRoot],
        protectedPaths: [protectedToolDir],
        home: tmp
      },
      ["echo", "hi"]
    );
    const joined = args.join(" ");
    assert.match(joined, new RegExp(`--bind ${allowRoot.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`));
    assert.match(joined, new RegExp(`--ro-bind ${protectedToolDir.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("preflightHarnessGuards detects CLI overrides that disable agy or claude sandbox", () => {
  const tmp = mkdtempSync(join(tmpdir(), "restate-scout-guards-"));
  const agyDir = join(tmp, ".gemini", "antigravity-cli");
  const claudeDir = join(tmp, ".claude");
  mkdirSync(agyDir, { recursive: true });
  mkdirSync(claudeDir, { recursive: true });
  writeFileSync(join(agyDir, "settings.json"), JSON.stringify({ enableTerminalSandbox: true }));
  writeFileSync(join(claudeDir, "settings.json"), JSON.stringify({ sandbox: { enabled: true } }));
  try {
    const agyDisabled = preflightHarnessGuards(
      ["agy", "--settings", '{"enableTerminalSandbox":false}'],
      { hasRestate: true, hasAws: false, hostEnv: {}, cwd: tmp, home: tmp }
    );
    assert.equal(agyDisabled.every((c) => c.ok), false);

    const claudeBypass = preflightHarnessGuards(
      ["claude", "--dangerously-skip-permissions"],
      { hasRestate: true, hasAws: false, hostEnv: {}, cwd: tmp, home: tmp }
    );
    assert.equal(claudeBypass.every((c) => c.ok), false);

    const claudeDisabledSettings = preflightHarnessGuards(
      ["claude", "--settings", '{"sandbox":{"enabled":false}}'],
      { hasRestate: true, hasAws: false, hostEnv: {}, cwd: tmp, home: tmp }
    );
    assert.equal(claudeDisabledSettings.every((c) => c.ok), false);

    const claudeSeatbelt = adaptHarnessCommand(["claude", "-p", "hi"], {
      sandboxMode: "seatbelt",
      adaptHarness: true,
      injectContext: true,
      contextText: "ctx"
    });
    assert.ok(claudeSeatbelt.command.includes("--settings"));
    assert.ok(claudeSeatbelt.command.includes('{"sandbox":{"enabled":false}}'));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("buildChildEnv preserves unset CLAUDE_CONFIG_DIR and PI_CODING_AGENT_DIR so keychain lookup works", () => {
  const unset = buildChildEnv({ PATH: "/usr/bin" }, "/tmp/session", {
    restateEnabled: false,
    awsEnabled: false
  });
  assert.equal(unset.env.CLAUDE_CONFIG_DIR, undefined);
  assert.equal(unset.env.PI_CODING_AGENT_DIR, undefined);

  const custom = buildChildEnv(
    { PATH: "/usr/bin", CLAUDE_CONFIG_DIR: "/custom/claude", PI_CODING_AGENT_DIR: "/custom/pi" },
    "/tmp/session",
    { restateEnabled: false, awsEnabled: false }
  );
  assert.equal(custom.env.CLAUDE_CONFIG_DIR, "/custom/claude");
  assert.equal(custom.env.PI_CODING_AGENT_DIR, "/custom/pi");

  const sbpl = buildSeatbeltProfile(
    { mode: "seatbelt", sessionDir: "/tmp/session", cwd: "/tmp/cwd", deniedPaths: [] },
    "/Users/example"
  );
  assert.match(sbpl, /\\\.claude\\\.json\(\\\.\.\+\)\?\$/);
});

test("resolveRestateScope expands shorthands, repeatable/comma lists, and rejects unknown bare scopes", () => {
  assert.deepEqual(resolveRestateScope([]), {
    scope: "environment:read",
    scopes: ["environment:read"],
    isReadOnly: true,
    hasAdmin: false,
    hasInvoke: false
  });
  assert.deepEqual(resolveRestateScope(["rw"]), {
    scope: "environment:read environment:invoke environment:operate environment:deploy",
    scopes: ["environment:read", "environment:invoke", "environment:operate", "environment:deploy"],
    isReadOnly: false,
    hasAdmin: false,
    hasInvoke: true
  });
  assert.deepEqual(resolveRestateScope(["all"]), {
    scope: "environment:read environment:invoke environment:operate environment:deploy environment:admin",
    scopes: [
      "environment:read",
      "environment:invoke",
      "environment:operate",
      "environment:deploy",
      "environment:admin"
    ],
    isReadOnly: false,
    hasAdmin: true,
    hasInvoke: true
  });
  assert.deepEqual(resolveRestateScope(["read,operate", "deploy", "read"]).scopes, [
    "environment:read",
    "environment:operate",
    "environment:deploy"
  ]);
  assert.deepEqual(resolveRestateScope(["custom:scope"]).scopes, ["custom:scope"]);
  assert.throws(() => resolveRestateScope(["bogus"]), /unknown --scope/);
});

test("end-to-end --scope rw auto-enables ingress, uses scoped profile, and clears RESTATE_SCOUT_READONLY", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "restate-scout-scope-rw-"));
  try {
    const res = await execCmd(process.execPath, [
      CLI,
      "-p",
      "prod",
      "--scope",
      "rw",
      "--sandbox",
      "none",
      "--no-refresh",
      "--no-ledger",
      "--restate-bin",
      FAKE_RESTATE,
      "--",
      process.execPath,
      "-e",
      `const fs=require("node:fs");console.log(JSON.stringify({profile:process.env.RESTATE_PROFILE,ro:process.env.RESTATE_SCOUT_READONLY,toml:fs.readFileSync(process.env.RESTATE_CLI_CONFIG_HOME+"/config.toml","utf8"),ctx:fs.readFileSync(process.env.RESTATE_SCOUT_CONTEXT,"utf8")}))`
    ]);
    assert.equal(res.code, 0, `stderr:\n${res.stderr}`);
    assert.match(res.stderr, /WARNING : non-read-only scope requested/);
    const out = JSON.parse(res.stdout.trim());
    assert.equal(out.profile, "scoped");
    assert.equal(out.ro, undefined);
    assert.match(out.toml, /\[scoped\]/);
    assert.match(out.toml, /ingress_base_url = "https:\/\/01testenv1234567890\.env\.us\.restate\.cloud:8080\/"/);
    assert.match(out.ctx, /non-read-only Restate scopes/);
    assert.match(out.ctx, /`environment:admin` is not granted/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("end-to-end --gcp-impersonate mints token file, isolates gcloud config, scrubs host tokens, and cleans up", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "restate-scout-gcp-"));
  const logFile = join(tmp, "gcloud.log");
  const ledgerFile = join(tmp, "ledger.jsonl");
  try {
    assert.throws(
      () => validateGcpOptions({ impersonateServiceAccount: "not-an-email", duration: "15m" }),
      /expected a service account email/
    );
    const res = await execCmd(
      process.execPath,
      [
        CLI,
        "--no-restate",
        "--gcp-impersonate",
        "ops-ro@demo-gcp-proj.iam.gserviceaccount.com",
        "--gcp-duration",
        "20m",
        "--sandbox",
        "none",
        "--no-refresh",
        "--ledger",
        ledgerFile,
        "--gcloud-bin",
        FAKE_GCLOUD,
        "--",
        process.execPath,
        "-e",
        `const fs=require("node:fs");const tokenPath=process.env.CLOUDSDK_AUTH_ACCESS_TOKEN_FILE;console.log(JSON.stringify({token:fs.readFileSync(tokenPath,"utf8").trim(),mode:fs.statSync(tokenPath).mode&0o777,gcloudConfig:process.env.CLOUDSDK_CONFIG,project:process.env.CLOUDSDK_CORE_PROJECT,googleProject:process.env.GOOGLE_CLOUD_PROJECT,hostToken:process.env.CLOUDSDK_AUTH_ACCESS_TOKEN,ctx:fs.readFileSync(process.env.RESTATE_SCOUT_CONTEXT,"utf8"),session:JSON.parse(fs.readFileSync(process.env.RESTATE_SCOUT_SESSION,"utf8"))}))`
      ],
      {
        env: {
          ...process.env,
          FAKE_GCLOUD_LOG: logFile,
          CLOUDSDK_AUTH_ACCESS_TOKEN: "host-leaked-gcp-token"
        }
      }
    );
    assert.equal(res.code, 0, `stderr:\n${res.stderr}`);
    const out = JSON.parse(res.stdout.trim());
    assert.equal(out.token, "ya29.fake-token-for-ops-ro@demo-gcp-proj.iam.gserviceaccount.com");
    assert.equal(out.mode, 0o600);
    assert.equal(out.project, "demo-gcp-proj");
    assert.equal(out.googleProject, "demo-gcp-proj");
    assert.equal(out.hostToken, undefined);
    assert.equal(existsSync(out.gcloudConfig), false, "temporary CLOUDSDK_CONFIG dir should be cleaned up on exit");
    assert.equal(out.session.gcp.serviceAccount, "ops-ro@demo-gcp-proj.iam.gserviceaccount.com");
    assert.equal(out.session.gcp.project, "demo-gcp-proj");
    assert.match(out.ctx, /## GCP Access/);
    assert.match(out.ctx, /ops-ro@demo-gcp-proj\.iam\.gserviceaccount\.com/);

    const calls = readFileSync(logFile, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.ok(
      calls.some(
        (c) =>
          c.includes("print-access-token") &&
          c.includes("--impersonate-service-account=ops-ro@demo-gcp-proj.iam.gserviceaccount.com") &&
          c.includes("--lifetime=1200s")
      )
    );
    const ledger = JSON.parse(readFileSync(ledgerFile, "utf8").trim());
    assert.equal(ledger.gcp.serviceAccount, "ops-ro@demo-gcp-proj.iam.gserviceaccount.com");
    assert.equal(ledger.gcp.project, "demo-gcp-proj");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("headless --api-key-file + --ingress-url mints SAT without a profile and rejects stdin '-'", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "restate-scout-apikey-headless-"));
  const keyFile = join(tmp, "restate.key");
  writeFileSync(keyFile, "key_demo123456.supersecretvalue1234567890\n", { mode: 0o600 });
  try {
    const stdinErr = await execCmd(process.execPath, [
      CLI,
      "--api-key-file",
      "-",
      "--env-id",
      "env_01testenv1234567890",
      "--admin-url",
      "https://01testenv1234567890.env.us.restate.cloud:9070/",
      "--sandbox",
      "none",
      "--",
      "true"
    ]);
    assert.notEqual(stdinErr.code, 0);
    assert.match(stdinErr.stderr, /stdin.*not supported/i);

    const res = await execCmd(process.execPath, [
      CLI,
      "--api-key-file",
      keyFile,
      "--env-id",
      "env_01testenv1234567890",
      "--admin-url",
      "https://01testenv1234567890.env.us.restate.cloud:9070/",
      "--ingress-url",
      "https://01testenv1234567890.env.us.restate.cloud:8080/",
      "--duration",
      "8h",
      "--sandbox",
      "none",
      "--no-refresh",
      "--no-ledger",
      "--restate-bin",
      FAKE_RESTATE,
      "--",
      process.execPath,
      "-e",
      `const fs=require("node:fs");console.log(fs.readFileSync(process.env.RESTATE_CLI_CONFIG_HOME+"/config.toml","utf8"))`
    ]);
    assert.equal(res.code, 0, `stderr:\n${res.stderr}`);
    assert.match(res.stdout, /admin_base_url = "https:\/\/01testenv1234567890\.env\.us\.restate\.cloud:9070\/"/);
    assert.match(res.stdout, /ingress_base_url = "https:\/\/01testenv1234567890\.env\.us\.restate\.cloud:8080\/"/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("live macOS Seatbelt hides --api-key-file inside writable cwd while allowing other workspace writes", async (t) => {
  if (platform() !== "darwin") {
    t.skip("macOS Seatbelt test");
    return;
  }
  const probe = await execCmd("/usr/bin/sandbox-exec", ["-p", "(version 1)(allow default)", "/usr/bin/true"]);
  if (probe.code !== 0) {
    t.skip("sandbox-exec unavailable in current environment");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "restate-scout-apikey-sb-"));
  const keyFile = join(tmp, "restate.key");
  writeFileSync(keyFile, "key_demo123456.supersecretvalue1234567890\n", { mode: 0o600 });
  try {
    const res = await execCmd(
      process.execPath,
      [
        CLI,
        "--api-key-file",
        "./restate.key",
        "--env-id",
        "env_01testenv1234567890",
        "--admin-url",
        "https://01testenv1234567890.env.us.restate.cloud:9070/",
        "--sandbox",
        "seatbelt",
        "--no-refresh",
        "--no-ledger",
        "--restate-bin",
        FAKE_RESTATE,
        "--",
        process.execPath,
        "-e",
        `const fs=require("node:fs");
let readErr=null,writeErr=null;
try { fs.readFileSync("./restate.key","utf8"); } catch (e) { readErr = e.code; }
try { fs.writeFileSync("./restate.key","tampered"); } catch (e) { writeErr = e.code; }
fs.writeFileSync("./other.txt","ok");
console.log(JSON.stringify({ readErr, writeErr, other: fs.readFileSync("./other.txt","utf8") }));`
      ],
      { cwd: tmp }
    );
    assert.equal(res.code, 0, `stderr:\n${res.stderr}`);
    const out = JSON.parse(res.stdout.trim());
    assert.equal(out.readErr, "EPERM");
    assert.equal(out.writeErr, "EPERM");
    assert.equal(out.other, "ok");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
