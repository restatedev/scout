import { cpSync, existsSync, mkdirSync } from "node:fs";
import { basename, join } from "node:path";
import { atomicWriteFile } from "./util.mjs";
function formatProfileArg(profileName) {
  if (!profileName) return "";
  const safe = /^[A-Za-z0-9._/@:-]+$/.test(profileName) ? profileName : `'${profileName.replace(/'/g, "'\\''")}'`;
  return `-p ${safe} `;
}
function renderSessionContext(input) {
  const lines = [
    "# Scoped Operations Session (`restate-scout`)",
    "",
    "You were launched inside a scoped operations wrapper (`" + input.sandboxMode + "` isolation).",
    "Host credential directories (`~/.config/restate`, `~/.aws`, etc.) are intentionally hidden from this session.",
    "Never try to read host credential files, run `restate cloud login`, or ask the user to paste secrets.",
    ""
  ];
  if (input.restate) {
    const { target, sat, autoRefresh } = input.restate;
    const hostFlag = formatProfileArg(target.profileName);
    lines.push("## Restate Cloud Access");
    lines.push(`- **Environment:** \`${target.envId}\`${target.envName ? ` (${target.envName})` : ""}`);
    lines.push(`- **Admin URL:** \`${target.adminUrl}\``);
    lines.push(`- **Scope:** \`${sat.scope}\` (${autoRefresh ? "short-lived SAT, auto-refreshed by wrapper" : "short-lived SAT"})`);
    if (target.profileName) {
      lines.push(`- **Human operator's host profile:** \`${target.profileName}\``);
    }
    lines.push("");
    lines.push("The `restate` CLI is already configured for this environment (`RESTATE_PROFILE=readonly`).");
    if (sat.scope === "environment:read") {
      lines.push(
        "This session is **read-only**. A `403 Forbidden` on any mutating command is expected\u2014do not retry or work around it."
      );
      lines.push("");
      lines.push("Start investigations with read-only CLI commands:");
      lines.push("- `restate whoami --json`");
      lines.push("- `restate services list --json` / `restate deployments list --json`");
      lines.push("- `restate invocations list --json` (includes `status`, `num_retries`, `last_failure_message`, `pinned_deployment_id`)");
      lines.push("- `restate invocations describe <inv_id> --json` (full journal, input, stack trace, retry state)");
      lines.push("- `restate sql \"SELECT id, target, status, pinned_deployment_id, created_at FROM sys_invocation WHERE status NOT IN ('completed') ORDER BY created_at LIMIT 50\" --json`");
      lines.push("");
      lines.push("Important Restate behavior: paused or backing-off invocations stay pinned to their original deployment. Deploying a fix at a new URL will not affect an already-pinned invocation on `resume`\u2014it requires either updating the existing deployment in place, `cancel`, or `restart-as-new`.");
      lines.push("");
      lines.push("When a mutation is needed (cancel, pause, resume, kill, restart-as-new, register deployment, etc.), **do not execute it**. Instead present a concise **Proposed Action** block with:");
      lines.push("1. Root cause & why the action is safe (prefer `cancel` over `kill`).");
      lines.push(`2. Exact copy-pasteable command for the human to run in their own terminal, pinned to their profile (e.g. \`restate ${hostFlag}invocations cancel <inv_id>\`).`);
      lines.push("3. What you will check with read-only commands once they confirm it ran.");
    }
    lines.push("");
  }
  if (input.aws) {
    const { creds, roleArn, sourceProfile, policyKind, autoRefresh } = input.aws;
    lines.push("## AWS Access");
    lines.push(`- **Identity:** \`${creds.assumedRoleArn ?? roleArn ?? sourceProfile ?? "scoped"}\``);
    if (creds.region) lines.push(`- **Region:** \`${creds.region}\``);
    lines.push(
      `- **Delivery:** ephemeral \`credential_process\` via local wrapper socket (${autoRefresh ? "auto-refreshed" : "fixed expiry"}, profile \`scoped\`)`
    );
    if (policyKind === "builtin-readonly") {
      lines.push("- **Policy:** narrowed by an inline read-only session policy.");
    } else if (policyKind === "custom-inline") {
      lines.push("- **Policy:** narrowed by a custom inline session policy.");
    } else if (policyKind === "managed-arns") {
      lines.push("- **Policy:** narrowed by managed session policy ARNs.");
    } else {
      lines.push("- **Policy:** none (no additional session policy applied).");
    }
    lines.push(
      "Use `aws` CLI (e.g. CloudWatch Logs, Lambda, ECS, EKS) to correlate service failures with Restate invocations. If an AWS write is required, propose the exact command for the human operator."
    );
    lines.push("");
  }
  lines.push("Session metadata (non-secret JSON) is at `$RESTATE_SCOUT_SESSION`.");
  return lines.join("\n") + "\n";
}
function writeSessionContext(sessionDir, input) {
  const content = renderSessionContext(input);
  const contextPath = join(sessionDir, "context.md");
  atomicWriteFile(contextPath, content, 384);
  return { contextPath, content };
}
function stageAgyContextDir(sessionDir, content, skillDir) {
  const agyDir = join(sessionDir, "agy-context");
  atomicWriteFile(join(agyDir, "AGENTS.md"), content, 384);
  if (skillDir && existsSync(skillDir)) {
    const destSkillDir = join(agyDir, ".agents", "skills", basename(skillDir));
    mkdirSync(join(agyDir, ".agents", "skills"), { recursive: true, mode: 448 });
    cpSync(skillDir, destSkillDir, { recursive: true });
  }
  return agyDir;
}
export {
  renderSessionContext,
  stageAgyContextDir,
  writeSessionContext
};
