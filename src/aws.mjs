import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  atomicWriteFile,
  execCmd,
  parseDurationSeconds,
  readLineFromTerminal,
  sha256Hex
} from "./util.mjs";
const AWS_AGENT_PROFILE = "scoped";
const ROLE_ARN_RE = /^arn:(aws|aws-cn|aws-us-gov):iam::\d{12}:role\/[\w+=,.@/-]+$/;
const RESERVED_SSO_ROLE_RE = /:role\/(?:aws-reserved\/sso\.amazonaws\.com\/[^/]+\/)?AWSReservedSSO_/;
const SESSION_NAME_RE = /^[\w+=,.@-]{2,64}$/;
const DEFAULT_READONLY_SESSION_POLICY = JSON.stringify({
  Version: "2012-10-17",
  Statement: [
    {
      Effect: "Allow",
      Action: [
        "sts:GetCallerIdentity",
        "logs:DescribeLogGroups",
        "logs:DescribeLogStreams",
        "logs:FilterLogEvents",
        "logs:GetLogEvents",
        "logs:StartQuery",
        "logs:StopQuery",
        "logs:GetQueryResults",
        "cloudwatch:GetMetricData",
        "cloudwatch:GetMetricStatistics",
        "cloudwatch:ListMetrics",
        "cloudwatch:DescribeAlarms",
        "lambda:GetFunction",
        "lambda:GetFunctionConfiguration",
        "lambda:ListFunctions",
        "lambda:ListVersionsByFunction",
        "lambda:ListAliases",
        "ecs:DescribeClusters",
        "ecs:DescribeServices",
        "ecs:DescribeTasks",
        "ecs:DescribeTaskDefinition",
        "ecs:ListClusters",
        "ecs:ListServices",
        "ecs:ListTasks",
        "eks:DescribeCluster",
        "eks:ListClusters",
        "eks:DescribeNodegroup",
        "eks:ListNodegroups"
      ],
      Resource: "*"
    }
  ]
});
function resolveAwsGrantMethod(opts) {
  if (opts.roleArn) return "assume-role";
  if (opts.policyFile || opts.useBuiltinReadonlyPolicy || opts.durationExplicit) {
    return "get-scoped-credentials";
  }
  return "export-credentials";
}
function loadAwsPolicyOnce(opts) {
  const method = resolveAwsGrantMethod(opts);
  const policyKind = opts.policyFile ? "custom-inline" : opts.useBuiltinReadonlyPolicy ? "builtin-readonly" : opts.policyArns?.length ? "managed-arns" : "none";
  let policyText;
  if (opts.policyFile) {
    try {
      policyText = readFileSync(opts.policyFile, "utf8").trim();
      JSON.parse(policyText);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(`--aws-policy must be a readable JSON file: ${msg}`);
    }
  } else if (opts.useBuiltinReadonlyPolicy) {
    policyText = DEFAULT_READONLY_SESSION_POLICY;
  }
  if (policyText !== void 0) {
    if (policyText.length === 0) {
      throw new Error("--aws-policy cannot be empty");
    }
    if (policyText.length > 2048) {
      throw new Error(
        `AWS inline session policy is ${policyText.length} characters (AWS STS limit is 2048${method === "assume-role" ? "; use --aws-policy-arn" : ""})`
      );
    }
    return { policyText, policySha256: sha256Hex(policyText), policyKind };
  }
  return { policyKind };
}
function validateAwsOptions(opts) {
  const method = resolveAwsGrantMethod(opts);
  if (opts.roleArn) {
    if (RESERVED_SSO_ROLE_RE.test(opts.roleArn)) {
      throw new Error(
        `AWS Identity Center role "${opts.roleArn}" cannot be assumed via sts:AssumeRole (it only trusts SAML federation). Omit --aws-role and use --aws-profile <name> with --aws-readonly-policy or --aws-policy <file> (uses sts:GetScopedCredentials in-place).`
      );
    }
    if (!ROLE_ARN_RE.test(opts.roleArn)) {
      throw new Error(`--aws-role is not a valid IAM role ARN: ${opts.roleArn}`);
    }
  }
  if (opts.sessionName && !SESSION_NAME_RE.test(opts.sessionName)) {
    throw new Error("--aws-session-name must be 2 to 64 letters, digits, or +=,.@-_");
  }
  if (method === "assume-role") {
    const durationSeconds = parseDurationSeconds(opts.duration);
    if (durationSeconds < 900 || durationSeconds > 43200) {
      throw new Error(
        `--aws-duration must be between 15m (900s) and 12h (43200s) for AssumeRole; got ${durationSeconds}s`
      );
    }
  } else if (method === "get-scoped-credentials") {
    const durationSeconds = parseDurationSeconds(opts.duration);
    if (durationSeconds < 1 || durationSeconds > 129600) {
      throw new Error(
        `--aws-duration must be between 1s and 36h (129600s) for GetScopedCredentials; got ${durationSeconds}s`
      );
    }
    const roleOnly = [];
    if (opts.policyArns?.length) {
      roleOnly.push("--aws-policy-arn (GetScopedCredentials takes inline --aws-policy, not managed ARNs)");
    }
    if (opts.sourceIdentity) roleOnly.push("--aws-source-identity");
    if (opts.mfaSerial) roleOnly.push("--aws-mfa-serial");
    if (opts.externalId) roleOnly.push("--aws-external-id");
    if (roleOnly.length > 0) {
      throw new Error(`${roleOnly.join(", ")} apply only with --aws-role`);
    }
  } else if (method === "export-credentials") {
    const roleOnly = [];
    if (opts.policyArns?.length) roleOnly.push("--aws-policy-arn");
    if (opts.sourceIdentity) roleOnly.push("--aws-source-identity");
    if (opts.mfaSerial) roleOnly.push("--aws-mfa-serial");
    if (opts.externalId) roleOnly.push("--aws-external-id");
    if (roleOnly.length > 0) {
      throw new Error(`${roleOnly.join(", ")} apply only with --aws-role`);
    }
  }
}
async function resolveAwsRegion(opts, hostEnv) {
  if (opts.region) return opts.region;
  if (hostEnv.AWS_REGION) return hostEnv.AWS_REGION;
  if (hostEnv.AWS_DEFAULT_REGION) return hostEnv.AWS_DEFAULT_REGION;
  if (opts.sourceProfile) {
    const r = await execCmd(
      opts.awsBin,
      ["configure", "get", "region", "--profile", opts.sourceProfile],
      { env: { ...hostEnv, AWS_PAGER: "" }, timeoutMs: 1e4 }
    );
    if (r.code === 0 && r.stdout.trim()) return r.stdout.trim();
  }
  return void 0;
}
async function getScopedAwsCreds(opts, loadedPolicy, hostEnv) {
  const durationSeconds = parseDurationSeconds(opts.duration);
  const resolvedRegion = await resolveAwsRegion(opts, hostEnv);
  const stsRegion = resolvedRegion ?? "us-east-1";
  const description = (opts.sessionDescription ?? "restate-scout scoped read-only diagnostics session").slice(0, 256);
  const args = [
    ...opts.sourceProfile ? ["--profile", opts.sourceProfile] : [],
    "--region",
    stsRegion,
    "sts",
    "get-scoped-credentials",
    "--duration-seconds",
    String(durationSeconds),
    "--scoped-session-description",
    description,
    "--output",
    "json"
  ];
  if (loadedPolicy.policyText) {
    args.push("--policy", loadedPolicy.policyText);
  }
  const stsEnv = {
    ...hostEnv,
    AWS_PAGER: "",
    AWS_STS_REGIONAL_ENDPOINTS: "regional"
  };
  const res = await execCmd(opts.awsBin, args, { env: stsEnv, timeoutMs: 25e3 });
  if (res.code !== 0) {
    const detail = res.stderr.trim() || res.stdout.trim() || `exit code ${res.code}`;
    throw new Error(`aws sts get-scoped-credentials failed: ${detail}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(res.stdout);
  } catch {
    throw new Error("unexpected non-JSON output from `aws sts get-scoped-credentials`");
  }
  const creds = parsed.Credentials;
  if (!creds?.AccessKeyId || !creds.SecretAccessKey || !creds.SessionToken || !creds.Expiration) {
    throw new Error("AWS STS GetScopedCredentials response missing expected Credentials fields");
  }
  const expiresAtMs = Date.parse(creds.Expiration);
  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= Date.now()) {
    throw new Error(
      `AWS STS GetScopedCredentials returned an invalid or already-expired session: ${creds.Expiration}`
    );
  }
  return {
    method: "get-scoped-credentials",
    accessKeyId: creds.AccessKeyId,
    secretAccessKey: creds.SecretAccessKey,
    sessionToken: creds.SessionToken,
    expiresAt: Math.floor(expiresAtMs / 1e3),
    assumedRoleArn: parsed.SessionInfo?.Arn,
    scopedSessionId: parsed.SessionInfo?.ScopedSessionId,
    region: resolvedRegion ?? stsRegion,
    policySha256: loadedPolicy.policySha256
  };
}
async function assumeAwsRole(opts, loadedPolicy, hostEnv) {
  if (!opts.roleArn) {
    throw new Error("assumeAwsRole requires roleArn");
  }
  const durationSeconds = parseDurationSeconds(opts.duration);
  const today = (/* @__PURE__ */ new Date()).toISOString().slice(0, 10).replaceAll("-", "");
  const sessionName = opts.sessionName ?? `restate-scout-${today}-${randomBytes(3).toString("hex")}`;
  const args = [
    ...opts.sourceProfile ? ["--profile", opts.sourceProfile] : [],
    ...opts.region ? ["--region", opts.region] : [],
    "sts",
    "assume-role",
    "--role-arn",
    opts.roleArn,
    "--role-" + "session-name",
    sessionName,
    "--duration-seconds",
    String(durationSeconds),
    "--output",
    "json"
  ];
  if (loadedPolicy.policyText) {
    args.push("--policy", loadedPolicy.policyText);
  }
  if (opts.policyArns && opts.policyArns.length > 0) {
    args.push("--policy-arns", ...opts.policyArns.map((arn) => `arn=${arn}`));
  }
  if (opts.sourceIdentity) {
    args.push("--source-identity", opts.sourceIdentity);
  }
  if (opts.externalId) {
    args.push("--external-id", opts.externalId);
  }
  if (opts.mfaSerial) {
    process.stderr.write("AWS MFA code: ");
    const code = readLineFromTerminal().trim();
    args.push("--serial-number", opts.mfaSerial, "--token-code", code);
  }
  const res = await execCmd(opts.awsBin, args, { env: { ...hostEnv, AWS_PAGER: "" }, timeoutMs: 25e3 });
  if (res.code !== 0) {
    const detail = res.stderr.trim() || res.stdout.trim() || `exit code ${res.code}`;
    throw new Error(`failed to assume AWS role ${opts.roleArn}: ${detail}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(res.stdout);
  } catch {
    throw new Error("unexpected non-JSON output from `aws sts assume-role`");
  }
  const creds = parsed.Credentials;
  if (!creds?.AccessKeyId || !creds.SecretAccessKey || !creds.SessionToken || !creds.Expiration) {
    throw new Error("AWS STS response missing expected Credentials fields");
  }
  const expiresAtMs = Date.parse(creds.Expiration);
  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= Date.now()) {
    throw new Error(`AWS STS returned an invalid or already-expired session: ${creds.Expiration}`);
  }
  return {
    method: "assume-role",
    accessKeyId: creds.AccessKeyId,
    secretAccessKey: creds.SecretAccessKey,
    sessionToken: creds.SessionToken,
    expiresAt: Math.floor(expiresAtMs / 1e3),
    assumedRoleArn: parsed.AssumedRoleUser?.Arn,
    sessionName,
    region: await resolveAwsRegion(opts, hostEnv),
    policySha256: loadedPolicy.policySha256
  };
}
async function exportAwsProfileCreds(opts, hostEnv) {
  if (!opts.sourceProfile) {
    throw new Error("exportAwsProfileCreds requires sourceProfile");
  }
  const exported = await execCmd(
    opts.awsBin,
    ["configure", "export-credentials", "--profile", opts.sourceProfile, "--format", "process"],
    { env: { ...hostEnv, AWS_PAGER: "" }, timeoutMs: 25e3 }
  );
  if (exported.code !== 0) {
    const detail = exported.stderr.trim() || exported.stdout.trim() || `exit code ${exported.code}`;
    throw new Error(
      `aws configure export-credentials --profile ${opts.sourceProfile} failed: ${detail}`
    );
  }
  let creds;
  try {
    creds = JSON.parse(exported.stdout);
  } catch {
    throw new Error("aws configure export-credentials did not print JSON");
  }
  if (!creds.AccessKeyId || !creds.SecretAccessKey || !creds.SessionToken) {
    throw new Error(
      `AWS profile "${opts.sourceProfile}" resolves to long-lived credentials or none; pass --aws-role to assume a temporary session`
    );
  }
  const expiresAtMs = creds.Expiration ? Date.parse(creds.Expiration) : Number.NaN;
  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= Date.now()) {
    throw new Error(
      `AWS profile "${opts.sourceProfile}" credentials have no expiry or are already expired`
    );
  }
  const region = await resolveAwsRegion(opts, hostEnv);
  const probeEnv = {};
  for (const [k, v] of Object.entries(hostEnv)) {
    if (v === void 0) continue;
    if (k.startsWith("AWS_") && k !== "AWS_CA_BUNDLE") continue;
    probeEnv[k] = v;
  }
  probeEnv.AWS_ACCESS_KEY_ID = creds.AccessKeyId;
  probeEnv.AWS_SECRET_ACCESS_KEY = creds.SecretAccessKey;
  probeEnv.AWS_SESSION_TOKEN = creds.SessionToken;
  probeEnv.AWS_EC2_METADATA_DISABLED = "true";
  probeEnv.AWS_PAGER = "";
  if (region) probeEnv.AWS_REGION = region;
  const id = await execCmd(opts.awsBin, ["sts", "get-caller-identity", "--output", "json"], {
    env: probeEnv,
    timeoutMs: 15e3
  });
  if (id.code !== 0) {
    const detail = id.stderr.trim() || id.stdout.trim() || `exit code ${id.code}`;
    throw new Error(
      `exported AWS profile "${opts.sourceProfile}" failed get-caller-identity: ${detail}`
    );
  }
  let parsedId = {};
  try {
    parsedId = JSON.parse(id.stdout);
  } catch {
    throw new Error("aws sts get-caller-identity did not print JSON");
  }
  return {
    method: "export-credentials",
    accessKeyId: creds.AccessKeyId,
    secretAccessKey: creds.SecretAccessKey,
    sessionToken: creds.SessionToken,
    expiresAt: Math.floor(expiresAtMs / 1e3),
    assumedRoleArn: parsedId.Arn,
    region
  };
}
async function acquireAwsSession(opts, loadedPolicy, hostEnv) {
  const method = resolveAwsGrantMethod(opts);
  if (method === "assume-role") return assumeAwsRole(opts, loadedPolicy, hostEnv);
  if (method === "get-scoped-credentials") return getScopedAwsCreds(opts, loadedPolicy, hostEnv);
  return exportAwsProfileCreds(opts, hostEnv);
}
function shellQuote(arg) {
  return `'${arg.replace(/'/g, "'\\''")}'`;
}
function writeAwsCredentialProcessConfig(sessionDir, credsClientBin, socketPath, region, extraProfileAliases = []) {
  const credentialsFile = join(sessionDir, "aws", "credentials");
  const configFile = join(sessionDir, "aws", "config");
  atomicWriteFile(credentialsFile, "", 384);
  const block = (header) => {
    const lines = [
      `[${header}]`,
      `credential_process = ${shellQuote(credsClientBin)} --socket ${shellQuote(socketPath)}`
    ];
    if (region) lines.push(`region = ${region}`);
    lines.push("output = json", "cli_pager =", "");
    return lines;
  };
  const cfgLines = [...block(`profile ${AWS_AGENT_PROFILE}`), ...block("default")];
  const seen = /* @__PURE__ */ new Set([AWS_AGENT_PROFILE, "default"]);
  for (const raw of extraProfileAliases) {
    const name = raw.trim();
    if (!name || seen.has(name) || !/^[A-Za-z0-9._/@:-]+$/.test(name)) continue;
    seen.add(name);
    cfgLines.push(...block(`profile ${name}`));
  }
  atomicWriteFile(configFile, cfgLines.join("\n"), 384);
  return { credentialsFile, configFile };
}
export {
  AWS_AGENT_PROFILE,
  DEFAULT_READONLY_SESSION_POLICY,
  acquireAwsSession,
  assumeAwsRole,
  exportAwsProfileCreds,
  getScopedAwsCreds,
  loadAwsPolicyOnce,
  resolveAwsGrantMethod,
  validateAwsOptions,
  writeAwsCredentialProcessConfig
};
