#!/usr/bin/env node
// Fake `aws` CLI for automated tests.
import { appendFileSync } from "node:fs";

const args = process.argv.slice(2);
if (process.env.FAKE_AWS_LOG) {
  appendFileSync(process.env.FAKE_AWS_LOG, JSON.stringify({ args }) + "\n");
}

if (args.includes("sts") && args.includes("get-scoped-credentials")) {
  const durIdx = args.indexOf("--duration-seconds");
  const durSec = durIdx >= 0 ? Number(args[durIdx + 1]) : 900;
  const exp = new Date(Date.now() + durSec * 1000).toISOString();
  const suffix = Math.random().toString(16).slice(2, 10);
  process.stdout.write(
    JSON.stringify({
      Credentials: {
        AccessKeyId: `ASIASCOPED${suffix.toUpperCase()}`,
        SecretAccessKey: `fake-scoped-secret-${suffix}`,
        SessionToken: `fake-scoped-token-${suffix}`,
        Expiration: exp,
      },
      SessionInfo: {
        ScopedSessionId: `scoped_${suffix}`,
        Arn: "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_AdministratorAccess_abc/alice",
      },
    }),
  );
  process.exit(0);
}

if (args.includes("sts") && args.includes("assume-role")) {
  const roleIdx = args.indexOf("--role-arn");
  const roleArn = roleIdx >= 0 ? args[roleIdx + 1] : "arn:aws:iam::123456789012:role/ReadOnly";
  const durIdx = args.indexOf("--duration-seconds");
  const durSec = durIdx >= 0 ? Number(args[durIdx + 1]) : 900;
  const exp = new Date(Date.now() + durSec * 1000).toISOString();
  const suffix = Math.random().toString(16).slice(2, 10);
  process.stdout.write(
    JSON.stringify({
      Credentials: {
        AccessKeyId: `ASIAFAKE${suffix.toUpperCase()}`,
        SecretAccessKey: `fake-secret-${suffix}`,
        SessionToken: `fake-session-token-${suffix}`,
        Expiration: exp,
      },
      AssumedRoleUser: {
        AssumedRoleId: "AROAFAKE:restate-scout",
        Arn: roleArn.replace(":role/", ":assumed-role/") + "/restate-scout",
      },
    }),
  );
  process.exit(0);
}

if (args[0] === "configure" && args[1] === "export-credentials") {
  const profileIdx = args.indexOf("--profile");
  const profile = profileIdx >= 0 ? args[profileIdx + 1] : "default";
  if (profile === "static-key-profile") {
    // Long-lived credentials without SessionToken — must be refused!
    process.stdout.write(
      JSON.stringify({
        Version: 1,
        AccessKeyId: "AKIAFAKELONGLIVED000",
        SecretAccessKey: "fake-long-lived-secret",
      }),
    );
    process.exit(0);
  }
  const exp = new Date(Date.now() + 1800 * 1000).toISOString();
  process.stdout.write(
    JSON.stringify({
      Version: 1,
      AccessKeyId: "ASIAFAKEEXPORTED0001",
      SecretAccessKey: "fake-exported-secret",
      SessionToken: "fake-exported-token",
      Expiration: exp,
    }),
  );
  process.exit(0);
}

if (args[0] === "configure" && args[1] === "get" && args[2] === "region") {
  process.stdout.write("eu-west-1\n");
  process.exit(0);
}

if (args.includes("sts") && args.includes("get-caller-identity")) {
  process.stdout.write(
    JSON.stringify({
      UserId: "AROAFAKE:session",
      Account: "123456789012",
      Arn: "arn:aws:sts::123456789012:assumed-role/ExportedOps/session",
    }),
  );
  process.exit(0);
}

process.stderr.write(`fake-aws: unsupported args: ${args.join(" ")}\n`);
process.exit(2);
