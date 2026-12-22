#!/usr/bin/env node
// Fake gcloud CLI for tests.
import { appendFileSync } from "node:fs";

const args = process.argv.slice(2);
if (process.env.FAKE_GCLOUD_LOG) {
  appendFileSync(process.env.FAKE_GCLOUD_LOG, JSON.stringify(args) + "\n");
}

if (args[0] === "config" && args[1] === "get-value" && args[2] === "core/project") {
  process.stdout.write((process.env.FAKE_GCLOUD_PROJECT ?? "demo-gcp-proj") + "\n");
  process.exit(0);
}

if (args[0] === "auth" && args[1] === "print-access-token") {
  const impArg = args.find((a) => a.startsWith("--impersonate-service-account="));
  if (!impArg) {
    process.stderr.write("missing --impersonate-service-account\n");
    process.exit(1);
  }
  const sa = impArg.slice("--impersonate-service-account=".length);
  process.stdout.write(`ya29.fake-token-for-${sa.replace(/[^a-zA-Z0-9._@-]/g, "_")}\n`);
  process.exit(0);
}

process.stderr.write(`fake-gcloud: unsupported args: ${args.join(" ")}\n`);
process.exit(2);
