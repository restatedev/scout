#!/usr/bin/env node
// Fake `restate` CLI for automated tests.
import { appendFileSync } from "node:fs";

const args = process.argv.slice(2);
if (process.env.FAKE_RESTATE_LOG) {
  appendFileSync(process.env.FAKE_RESTATE_LOG, JSON.stringify({ args }) + "\n");
}

function makeJwt(claims) {
  const h = Buffer.from(JSON.stringify({ alg: "RS256", typ: "at+jwt" })).toString("base64url");
  const p = Buffer.from(JSON.stringify(claims)).toString("base64url");
  return `${h}.${p}.fakesig`;
}

// Strip leading `-p <profile>` if present.
let rest = [...args];
let profileName = "prod";
if (rest[0] === "-p" || rest[0] === "--profile") {
  profileName = rest[1] ?? "prod";
  rest = rest.slice(2);
}

if (rest[0] === "profile" && rest[1] === "describe") {
  const out = {
    profile: {
      name: profileName,
      current: true,
      type: "cloud",
      user: "usr_demo",
      account: { id: "acc_demo", name: "acme-prod" },
      environment: { id: "env_01testenv1234567890", name: "prod-orders" },
      admin_base_url: "https://01testenv1234567890.env.us.restate.cloud:9070/",
      ingress_base_url: "https://01testenv1234567890.env.us.restate.cloud:8080/",
      credential: "workos",
    },
  };
  process.stdout.write(JSON.stringify(out));
  process.exit(0);
}

if (rest[0] === "cloud" && rest[1] === "auth" && rest[2] === "create-token") {
  const getFlag = (name, fallback) => {
    const idx = rest.indexOf(name);
    return idx >= 0 ? rest[idx + 1] : fallback;
  };
  const envId = getFlag("--environment-id", "env_01testenv1234567890");
  const scope = getFlag("--scope", "environment:read");
  const ttlSec = Number(process.env.FAKE_SAT_TTL_SECS ?? "900");
  const seq = process.env.FAKE_SAT_SEQ_FILE
    ? (() => {
        // Not needed unless testing multiple mints; fall back to timestamp-based unique jti.
        return Date.now();
      })()
    : Date.now();
  const now = Math.floor(Date.now() / 1000);
  const exp = now + ttlSec;
  const token = makeJwt({
    sub: "usr_demo",
    jti: `sat_test_${seq}_${Math.random().toString(16).slice(2, 8)}`,
    iat: now,
    exp,
    scope,
    aud: "urn:restate:environment-api",
    restate: {
      version: 1,
      account_id: "acc_demo",
      environment_ids: [envId],
      source: { type: "workos_session", user_id: "usr_demo", session_id: "sess_1" },
    },
  });
  process.stdout.write(
    JSON.stringify({
      access_token: token,
      token_type: "Bearer",
      expires_in: ttlSec,
      scope,
    }),
  );
  process.exit(0);
}

process.stderr.write(`fake-restate: unsupported args: ${args.join(" ")}\n`);
process.exit(2);
