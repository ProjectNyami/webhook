import assert from "node:assert/strict";
import { createCipheriv, randomBytes } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const { createApp, provisionProof } = await import("./server.js");

const ENROLL = "/v1/enroll";
const ADMIN = "/h5nq7w2cb";
const TOKEN = "proxy-admin-token-0123456789abcdef";
const PROVISION = "proxy-provision-secret-0123456789abcdefghijklmnopqrst";

async function boot(trustProxy) {
  const dataDir = mkdtempSync(join(tmpdir(), "nyami-proxy-test-"));
  const app = createApp({
    masterKey: randomBytes(32),
    dataDir,
    enrollBase: ENROLL,
    adminBase: ADMIN,
    adminToken: TOKEN,
    provisionSecret: PROVISION,
    trustProxy,
  });
  const base = await new Promise((resolve) => {
    app.listen(0, "127.0.0.1", () => resolve(`http://127.0.0.1:${app.address().port}`));
  });
  const created = await fetch(`${base}${ENROLL}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ proof: provisionProof(PROVISION) }),
  });
  assert.equal(created.status, 201);
  const route = await created.json();
  return { app, base, route };
}
async function spam(base, route, forwarded, count) {
  const key = Buffer.from(route.key, "base64");
  const statuses = [];
  for (let index = 0; index < count; index += 1) {
    const nonce = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    const payload = { nonce: randomBytes(16).toString("base64"), exit_code: 137 };
    const ct = Buffer.concat([
      cipher.update(JSON.stringify(payload), "utf8"),
      cipher.final(),
      cipher.getAuthTag(),
    ]);
    const response = await fetch(`${base}${route.path}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Forwarded-For": forwarded,
      },
      body: JSON.stringify({ alg: "AES-256-GCM", nonce: nonce.toString("base64"), ct: ct.toString("base64") }),
    });
    statuses.push(response.status);
  }
  return statuses;
}

test("without trust proxy, a forged X-Forwarded-For does not split the rate limit", async () => {
  const { app, base, route } = await boot(false);
  try {
    const statuses = [];
    for (let index = 0; index < 30; index += 1) {
      const response = await fetch(`${base}${route.path}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Forwarded-For": `10.0.0.${index}` },
        body: JSON.stringify({ exit_code: 137 }),
      });
      statuses.push(response.status);
    }
    assert.ok(statuses.includes(429), "a forged header must not avoid the limiter");
  } finally {
    app.close();
  }
});

test("with trust proxy, distinct forwarded addresses get distinct buckets", async () => {
  const { app, base, route } = await boot(true);
  try {
    const first = await spam(base, route, "203.0.113.7", 21);
    assert.equal(first.at(-1), 429);
    const second = await spam(base, route, "203.0.113.8", 1);
    assert.equal(second[0], 202);
  } finally {
    app.close();
  }
});
