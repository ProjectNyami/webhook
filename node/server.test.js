import assert from "node:assert/strict";
import { randomBytes, createCipheriv } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const { createApp, provisionProof, validateConfig } = await import("./server.js");
const { deriveEventKey, decrypt } = await import("./store.js");

const ADMIN = "/h5nq7w2cb";
const ENROLL = "/v1/enroll";
const TOKEN = "validation-admin-token-0123456789abcdef";
const PROVISION = "validation-provision-secret-0123456789abcdefghijklmnop";

function baseApp(overrides = {}) {
  const dataDir = mkdtempSync(join(tmpdir(), "nyami-unit-"));
  return createApp({
    masterKey: randomBytes(32),
    dataDir,
    enrollBase: ENROLL,
    adminBase: ADMIN,
    adminToken: TOKEN,
    provisionSecret: PROVISION,
    ...overrides,
  });
}

async function boot(overrides = {}) {
  const dataDir = mkdtempSync(join(tmpdir(), "nyami-unit-"));
  const app = createApp({
    masterKey: randomBytes(32),
    dataDir,
    enrollBase: ENROLL,
    adminBase: ADMIN,
    adminToken: TOKEN,
    provisionSecret: PROVISION,
    ...overrides,
  });
  const base = await new Promise((resolve) => {
    app.listen(0, "127.0.0.1", () => resolve(`http://127.0.0.1:${app.address().port}`));
  });
  return { app, base, dataDir };
}

function auth() {
  return { Authorization: `Bearer ${TOKEN}`, "Content-Type": "application/json" };
}

function seal(keyBase64, report) {
  const key = Buffer.from(keyBase64, "base64");
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  const payload = { nonce: randomBytes(16).toString("base64"), ...report };
  const ct = Buffer.concat([
    cipher.update(JSON.stringify(payload), "utf8"),
    cipher.final(),
    cipher.getAuthTag(),
  ]);
  return {
    alg: "AES-256-GCM",
    nonce: nonce.toString("base64"),
    ct: ct.toString("base64"),
  };
}

async function createRoute(base, label = "unit") {
  const created = await fetch(`${base}${ENROLL}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ proof: provisionProof(PROVISION), label }),
  });
  assert.equal(created.status, 201);
  const body = await created.json();
  assert.equal(body.algorithm, "aes-256-gcm");
  return body;
}

test("setup refuses to run without a provisioning secret or an explicit open opt-in", () => {
  assert.throws(
    () => validateConfig({ adminToken: TOKEN, enrollBase: ENROLL, adminBase: ADMIN }),
    /NYAMI_PROVISION_SECRET is not set/,
  );
  assert.throws(
    () => validateConfig({
      adminToken: TOKEN,
      enrollBase: ENROLL,
      adminBase: ADMIN,
      provisionSecret: "short",
    }),
    /at least 32/,
  );
});

test("environment variables drive open enrollment and encrypted-only ingest", () => {
  const saved = {
    allow: process.env.NYAMI_ALLOW_OPEN_ENROLLMENT,
    require: process.env.NYAMI_REQUIRE_ENCRYPTED,
  };
  try {
    process.env.NYAMI_ALLOW_OPEN_ENROLLMENT = "1";
    process.env.NYAMI_REQUIRE_ENCRYPTED = "1";
    const config = validateConfig({ adminToken: TOKEN, enrollBase: ENROLL, adminBase: ADMIN });
    assert.equal(config.provisionSecret, "");
    assert.equal(config.allowPlaintextIngest, false);
    delete process.env.NYAMI_REQUIRE_ENCRYPTED;
    assert.equal(validateConfig({ adminToken: TOKEN, enrollBase: ENROLL, adminBase: ADMIN }).allowPlaintextIngest, true);
  } finally {
    for (const [key, value] of [["NYAMI_ALLOW_OPEN_ENROLLMENT", saved.allow], ["NYAMI_REQUIRE_ENCRYPTED", saved.require]]) {
      if (value === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = value;
      }
    }
  }
});

test("enrollment rejects a wrong or missing proof", async () => {
  const { app, base } = await boot();
  try {
    const wrong = await fetch(`${base}${ENROLL}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ proof: "0".repeat(64) }),
    });
    assert.equal(wrong.status, 401);
    const missing = await fetch(`${base}${ENROLL}`, { method: "POST" });
    assert.equal(missing.status, 401);
  } finally {
    app.close();
  }
});

test("enrollment issues a random route and a 256-bit key", async () => {
  const { app, base } = await boot();
  try {
    const first = await createRoute(base);
    const second = await createRoute(base);
    assert.match(first.path, /^\/v1\/enroll\/[A-Za-z0-9_-]{20,}$/);
    assert.notEqual(first.path, second.path);
    assert.equal(Buffer.from(first.key, "base64").length, 32);
  } finally {
    app.close();
  }
});

test("enrollment endpoint is limited to 5 requests per IP per minute", async () => {
  const { app, base } = await boot();
  try {
    const codes = [];
    for (let index = 0; index < 6; index += 1) {
      codes.push((await createRouteSafe(base)).status);
    }
    assert.deepEqual(codes.slice(0, 5), [201, 201, 201, 201, 201]);
    assert.equal(codes[5], 429);
  } finally {
    app.close();
  }
});

async function createRouteSafe(base) {
  return fetch(`${base}${ENROLL}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ proof: provisionProof(PROVISION) }),
  });
}

test("ingest rejects plaintext reports when encryption is required", async () => {
  const { app, base } = await boot({ allowPlaintextIngest: false });
  try {
    const route = await createRoute(base);
    const response = await fetch(`${base}${route.path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ exit_code: 137 }),
    });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error, "unencrypted_report_rejected");
  } finally {
    app.close();
  }
});

test("ingest accepts a plaintext sentinel report by default and encrypts it at rest", async () => {
  const { app, base, dataDir } = await boot();
  try {
    const route = await createRoute(base);
    const host = "plaintext-host-should-not-appear";
    const response = await fetch(`${base}${route.path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ event: "nyami_kill", reason: "guard_termination", exit_code: 137, host }),
    });
    assert.equal(response.status, 202);
    const raw = (await import("node:fs")).readFileSync(join(dataDir, "store.json"), "utf8");
    assert.ok(!raw.includes(host), "plaintext report must be encrypted on disk");
    const listed = await fetch(`${base}${ADMIN}/events`, { headers: auth() });
    const { events } = await listed.json();
    assert.equal(events.length, 1);
    assert.equal(events[0].exit_code, 137);
    assert.equal(events[0].host, host);
  } finally {
    app.close();
  }
});

test("a correctly sealed report is accepted and returned through the admin API", async () => {
  const { app, base } = await boot();
  try {
    const route = await createRoute(base, "alice");
    const response = await fetch(`${base}${route.path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(seal(route.key, { exit_code: 137, reason: "guard_termination" })),
    });
    assert.equal(response.status, 202);
    const listed = await fetch(`${base}${ADMIN}/events`, { headers: auth() });
    const { events } = await listed.json();
    assert.equal(events.length, 1);
    assert.equal(events[0].exit_code, 137);
    assert.equal(events[0].endpoint_id, route.endpoint_id);
  } finally {
    app.close();
  }
});

test("store.json holds no plaintext route, key, or event payload", async () => {
  const { app, base, dataDir } = await boot();
  try {
    const route = await createRoute(base);
    const host = "machine-name-should-not-appear";
    await fetch(`${base}${route.path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(seal(route.key, { exit_code: 137, host })),
    });
    const raw = (await import("node:fs")).readFileSync(join(dataDir, "store.json"), "utf8");
    assert.ok(!raw.includes(route.key), "route key must not be stored in plaintext");
    assert.ok(!raw.includes(host), "event fields must not be stored in plaintext");
    assert.ok(!raw.includes(route.path.split("/").pop()), "route must not be stored in plaintext");
  } finally {
    app.close();
  }
});

test("a replayed envelope is rejected with 409", async () => {
  const { app, base } = await boot();
  try {
    const route = await createRoute(base);
    const envelope = seal(route.key, { exit_code: 137 });
    const first = await fetch(`${base}${route.path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(envelope),
    });
    assert.equal(first.status, 202);
    const second = await fetch(`${base}${route.path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(envelope),
    });
    assert.equal(second.status, 409);
    assert.equal((await second.json()).error, "replayed");
  } finally {
    app.close();
  }
});

test("a report sealed with another route's key is rejected", async () => {
  const { app, base } = await boot();
  try {
    const mine = await createRoute(base);
    const other = await createRoute(base);
    const response = await fetch(`${base}${mine.path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(seal(other.key, { exit_code: 137 })),
    });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error, "decryption_failed");
  } finally {
    app.close();
  }
});

test("a tampered ciphertext is rejected", async () => {
  const { app, base } = await boot();
  try {
    const route = await createRoute(base);
    const envelope = seal(route.key, { exit_code: 137 });
    envelope.ct = Buffer.from(envelope.ct, "base64");
    envelope.ct[0] ^= 0xff;
    envelope.ct = envelope.ct.toString("base64");
    const response = await fetch(`${base}${route.path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(envelope),
    });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error, "decryption_failed");
  } finally {
    app.close();
  }
});

test("a report with a stale timestamp is rejected, one in the window is accepted", async () => {
  const { app, base } = await boot();
  try {
    const route = await createRoute(base);
    const stale = await send(base, route.path, seal(route.key, {
      exit_code: 137,
      at: new Date(Date.now() - 3_600_000).toISOString(),
    }));
    assert.equal(stale.status, 400);
    assert.equal((await stale.json()).error, "stale_report");
    const fresh = await send(base, route.path, seal(route.key, {
      exit_code: 137,
      at: new Date(Date.now() - 10_000).toISOString(),
    }));
    assert.equal(fresh.status, 202);
  } finally {
    app.close();
  }
});

function send(base, path, envelope) {
  return fetch(`${base}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(envelope),
  });
}

test("admin requires a bearer token and doubles as the console", async () => {
  const { app, base } = await boot();
  try {
    assert.equal((await fetch(`${base}${ADMIN}/endpoints`)).status, 401);
    assert.equal((await fetch(`${base}${ADMIN}/endpoints`, {
      headers: { Authorization: "Bearer nope" },
    })).status, 401);
    const page = await fetch(`${base}${ADMIN}?x=1`, { headers: auth() });
    assert.equal(page.status, 200);
    assert.ok((await page.text()).includes("Nyami webhook endpoints"));
  } finally {
    app.close();
  }
});

test("per-machine enrollment issues one route and key per fingerprint", async () => {
  const { app, base } = await boot();
  try {
    const machine = "0123456789abcdef0123456789abcdef";
    const body = JSON.stringify({ proof: provisionProof(PROVISION), machine, label: "m1" });
    const first = await fetch(`${base}${ENROLL}`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body,
    });
    assert.equal(first.status, 201);
    const created = await first.json();
    assert.match(created.path, /^\/v1\/enroll\/[A-Za-z0-9_-]{20,}$/);
    const second = await fetch(`${base}${ENROLL}`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body,
    });
    assert.equal(second.status, 200);
    const again = await second.json();
    assert.equal(again.path, created.path);
    assert.equal(again.key, created.key);
    assert.equal(again.endpoint_id, created.endpoint_id);

    const report = await fetch(`${base}${created.path}`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(seal(created.key, { exit_code: 137 })),
    });
    assert.equal(report.status, 202);
  } finally {
    app.close();
  }
});

test("machine enrollment rejects a malformed fingerprint", async () => {
  const { app, base } = await boot();
  try {
    const wrong = await fetch(`${base}${ENROLL}`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ proof: provisionProof(PROVISION), machine: "XYZ" }),
    });
    assert.equal(wrong.status, 400);
    assert.equal((await wrong.json()).error, "invalid_machine");
  } finally {
    app.close();
  }
});

test("machine enrollment reuses the route and key for a known fingerprint", async () => {
  const { app, base } = await boot();
  try {
    const body = JSON.stringify({ proof: provisionProof(PROVISION), machine: "abcdefabcdefabcdef" });
    const codes = [];
    for (let index = 0; index < 2; index += 1) {
      const response = await fetch(`${base}${ENROLL}`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body,
      });
      codes.push(response.status);
    }
    assert.deepEqual(codes, [201, 200]);
  } finally {
    app.close();
  }
});

test("a third segment is rejected as not found", async () => {
  const { app, base } = await boot();
  try {
    const route = await createRoute(base);
    const response = await send(base, `${route.path}/extra`, seal(route.key, { exit_code: 137 }));
    assert.equal(response.status, 404);
  } finally {
    app.close();
  }
});

test("event retention keeps the newest events and a monotonic seq", async () => {
  const { app, base } = await boot({ trustProxy: true });
  try {
    const route = await createRoute(base);
    for (let index = 0; index < 57; index += 1) {
      const response = await fetch(`${base}${route.path}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Forwarded-For": `10.1.0.${index}` },
        body: JSON.stringify(seal(route.key, { exit_code: 100 + index })),
      });
      assert.equal(response.status, 202, `event ${index} rejected`);
    }
    const listed = await fetch(`${base}${ADMIN}/events?limit=500`, { headers: auth() });
    const { events } = await listed.json();
    assert.equal(events.length, 50);
    const seqs = events.map((event) => event.seq);
    assert.equal(new Set(seqs).size, seqs.length, "seq must be unique");
    assert.equal(seqs[0], 56, "newest event first");
    assert.equal(events[0].exit_code, 156);
    assert.equal(events.at(-1).exit_code, 107);
    const seq = [...seqs].sort((a, b) => a - b);
    assert.deepEqual(seq, seq.map((_, index) => index + 7));
  } finally {
    app.close();
  }
});

test("the console can display each endpoint's full webhook URL, encrypted at rest", async () => {
  const { app, base, dataDir } = await boot();
  try {
    const route = await createRoute(base, "url-test");
    const listed = await fetch(`${base}${ADMIN}/endpoints`, { headers: auth() });
    const { endpoints } = await listed.json();
    assert.equal(endpoints[0].route, route.path);
    const raw = (await import("node:fs")).readFileSync(join(dataDir, "store.json"), "utf8");
    assert.ok(!raw.includes(route.path.split("/").pop()), "route must be encrypted on disk");
  } finally {
    app.close();
  }
});

test("revoking an endpoint makes its route 404 and hides it from the console", async () => {
  const { app, base } = await boot();
  try {
    const route = await createRoute(base);
    const revoked = await fetch(`${base}${ADMIN}/endpoints/${route.endpoint_id}/revoke`, {
      method: "POST",
      headers: auth(),
    });
    assert.equal(revoked.status, 200);
    const after = await send(base, route.path, seal(route.key, { exit_code: 137 }));
    assert.equal(after.status, 404);
    const listed = await fetch(`${base}${ADMIN}/endpoints`, { headers: auth() });
    const { endpoints } = await listed.json();
    assert.ok(endpoints[0].revoked_at);
    assert.ok(!("key" in endpoints[0]));
  } finally {
    app.close();
  }
});

test("the console route is local only unless explicitly opened", async () => {
  const { app, base } = await boot();
  const port = app.address().port;
  try {
    const remote = await rawGet(port, "/h5nq7w2cb", "reports.example.com");
    assert.equal(remote.status, 401);
    assert.equal(JSON.parse(remote.body).error, "console_local_only");
    const local = await rawGet(port, "/h5nq7w2cb", "127.0.0.1:8787");
    assert.equal(local.status, 200);
    const openApp = await boot({ allowConsoleRemote: true });
    try {
      const open = await rawGet(openApp.app.address().port, "/h5nq7w2cb", "reports.example.com");
      assert.equal(open.status, 200);
    } finally {
      openApp.app.close();
    }
  } finally {
    app.close();
  }
});

function rawGet(port, path, host) {
  return new Promise((resolve, reject) => {
    const request = httpRequest({
      host: "127.0.0.1",
      port,
      path,
      method: "GET",
      headers: { Host: host, Authorization: `Bearer ${TOKEN}` },
    }, (response) => {
      let body = "";
      response.setEncoding("utf8");
      response.on("data", (chunk) => { body += chunk; });
      response.on("end", () => resolve({ status: response.statusCode, body }));
    });
    request.on("error", reject);
    request.end();
  });
}

test("oversized bodies are rejected with 413", async () => {
  const { app, base } = await boot();
  try {
    const route = await createRoute(base);
    const response = await fetch(`${base}${route.path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ exit_code: 137, pad: "a".repeat(9000) }),
    });
    assert.equal(response.status, 413);
  } finally {
    app.close();
  }
});

test("non-POST is rejected with 405 plus Allow", async () => {
  const { app, base } = await boot();
  try {
    const route = await createRoute(base);
    const response = await fetch(`${base}${route.path}`);
    assert.equal(response.status, 405);
    assert.equal(response.headers.get("allow"), "POST");
  } finally {
    app.close();
  }
});

test("ingest records the event with the master key's derived event key, not the master key", async () => {
  const dataDir = mkdtempSync(join(tmpdir(), "nyami-unit-"));
  const masterKey = randomBytes(32);
  const app = createApp({
    masterKey,
    dataDir,
    enrollBase: ENROLL,
    adminBase: ADMIN,
    adminToken: TOKEN,
    provisionSecret: PROVISION,
  });
  const base = await new Promise((resolve) => {
    app.listen(0, "127.0.0.1", () => resolve(`http://127.0.0.1:${app.address().port}`));
  });
  try {
    const route = await createRoute(base);
    await send(base, route.path, seal(route.key, { exit_code: 137 }));
    const state = JSON.parse((await import("node:fs")).readFileSync(join(dataDir, "store.json"), "utf8"));
    const eventKey = deriveEventKey(masterKey);
    const plain = JSON.parse(decrypt(eventKey, state.events[0].payload_enc));
    assert.equal(plain.exit_code, 137);
    assert.throws(() => decrypt(masterKey, state.events[0].payload_enc), "master key must not decrypt events");
  } finally {
    app.close();
  }
});
