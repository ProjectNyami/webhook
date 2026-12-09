import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createCipheriv, randomBytes } from "node:crypto";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import test from "node:test";

const PHP = process.env.NYAMI_TEST_PHP || "php";
const PHP_EXT = process.env.NYAMI_TEST_PHP_EXT || "";
const PHP_EXT_ARGS = PHP_EXT === "" ? [] : ["-d", `extension_dir=${PHP_EXT}`];
const PHP_ENV_ARGS = PHP_EXT === "" ? ["-d", "extension=openssl"] : ["-d", "extension=openssl"];
const SERVER_DIR = fileURLToPath(new URL(".", import.meta.url));
const ADMIN = "/h5nq7w2cb";
const ENROLL = "/v1/enroll";
const TOKEN = "php-admin-token-0123456789abcdef";
const PROVISION = "php-provision-secret-0123456789abcdefghijklmnopqrstuv";
const MARKER = "nyami-provision-v1";

function proof(secret) {
  return createHash("sha256").update(`${MARKER}\n${secret}`, "utf8").digest("hex");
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

function startPhp(env) {
  return new Promise(async (resolve, reject) => {
    const port = await new Promise((done) => {
      const probe = createServer();
      probe.listen(0, "127.0.0.1", () => {
        const chosen = probe.address().port;
        probe.close(() => done(chosen));
      });
    });
    const child = spawn(PHP, [...PHP_EXT_ARGS, ...PHP_ENV_ARGS, "-d", "display_errors=0",
      "-S", `127.0.0.1:${port}`, "server.php"], {
      cwd: SERVER_DIR,
      env: { ...process.env, ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let noise = "";
    child.stdout.on("data", (chunk) => { noise += chunk; });
    child.stderr.on("data", (chunk) => { noise += chunk; });
    child.on("error", reject);
    const deadline = Date.now() + 10_000;
    const poll = async () => {
      try {
        const response = await fetch(`http://127.0.0.1:${port}${ENROLL}`, { method: "GET" });
        if (response.status) {
          resolve({ child, base: `http://127.0.0.1:${port}`, noise: () => noise });
          return;
        }
      } catch (error) {
        noise += String(error);
      }
      if (Date.now() > deadline) {
        reject(new Error(`php -S did not start: ${noise}`));
        return;
      }
      setTimeout(poll, 100);
    };
    poll();
  });
}

function boot(overrides = {}) {
  const dataDir = mkdtempSync(join(tmpdir(), "nyami-php-test-"));
  return {
    dataDir,
    env: {
      NYAMI_MASTER_KEY: randomBytes(32).toString("base64"),
      NYAMI_ADMIN_TOKEN: TOKEN,
      NYAMI_PROVISION_SECRET: PROVISION,
      NYAMI_ENROLL_PATH: ENROLL,
      NYAMI_ADMIN_PATH: ADMIN,
      NYAMI_DATA_DIR: dataDir,
      ...overrides,
    },
  };
}

test("php: enrollment, sealed ingest, admin read", async () => {
  const { env } = boot();
  const { child, base } = await startPhp(env);
  try {
    const enrolled = await fetch(`${base}${ENROLL}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ proof: proof(PROVISION), label: "php-unit" }),
    });
    assert.equal(enrolled.status, 201);
    const route = await enrolled.json();
    assert.match(route.path, /^\/v1\/enroll\/[A-Za-z0-9_-]{20,}$/);

    const sealed = await fetch(`${base}${route.path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(seal(route.key, { exit_code: 137, reason: "guard_termination" })),
    });
    assert.equal(sealed.status, 202);

    const events = await fetch(`${base}${ADMIN}/events`, {
      headers: { Authorization: `Bearer ${TOKEN}` },
    });
    assert.equal(events.status, 200);
    const { events: listed } = await events.json();
    assert.equal(listed.length, 1);
    assert.equal(listed[0].exit_code, 137);
  } finally {
    child.kill();
  }
});

test("php: wrong proof is refused and a plaintext report is accepted by default", async () => {
  const { env } = boot();
  const { child, base } = await startPhp(env);
  try {
    const wrong = await fetch(`${base}${ENROLL}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ proof: "0".repeat(64) }),
    });
    assert.equal(wrong.status, 401);

    const enrolled = await fetch(`${base}${ENROLL}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ proof: proof(PROVISION) }),
    });
    const route = await enrolled.json();
    const plaintext = await fetch(`${base}${route.path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ event: "nyami_kill", exit_code: 137, reason: "guard_termination" }),
    });
    assert.equal(plaintext.status, 202);
  } finally {
    child.kill();
  }
});

test("php: the store holds no plaintext key or payload", async () => {
  const { env, dataDir } = boot();
  const { child, base } = await startPhp(env);
  try {
    const enrolled = await fetch(`${base}${ENROLL}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ proof: proof(PROVISION) }),
    });
    const route = await enrolled.json();
    const host = "php-host-should-not-appear";
    await fetch(`${base}${route.path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(seal(route.key, { exit_code: 137, host })),
    });
    const raw = readFileSync(join(dataDir, "store.json"), "utf8");
    assert.ok(!raw.includes(route.key));
    assert.ok(!raw.includes(host));
    assert.ok(!raw.includes(route.path.split("/").pop()));
  } finally {
    child.kill();
  }
});

test("php: encryption can be required, rejecting plaintext", async () => {
  const { env } = boot({ NYAMI_REQUIRE_ENCRYPTED: "1" });
  const { child, base } = await startPhp(env);
  try {
    const enrolled = await fetch(`${base}${ENROLL}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ proof: proof(PROVISION) }),
    });
    const route = await enrolled.json();
    const plaintext = await fetch(`${base}${route.path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ exit_code: 137 }),
    });
    assert.equal(plaintext.status, 400);
    assert.equal((await plaintext.json()).error, "unencrypted_report_rejected");
  } finally {
    child.kill();
  }
});

test("php: the console list exposes the full webhook URL", async () => {
  const { env } = boot();
  const { child, base } = await startPhp(env);
  try {
    await fetch(`${base}${ENROLL}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ proof: proof(PROVISION), label: "console" }),
    });
    const listed = await fetch(`${base}${ADMIN}/endpoints`, {
      headers: { Authorization: `Bearer ${TOKEN}` },
    });
    const { endpoints } = await listed.json();
    assert.match(endpoints[0].route, /^\/v1\/enroll\/[A-Za-z0-9_-]{20,}$/);
  } finally {
    child.kill();
  }
});

test("php: revoke stops the route", async () => {
  const { env } = boot();
  const { child, base } = await startPhp(env);
  try {
    const enrolled = await fetch(`${base}${ENROLL}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ proof: proof(PROVISION) }),
    });
    const route = await enrolled.json();
    const revoked = await fetch(`${base}${ADMIN}/endpoints/${route.endpoint_id}/revoke`, {
      method: "POST",
      headers: { Authorization: `Bearer ${TOKEN}` },
    });
    assert.equal(revoked.status, 200);
    const after = await fetch(`${base}${route.path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(seal(route.key, { exit_code: 137 })),
    });
    assert.equal(after.status, 404);
  } finally {
    child.kill();
  }
});
