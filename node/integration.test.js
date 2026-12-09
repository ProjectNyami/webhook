import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { randomBytes } from "node:crypto";

const PYTHON = process.env.NYAMI_TEST_PYTHON || "python";
const SERVER_DIR = fileURLToPath(new URL(".", import.meta.url));
const CLIENT = process.env.NYAMI_TEST_CLIENT
  || fileURLToPath(new URL("../client/nyami_client.py", import.meta.url));

const { createApp } = await import("./server.js");

const ENROLL = "/v1/enroll";
const ADMIN = "/h5nq7w2cb";
const TOKEN = "integration-admin-token-0123456789";
const PROVISION = "integration-provision-secret-0123456789abcdefghijklmnop";

function pythonReady() {
  if (!existsSync(CLIENT)) {
    return false;
  }
  const probe = spawnSync(PYTHON, ["-I", "-c",
    "import cryptography.hazmat.primitives.ciphers.aead"], { encoding: "utf8" });
  return probe.status === 0;
}

const READY = pythonReady();
const SKIP = READY
  ? false
  : `set NYAMI_TEST_PYTHON to a Python 3 with 'cryptography' and '../client/nyami_client.py' present`;

function startServer() {
  const dataDir = mkdtempSync(join(tmpdir(), "nyami-integration-"));
  const app = createApp({
    masterKey: randomBytes(32),
    dataDir,
    enrollBase: ENROLL,
    adminBase: ADMIN,
    adminToken: TOKEN,
    provisionSecret: PROVISION,
  });
  return new Promise((resolve) => {
    app.listen(0, "127.0.0.1", () =>
      resolve({ app, base: `http://127.0.0.1:${app.address().port}`, dataDir }));
  });
}

function runClient(args, env = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(PYTHON, ["-I", CLIENT, ...args], {
      cwd: SERVER_DIR,
      env: { ...process.env, ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => { stdout += chunk; });
    child.stderr.on("data", (chunk) => { stderr += chunk; });
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`client timed out; stderr: ${stderr}`));
    }, 30_000);
    child.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.on("exit", (code) => {
      clearTimeout(timer);
      resolve({ code, stdout: stdout.trim(), stderr: stderr.trim() });
    });
  });
}

test("the reference client enrolls and the report reaches the admin API", { skip: SKIP }, async () => {
  const { app, base } = await startServer();
  try {
    const run = await runClient(["--origin", base, "--provision-secret", PROVISION, "--label", "integration"]);
    assert.equal(run.code, 0, run.stderr);
    const result = JSON.parse(run.stdout);
    assert.equal(result.ok, true);
    assert.match(result.path, /^\/v1\/enroll\/[A-Za-z0-9_-]{20,}$/);
    const listed = await fetch(`${base}${ADMIN}/events`, {
      headers: { Authorization: `Bearer ${TOKEN}` },
    });
    assert.equal(listed.status, 200);
    const { events } = await listed.json();
    assert.equal(events.length, 1);
    assert.equal(events[0].exit_code, 137);
    assert.equal(events[0].endpoint_id, result.endpoint_id);
  } finally {
    app.close();
  }
});

test("the client fails against a wrong provisioning secret and never enrolls", { skip: SKIP }, async () => {
  const { app, base } = await startServer();
  try {
    const run = await runClient(["--origin", base, "--provision-secret", "0".repeat(64)]);
    assert.notEqual(run.code, 0);
    assert.match(run.stderr, /enrollment returned HTTP 401/);
    const listed = await fetch(`${base}${ADMIN}/endpoints`, {
      headers: { Authorization: `Bearer ${TOKEN}` },
    });
    const { endpoints } = await listed.json();
    assert.equal(endpoints.length, 0);
  } finally {
    app.close();
  }
});

test("a saved credential file reuses the route without re-enrolling", { skip: SKIP }, async () => {
  const { app, base } = await startServer();
  const credentials = join(mkdtempSync(join(tmpdir(), "nyami-cred-")), "cred.json");
  try {
    const first = await runClient(["--origin", base, "--provision-secret", PROVISION, "--save", credentials]);
    assert.equal(first.code, 0, first.stderr);
    const second = await runClient(["--origin", base, "--credentials", credentials]);
    assert.equal(second.code, 0, second.stderr);
    const listed = await fetch(`${base}${ADMIN}/events`, {
      headers: { Authorization: `Bearer ${TOKEN}` },
    });
    const { events } = await listed.json();
    assert.equal(events.length, 2);
    assert.equal(events[0].endpoint_id, events[1].endpoint_id);
  } finally {
    app.close();
  }
});
