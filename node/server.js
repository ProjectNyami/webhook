import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { ADMIN_PAGE } from "./admin-page.js";
import {
  decodeMasterKey,
  decrypt,
  digest,
  newAdminToken,
  newRouteKey,
  newRouteId,
  safeEqual,
  Store,
} from "./store.js";

const MAX_BODY_BYTES = 8 * 1024;
const MAX_PER_IP_WINDOW = 20;
const MAX_ADMIN_PER_IP_WINDOW = 30;
const MAX_ENROLL_PER_IP_WINDOW = 5;
const IP_WINDOW_MS = 60_000;
const PROVISION_MARKER = "nyami-provision-v1";

const DEFAULT_ENROLL = "/v1/enroll";
const DEFAULT_ADMIN = "/h5nq7w2cb";

function pathPattern(base) {
  const escaped = base.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`^${escaped}/[A-Za-z0-9_-]{8,128}$`);
}

function enrollmentBaseAllowed(value) {
  return /^(\/[A-Za-z0-9_-]{1,128})+$/.test(value);
}

function env(name, fallback) {
  const value = process.env[name];
  return value === undefined || value === "" ? fallback : value;
}

function respond(response, status, body, extraHeaders = {}) {
  const text = JSON.stringify(body);
  response.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Length": Buffer.byteLength(text),
    ...extraHeaders,
  });
  response.end(text);
}

const TRUST_PROXY = /^(1|true|yes)$/i.test(process.env.TRUST_PROXY || "");

function clientAddress(request, trustProxy) {
  if (trustProxy) {
    const forwarded = request.headers["x-forwarded-for"];
    if (typeof forwarded === "string") {
      const first = forwarded.split(",")[0].trim();
      if (first !== "") {
        return first;
      }
    }
  }
  return request.socket.remoteAddress || "unknown";
}

function createRateLimiter(max, windowMs) {
  const buckets = new Map();
  return (key) => {
    const now = Date.now();
    if (buckets.size > 4096) {
      for (const [existing, bucket] of buckets) {
        if (now - bucket.start >= windowMs) {
          buckets.delete(existing);
        }
      }
    }
    const bucket = buckets.get(key);
    if (!bucket || now - bucket.start >= windowMs) {
      buckets.set(key, { start: now, count: 1 });
      return true;
    }
    bucket.count += 1;
    return bucket.count <= max;
  };
}

function readJsonBody(request, response) {
  return new Promise((resolve) => {
    let size = 0;
    const chunks = [];
    let settled = false;
    const finish = (value) => {
      if (!settled) {
        settled = true;
        resolve(value);
      }
    };
    request.on("data", (chunk) => {
      if (settled) {
        return;
      }
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        respond(response, 413, { ok: false, error: "body_too_large" });
        finish({ handled: true });
        request.resume();
        return;
      }
      chunks.push(chunk);
    });
    request.on("end", () => {
      if (settled) {
        return;
      }
      if (chunks.length === 0) {
        finish({ error: "empty_body" });
        return;
      }
      try {
        finish({ value: JSON.parse(Buffer.concat(chunks).toString("utf8")) });
      } catch (error) {
        finish({ error: "invalid_json" });
      }
    });
    request.on("error", () => finish({ error: "read_failed" }));
  });
}

function validatePath(name, value) {
  if (!/^\/[A-Za-z0-9_-]{8,128}$/.test(value)) {
    throw new Error(
      `${name} ${JSON.stringify(value)} must be "/" followed by 8-128 characters of ` +
        "[A-Za-z0-9_-]",
    );
  }
  return value;
}

function validateConfig(overrides) {
  const enrollRaw = env("NYAMI_ENROLL_PATH", overrides.enrollBase ?? DEFAULT_ENROLL);
  if (!enrollmentBaseAllowed(enrollRaw)) {
    throw new Error(
      `NYAMI_ENROLL_PATH ${JSON.stringify(enrollRaw)} must be one or more segments, each "/" plus ` +
        "1-128 characters of [A-Za-z0-9_-], for example /v1/enroll",
    );
  }
  const enrollBase = enrollRaw;
  const adminBase = validatePath("NYAMI_ADMIN_PATH", env("NYAMI_ADMIN_PATH", overrides.adminBase ?? DEFAULT_ADMIN));
  if (adminBase === enrollBase) {
    throw new Error(
      "NYAMI_ENROLL_PATH and NYAMI_ADMIN_PATH must differ; both are served by the same process",
    );
  }
  let adminToken = env("NYAMI_ADMIN_TOKEN", overrides.adminToken ?? "");
  if (adminToken === "") {
    adminToken = newAdminToken();
    process.stderr.write(
      "[webhook] NYAMI_ADMIN_TOKEN was not set; generated an ephemeral token for this " +
        `process only: ${adminToken}\n[webhook] set NYAMI_ADMIN_TOKEN to keep it across restarts\n`,
    );
  }
  if (adminToken.length < 16) {
    throw new Error(
      `NYAMI_ADMIN_TOKEN is ${adminToken.length} characters; use at least 16, ideally 32`,
    );
  }
  const allowOpenEnrollment =
    overrides.allowOpenEnrollment === undefined
      ? /^(1|true|yes)$/i.test(process.env.NYAMI_ALLOW_OPEN_ENROLLMENT || "")
      : overrides.allowOpenEnrollment === true;
  let provisionSecret = env("NYAMI_PROVISION_SECRET", overrides.provisionSecret ?? "");
  if (provisionSecret === "" && !allowOpenEnrollment) {
    throw new Error(
      "NYAMI_PROVISION_SECRET is not set; enrollment would be open to anyone. Set it to a " +
        "random 32+ character value and build clients with the same value, or set " +
        "NYAMI_ALLOW_OPEN_ENROLLMENT=1 deliberately",
    );
  }
  if (provisionSecret.length > 0 && provisionSecret.length < 32) {
    throw new Error(
      `NYAMI_PROVISION_SECRET is ${provisionSecret.length} characters; use at least 32`,
    );
  }
  const port = Number(env("PORT", overrides.port ?? 8787));
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`PORT ${JSON.stringify(process.env.PORT)} is not an integer between 1 and 65535`);
  }
  const host = env("HOST", overrides.host ?? "127.0.0.1");
  const trustProxy =
    overrides.trustProxy === undefined ? TRUST_PROXY : overrides.trustProxy === true;
  const allowPlaintextIngest =
    overrides.allowPlaintextIngest === undefined
      ? !/^(1|true|yes)$/i.test(process.env.NYAMI_REQUIRE_ENCRYPTED || "")
      : overrides.allowPlaintextIngest === true;
  return {
    enrollBase,
    adminBase,
    adminToken,
    provisionSecret,
    port,
    host,
    trustProxy,
    allowPlaintextIngest,
  };
}

function provisionProof(secret) {
  return createHash("sha256").update(`${PROVISION_MARKER}\n${secret}`, "utf8").digest("hex");
}

export { provisionProof, validateConfig };

export function createApp({
  masterKey,
  dataDir,
  enrollBase,
  adminBase,
  adminToken,
  provisionSecret = "",
  trustProxy = false,
  allowConsoleRemote = false,
  allowPlaintextIngest = true,
}) {
  const store = new Store({ masterKey, dataDir });
  store.load();
  const allowIp = createRateLimiter(MAX_PER_IP_WINDOW, IP_WINDOW_MS);
  const allowAdminIp = createRateLimiter(MAX_ADMIN_PER_IP_WINDOW, IP_WINDOW_MS);
  const allowEnrollIp = createRateLimiter(MAX_ENROLL_PER_IP_WINDOW, IP_WINDOW_MS);
  const openEnrollment = provisionSecret === "";

  function routeFor(request) {
    const url = new URL(request.url || "/", "http://localhost");
    let path = url.pathname;
    if (path.length > 1 && path.endsWith("/")) {
      path = path.slice(0, -1);
    }
    return { url, path, segments: path.split("/").filter((part) => part !== "") };
  }

  async function handleEnroll(request, response) {
    const machineEnroll =
      request.method === "POST" && request.headers["x-nyami-mode"] === "machine";
    if (!machineEnroll && !allowEnrollIp(clientAddress(request, trustProxy))) {
      respond(response, 429, { ok: false, error: "rate_limited" });
      return;
    }
    if (request.method !== "POST") {
      respond(response, 405, { ok: false, error: "method_not_allowed" }, { Allow: "POST" });
      return;
    }
    const body = await readJsonBody(request, response);
    if (body.handled) {
      return;
    }
    if (body.error && body.error !== "empty_body") {
      respond(response, 400, { ok: false, error: body.error });
      return;
    }
    if (body.value && typeof body.value === "object" && body.value.machine !== undefined) {
      if (!allowEnrollIp(clientAddress(request, trustProxy))) {
        respond(response, 429, { ok: false, error: "rate_limited" });
        return;
      }
      issueMachineEndpoint(request, response, body);
      return;
    }
    const proof = body.value && body.value.proof;
    if (!openEnrollment) {
      if (typeof proof !== "string" || !safeEqual(proof, provisionProof(provisionSecret))) {
        respond(response, 401, { ok: false, error: "unauthorized" });
        return;
      }
    }
    const label = body.value && typeof body.value.label === "string" ? body.value.label : "";
    const created = store.createRoute(label);
    if (created.error) {
      respond(response, 503, { ok: false, error: "capacity" });
      return;
    }
    respond(response, 201, {
      ok: true,
      endpoint_id: created.id,
      path: `${enrollBase}/${created.route}`,
      key: created.key,
      algorithm: "aes-256-gcm",
    });
  }

  function issueMachineEndpoint(request, response, body) {
    const value = body.value && typeof body.value === "object" ? body.value : {};
    if (!openEnrollment) {
      if (typeof value.proof !== "string" || !safeEqual(value.proof, provisionProof(provisionSecret))) {
        respond(response, 401, { ok: false, error: "unauthorized" });
        return;
      }
    }
    if (typeof value.machine !== "string" || !/^[0-9a-f]{16,64}$/.test(value.machine)) {
      respond(response, 400, { ok: false, error: "invalid_machine" });
      return;
    }
    const label = typeof value.label === "string" ? value.label : "";
    const issued = store.issueMachineEndpoint(value.machine, label);
    if (issued.error) {
      respond(response, 503, { ok: false, error: "capacity" });
      return;
    }
    respond(response, issued.created ? 201 : 200, {
      ok: true,
      endpoint_id: issued.id,
      path: `${enrollBase}/${issued.route}`,
      key: issued.key,
      algorithm: "aes-256-gcm",
    });
  }

  async function handleIngest(request, response, route) {
    if (!allowIp(clientAddress(request, trustProxy))) {
      respond(response, 429, { ok: false, error: "rate_limited" });
      return;
    }
    if (request.method !== "POST") {
      respond(response, 405, { ok: false, error: "method_not_allowed" }, { Allow: "POST" });
      return;
    }
    const endpoint = store.findEndpointByRoute(route);
    if (!endpoint) {
      respond(response, 404, { ok: false, error: "not_found" });
      return;
    }
    const body = await readJsonBody(request, response);
    if (body.handled) {
      return;
    }
    if (body.error) {
      respond(response, 400, { ok: false, error: body.error });
      return;
    }
    const envelope = body.value;
    const encrypted =
      envelope &&
      typeof envelope === "object" &&
      envelope.alg === "AES-256-GCM";
    if (!encrypted && !allowPlaintextIngest) {
      respond(response, 400, { ok: false, error: "unencrypted_report_rejected" });
      return;
    }
    let result;
    if (!encrypted) {
      result = store.recordEvent(endpoint, body.value, { requireNonce: false });
    } else {
      if (typeof envelope.nonce !== "string" || typeof envelope.ct !== "string") {
        respond(response, 400, { ok: false, error: "unencrypted_report_rejected" });
        return;
      }
      let report;
      try {
        const key = store.routeKey(endpoint);
        const raw = Buffer.from(envelope.ct, "base64");
        if (raw.length < 17) {
          respond(response, 400, { ok: false, error: "decryption_failed" });
          return;
        }
        report = JSON.parse(decrypt(key, {
          n: envelope.nonce,
          t: raw.subarray(raw.length - 16).toString("base64"),
          c: raw.subarray(0, raw.length - 16).toString("base64"),
        }));
      } catch (error) {
        respond(response, 400, { ok: false, error: "decryption_failed" });
        return;
      }
      result = store.recordEvent(endpoint, report);
    }
    if (result.error) {
      respond(response, result.error === "replayed" ? 409 : 400, {
        ok: false,
        error: result.error,
      });
      return;
    }
    respond(response, 202, { ok: true, endpoint_id: endpoint.id });
  }

  function authorized(request) {
    const header = request.headers.authorization || "";
    const prefix = "Bearer ";
    if (!header.startsWith(prefix)) {
      return false;
    }
    return safeEqual(header.slice(prefix.length), adminToken);
  }

  async function handleAdmin(request, response, segments) {
    if (!allowAdminIp(clientAddress(request, trustProxy))) {
      respond(response, 429, { ok: false, error: "rate_limited" });
      return;
    }
    if (!authorized(request)) {
      respond(response, 401, { ok: false, error: "unauthorized" });
      return;
    }
    const route = segments.length === 0 ? "/" : `/${segments.join("/")}`;
    if (route === "/endpoints" && request.method === "GET") {
      respond(response, 200, { ok: true, endpoints: store.listEndpoints(enrollBase) });
      return;
    }
    if (route === "/endpoints" && request.method === "POST") {
      const body = await readJsonBody(request, response);
      if (body.handled) {
        return;
      }
      if (body.error && body.error !== "empty_body") {
        respond(response, 400, { ok: false, error: body.error });
        return;
      }
      const label = body.value && typeof body.value.label === "string" ? body.value.label : "";
      const created = store.createRoute(label);
      if (created.error) {
        respond(response, 503, { ok: false, error: "capacity" });
        return;
      }
      respond(response, 201, {
        ok: true,
        endpoint: { id: created.id, label: created.label },
        path: `${enrollBase}/${created.route}`,
        key: created.key,
        algorithm: "aes-256-gcm",
      });
      return;
    }
    const revoke = route.match(/^\/endpoints\/(\d{1,10})\/revoke$/);
    if (revoke && request.method === "POST") {
      const ok = store.revokeEndpoint(Number(revoke[1]));
      respond(response, ok ? 200 : 404, { ok });
      return;
    }
    if (route === "/events" && request.method === "GET") {
      const limit = Number(new URL(request.url || "/", "http://localhost").searchParams.get("limit") || "100");
      respond(response, 200, { ok: true, events: store.listEvents(limit) });
      return;
    }
    respond(response, 404, { ok: false, error: "not_found" });
  }

  function consoleAllowed(request) {
    if (allowConsoleRemote || process.env.NYAMI_CONSOLE_OPEN === "1") {
      return true;
    }
    const host = request.headers.host || "";
    const name = host.startsWith("[") ? host.slice(0, host.indexOf("]") + 1) : host.split(":")[0];
    return name === "localhost" || name === "127.0.0.1" || name === "[::1]";
  }

  function serveConsole(request, response) {
    if (!consoleAllowed(request)) {
      respond(response, 401, { ok: false, error: "console_local_only" });
      return;
    }
    if (!authorized(request)) {
      respond(response, 401, { ok: false, error: "unauthorized" });
      return;
    }
    response.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy":
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; " +
        "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; " +
        "frame-ancestors 'none'",
      "X-Frame-Options": "DENY",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    });
    response.end(ADMIN_PAGE);
  }

  return createServer((request, response) => {
    const { path, segments } = routeFor(request);
    let promise;
    if (path === enrollBase) {
      promise = Promise.resolve(handleEnroll(request, response));
    } else if (path.startsWith(`${enrollBase}/`)) {
      const remainder = segments.slice(enrollBase.split("/").filter(Boolean).length);
      if (remainder.length !== 1) {
        respond(response, 404, { ok: false, error: "not_found" });
        return;
      }
      promise = handleIngest(request, response, remainder[0]);
    } else if (path === adminBase) {
      if (request.method === "GET") {
        serveConsole(request, response);
      } else {
        respond(response, 401, { ok: false, error: "unauthorized" });
      }
      return;
    } else if (path.startsWith(`${adminBase}/`)) {
      promise = handleAdmin(request, response, segments.slice(adminBase.split("/").filter(Boolean).length));
    } else {
      respond(response, 404, { ok: false, error: "not_found" });
      return;
    }
    promise.catch(() => {
      if (!response.headersSent) {
        respond(response, 500, { ok: false, error: "internal_error" });
      } else {
        response.destroy();
      }
    });
  });
}

export function start(overrides = {}) {
  const config = validateConfig(overrides);
  const masterKey = decodeMasterKey(env("NYAMI_MASTER_KEY", overrides.masterKey ?? ""));
  const dataDir = env("NYAMI_DATA_DIR", overrides.dataDir ?? "./data");
  const server = createApp({
    masterKey,
    dataDir,
    enrollBase: config.enrollBase,
    adminBase: config.adminBase,
    adminToken: config.adminToken,
    provisionSecret: config.provisionSecret,
    trustProxy: config.trustProxy,
    allowPlaintextIngest: config.allowPlaintextIngest,
  });
  server.listen(config.port, config.host, () => {
    process.stdout.write(
      `[webhook] listening on http://${config.host}:${config.port}\n` +
        `[webhook] enroll base ${config.enrollBase}\n` +
        `[webhook] admin base ${config.adminBase}\n` +
        `[webhook] ingest: POST /<route>/<id>, routes are issued by enrollment\n` +
        `[webhook] enrollment ${config.provisionSecret === "" ? "OPEN" : "requires provisioning proof"}\n` +
        `[webhook] data dir ${dataDir}\n` +
        `[webhook] trust proxy ${config.trustProxy}\n`,
    );
  });
  return server;
}

if (process.argv[1] && process.argv[1].endsWith("server.js")) {
  start();
}
