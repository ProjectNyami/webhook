import {
  createCipheriv,
  createDecipheriv,
  createHash,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";

const STORE_VERSION = 2;
const MAX_EVENTS = 500;
const MAX_EVENTS_PER_ENDPOINT = 50;
const MAX_ENDPOINTS = 10000;
const MAX_NONCES = 64;
const MAX_LABEL = 64;
const MAX_HOST = 128;
const MAX_PLATFORM = 32;
const MAX_BUILD_ID = 64;
const MAX_CLOCK_SKEW_SECONDS = 300;
const EVENT_KEY_INFO = "nyami-event-v1";

const REASON_VALUES = new Set(["unhandled_exception", "guard_termination", "unknown"]);

export function decodeMasterKey(value) {
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error(
      "NYAMI_MASTER_KEY is not set; run `npm run init` to create one, or pass " +
        "32 random bytes as base64 or 64 hex characters",
    );
  }
  const text = value.trim();
  let key;
  if (/^[0-9a-fA-F]{64}$/.test(text)) {
    key = Buffer.from(text, "hex");
  } else {
    key = Buffer.from(text, "base64");
    if (key.length !== 32) {
      key = Buffer.from(text, "base64url");
    }
  }
  if (key.length !== 32) {
    throw new Error(
      `NYAMI_MASTER_KEY decodes to ${key.length} bytes; it must decode to exactly 32. ` +
        "Generate one with `npm run init` or node -e \"console.log(require('crypto').randomBytes(32).toString('base64'))\"",
    );
  }
  return key;
}

export function digest(value) {
  return createHash("sha256").update(String(value), "utf8").digest();
}

export function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }
  return timingSafeEqual(digest(a), digest(b));
}

export function newRouteId() {
  return randomBytes(24).toString("base64url");
}

export function newRouteKey() {
  return randomBytes(32);
}

export function newAdminToken() {
  return randomBytes(32).toString("base64url");
}

export function encrypt(key, plaintext) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  return {
    n: nonce.toString("base64"),
    t: cipher.getAuthTag().toString("base64"),
    c: ciphertext.toString("base64"),
  };
}

export function decrypt(key, record) {
  if (
    !record ||
    typeof record.n !== "string" ||
    typeof record.t !== "string" ||
    typeof record.c !== "string"
  ) {
    throw new Error("encrypted record is malformed; restore it from a backup");
  }
  const nonce = Buffer.from(record.n, "base64");
  const tag = Buffer.from(record.t, "base64");
  if (nonce.length !== 12 || tag.length !== 16) {
    throw new Error("encrypted record has an invalid nonce or tag length");
  }
  const decipher = createDecipheriv("aes-256-gcm", key, nonce);
  decipher.setAuthTag(tag);
  return Buffer.concat([
    decipher.update(Buffer.from(record.c, "base64")),
    decipher.final(),
  ]).toString("utf8");
}

export function deriveEventKey(masterKey) {
  return Buffer.from(hkdfSync("sha256", masterKey, Buffer.alloc(0), EVENT_KEY_INFO, 32));
}

function clampString(value, limit) {
  if (typeof value !== "string") {
    return "";
  }
  return value.slice(0, limit);
}

function nonceBytes(value) {
  if (typeof value !== "string" || value.length < 16 || value.length > 64) {
    return null;
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value)) {
    return null;
  }
  const decoded = Buffer.from(value, "base64");
  return decoded.length === 16 ? decoded : null;
}

export function normalizeEvent(raw, { requireNonce = true } = {}) {
  if (!raw || typeof raw !== "object") {
    return { error: "invalid_event" };
  }
  let nonce = raw.nonce;
  if (nonce === undefined && !requireNonce) {
    nonce = randomBytes(16).toString("base64");
  }
  if (!nonceBytes(nonce)) {
    return { error: requireNonce ? "invalid_nonce" : "invalid_event" };
  }
  if (!Number.isInteger(raw.exit_code) || raw.exit_code < 0 || raw.exit_code > 4294967295) {
    return { error: "invalid_event" };
  }
  let at = Date.now();
  if (raw.at !== undefined) {
    if (typeof raw.at !== "string") {
      return { error: "invalid_event" };
    }
    at = Date.parse(raw.at);
    if (Number.isNaN(at)) {
      return { error: "invalid_event" };
    }
    if (Math.abs(Date.now() - at) > MAX_CLOCK_SKEW_SECONDS * 1000) {
      return { error: "stale_report" };
    }
  }
  return {
    value: {
      nonce,
      exit_code: raw.exit_code,
      reason: REASON_VALUES.has(raw.reason) ? raw.reason : "unknown",
      host: clampString(raw.host, MAX_HOST),
      platform: clampString(raw.platform, MAX_PLATFORM),
      build_id: clampString(raw.build_id, MAX_BUILD_ID),
      explicit: raw.explicit === true,
    },
  };
}

export class Store {
  constructor({ masterKey, dataDir }) {
    if (!Buffer.isBuffer(masterKey) || masterKey.length !== 32) {
      throw new Error("Store requires a 32-byte master key");
    }
    if (typeof dataDir !== "string" || dataDir === "") {
      throw new Error("Store requires a data directory path");
    }
    this.masterKey = masterKey;
    this.eventKey = deriveEventKey(masterKey);
    this.dataDir = dataDir;
    this.file = join(dataDir, "store.json");
    this.tmp = join(dataDir, "store.json.tmp");
    this.state = null;
    mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  }

  load() {
    if (this.state) {
      return this.state;
    }
    if (!existsSync(this.file)) {
      this.state = {
        version: STORE_VERSION,
        next_id: 1,
        next_seq: 0,
        endpoints: {},
        events: [],
      };
      return this.state;
    }
    let parsed;
    try {
      parsed = JSON.parse(readFileSync(this.file, "utf8"));
    } catch (error) {
      throw new Error(
        `store file ${this.file} is not valid JSON (${error.message}); restore it from a backup before serving`,
      );
    }
    if (parsed && parsed.version === 1) {
      throw new Error(
        `store file ${this.file} uses the pre-release layout; delete it and re-enroll clients, ` +
          "or keep the previous server for those endpoints",
      );
    }
    if (
      !parsed ||
      parsed.version !== STORE_VERSION ||
      typeof parsed.endpoints !== "object" ||
      !Array.isArray(parsed.events)
    ) {
      throw new Error(
        `store file ${this.file} has an unsupported layout; expected version ${STORE_VERSION}`,
      );
    }
    if (!Number.isInteger(parsed.next_id) || parsed.next_id < 1) {
      parsed.next_id = 1;
      for (const key of Object.keys(parsed.endpoints)) {
        parsed.next_id = Math.max(parsed.next_id, Number(key) + 1);
      }
    }
    if (!Number.isInteger(parsed.next_seq) || parsed.next_seq < 0) {
      parsed.next_seq = parsed.events.reduce(
        (highest, event) => Math.max(highest, Number.isInteger(event.seq) ? event.seq + 1 : 0),
        0,
      );
    }
    this.state = parsed;
    return this.state;
  }

  save() {
    const state = this.load();
    writeFileSync(this.tmp, JSON.stringify(state), { mode: 0o600 });
    const fd = openSync(this.tmp, "r+");
    try {
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(this.tmp, this.file);
    try {
      const dirFd = openSync(dirname(this.file), "r");
      try {
        fsyncSync(dirFd);
      } finally {
        closeSync(dirFd);
      }
    } catch (error) {
      if (error.code !== "EPERM" && error.code !== "EISDIR" && error.code !== "EINVAL") {
        throw error;
      }
    }
  }

  createRoute(label) {
    if (label !== undefined && typeof label !== "string") {
      throw new Error("endpoint label must be a string");
    }
    const state = this.load();
    if (Object.keys(state.endpoints).length >= MAX_ENDPOINTS) {
      return { error: "capacity" };
    }
    const id = state.next_id;
    state.next_id = id + 1;
    const route = newRouteId();
    const key = newRouteKey();
    state.endpoints[String(id)] = this.buildEndpoint(id, label ?? "", route, key, null);
    this.save();
    return { id, route, key: key.toString("base64"), label: state.endpoints[String(id)].label };
  }

  buildEndpoint(id, label, route, key, machineHash) {
    const safeLabel = clampString(label, MAX_LABEL);
    const routeHash = digest(route).toString("hex");
    return {
      id,
      label: safeLabel,
      path_hash: routeHash,
      route_hint: routeHash.slice(0, 12),
      route_enc: encrypt(this.masterKey, route),
      key_enc: encrypt(this.masterKey, key.toString("base64")),
      machine_hash: machineHash,
      created_at: new Date().toISOString(),
      revoked_at: null,
      hits: 0,
      last_event_at: null,
      nonces: [],
    };
  }

  findEndpointByMachine(machineHash) {
    if (typeof machineHash !== "string" || !/^[0-9a-f]{16,64}$/.test(machineHash)) {
      return null;
    }
    const state = this.load();
    for (const endpoint of Object.values(state.endpoints)) {
      if (!endpoint.revoked_at && endpoint.machine_hash &&
          endpoint.machine_hash.length === machineHash.length &&
          safeEqual(endpoint.machine_hash, machineHash)) {
        return endpoint;
      }
    }
    return null;
  }

  issueMachineEndpoint(machine, label) {
    if (typeof machine !== "string" || !/^[0-9a-f]{16,64}$/.test(machine)) {
      throw new Error(
        "machine fingerprint must be 16 to 64 lowercase hex characters",
      );
    }
    const existing = this.findEndpointByMachine(machine);
    if (existing) {
      return {
        id: existing.id,
        route: this.revealRoute(existing),
        key: this.routeKey(existing).toString("base64"),
        created: false,
      };
    }
    const state = this.load();
    if (Object.keys(state.endpoints).length >= MAX_ENDPOINTS) {
      return { error: "capacity" };
    }
    const id = state.next_id;
    state.next_id = id + 1;
    const route = newRouteId();
    const key = newRouteKey();
    state.endpoints[String(id)] = this.buildEndpoint(id, label, route, key, machine);
    this.save();
    return { id, route, key: key.toString("base64"), created: true };
  }

  listEndpoints(routePrefix = "") {
    const state = this.load();
    return Object.values(state.endpoints)
      .sort((a, b) => a.id - b.id)
      .map((endpoint) => ({
        id: endpoint.id,
        label: endpoint.label,
        created_at: endpoint.created_at,
        revoked_at: endpoint.revoked_at,
        hits: endpoint.hits,
        last_event_at: endpoint.last_event_at,
        route_hint: endpoint.route_hint || "",
        route: endpoint.revoked_at
          ? null
          : `${routePrefix}/${this.revealRoute(endpoint)}`,
      }));
  }

  revealRoute(endpoint) {
    try {
      return decrypt(this.masterKey, endpoint.route_enc);
    } catch (error) {
      throw new Error(
        `endpoint ${endpoint.id} route cannot be decrypted with the configured master key; ` +
          "restore NYAMI_MASTER_KEY or revoke the endpoint",
      );
    }
  }

  routeKey(endpoint) {
    try {
      return Buffer.from(decrypt(this.masterKey, endpoint.key_enc), "base64");
    } catch (error) {
      throw new Error(
        `endpoint ${endpoint.id} cannot be decrypted with the configured master key; ` +
          "restore NYAMI_MASTER_KEY from the original setup or revoke the endpoint",
      );
    }
  }

  revokeEndpoint(id) {
    const state = this.load();
    const endpoint = state.endpoints[String(id)];
    if (!endpoint) {
      return false;
    }
    if (!endpoint.revoked_at) {
      endpoint.revoked_at = new Date().toISOString();
      this.save();
    }
    return true;
  }

  findEndpointByRoute(route) {
    if (typeof route !== "string" || route.length < 16 || route.length > 128) {
      return null;
    }
    const hash = digest(route).toString("hex");
    const state = this.load();
    for (const endpoint of Object.values(state.endpoints)) {
      if (endpoint.path_hash.length === hash.length && safeEqual(endpoint.path_hash, hash)) {
        return endpoint.revoked_at ? null : endpoint;
      }
    }
    return null;
  }

  recordEvent(endpoint, rawEvent, { requireNonce = true } = {}) {
    const normalized = normalizeEvent(rawEvent, { requireNonce });
    if (normalized.error) {
      return normalized;
    }
    const state = this.load();
    const stored = state.endpoints[String(endpoint.id)];
    if (!stored || stored.revoked_at) {
      return { error: "not_found" };
    }
    if (Array.isArray(stored.nonces) && stored.nonces.includes(normalized.value.nonce)) {
      return { error: "replayed" };
    }
    const at = new Date().toISOString();
    const { nonce, ...payload } = normalized.value;
    state.events.push({
      endpoint_id: endpoint.id,
      seq: state.next_seq,
      at,
      payload_enc: encrypt(this.eventKey, JSON.stringify({ ...payload, at })),
    });
    state.next_seq += 1;
    stored.hits += 1;
    stored.last_event_at = at;
    stored.nonces = [...(Array.isArray(stored.nonces) ? stored.nonces : []), nonce].slice(-MAX_NONCES);
    this.prune(endpoint.id);
    this.save();
    return { ok: true };
  }

  prune(endpointId) {
    const state = this.load();
    if (state.events.length > MAX_EVENTS) {
      state.events.splice(0, state.events.length - MAX_EVENTS);
    }
    const own = state.events.filter((entry) => entry.endpoint_id === endpointId);
    if (own.length > MAX_EVENTS_PER_ENDPOINT) {
      const drop = new Set(
        own.slice(0, own.length - MAX_EVENTS_PER_ENDPOINT).map((entry) => entry.seq),
      );
      state.events = state.events.filter(
        (entry) => entry.endpoint_id !== endpointId || !drop.has(entry.seq),
      );
    }
  }

  listEvents(limit) {
    const state = this.load();
    const size = Number.isInteger(limit) && limit > 0 ? Math.min(limit, MAX_EVENTS) : 100;
    return state.events.slice(-size).reverse().map((entry) => {
      try {
        const payload = JSON.parse(decrypt(this.eventKey, entry.payload_enc));
        return { endpoint_id: entry.endpoint_id, seq: entry.seq, at: entry.at, ...payload };
      } catch (error) {
        return { endpoint_id: entry.endpoint_id, seq: entry.seq, at: entry.at, corrupt: true };
      }
    });
  }
}
