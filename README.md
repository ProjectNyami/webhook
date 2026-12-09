# Nyami webhook receiver

A self-hosted receiver for failure reports, with two interchangeable backends and a shared
web console. It runs standalone; any program that can POST JSON can report to it. Python
client included.

- `node/`: Node.js 20.6+, zero dependencies.
- `php/`: PHP 8.1+ with `openssl`.
- `client/`: reference Python client (enrollment, encryption, one POST) and its tests.
- `admin.html`: the console both backends serve.
- `deploy.sh`, `setup.sh`, `compose.yaml`, `docker/`: one-command VPS deploy.

Both backends parse the same requests, enforce the same limits, and write the same
`store.json`, so you can move between them without re-enrolling clients.

## Files

| File | Role |
| --- | --- |
| `node/server.js` | Node router: enrollment, ingest, admin API, rate limiting, config validation |
| `node/store.js` | Node persistence, AES-256-GCM at rest, HKDF event key, monotonic `seq` |
| `node/admin-page.js` | Loads `admin.html` for the Node server |
| `node/init.js` | Writes `data/secrets.env` with a random master key, admin token, provisioning secret |
| `php/server.php` | PHP front controller: the same routes and limits |
| `php/store.php` | PHP persistence, encryption, file-backed rate limiter |
| `php/init.php` | PHP equivalent of `init.js` |
| `client/nyami_client.py` | Enrolls, encrypts, posts one report; a small CLI |
| `client/test_client.py` | Client tests against an in-process stub server |
| `client/requirements.txt` | The one client dependency, pinned |
| `admin.html` | The console page |
| `compose.yaml` | Both backends behind Caddy, one profile each |
| `docker/` | Dockerfiles, entrypoints, Caddyfiles, FPM pool config |
| `deploy.sh` | One-command Linux VPS deploy: Docker install, TLS, keys, printed URLs |
| `setup.sh` | Same without domain handling or the Docker install, for an existing Docker host |
| `LICENSE` | MIT |

## Deploy in one command

On a fresh Linux VPS with a hostname whose A record points at it:

```
git clone <this repo> && cd <repo>
sh deploy.sh reports.example.com
```

`deploy.sh` installs Docker if it is missing, writes `.env` with a random master key, admin
token, provisioning secret and admin path, starts the Node backend behind Caddy on ports 80
and 443, obtains a TLS certificate automatically, and prints the console URL, tokens and the
next steps. Open port 443 (and 80 for the certificate challenge) on the firewall first.

That is the whole setup. The URL is per endpoint; create one per customer or per build.

Then open the console, paste the admin token, click Create, and copy the URL and key it shows.
Point your failure reporter at that URL, or POST to it directly; see the wire protocol below.
Sealed clients need both the URL and the key.

## Client

`client/nyami_client.py` enrolls once to get a private route and a 256-bit AES-256-GCM key,
then posts sealed reports. Standard library except `cryptography`, which does the encryption.
Python 3.9 or newer (the pinned `cryptography` 49.0.0 requires 3.9+, excluding 3.9.0 and
3.9.1).

Command line:

```
python client/nyami_client.py --origin https://reports.example.com \
  --provision-secret "$NYAMI_PROVISION_SECRET" --label customer-alice --save alice.json
python client/nyami_client.py --origin https://reports.example.com --credentials alice.json \
  --exit-code 137 --reason guard_termination
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--origin` | required | `http(s)://host[:port]` of the receiver |
| `--provision-secret` | `$NYAMI_PROVISION_SECRET` | Shared secret the server was built with |
| `--label` | empty | Label stored with the endpoint at enrollment |
| `--exit-code` | `137` | Non-negative integer |
| `--reason` | `guard_termination` | `unhandled_exception`, `guard_termination` or `unknown` |
| `--credentials` | none | Reuse a saved credential file instead of enrolling |
| `--save` | none | Write enrolled credentials to this path, mode 600 |
| `--insecure` | off | Skip TLS verification; loopback testing only |

Library use, for callers that already have the route and key and only want to encrypt and
post:

```python
import nyami_client

nyami_client.send_report(
    {"origin": "https://reports.example.com", "path": "/v1/enroll/<route>", "key": "<base64>"},
    nyami_client.build_report(137, "guard_termination"),
)
```

The reason this exists: the client is not only the CLI. A reporter embedded inside another
program, such as a launcher or sentinel that already holds a route, needs to seal one report
without shelling out to a Python script. It does not have to enroll with the CLI; it can take
a credential dict and call `send_report`. `build_report` fills `host` from `socket.gethostname()`
(truncated to 128), `platform` from `sys.platform` (truncated to 32), and a random 16-byte
`nonce`. `encrypt_report(key, report)` and `provision_proof(secret)` are exposed for callers
that build their own HTTP layer.

A program that is already running inside a Python process and wants to keep its own process
management can embed this. A program that just wants one report from the command line uses the
CLI above. Both hit the same functions.

### What deobfuscation exposes

For the bundled client: the origin URL and the provisioning secret passed at build time. The
per-client route and key live in `alice.json` on the machine that enrolled, not in the client
code. A leaked provisioning secret lets someone enroll new endpoints; it does not let them
read, post to, or revoke existing ones. Rotate it by changing `NYAMI_PROVISION_SECRET` on the
server.

For the Nyami obfuscator's built-in sentinel: the enrollment URL and the provisioning proof are
embedded in the artifact, but no route and no key. At failure time the sentinel enrolls with a
machine fingerprint, the server issues a route and a fresh per-machine AES-256-GCM key, and
the sentinel seals the report under it. A deobfuscated artifact yields the enrollment URL and
the shared proof, which lets someone enroll new endpoints for their own machines but does not
let them read, post to, or revoke any existing endpoint, and does not expose the key of any
machine that has already enrolled. Reports are sealed on the wire and at rest.

## Model

Every endpoint gets its own random route and 256-bit key from enrollment. Reports to a route
are accepted either:

- **Sealed**: `{"alg":"AES-256-GCM","nonce":...,"ct":...}`, encrypted under the endpoint's
  key. The server cannot be made to write a report it did not store encrypted. The Nyami
  obfuscator's `--webhook` emits sealed reports by enrolling per machine for a key at failure
  time when built with `--webhook-provision-secret`, and the bundled client always seals.
- **Plaintext**: any other JSON object with an `exit_code`. Accepted by default so a script
  pointed at the URL just works, and encrypted at rest on arrival. Turn it off with
  `NYAMI_REQUIRE_ENCRYPTED=1` to require sealed clients only.

The server always stores event payloads and route material AES-256-GCM encrypted under
`NYAMI_MASTER_KEY` (event payloads under an HKDF-derived key), so a stolen `store.json` yields
neither routes nor report bodies regardless of which form the client used. Set
`NYAMI_REQUIRE_ENCRYPTED=1` to refuse plaintext and require sealed clients only.

The console can show every endpoint's full URL because the route is stored encrypted under
the master key, not only hashed. Lose the master key and routes are unrecoverable; that is
the trade for being able to copy the link later.

## Quick start without Docker

Node:

```
cd node
npm run init
npm start
```

`init` writes `data/secrets.env` at mode 600 and refuses to overwrite an existing file. `start`
loads it. The first run prints an ephemeral admin token if `NYAMI_ADMIN_TOKEN` is unset; set it
in `data/secrets.env` to keep it across restarts.

PHP:

```
cd php
php init.php ./data
export $(grep -v '^#' ./data/secrets.env | xargs)
php -d extension_dir=<php-dir>/ext -d extension=openssl -S 127.0.0.1:8787 server.php
```

`<php-dir>/ext` is the directory holding `openssl.so` or `php_openssl.dll`, not the PHP
directory itself. The built-in PHP server ignores `extension=openssl` unless `extension_dir`
is absolute; on PHP-FPM, `extension=openssl` in `php.ini` is enough. On Windows PowerShell,
set each variable from `data\secrets.env` into the process environment; there is no `export`
there.

Enroll a client and send a sealed report:

```
pip install -r client/requirements.txt
python client/nyami_client.py --origin http://127.0.0.1:8787 \
  --provision-secret "$NYAMI_PROVISION_SECRET" --save demo.json
python client/nyami_client.py --origin http://127.0.0.1:8787 --credentials demo.json
```

The first form enrolls and saves; the second reuses the saved route without enrolling.

## Docker

`deploy.sh` is the one-command path for a VPS. `setup.sh <node|php>` is the same thing minus
domain handling and the Docker install, for a host where you pick the backend yourself.

Caddy holds ports 80 and 443 and discards access logs, because every request path is a
credential. The 16 KiB proxy ceiling sits above the 8 KiB app ceiling, so an oversized body
is rejected by the app with a JSON 413 rather than a proxy error page. `TRUST_PROXY=1` lets
the Node backend read the client address from Caddy's `X-Forwarded-For`; the PHP backend
reads `REMOTE_ADDR`, which Caddy's FastCGI transport sets to the client.

The console is local-only by default. Behind Caddy over a public hostname, set
`NYAMI_CONSOLE_OPEN=1` in the service environment to reach it, and keep the bearer token
required regardless.

## Configuration

| Variable | Meaning |
| --- | --- |
| `NYAMI_MASTER_KEY` | 32 random bytes, base64 or 64 hex chars. Encrypts route keys and event payloads at rest. |
| `NYAMI_ADMIN_TOKEN` | 32+ random characters. Bearer token for the admin API and console. |
| `NYAMI_PROVISION_SECRET` | 32+ random characters. Must match the value a client hashes to enroll. The server refuses to start without it unless `NYAMI_ALLOW_OPEN_ENROLLMENT=1` is set deliberately. |
| `NYAMI_REQUIRE_ENCRYPTED` | Node and PHP. `1`, `true` or `yes` rejects plaintext reports and accepts only sealed ones. Default off, so a script pointed at its URL works. |
| `NYAMI_ALLOW_OPEN_ENROLLMENT` | Node and PHP. `1` starts with no provisioning secret and accepts any enrollment. Do not on a public host. |
| `NYAMI_ENROLL_PATH` | Enrollment prefix, one or more `/segment` parts of `[A-Za-z0-9_-]`. Default `/v1/enroll`. Both the enrollment POST and derived routes live under it. |
| `NYAMI_ADMIN_PATH` | Admin prefix, `/` plus 8-128 characters of `[A-Za-z0-9_-]`. Default `/h5nq7w2cb`. Must differ from the enrollment base. |
| `NYAMI_CONSOLE_OPEN` | Node and PHP. `1` serves the console over any Host header; the default only serves it when the Host name is `localhost`, `127.0.0.1` or `[::1]`. |
| `NYAMI_DATA_DIR` | Where `store.json` lives. Default `./data` (`/srv/data` in Docker). |
| `PORT`, `HOST` | Node listen address only. Default `8787` on `127.0.0.1`. PHP's listen address is set by the web server. |
| `TRUST_PROXY` | Node only. `1`, `true` or `yes` takes the client address from `X-Forwarded-For`. Set only behind your own proxy. |

The server refuses to start if the master key is missing or the wrong length, if either
path is malformed or they collide, if the admin token is under 16 characters, or if the
provisioning secret is unset and open enrollment was not explicitly allowed. It does not
silently fall back.

## Wire protocol

Enrollment request:

```json
{"proof": "<sha256('nyami-provision-v1\\n' + NYAMI_PROVISION_SECRET) hex>", "label": "any"}
```

Enrollment response, `201`:

```json
{"ok": true, "endpoint_id": 1, "path": "/v1/enroll/<route>", "key": "<32-byte key, base64>", "algorithm": "aes-256-gcm"}
```

Per-machine enrollment, the form the obfuscator's sentinel uses. Same endpoint, with a
`machine` fingerprint of 16 to 64 lowercase hex characters. The first call for a fingerprint
creates a route and key and answers `201`; later calls for the same fingerprint answer `200`
with the same route and key, so one machine keeps one endpoint across crashes:

```json
{"proof": "<the same proof>", "machine": "<16-64 hex chars>"}
```

```json
{"ok": true, "endpoint_id": 2, "path": "/v1/enroll/<route>", "key": "<32-byte key, base64>", "algorithm": "aes-256-gcm"}
```

Report request, `POST <path>`, two accepted forms.

Sealed:

```json
{"alg": "AES-256-GCM", "nonce": "<12-byte nonce, base64>", "ct": "<ciphertext || 16-byte tag, base64>"}
```

The plaintext is a JSON object the client encrypts under `key`. A report from the obfuscator's
sentinel or from `client/nyami_client.py`:

```json
{"nonce": "<client-side 16-byte uniqueness value, base64>", "exit_code": 137, "reason": "guard_termination", "host": "machine", "platform": "win32", "build_id": "", "explicit": false, "at": "<optional ISO-8601, must be within 300 seconds>"}
```

Plaintext, accepted unless `NYAMI_REQUIRE_ENCRYPTED=1`:

```json
{"event": "nyami_kill", "reason": "guard_termination", "exit_code": 137, "host": "machine", "platform": "win32"}
```

`reason` is one of `unhandled_exception`, `guard_termination` or `unknown`. The server answers
`202` on success. It rejects a bad tag or wrong key as `decryption_failed`, a repeated `nonce`
as `replayed`, an `at` outside 300 seconds as `stale_report`, plaintext when encryption is
required as `unencrypted_report_rejected`, and any body without an integer `exit_code` as
`invalid_event`. A per-machine enrollment whose `machine` is not 16 to 64 lowercase hex
characters is `invalid_machine`. Plaintext reports are encrypted before they touch disk.

## Admin API

All routes need `Authorization: Bearer <NYAMI_ADMIN_TOKEN>`, including the console page.

| Method, path | Purpose |
| --- | --- |
| `GET  <admin>` | Console page (local only unless `NYAMI_CONSOLE_OPEN=1`) |
| `GET  <admin>/endpoints` | List endpoints with their full `route` (decrypted from disk) |
| `POST <admin>/endpoints` | Pre-issue an endpoint; returns `{endpoint, path, key}` once |
| `POST <admin>/endpoints/<id>/revoke` | Revoke; its route then answers 404 |
| `GET  <admin>/events?limit=N` | Recent decrypted events, newest first (default 100, max 500) |

The console's Copy button yields the endpoint's exact URL. The route key is shown only once, in
the create response, and is never listed again; only the route is. That is why the console
prints the key into its status line when you create an endpoint. To rotate, revoke the endpoint
and create a new one.

## At rest

`store.json` is version 2. Each endpoint stores `path_hash` (SHA-256 of the route, for
lookup), `route_hint` (first 12 hex chars, display only), `route_enc` (the full route
encrypted under `NYAMI_MASTER_KEY`), `key_enc` (the endpoint key under the master key),
`machine_hash` (the sentinel's fingerprint for endpoints created by per-machine enrollment, or
null for console-created ones), and the last 64 seen `nonce` values. Each event stores
`payload_enc`: the payload encrypted under an event key derived from the master key
(HKDF-SHA256, info `nyami-event-v1`).

A stolen `store.json` yields neither routes nor report bodies. The console can still show full
routes because it decrypts them with the master key. Writes go to `store.json.tmp` and are
renamed into place with an `fsync`. The PHP rate limiter is file-backed (`data/ratelimit-*.json`)
with a single `flock` across read and write, because PHP has no process to keep counters in.
A pre-release (version 1) store is refused at load rather than migrated.

## Limits

8 KiB body (413 above), 20 reports/IP/minute, 5 enrollments/IP/minute, 30 admin
requests/IP/minute (429 above), newest 50 events per endpoint and 500 overall, 10000 endpoints.
`seq` is monotonic, so pruning removes the oldest, never a newer event.

## Tests

```
cd node && node --test
cd node && NYAMI_TEST_PYTHON=<python> node --test integration.test.js
cd php && NYAMI_TEST_PHP=<php>/php NYAMI_TEST_PHP_EXT=<php>/ext node --test server.test.mjs
cd client && python -m unittest test_client.py
```

The client integration tests skip unless `NYAMI_TEST_PYTHON` names a Python 3 with the
`cryptography` package and `client/nyami_client.py` is present. `NYAMI_TEST_CLIENT` overrides
that path. `NYAMI_TEST_PHP_EXT` is the directory holding `openssl.so` or
`php_openssl.dll`. On Windows, `NYAMI_TEST_PYTHON` must be the `python.exe` path, not
`py -3.13`.

Test status in this tree: Node 30 tests (27 pass, 3 skipped without `cryptography` or the
client, 30 of 30 with both), client 7. PHP 6 is prior evidence from a machine that had PHP;
it was not re-run for this README revision.

## Requirements

Windows and Linux both. Node 20.6+ (needs `--env-file` and global `fetch`). PHP 8.1+ with
`openssl`. Client: Python 3.9+ with `cryptography` 49.0.0. Verified on Node 26.13.0,
PHP 8.4.28 and Python 3.13.

## Publishing as one repository

This tree is already the single repository. To push it:

```
cd tools/webhook-server
git init
git add -A
git commit -m "Nyami webhook receiver"
git remote add origin https://github.com/<org>/<repo>.git
git push -u origin main
```

Give the repo a name you like (`nyami-webhook-receiver` is a reasonable default) and replace
`<org>`. The README links nothing outside this tree, so any org works.

The tree currently sits inside the obfuscator checkout. Copy `tools/webhook-server/` to a
clean directory first if you do not want the receiver repo nested in that working tree;
`git init` here would create a repository inside another one. The receiver has no imports from
the parent and does not need it.

## Security notes

- Request paths are credentials. Keep access logs off or behind auth, or a log file becomes a
  list of live routes. The bundled Caddy config discards them for this reason.
- Route keys and event payloads at rest are AES-256-GCM with a fresh nonce per message under
  the master key. A stolen `store.json` yields neither. Losing the master key invalidates
  every endpoint, so back it up separately from the data.
- The console token lives only in the tab's `sessionStorage`; closing the tab forgets it. The
  page never renders the token into HTML.
- Run one writer. Both backends read-modify-write `store.json` atomically; concurrent writers
  would overwrite each other. Move to SQLite before scaling out.

## License

MIT. See [LICENSE](LICENSE).
