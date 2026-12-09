#!/usr/bin/env python3
"""Reference client for the Nyami webhook receiver.

Standard library only except report encryption, which needs the `cryptography`
package. Enrolls once to obtain a private route and a per-client AES-256-GCM
key, then posts encrypted reports to that route. The server rejects plaintext
reports, so an attacker who deobfuscates a client learns only the enrollment
URL, not a credential usable against any other client.
"""

import argparse
import base64
import binascii
import hashlib
import json
import os
import secrets
import socket
import ssl
import sys
import urllib.error
import urllib.request

PROVISION_MARKER = "nyami-provision-v1"
DEFAULT_ENROLL = "/v1/enroll"


def normalize_origin(value):
    if not isinstance(value, str) or not value:
        raise ValueError("server origin must be a non-empty string such as https://reports.example.com")
    if not (value.startswith("http://") or value.startswith("https://")):
        raise ValueError(f"server origin {value!r} must start with http:// or https://")
    return value.rstrip("/")


def provision_proof(secret):
    return hashlib.sha256((PROVISION_MARKER + "\n" + secret).encode("utf-8")).hexdigest()


def encode_report_key(value):
    try:
        key = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as error:
        raise ValueError(f"credential key is not valid base64: {error}") from error
    if len(key) != 32:
        raise ValueError(f"credential key decodes to {len(key)} bytes; AES-256-GCM needs 32")
    return key


def encrypt_report(key, report):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, json.dumps(report, sort_keys=True).encode("utf-8"), None)
    return {
        "alg": "AES-256-GCM",
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ciphertext).decode("ascii"),
    }


def post_json(url, payload, timeout_ms):
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    request = urllib.request.Request(url, data=body, method="POST")
    request.add_header("Content-Type", "application/json")
    request.add_header("User-Agent", "nyami-client/1")
    with urllib.request.urlopen(request, timeout=timeout_ms / 1000.0) as response:
        return response.status, response.read(8192)


def enroll(origin, provision_secret, label, timeout_ms=4000):
    origin = normalize_origin(origin)
    payload = {"label": label}
    if provision_secret:
        payload["proof"] = provision_proof(provision_secret)
    try:
        status, raw = post_json(origin + DEFAULT_ENROLL, payload, timeout_ms)
    except urllib.error.HTTPError as error:
        raw = error.read(2048)
        raise RuntimeError(
            f"enrollment returned HTTP {error.code}: {raw.decode('utf-8', 'replace')}"
        ) from error
    if status != 201:
        raise RuntimeError(f"enrollment returned HTTP {status}: {raw.decode('utf-8', 'replace')}")
    data = json.loads(raw.decode("utf-8"))
    encode_report_key(data["key"])
    return {
        "origin": origin,
        "path": data["path"],
        "key": data["key"],
        "endpoint_id": data["endpoint_id"],
    }


def send_report(credentials, report, timeout_ms=4000):
    origin = normalize_origin(credentials.get("origin", ""))
    path = credentials.get("path", "")
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError(f"credential path {path!r} must start with /")
    envelope = encrypt_report(encode_report_key(credentials.get("key", "")), report)
    try:
        status, raw = post_json(origin + path, envelope, timeout_ms)
    except urllib.error.HTTPError as error:
        raw = error.read(2048)
        raise RuntimeError(f"report returned HTTP {error.code}: {raw.decode('utf-8', 'replace')}") from error
    if status != 202:
        raise RuntimeError(f"report returned HTTP {status}: {raw.decode('utf-8', 'replace')}")
    return True


def build_report(exit_code, reason="guard_termination", host=None, platform=None,
                 build_id="", explicit=False):
    if isinstance(exit_code, bool) or not isinstance(exit_code, int) or exit_code < 0:
        raise ValueError(f"exit_code {exit_code!r} must be a non-negative integer")
    return {
        "nonce": base64.b64encode(secrets.token_bytes(16)).decode("ascii"),
        "exit_code": exit_code,
        "reason": reason,
        "host": socket.gethostname()[:128] if host is None else str(host)[:128],
        "platform": sys.platform[:32] if platform is None else str(platform)[:32],
        "build_id": str(build_id)[:64],
        "explicit": bool(explicit),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Enroll and send one encrypted report to a Nyami receiver")
    parser.add_argument("--origin", required=True, help="http(s)://host[:port] of the receiver")
    parser.add_argument("--provision-secret", default=os.environ.get("NYAMI_PROVISION_SECRET", ""),
                        help="provisioning secret, also read from NYAMI_PROVISION_SECRET")
    parser.add_argument("--label", default="", help="label stored with the endpoint")
    parser.add_argument("--insecure", action="store_true",
                        help="skip TLS verification; loopback testing only")
    parser.add_argument("--exit-code", type=int, default=137)
    parser.add_argument("--reason", default="guard_termination",
                        choices=["unhandled_exception", "guard_termination", "unknown"])
    parser.add_argument("--credentials", default=None,
                        help="reuse a saved credential file instead of enrolling")
    parser.add_argument("--save", default=None,
                        help="write enrolled credentials to this path, mode 600")
    args = parser.parse_args(argv)

    if args.insecure:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        urllib.request.install_opener(
            urllib.request.build_opener(urllib.request.HTTPSHandler(context=context))
        )

    if args.credentials:
        with open(args.credentials, "r", encoding="utf-8") as handle:
            credentials = json.load(handle)
    else:
        credentials = enroll(args.origin, args.provision_secret, args.label)
        if args.save:
            with open(args.save, "w", encoding="utf-8") as handle:
                json.dump(credentials, handle, sort_keys=True)
            os.chmod(args.save, 0o600)
            print(f"saved credentials to {args.save}", file=sys.stderr)

    send_report(credentials, build_report(args.exit_code, args.reason))
    print(json.dumps({"ok": True, "endpoint_id": credentials["endpoint_id"], "path": credentials["path"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
