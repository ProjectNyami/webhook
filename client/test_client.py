import base64
import hashlib
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import nyami_client

PROVISION = "test-provision-secret-0123456789abcdefghijklmnopqrstuv"
KEY = bytes(range(32))
ROUTE = "/v1/enroll/testroute0123456789abcdef"


class StubHandler(BaseHTTPRequestHandler):
    received = []
    proof_ok = True

    def log_message(self, fmt, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        try:
            payload = json.loads(body.decode("utf-8"))
        except ValueError:
            self._send(400, {"ok": False, "error": "invalid_json"})
            return
        if self.path == "/v1/enroll":
            if not self.proof_ok or payload.get("proof") != nyami_client.provision_proof(PROVISION):
                self._send(401, {"ok": False, "error": "unauthorized"})
                return
            self._send(201, {
                "ok": True,
                "endpoint_id": 7,
                "path": ROUTE,
                "key": base64.b64encode(KEY).decode("ascii"),
                "algorithm": "aes-256-gcm",
            })
            return
        if self.path == ROUTE:
            if payload.get("alg") != "AES-256-GCM" or "ct" not in payload or "nonce" not in payload:
                self._send(400, {"ok": False, "error": "unencrypted_report_rejected"})
                return
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            raw = base64.b64decode(payload["ct"])
            plain = AESGCM(KEY).decrypt(base64.b64decode(payload["nonce"]), raw, None)
            StubHandler.received.append(json.loads(plain.decode("utf-8")))
            self._send(202, {"ok": True, "endpoint_id": 7})
            return
        self._send(404, {"ok": False, "error": "not_found"})

    def _send(self, status, body):
        text = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text)


class ClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), StubHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.origin = "http://127.0.0.1:%d" % cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        StubHandler.received = []
        StubHandler.proof_ok = True

    def test_enroll_returns_route_and_key(self):
        credentials = nyami_client.enroll(self.origin, PROVISION, "unit")
        self.assertEqual(credentials["path"], ROUTE)
        self.assertEqual(credentials["endpoint_id"], 7)
        self.assertEqual(len(base64.b64decode(credentials["key"])), 32)

    def test_enroll_rejects_wrong_proof(self):
        with self.assertRaises(RuntimeError) as caught:
            nyami_client.enroll(self.origin, "wrong" * 10, "unit")
        self.assertIn("401", str(caught.exception))

    def test_send_report_delivers_sealed_payload(self):
        credentials = nyami_client.enroll(self.origin, PROVISION, "unit")
        self.assertTrue(nyami_client.send_report(credentials, nyami_client.build_report(137)))
        self.assertEqual(len(StubHandler.received), 1)
        self.assertEqual(StubHandler.received[0]["exit_code"], 137)
        self.assertEqual(StubHandler.received[0]["reason"], "guard_termination")

    def test_report_nonce_is_unique_per_report(self):
        first = nyami_client.build_report(1)
        second = nyami_client.build_report(1)
        self.assertNotEqual(first["nonce"], second["nonce"])
        self.assertEqual(len(base64.b64decode(first["nonce"])), 16)

    def test_build_report_rejects_negative_exit_code(self):
        with self.assertRaises(ValueError):
            nyami_client.build_report(-1)
        with self.assertRaises(ValueError):
            nyami_client.build_report(True)

    def test_provision_proof_is_sha256_of_marker_and_secret(self):
        expected = hashlib.sha256(
            ("nyami-provision-v1\n" + PROVISION).encode("utf-8")).hexdigest()
        self.assertEqual(nyami_client.provision_proof(PROVISION), expected)

    def test_normalize_origin_requires_scheme(self):
        self.assertEqual(nyami_client.normalize_origin("https://x/"), "https://x")
        with self.assertRaises(ValueError):
            nyami_client.normalize_origin("x.example.com")


if __name__ == "__main__":
    unittest.main()
