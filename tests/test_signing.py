"""Regression tests for SigV4 Authorization header formatting."""

import datetime
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from S3 import Crypto


class FrozenDateTime(datetime.datetime):
    @classmethod
    def utcnow(cls):
        return cls(2026, 6, 18, 12, 0, 0)


class StrictAuthorizationHandler(BaseHTTPRequestHandler):
    """Simulate an S3-compatible parser requiring comma-space separators."""

    def do_GET(self):
        authorization = self.headers.get("Authorization", "")
        if (", SignedHeaders=" not in authorization
                or ", Signature=" not in authorization):
            status = 403
            body = (b"<Error><Code>AccessDenied</Code>"
                    b"<Message>Mock parser requires comma-space</Message></Error>")
        elif "?location" in self.path:
            status = 200
            body = b"<LocationConstraint>us-east-1</LocationConstraint>"
        else:
            status = 200
            body = (b"<ListBucketResult><IsTruncated>false</IsTruncated>"
                    b"<Contents><Key>test.txt</Key>"
                    b"<LastModified>2026-06-18T12:00:00.000Z</LastModified>"
                    b"<Size>4</Size><ETag>abcd</ETag>"
                    b"<StorageClass>STANDARD</StorageClass></Contents>"
                    b"</ListBucketResult>")
        self.send_response(status)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class SigV4AuthorizationTest(unittest.TestCase):
    def test_header_spacing_preserves_signature(self):
        config = SimpleNamespace(access_key="test-access-key",
                                 secret_key="test-secret-key")
        with patch.object(Crypto.Config, "Config", return_value=config):
            with patch.object(Crypto.datetime, "datetime", FrozenDateTime):
                headers = Crypto.sign_request_v4(
                    host="example.invalid", canonical_uri="/mybucket/")
        self.assertEqual(
            headers["Authorization"],
            "AWS4-HMAC-SHA256 Credential=test-access-key/20260618/"
            "us-east-1/s3/aws4_request, "
            "SignedHeaders=host;x-amz-content-sha256;x-amz-date, "
            "Signature=a0b653b78ef8e06996102cc7b2a9bc611"
            "84d733d53faefd7f57ce037c9cf7a83")

    def test_cli_against_strict_parser(self):
        server = HTTPServer(("127.0.0.1", 0), StrictAuthorizationHandler)
        thread = threading.Thread(target=server.serve_forever)
        thread.daemon = True
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                config = Path(directory) / "s3cfg"
                endpoint = "127.0.0.1:%s" % server.server_port
                config.write_text(
                    "[default]\naccess_key = FAKE\nsecret_key = FAKE\n"
                    "host_base = %s\nhost_bucket = %s\nuse_https = False\n"
                    % (endpoint, endpoint))
                root = Path(__file__).resolve().parent.parent
                env = {key: value for key, value in os.environ.items()
                       if not key.startswith("AWS_") and "proxy" not in key.lower()}
                env["HOME"] = directory
                result = subprocess.run(
                    [sys.executable, str(root / "s3cmd"), "-c", str(config),
                     "ls", "s3://mybucket"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    env=env, timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(b"s3://mybucket/test.txt", result.stdout)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == "__main__":
    unittest.main()
