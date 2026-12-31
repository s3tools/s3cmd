"""Regression tests for UTC Last-Modified timestamps in get and sync."""
from __future__ import print_function

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from email.utils import formatdate

try:
    from http.server import BaseHTTPRequestHandler, HTTPServer
except ImportError:
    from BaseHTTPServer import BaseHTTPRequestHandler, HTTPServer


DATA = b"test payload\n"
TIMESTAMP = 1700000000
LAST_MODIFIED = formatdate(TIMESTAMP, usegmt=True)
ETAG = '"%s"' % hashlib.md5(DATA).hexdigest()
LIST_RESPONSE = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
    '<Name>test-bucket</Name><Prefix>test-object</Prefix>'
    '<IsTruncated>false</IsTruncated><Contents><Key>test-object</Key>'
    '<LastModified>2023-11-14T22:13:20.000Z</LastModified>'
    '<ETag>%s</ETag><Size>%d</Size><StorageClass>STANDARD</StorageClass>'
    '</Contents></ListBucketResult>' % (ETAG, len(DATA))
).encode("ascii")


class ObjectHandler(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.respond(False)

    def do_GET(self):
        self.respond(True)

    def respond(self, include_body):
        is_listing = self.path.split("?")[0].rstrip("/") == "/test-bucket"
        payload = LIST_RESPONSE if is_listing else DATA
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        if is_listing:
            self.send_header("Content-Type", "application/xml")
        else:
            self.send_header("ETag", ETAG)
            self.send_header("Last-Modified", LAST_MODIFIED)
            preserved = getattr(self.server, "preserved_timestamp", None)
            if preserved is not None:
                self.send_header("x-amz-meta-s3cmd-attrs", "mtime:%d" % preserved)
        self.end_headers()
        if include_body:
            self.wfile.write(payload)

    def log_message(self, *args):
        pass


class DownloadTimestampTest(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), ObjectHandler)
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.daemon = True
        self.thread.start()
        self.tmpdir = tempfile.mkdtemp()
        endpoint = "127.0.0.1:%d" % self.server.server_port
        self.config = os.path.join(self.tmpdir, "s3cfg")
        with open(self.config, "w") as config:
            config.write(
                "[default]\naccess_key = test-access\nsecret_key = test-secret\n"
                "host_base = %s\nhost_bucket = %s\nuse_https = False\n"
                "bucket_location = us-east-1\n" % (endpoint, endpoint)
            )

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        shutil.rmtree(self.tmpdir)

    def check_download(self, command, timezone, preserved_timestamp=None):
        env = os.environ.copy()
        env.update(TZ=timezone, LC_ALL="C", HOME=self.tmpdir)
        for preserve in ("--preserve", "--no-preserve"):
            destination = os.path.join(self.tmpdir, command + preserve)
            if command == "sync":
                os.mkdir(destination)
                output = os.path.join(destination, "test-object")
                destination += os.sep
            else:
                output = destination
            s3cmd = os.path.join(
                os.path.dirname(os.path.abspath(__file__)), "s3cmd"
            )
            subprocess.check_call([
                sys.executable, s3cmd, "-c", self.config, "--no-progress",
                preserve, command, "s3://test-bucket/test-object", destination,
            ], env=env)
            expected = TIMESTAMP
            if preserve == "--preserve" and preserved_timestamp is not None:
                expected = preserved_timestamp
            self.assertEqual(os.path.getmtime(output), expected)
            with open(output, "rb") as downloaded:
                self.assertEqual(downloaded.read(), DATA)

    def test_get_utc(self):
        self.check_download("get", "UTC0")

    def test_get_east(self):
        self.check_download("get", "JST-9")

    def test_get_west(self):
        self.check_download("get", "PST8")

    def test_sync_utc(self):
        self.check_download("sync", "UTC0")

    def test_sync_east(self):
        self.check_download("sync", "JST-9")

    def test_sync_west(self):
        self.check_download("sync", "PST8")

    def test_sync_preserves_uploaded_timestamp(self):
        self.server.preserved_timestamp = 1690000000
        self.check_download("sync", "JST-9", self.server.preserved_timestamp)


if __name__ == "__main__":
    unittest.main()
