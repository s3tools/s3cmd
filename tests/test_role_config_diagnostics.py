"""Offline CLI regressions for role credential configuration errors."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Patch both HTTP connection types before s3cmd imports its configuration module.
# Every test child therefore has no network access to real IMDS or STS.
WRAPPER = '''
import errno, http.client, os, runpy, sys
from unittest.mock import Mock

def unavailable(*args, **kwargs):
    conn = Mock()
    conn.request.side_effect = OSError(errno.EHOSTUNREACH, "No route to host")
    return conn

def forbidden(*args, **kwargs):
    raise AssertionError("unexpected network request")

def response(status, body):
    return Mock(status=status, read=Mock(return_value=body))

def no_role(*args, **kwargs):
    conn = Mock()
    conn.getresponse.side_effect = [response(200, b"test-token"), response(404, b"")]
    return conn

def valid_role(*args, **kwargs):
    conn = Mock()
    credentials = b'{"AccessKeyId":"fake-access","SecretAccessKey":"fake-secret","Token":"fake-token","Expiration":"2099-01-01T01:00:00Z","LastUpdated":"2099-01-01T00:00:00Z"}'
    conn.getresponse.side_effect = [response(200, b"test-token"), response(200, b"test-role"), response(200, credentials)]
    return conn

http.client.HTTPConnection = {"imds": unavailable, "no-role": no_role, "valid-role": valid_role}.get(os.environ["TEST_CONNECTION"], forbidden)
http.client.HTTPSConnection = unavailable if os.environ["TEST_CONNECTION"] == "sts" else forbidden
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
'''


class RoleConfigDiagnosticsTests(unittest.TestCase):
    def run_cli(self, args, connection='imds', env=None, config=None, profile=None,
                missing_web_identity_file=False):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 's3cfg'
            if config is not None:
                path.write_text(config, encoding='utf-8')
            child_env = {'HOME': directory, 'PATH': os.environ['PATH'],
                         'LANG': 'C.UTF-8', 'TEST_CONNECTION': connection,
                         'PYTHONDONTWRITEBYTECODE': '1'}
            child_env.update(env or {})
            if missing_web_identity_file:
                child_env['AWS_WEB_IDENTITY_TOKEN_FILE'] = str(Path(directory) / 'missing-token.jwt')
            if profile is not None:
                profile_path = Path(directory) / 'credentials'
                profile_path.write_text(profile, encoding='utf-8')
                child_env['AWS_SHARED_CREDENTIALS_FILE'] = str(profile_path)
            return subprocess.run([sys.executable, '-B', '-c', WRAPPER,
                                   str(ROOT / 's3cmd'), '-c', str(path)] + args,
                                  cwd=str(ROOT), env=child_env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  input='', timeout=10,
                                  universal_newlines=True, check=False)

    def test_imds_unavailable(self):
        result = self.run_cli(['ls'])
        self.assertEqual(result.returncode, 78)
        self.assertIn('EC2 instance metadata service (IMDS)', result.stderr)
        self.assertIn('No route to host', result.stderr)
        self.assertNotIn('Configuration file not available', result.stderr)

    def test_imds_unavailable_with_keyless_config(self):
        result = self.run_cli(['ls'], config='[default]\nuse_https = True\n')
        self.assertEqual(result.returncode, 78)
        self.assertIn('EC2 instance metadata service (IMDS)', result.stderr)
        self.assertNotIn('Configuration file not available', result.stderr)

    def test_imds_without_role_reports_failure_without_none_message(self):
        result = self.run_cli(['ls'], connection='no-role')
        self.assertEqual(result.returncode, 78)
        self.assertIn('EC2 instance metadata service (IMDS)', result.stderr)
        self.assertNotIn('None', result.stderr)
        self.assertNotIn('Configuration file not available', result.stderr)

    def test_metadata_success(self):
        result = self.run_cli(['--dump-config'], connection='valid-role')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('access_key = fake-access', result.stdout)
        self.assertNotIn('IMDS', result.stderr)

    def test_sts_error_is_not_reported_as_imds(self):
        result = self.run_cli(['ls'], connection='sts', env={'AWS_ROLE_ARN': 'fake-role'})
        self.assertEqual(result.returncode, 78)
        self.assertIn('AWS STS', result.stderr)
        self.assertIn('No route to host', result.stderr)
        self.assertNotIn('IMDS', result.stderr)
        self.assertNotIn('Configuration file not available', result.stderr)

    def test_missing_web_identity_token_filename_is_preserved(self):
        result = self.run_cli(['ls'], connection='forbidden',
                              env={'AWS_ROLE_ARN': 'fake-role'},
                              missing_web_identity_file=True)
        self.assertEqual(result.returncode, 78)
        self.assertIn('AWS STS', result.stderr)
        self.assertIn('No such file or directory', result.stderr)
        self.assertIn('missing-token.jwt', result.stderr)
        self.assertNotIn('Configuration file not available', result.stderr)

    def test_environment_credentials_do_not_contact_metadata(self):
        result = self.run_cli(['--dump-config'], connection='forbidden',
                              env={'AWS_ACCESS_KEY_ID': 'fake-access',
                                   'AWS_SECRET_ACCESS_KEY': 'fake-secret'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('IMDS', result.stderr)
        self.assertIn('access_key = fake-access', result.stdout)

    def test_config_credentials_do_not_contact_metadata(self):
        result = self.run_cli(['--dump-config'], connection='forbidden',
                              config='[default]\naccess_key = fake-access\nsecret_key = fake-secret\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('IMDS', result.stderr)
        self.assertIn('access_key = fake-access', result.stdout)

    def test_profile_credentials_do_not_contact_metadata(self):
        result = self.run_cli(['--dump-config'], connection='forbidden',
                              env={'AWS_PROFILE': 'test-profile'},
                              profile='[test-profile]\naws_access_key_id = fake-access\naws_secret_access_key = fake-secret\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('access_key = fake-access', result.stdout)

    def test_missing_profile_warns_then_reports_metadata_failure(self):
        result = self.run_cli(['ls'], env={'AWS_PROFILE': 'missing-profile'},
                              profile='[test-profile]\naws_access_key_id = fake-access\naws_secret_access_key = fake-secret\n')
        self.assertEqual(result.returncode, 78)
        self.assertIn("Couldn't find AWS Profile 'missing-profile'", result.stderr)
        self.assertIn('EC2 instance metadata service (IMDS)', result.stderr)

    def test_cli_credentials_do_not_contact_metadata(self):
        result = self.run_cli(['--access_key=fake-access', '--secret_key=fake-secret', '--dump-config'],
                              connection='forbidden')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('access_key = fake-access', result.stdout)

    def test_partial_environment_credentials_keep_existing_error(self):
        result = self.run_cli(['ls'], connection='forbidden',
                              env={'AWS_ACCESS_KEY_ID': 'fake-access'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('AWS_SECRET_KEY variable is missing', result.stderr)
        self.assertNotIn('IMDS', result.stderr)

    def test_configure_remains_usable_when_imds_unavailable(self):
        result = self.run_cli(['--configure'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Configuration aborted. Changes were NOT saved.', result.stdout)
        self.assertNotIn('IMDS', result.stderr)


if __name__ == '__main__':
    unittest.main()
