import tempfile
import unittest
from pathlib import Path
from unittest import mock

import psycopg

import app as service


class HealthTest(unittest.TestCase):
    def setUp(self):
        self.client = service.app.test_client()
        secret = tempfile.NamedTemporaryFile("w", delete=False)
        secret.write("s3cret\n")
        secret.close()
        self.addCleanup(Path(secret.name).unlink)
        patcher = mock.patch.object(service, "PASSWORD_FILE", Path(secret.name))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_liveness_does_not_touch_the_database(self):
        with mock.patch.object(psycopg, "connect") as connect:
            self.assertEqual(self.client.get("/livez").status_code, 200)
        connect.assert_not_called()

    def test_healthy_database_returns_200(self):
        with mock.patch.object(psycopg, "connect") as connect:
            response = self.client.get("/healthz")
        self.assertEqual(response.status_code, 200)
        connect.assert_called_once_with(password="s3cret", connect_timeout=service.CONNECT_TIMEOUT)

    def test_unreachable_database_returns_503(self):
        with mock.patch.object(psycopg, "connect", side_effect=psycopg.OperationalError("timeout")):
            response = self.client.get("/healthz")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json()["database"], "down")

    def test_missing_secret_returns_503(self):
        with mock.patch.object(service, "PASSWORD_FILE", Path("/nonexistent/password")):
            self.assertEqual(self.client.get("/healthz").status_code, 503)


if __name__ == "__main__":
    unittest.main()
