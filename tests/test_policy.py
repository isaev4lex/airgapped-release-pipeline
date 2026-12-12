import datetime as dt
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import cve_exceptions  # noqa: E402

TODAY = dt.date(2026, 12, 12)


def exception(**overrides):
    entry = {
        "id": "CVE-2024-49768",
        "purl": "pkg:pypi/waitress@3.0.0",
        "ticket": "RISK-1",
        "reason": "urgent fix",
        "compensating_controls": ["ingress restricted by NetworkPolicy"],
        "requested_by": "dev.alice",
        "approved_by": "appsec.bob",
        "approved_on": TODAY,
        "expires_on": TODAY + dt.timedelta(days=14),
    }
    entry.update(overrides)
    return entry


class RegisterPolicyTest(unittest.TestCase):
    def assertRejected(self, entry, fragment):
        errors = cve_exceptions.validate([entry], TODAY)
        self.assertTrue(any(fragment in e for e in errors), errors)

    def test_governed_exception_is_accepted(self):
        self.assertEqual(cve_exceptions.validate([exception()], TODAY), [])

    def test_expired_exception_fails(self):
        self.assertRejected(exception(approved_on=TODAY - dt.timedelta(days=20),
                                      expires_on=TODAY), "expired on")

    def test_self_approval_fails(self):
        self.assertRejected(exception(approved_by=" Dev.Alice "), "cannot approve their own")

    def test_open_ended_validity_fails(self):
        self.assertRejected(exception(expires_on=TODAY + dt.timedelta(days=31)), "30-day")

    def test_future_approval_fails(self):
        self.assertRejected(exception(approved_on=TODAY + dt.timedelta(days=1)), "future")

    def test_wildcards_and_ranges_fail(self):
        self.assertRejected(exception(id="CVE-*"), "exactly one CVE")
        self.assertRejected(exception(purl="pkg:pypi/waitress"), "exact version")
        self.assertRejected(exception(purl="pkg:pypi/waitress@*"), "exact version")
        self.assertRejected(exception(purl="pkg:pypi/*@3.0.0"), "exact version")

    def test_missing_and_unknown_fields_fail(self):
        entry = exception(expire="2027-01-01")
        del entry["approved_by"]
        self.assertRejected(entry, "unknown field 'expire'")
        self.assertRejected(entry, "'approved_by' must be")

    def test_datetime_is_not_a_date(self):
        self.assertRejected(exception(expires_on=dt.datetime(2026, 12, 20)), "'expires_on' must be")

    def test_empty_compensating_controls_fail(self):
        self.assertRejected(exception(compensating_controls=[]), "compensating_controls")
        self.assertRejected(exception(compensating_controls=[" "]), "non-empty strings")

    def test_whitespace_only_text_fails(self):
        self.assertRejected(exception(ticket="  "), "'ticket' must be")
        self.assertRejected(exception(id="CVE-2024-49768\n"), "exactly one CVE")

    def test_duplicates_fail(self):
        errors = cve_exceptions.validate([exception(), exception()], TODAY)
        self.assertTrue(any("duplicate" in e for e in errors), errors)

    def test_render_pins_purl_and_expiry(self):
        rendered = cve_exceptions.render([exception()])
        self.assertIn('- "pkg:pypi/waitress@3.0.0"', rendered)
        self.assertIn("expired_at: 2026-12-26", rendered)
        self.assertIn("vulnerabilities: []", cve_exceptions.render([]))


class FeedFreshnessTest(unittest.TestCase):
    NOW = "2026-12-12T12:00:00+00:00"
    BREAK_GLASS = (
        'ticket = "INC-7"\n'
        'approved_by = ["appsec.oncall", "release.manager"]\n'
        "approved_at = 2026-12-12T03:00:00Z\n"
        "expires_at = 2026-12-13T03:00:00Z\n"
    )

    def run_check(self, updated_at, break_glass=None):
        with tempfile.TemporaryDirectory() as tmp:
            metadata, record = Path(tmp, "metadata.json"), Path(tmp, "break-glass.toml")
            if updated_at:
                metadata.write_text(json.dumps({"UpdatedAt": updated_at}))
            if break_glass:
                record.write_text(break_glass)
            return subprocess.run(
                [sys.executable, str(ROOT / "scripts/feed_freshness.py"), "--metadata", str(metadata),
                 "--break-glass", str(record), "--now", self.NOW],
                capture_output=True, text=True, timeout=10,
            ).returncode

    def test_fresh_feed_passes(self):
        self.assertEqual(self.run_check("2026-12-12T06:00:00.123456789Z"), 0)

    def test_48h_stale_feed_fails_closed(self):
        self.assertEqual(self.run_check("2026-12-10T12:00:00Z"), 1)

    def test_missing_feed_fails_closed(self):
        self.assertEqual(self.run_check(None), 1)

    def test_future_timestamp_fails(self):
        self.assertEqual(self.run_check("2026-12-13T12:00:00Z"), 1)

    def test_break_glass_extends_window_but_not_forever(self):
        self.assertEqual(self.run_check("2026-12-10T12:00:00Z", self.BREAK_GLASS), 0)
        self.assertEqual(self.run_check("2026-12-08T12:00:00Z", self.BREAK_GLASS), 1)

    def test_break_glass_needs_two_distinct_approvers(self):
        single = self.BREAK_GLASS.replace('"release.manager"', '"AppSec.Oncall"')
        self.assertEqual(self.run_check("2026-12-10T12:00:00Z", single), 1)

    def test_expired_or_long_break_glass_fails(self):
        expired = self.BREAK_GLASS.replace("2026-12-13T03:00:00Z", "2026-12-12T11:00:00Z")
        too_long = self.BREAK_GLASS.replace("2026-12-13T03:00:00Z", "2026-12-14T03:00:00Z")
        self.assertEqual(self.run_check("2026-12-12T06:00:00Z", expired), 1)
        self.assertEqual(self.run_check("2026-12-12T06:00:00Z", too_long), 1)


if __name__ == "__main__":
    unittest.main()
