"""
Unit tests for the Splunk SIEM enrichment source.

The Splunk REST API is fully mocked (``requests`` is patched) so no live Splunk
instance is required. Tests cover IOC detection, SPL generation, result
aggregation, markdown formatting, and every error path (unavailable,
authentication failure, search timeout, no results).
"""
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

# Ensure the project root is importable when tests are run directly.
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from splunk_client import SplunkClient
from splunk_models import (
    SIEMResult,
    SplunkAuthenticationError,
    SplunkSearchTimeoutError,
    SplunkUnavailableError,
)
from splunk_service import (
    SplunkSIEMService,
    detect_ioc_type,
    format_siem_findings,
)
import requests


def _mock_response(status_code=200, json_data=None, text=""):
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    if json_data is None:
        resp.json.side_effect = ValueError("no json")
    else:
        resp.json.return_value = json_data
    return resp


# --------------------------------------------------------------------------- #
# IOC detection
# --------------------------------------------------------------------------- #
class DetectIOCTypeTests(unittest.TestCase):
    def test_ipv4(self):
        self.assertEqual(detect_ioc_type("185.220.101.5"), "ip")

    def test_ipv6(self):
        self.assertEqual(detect_ioc_type("2001:db8::1"), "ip")

    def test_url(self):
        self.assertEqual(
            detect_ioc_type("https://malicious-example.com/payload.exe"), "url"
        )

    def test_md5(self):
        self.assertEqual(detect_ioc_type("d41d8cd98f00b204e9800998ecf8427e"), "hash")

    def test_sha256(self):
        self.assertEqual(
            detect_ioc_type(
                "3f6fa13af90cf967f0b5f5d07f413f9d1f39d2fa366f09ff760fcd3fd8bf6fbf"
            ),
            "hash",
        )

    def test_domain(self):
        self.assertEqual(detect_ioc_type("tor2web.example"), "domain")

    def test_unknown(self):
        self.assertEqual(detect_ioc_type("not an ioc!!"), "unknown")
        self.assertEqual(detect_ioc_type(""), "unknown")


# --------------------------------------------------------------------------- #
# SPL generation
# --------------------------------------------------------------------------- #
class BuildSPLTests(unittest.TestCase):
    def setUp(self):
        self.service = SplunkSIEMService(client=MagicMock())
        self.service.index = "main"
        self.service.additional_indexes = []

    def test_domain_query(self):
        spl = self.service.build_spl("tor2web.example", "domain")
        self.assertIn('index=main', spl)
        self.assertIn('domain="tor2web.example"', spl)
        self.assertIn("| table", spl)

    def test_ip_query_matches_src_and_dest(self):
        spl = self.service.build_spl("185.220.101.5", "ip")
        self.assertIn('src_ip="185.220.101.5"', spl)
        self.assertIn('dest_ip="185.220.101.5"', spl)

    def test_url_query(self):
        spl = self.service.build_spl("https://x.com/a.exe", "url")
        self.assertIn('url="https://x.com/a.exe"', spl)

    def test_hash_field_by_length(self):
        md5 = self.service.build_spl("d41d8cd98f00b204e9800998ecf8427e", "hash")
        self.assertIn('md5=', md5)
        sha256 = self.service.build_spl("a" * 64, "hash")
        self.assertIn('sha256=', sha256)

    def test_additional_indexes_included(self):
        self.service.additional_indexes = ["security", "network"]
        spl = self.service.build_spl("tor2web.example", "domain")
        self.assertIn("index=main", spl)
        self.assertIn("index=security", spl)
        self.assertIn("index=network", spl)


# --------------------------------------------------------------------------- #
# Client REST flow (mocked requests)
# --------------------------------------------------------------------------- #
class SplunkClientTests(unittest.TestCase):
    def setUp(self):
        self.client = SplunkClient(
            host="localhost",
            port="8089",
            username="admin",
            password="secret",
            verify_ssl=False,
            search_timeout=5,
            poll_interval=0,
        )

    @patch("splunk_client.requests.post")
    def test_create_search_job_returns_sid(self, mock_post):
        mock_post.return_value = _mock_response(200, {"sid": "1785185052.11"})
        sid = self.client.create_search_job("search index=main")
        self.assertEqual(sid, "1785185052.11")

    @patch("splunk_client.requests.post")
    def test_create_search_job_auth_error(self, mock_post):
        mock_post.return_value = _mock_response(401, text="unauthorized")
        with self.assertRaises(SplunkAuthenticationError):
            self.client.create_search_job("search index=main")

    @patch("splunk_client.requests.post")
    def test_create_search_job_connection_error(self, mock_post):
        mock_post.side_effect = requests.exceptions.ConnectionError("refused")
        with self.assertRaises(SplunkUnavailableError):
            self.client.create_search_job("search index=main")

    @patch("splunk_client.requests.get")
    def test_wait_for_job_completes(self, mock_get):
        mock_get.return_value = _mock_response(
            200, {"entry": [{"content": {"isDone": True}}]}
        )
        # Should return without raising.
        self.client.wait_for_job("sid123")

    @patch("splunk_client.requests.get")
    def test_wait_for_job_times_out(self, mock_get):
        mock_get.return_value = _mock_response(
            200, {"entry": [{"content": {"isDone": False, "dispatchState": "RUNNING"}}]}
        )
        with self.assertRaises(SplunkSearchTimeoutError):
            self.client.wait_for_job("sid123")

    @patch("splunk_client.requests.get")
    def test_get_results(self, mock_get):
        mock_get.return_value = _mock_response(
            200, {"results": [{"host": "srv1"}, {"host": "srv2"}]}
        )
        rows = self.client.get_results("sid123")
        self.assertEqual(len(rows), 2)


# --------------------------------------------------------------------------- #
# Service orchestration + aggregation (mocked client)
# --------------------------------------------------------------------------- #
class SplunkServiceTests(unittest.TestCase):
    def _service_with_rows(self, rows):
        client = MagicMock()
        client.run_search.return_value = rows
        service = SplunkSIEMService(client=client)
        service.index = "main"
        service.additional_indexes = []
        return service

    @patch("splunk_service.Config")
    def test_analyze_with_hits_aggregates(self, mock_config):
        mock_config.splunk_configured.return_value = True
        rows = [
            {
                "_time": "2026-07-01T10:00:00",
                "src_ip": "185.220.101.5",
                "dest_ip": "10.0.0.5",
                "host": "web01",
                "user": "alice",
                "severity": "high",
                "source": "/var/log/fw",
                "sourcetype": "firewall",
            },
            {
                "_time": "2026-07-02T12:00:00",
                "src_ip": "185.220.101.5",
                "dest_ip": "10.0.0.6",
                "host": "web02",
                "user": "bob",
                "severity": "high",
                "source": "/var/log/fw",
                "sourcetype": "firewall",
            },
        ]
        service = self._service_with_rows(rows)
        result = service.analyze("185.220.101.5")

        self.assertTrue(result.found)
        self.assertEqual(result.event_count, 2)
        self.assertEqual(result.first_seen, "2026-07-01T10:00:00")
        self.assertEqual(result.last_seen, "2026-07-02T12:00:00")
        self.assertEqual(result.hosts, ["web01", "web02"])
        self.assertEqual(result.users, ["alice", "bob"])
        self.assertEqual(result.dest_ips, ["10.0.0.5", "10.0.0.6"])
        self.assertEqual(result.severities, ["high"])
        self.assertIsNone(result.error)

    @patch("splunk_service.Config")
    def test_analyze_no_results(self, mock_config):
        mock_config.splunk_configured.return_value = True
        service = self._service_with_rows([])
        result = service.analyze("tor2web.example")
        self.assertFalse(result.found)
        self.assertEqual(result.event_count, 0)
        self.assertIsNone(result.error)

    @patch("splunk_service.Config")
    def test_analyze_not_configured(self, mock_config):
        mock_config.splunk_configured.return_value = False
        service = SplunkSIEMService(client=MagicMock())
        result = service.analyze("tor2web.example")
        self.assertFalse(result.found)
        self.assertIsNotNone(result.error)
        self.assertIn("not configured", result.error)

    @patch("splunk_service.Config")
    def test_analyze_handles_unavailable(self, mock_config):
        mock_config.splunk_configured.return_value = True
        client = MagicMock()
        client.run_search.side_effect = SplunkUnavailableError("down")
        service = SplunkSIEMService(client=client)
        service.index = "main"
        service.additional_indexes = []
        result = service.analyze("tor2web.example")
        self.assertFalse(result.found)
        self.assertIn("down", result.error)

    @patch("splunk_service.Config")
    def test_analyze_handles_auth_error(self, mock_config):
        mock_config.splunk_configured.return_value = True
        client = MagicMock()
        client.run_search.side_effect = SplunkAuthenticationError("bad creds")
        service = SplunkSIEMService(client=client)
        service.index = "main"
        service.additional_indexes = []
        result = service.analyze("tor2web.example")
        self.assertFalse(result.found)
        self.assertIn("bad creds", result.error)

    @patch("splunk_service.Config")
    def test_analyze_handles_timeout(self, mock_config):
        mock_config.splunk_configured.return_value = True
        client = MagicMock()
        client.run_search.side_effect = SplunkSearchTimeoutError("timed out")
        service = SplunkSIEMService(client=client)
        service.index = "main"
        service.additional_indexes = []
        result = service.analyze("tor2web.example")
        self.assertFalse(result.found)
        self.assertIn("timed out", result.error)


# --------------------------------------------------------------------------- #
# Markdown formatting
# --------------------------------------------------------------------------- #
class FormatSIEMFindingsTests(unittest.TestCase):
    def test_detected_includes_alert_and_fields(self):
        result = SIEMResult(
            ioc="185.220.101.5",
            ioc_type="ip",
            found=True,
            event_count=3,
            first_seen="2026-07-01T10:00:00",
            last_seen="2026-07-02T12:00:00",
            hosts=["web01"],
            src_ips=["185.220.101.5"],
            users=["alice"],
            severities=["high"],
        )
        out = format_siem_findings(result)
        self.assertIn("### SIEM Analysis", out)
        self.assertIn("Status: Detected", out)
        self.assertIn("[ALERT]", out)
        self.assertIn("Events Found: 3", out)
        self.assertIn("web01", out)
        self.assertIn("alice", out)

    def test_not_detected_has_no_alert(self):
        result = SIEMResult(ioc="tor2web.example", ioc_type="domain", found=False)
        out = format_siem_findings(result)
        self.assertIn("Status: Not detected", out)
        self.assertNotIn("[ALERT]", out)

    def test_error_reports_unavailable(self):
        result = SIEMResult(
            ioc="tor2web.example", ioc_type="domain", error="Splunk is down"
        )
        out = format_siem_findings(result)
        self.assertIn("Status: Unavailable", out)
        self.assertIn("Splunk is down", out)
        self.assertNotIn("[ALERT]", out)


if __name__ == "__main__":
    unittest.main()
