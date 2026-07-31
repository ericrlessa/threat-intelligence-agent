"""
Unit tests for the single-IOC Jira chatbot tool and the reusable JiraService
single-IOC methods.

The key behaviors under test:
  * The tool is human-in-the-loop: with confirmed=False it returns a draft and
    NEVER creates a Jira issue; with confirmed=True it delegates to JiraService.
  * The reusable JiraService payload builder produces a valid single-IOC ADF
    payload, including optional priority and observation.
  * The existing three-ticket flow is untouched (no priority leaks into it).

No live Jira instance is required: JiraService is patched where the tool imports
it, and the low-level HTTP call is patched for the service-level tests.
"""
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

# Ensure the project root is importable when tests are run directly.
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from tools.jira_tool import CreateJiraIssueTool
from jira_service import JiraService


def _flatten_text(node) -> str:
    """Recursively collect all ADF text so assertions can search the payload."""
    texts = []
    if isinstance(node, dict):
        if node.get("type") == "text":
            texts.append(node.get("text", ""))
        for child in node.get("content", []):
            texts.append(_flatten_text(child))
    elif isinstance(node, list):
        for child in node:
            texts.append(_flatten_text(child))
    return " ".join(t for t in texts if t)


def _service_without_config():
    """Build a JiraService instance bypassing config validation."""
    js = JiraService.__new__(JiraService)
    js.base_url = "https://example.atlassian.net"
    js.email = "a@b.c"
    js.api_token = "token"
    js.project_key = "SEC"
    js.issue_type_id = "10010"
    js.labels = ["threat-intel", "ioc"]
    return js


# --------------------------------------------------------------------------- #
# Tool: draft (confirmed=False) must never create an issue
# --------------------------------------------------------------------------- #
class CreateJiraIssueToolDraftTests(unittest.TestCase):
    @patch("tools.jira_tool.JiraService")
    def test_draft_does_not_create_and_shows_preview(self, mock_service_cls):
        tool = CreateJiraIssueTool()
        out = tool._run(
            ioc="1.2.3.4",
            report="Malicious IP flagged by VirusTotal.",
            priority="High",
            observation="Contact John Analyst immediately.",
            confirmed=False,
        )
        # JiraService must not even be instantiated in the draft phase.
        mock_service_cls.assert_not_called()
        self.assertIn("Draft", out)
        self.assertIn("1.2.3.4", out)
        self.assertIn("High", out)
        self.assertIn("Contact John Analyst immediately.", out)
        self.assertIn("confirm", out.lower())

    @patch("tools.jira_tool.JiraService")
    def test_default_is_draft(self, mock_service_cls):
        tool = CreateJiraIssueTool()
        out = tool._run(ioc="evil.example", report="Suspicious domain.")
        mock_service_cls.assert_not_called()
        self.assertIn("Draft", out)

    @patch("tools.jira_tool.JiraService")
    def test_empty_ioc_is_rejected(self, mock_service_cls):
        tool = CreateJiraIssueTool()
        out = tool._run(ioc="   ", report="x", confirmed=True)
        mock_service_cls.assert_not_called()
        self.assertIn("No IOC", out)


# --------------------------------------------------------------------------- #
# Tool: confirmed=True delegates to JiraService and reports the result
# --------------------------------------------------------------------------- #
class CreateJiraIssueToolConfirmedTests(unittest.TestCase):
    @patch("tools.jira_tool.JiraService")
    def test_confirmed_creates_and_returns_link(self, mock_service_cls):
        instance = mock_service_cls.return_value
        instance.create_ioc_issue.return_value = {
            "success": True,
            "key": "SEC-42",
            "url": "https://example.atlassian.net/browse/SEC-42",
        }
        tool = CreateJiraIssueTool()
        out = tool._run(
            ioc="1.2.3.4",
            report="Malicious IP.",
            priority="High",
            observation="note",
            confirmed=True,
        )
        instance.create_ioc_issue.assert_called_once_with(
            "1.2.3.4", "Malicious IP.", priority="High", observation="note"
        )
        self.assertIn("SEC-42", out)
        self.assertIn("https://example.atlassian.net/browse/SEC-42", out)

    @patch("tools.jira_tool.JiraService")
    def test_confirmed_reports_failure(self, mock_service_cls):
        instance = mock_service_cls.return_value
        instance.create_ioc_issue.return_value = {
            "success": False,
            "error": "Jira returned HTTP 400: bad project",
        }
        tool = CreateJiraIssueTool()
        out = tool._run(ioc="1.2.3.4", report="x", confirmed=True)
        self.assertIn("Failed", out)
        self.assertIn("bad project", out)

    @patch("tools.jira_tool.JiraService", side_effect=ValueError("Missing required Jira environment variables: JIRA_URL"))
    def test_confirmed_reports_missing_config(self, mock_service_cls):
        tool = CreateJiraIssueTool()
        out = tool._run(ioc="1.2.3.4", report="x", confirmed=True)
        self.assertIn("Cannot create", out)
        self.assertIn("JIRA_URL", out)


# --------------------------------------------------------------------------- #
# JiraService: reusable single-IOC payload builder
# --------------------------------------------------------------------------- #
class BuildIOCIssuePayloadTests(unittest.TestCase):
    def setUp(self):
        self.service = _service_without_config()

    def test_payload_contains_ioc_and_report(self):
        payload = self.service.build_ioc_issue_payload(
            "1.2.3.4", "Malicious IP flagged by VirusTotal."
        )
        fields = payload["fields"]
        self.assertEqual(fields["project"]["key"], "SEC")
        self.assertIn("1.2.3.4", fields["summary"])
        self.assertIn("IP Address", fields["summary"])
        text = _flatten_text(fields["description"])
        self.assertIn("1.2.3.4", text)
        self.assertIn("Malicious IP flagged by VirusTotal.", text)
        # No priority requested -> field omitted.
        self.assertNotIn("priority", fields)

    def test_priority_and_observation_included(self):
        payload = self.service.build_ioc_issue_payload(
            "evil.example",
            "Suspicious domain.",
            priority="High",
            observation="Contact John Analyst immediately.",
        )
        fields = payload["fields"]
        self.assertEqual(fields["priority"], {"name": "High"})
        text = _flatten_text(fields["description"])
        self.assertIn("Domain", fields["summary"])
        self.assertIn("Analyst Observation", text)
        self.assertIn("Contact John Analyst immediately.", text)

    def test_empty_report_gets_placeholder(self):
        payload = self.service.build_ioc_issue_payload("1.2.3.4", "")
        text = _flatten_text(payload["fields"]["description"])
        self.assertIn("No report details", text)

    def test_multi_paragraph_report(self):
        payload = self.service.build_ioc_issue_payload(
            "1.2.3.4", "First paragraph.\n\nSecond paragraph."
        )
        # Both paragraphs should survive as separate text nodes.
        text = _flatten_text(payload["fields"]["description"])
        self.assertIn("First paragraph.", text)
        self.assertIn("Second paragraph.", text)


# --------------------------------------------------------------------------- #
# JiraService.create_ioc_issue delegates to the (mocked) HTTP layer
# --------------------------------------------------------------------------- #
class CreateIOCIssueTests(unittest.TestCase):
    def test_create_ioc_issue_uses_create_issue(self):
        service = _service_without_config()
        service._create_issue = MagicMock(return_value={"success": True, "key": "SEC-1"})
        result = service.create_ioc_issue("1.2.3.4", "report", priority="Low")
        self.assertTrue(result["success"])
        # The payload passed to _create_issue must carry the priority.
        (payload,), _ = service._create_issue.call_args
        self.assertEqual(payload["fields"]["priority"], {"name": "Low"})


# --------------------------------------------------------------------------- #
# Regression: the existing three-ticket flow must remain priority-free
# --------------------------------------------------------------------------- #
class ExistingTicketFlowUnchangedTests(unittest.TestCase):
    def setUp(self):
        self.service = _service_without_config()

    def test_siem_payload_has_no_priority(self):
        iocs = {"domains": ["evil.example"], "ips": ["1.2.3.4"], "hashes": []}
        payload = self.service.build_siem_payload(iocs, "2026-07-30")
        self.assertNotIn("priority", payload["fields"])
        self.assertIn("[SIEM]", payload["fields"]["summary"])


if __name__ == "__main__":
    unittest.main()
