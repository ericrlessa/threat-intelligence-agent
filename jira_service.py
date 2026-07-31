import requests
from requests.auth import HTTPBasicAuth
from config import Config
from splunk_service import detect_ioc_type


class JiraService:
    """
    Service to create Jira tickets from IOC data.

    Creates three independent Jira issues from the IOCs found for the selected dates:
      1. SIEM ticket        - all IOCs (domains, IPs, hashes) in three separate lists
      2. Email Security     - malicious domains, request to block emails from them
      3. Network Security   - malicious IP addresses, request to block them

    All Jira configuration comes from environment variables (see Config). No
    credentials are hardcoded and secrets are never written to logs.
    """

    # AlienVault OTX indicator type mappings.
    DOMAIN_TYPES = {"domain", "hostname"}
    IP_TYPES = {"IPv4", "IPv6"}
    HASH_TYPES = {"FileHash-MD5", "FileHash-SHA1", "FileHash-SHA256", "FileHash-PEHASH", "FileHash-IMPHASH"}

    def __init__(self):
        # Validate Jira config lazily so the rest of the app can run without it.
        Config.validate_jira()

        self.base_url = Config.JIRA_URL.rstrip('/')
        self.email = Config.JIRA_EMAIL
        self.api_token = Config.JIRA_API_TOKEN
        self.project_key = Config.JIRA_PROJECT_KEY
        self.issue_type_id = Config.JIRA_ISSUE_TYPE_ID
        self.labels = [l.strip() for l in (Config.JIRA_LABELS or '').split(',') if l.strip()]

    # ------------------------------------------------------------------ #
    # IOC extraction
    # ------------------------------------------------------------------ #
    def extract_iocs(self, pulses: list) -> dict:
        """
        Extract and de-duplicate IOCs from AlienVault pulses.

        Args:
            pulses: List of pulse objects from AlienVault API

        Returns:
            dict with sorted, de-duplicated lists: {'domains', 'ips', 'hashes'}
        """
        domains, ips, hashes = set(), set(), set()

        for pulse in pulses:
            for indicator in pulse.get('indicators', []):
                ioc_type = indicator.get('type', '')
                value = (indicator.get('indicator') or '').strip()
                if not value:
                    continue

                if ioc_type in self.DOMAIN_TYPES:
                    domains.add(value)
                elif ioc_type in self.IP_TYPES:
                    ips.add(value)
                elif ioc_type in self.HASH_TYPES:
                    hashes.add(value)

        return {
            'domains': sorted(domains),
            'ips': sorted(ips),
            'hashes': sorted(hashes),
        }

    # ------------------------------------------------------------------ #
    # Atlassian Document Format (ADF) helpers
    # ------------------------------------------------------------------ #
    @staticmethod
    def _paragraph(text: str) -> dict:
        """Build an ADF paragraph node."""
        return {
            "type": "paragraph",
            "content": [{"type": "text", "text": text}],
        }

    @staticmethod
    def _heading(text: str, level: int = 3) -> dict:
        """Build an ADF heading node."""
        return {
            "type": "heading",
            "attrs": {"level": level},
            "content": [{"type": "text", "text": text}],
        }

    @staticmethod
    def _bullet_list(items: list) -> dict:
        """Build an ADF bullet list from a list of strings."""
        if not items:
            # ADF does not allow an empty bulletList, so render a placeholder line.
            return JiraService._paragraph("None")

        return {
            "type": "bulletList",
            "content": [
                {
                    "type": "listItem",
                    "content": [
                        {
                            "type": "paragraph",
                            "content": [{"type": "text", "text": item}],
                        }
                    ],
                }
                for item in items
            ],
        }

    @staticmethod
    def _doc(content: list) -> dict:
        """Wrap ADF content nodes in a doc envelope."""
        return {"type": "doc", "version": 1, "content": content}

    # ------------------------------------------------------------------ #
    # Payload builders
    # ------------------------------------------------------------------ #
    def _base_fields(self, summary: str, description_doc: dict, priority: str = None) -> dict:
        """Common Jira issue fields shared by all tickets.

        ``priority`` is optional; when provided (e.g. "High") it is added as the
        Jira priority field. It is only used by the single-IOC chatbot flow —
        the existing three-ticket flow calls this without a priority, so its
        payloads are unchanged.
        """
        fields = {
            "project": {"key": self.project_key},
            "issuetype": {"id": self.issue_type_id},
            "summary": summary,
            "description": description_doc,
        }
        if self.labels:
            fields["labels"] = self.labels
        if priority:
            fields["priority"] = {"name": priority}
        return {"fields": fields, "update": {}}

    def build_siem_payload(self, iocs: dict, date_label: str) -> dict:
        """SIEM ticket: all IOCs in three separate lists."""
        content = [
            self._paragraph(
                "The following Indicators of Compromise (IOCs) were identified "
                f"for {date_label}. Please ingest and monitor them in the SIEM."
            ),
            self._heading("Domains"),
            self._bullet_list(iocs['domains']),
            self._heading("IP Addresses"),
            self._bullet_list(iocs['ips']),
            self._heading("Hashes"),
            self._bullet_list(iocs['hashes']),
        ]
        summary = f"[SIEM] IOC ingestion - {date_label}"
        return self._base_fields(summary, self._doc(content))

    def build_email_security_payload(self, iocs: dict, date_label: str) -> dict:
        """Email Security ticket: block emails from malicious domains."""
        content = [
            self._paragraph(
                "Please block inbound and outbound emails originating from the "
                f"following malicious domains identified for {date_label}."
            ),
            self._heading("Malicious Domains"),
            self._bullet_list(iocs['domains']),
        ]
        summary = f"[Email Security] Block emails from malicious domains - {date_label}"
        return self._base_fields(summary, self._doc(content))

    def build_network_security_payload(self, iocs: dict, date_label: str) -> dict:
        """Network Security ticket: block malicious IP addresses."""
        content = [
            self._paragraph(
                "Please block the following malicious IP addresses at the "
                f"network perimeter (firewall/proxy) identified for {date_label}."
            ),
            self._heading("Malicious IP Addresses"),
            self._bullet_list(iocs['ips']),
        ]
        summary = f"[Network Security] Block malicious IP addresses - {date_label}"
        return self._base_fields(summary, self._doc(content))

    # ------------------------------------------------------------------ #
    # Jira API
    # ------------------------------------------------------------------ #
    def _create_issue(self, payload: dict) -> dict:
        """
        POST a single issue to the Jira REST API.

        Returns a dict describing the created ticket or the error. Secrets are
        never included in the returned data or raised messages.
        """
        url = f"{self.base_url}/rest/api/3/issue"
        headers = {"Accept": "application/json", "Content-Type": "application/json"}

        try:
            response = requests.post(
                url,
                json=payload,
                headers=headers,
                auth=HTTPBasicAuth(self.email, self.api_token),
                timeout=30,
            )
        except requests.exceptions.RequestException as e:
            return {"success": False, "error": f"Request to Jira failed: {str(e)}"}

        if response.status_code in (200, 201):
            data = response.json()
            key = data.get("key", "")
            return {
                "success": True,
                "id": data.get("id", ""),
                "key": key,
                "url": f"{self.base_url}/browse/{key}" if key else data.get("self", ""),
            }

        # Surface Jira validation errors without leaking credentials.
        try:
            err = response.json()
            messages = err.get("errorMessages", [])
            field_errors = err.get("errors", {})
            detail = "; ".join(messages) if messages else str(field_errors)
        except ValueError:
            detail = response.text[:300]

        return {
            "success": False,
            "error": f"Jira returned HTTP {response.status_code}: {detail or 'Unknown error'}",
        }

    def create_tickets(self, pulses: list, date_label: str) -> dict:
        """
        Build and create the three Jira tickets independently.

        Args:
            pulses: List of AlienVault pulses containing IOCs
            date_label: Human-readable label for the selected date(s)

        Returns:
            dict with per-ticket results and the extracted IOC counts.
        """
        iocs = self.extract_iocs(pulses)

        tickets = [
            ("SIEM", self.build_siem_payload(iocs, date_label)),
            ("Email Security", self.build_email_security_payload(iocs, date_label)),
            ("Network Security", self.build_network_security_payload(iocs, date_label)),
        ]

        results = []
        for name, payload in tickets:
            result = self._create_issue(payload)
            result["ticket"] = name
            results.append(result)

        return {
            "counts": {
                "domains": len(iocs['domains']),
                "ips": len(iocs['ips']),
                "hashes": len(iocs['hashes']),
            },
            "results": results,
        }

    # ------------------------------------------------------------------ #
    # Single-IOC issue (used by the chatbot tool)
    # ------------------------------------------------------------------ #
    # Human-readable label per detected IOC type, reused in summary/description.
    _IOC_TYPE_LABEL = {
        "ip": "IP Address",
        "domain": "Domain",
        "url": "URL",
        "hash": "File Hash",
        "unknown": "Indicator",
    }

    def build_ioc_issue_payload(
        self,
        ioc: str,
        report: str,
        priority: str = None,
        observation: str = None,
    ) -> dict:
        """
        Build the Jira payload for a single-IOC issue raised from the chatbot.

        Args:
            ioc: The indicator of compromise the issue is about.
            report: The investigation summary/report body (plain text). Rendered
                as one or more paragraphs (blank lines separate paragraphs).
            priority: Optional Jira priority name (e.g. "High").
            observation: Optional analyst note to append under its own heading
                (e.g. "Contact John Analyst immediately").

        Returns:
            A Jira issue payload dict compatible with ``_create_issue``.
        """
        ioc = (ioc or "").strip()
        ioc_type = detect_ioc_type(ioc)
        type_label = self._IOC_TYPE_LABEL.get(ioc_type, "Indicator")

        content = [
            self._paragraph(f"Indicator of Compromise ({type_label}): {ioc}"),
            self._heading("Threat Intelligence Report"),
        ]

        # Split the report into paragraphs on blank lines so multi-line reports
        # render cleanly in ADF. Fall back to a placeholder if empty.
        report_paragraphs = [p.strip() for p in (report or "").split("\n\n") if p.strip()]
        if report_paragraphs:
            content.extend(self._paragraph(p) for p in report_paragraphs)
        else:
            content.append(self._paragraph("No report details were provided."))

        if observation and observation.strip():
            content.append(self._heading("Analyst Observation"))
            content.append(self._paragraph(observation.strip()))

        summary = f"[Threat Intel] {type_label} {ioc}"
        return self._base_fields(summary, self._doc(content), priority=priority)

    def create_ioc_issue(
        self,
        ioc: str,
        report: str,
        priority: str = None,
        observation: str = None,
    ) -> dict:
        """
        Create a single Jira issue for one IOC and return the result dict.

        Never raises for Jira/HTTP errors — the ``_create_issue`` contract
        returns ``{"success": False, "error": ...}`` instead so the chatbot can
        report the failure conversationally.
        """
        payload = self.build_ioc_issue_payload(
            ioc, report, priority=priority, observation=observation
        )
        return self._create_issue(payload)
