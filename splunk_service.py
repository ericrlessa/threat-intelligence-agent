"""
Splunk SIEM enrichment service.

This is the orchestration layer that sits between the chatbot tool and the
low-level ``SplunkClient``. It is responsible for:

  * Detecting the IOC type (IP, domain, URL, file hash) from a raw value.
  * Generating the correct SPL query for that IOC type, scoped to the
    configured index(es) with a structured ``| table`` output.
  * Running the search, aggregating the rows into a :class:`SIEMResult`, and
    translating any failure into an error-bearing result (never raising to the
    caller) so the chatbot keeps working when Splunk is unavailable.
  * Rendering the "SIEM Analysis" markdown section for the final summary.

The service is deliberately not agentic/AI: SPL generation is deterministic.
"""
import ipaddress
import re

from config import Config
from splunk_client import SplunkClient
from splunk_models import (
    SIEMResult,
    SplunkAuthenticationError,
    SplunkError,
    SplunkSearchTimeoutError,
    SplunkUnavailableError,
)
from virustotal_enrichment_service import ALERT_MARKER


# Fields requested from Splunk so the summary can be built from structured rows.
_TABLE_FIELDS = [
    "_time",
    "src_ip",
    "dest_ip",
    "domain",
    "url",
    "md5",
    "sha1",
    "sha256",
    "host",
    "user",
    "severity",
    "source",
    "sourcetype",
]

# Regexes for IOC-type detection.
_MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
_SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)


def detect_ioc_type(ioc: str) -> str:
    """
    Classify a raw IOC value.

    Returns one of: 'ip', 'url', 'hash', 'domain', or 'unknown'. The order of
    checks matters: URLs and IPs are unambiguous, hashes are fixed-length hex,
    and anything else that looks like a dotted name is treated as a domain.
    """
    value = (ioc or "").strip()
    if not value:
        return "unknown"

    # URL: has a scheme.
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        return "url"

    # IP address (v4 or v6).
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass

    # File hashes (MD5 / SHA1 / SHA256).
    if _MD5_RE.match(value) or _SHA1_RE.match(value) or _SHA256_RE.match(value):
        return "hash"

    # Domain / hostname.
    if _DOMAIN_RE.match(value):
        return "domain"

    return "unknown"


def _hash_field(ioc: str) -> str:
    """Return the Splunk field name matching a hash's length."""
    if _MD5_RE.match(ioc):
        return "md5"
    if _SHA1_RE.match(ioc):
        return "sha1"
    return "sha256"


class SplunkSIEMService:
    """Query Splunk for an IOC and summarize the matching events."""

    # Maximum raw sample events retained for the "raw event information" output.
    MAX_SAMPLE_EVENTS = 3
    # Cap on rows requested from Splunk so a noisy IOC cannot flood the summary.
    MAX_RESULT_ROWS = 500

    def __init__(self, client: SplunkClient = None):
        # Allow dependency injection for tests; default to a real client.
        self._client = client
        self.index = Config.SPLUNK_INDEX or "main"
        extra = Config.SPLUNK_ADDITIONAL_INDEXES or ""
        self.additional_indexes = [i.strip() for i in extra.split(",") if i.strip()]

    @property
    def client(self) -> SplunkClient:
        # Lazily construct the client so importing the service never opens a
        # connection or requires Splunk config to be present.
        if self._client is None:
            self._client = SplunkClient()
        return self._client

    # ------------------------------------------------------------------ #
    # SPL generation
    # ------------------------------------------------------------------ #
    def _index_clause(self) -> str:
        """Build the ``index=...`` scope, including any additional indexes."""
        indexes = [self.index] + self.additional_indexes
        return " OR ".join(f"index={idx}" for idx in indexes)

    def build_spl(self, ioc: str, ioc_type: str) -> str:
        """
        Build a structured SPL query for the given IOC.

        The sourcetype is intentionally not constrained so the search works
        across heterogeneous data sources. A ``| table`` clause produces the
        structured fields the summary is built from.
        """
        index_clause = self._index_clause()

        if ioc_type == "ip":
            # Match the IOC in either the source or destination IP field.
            match = f'(src_ip="{ioc}" OR dest_ip="{ioc}")'
        elif ioc_type == "domain":
            match = f'domain="{ioc}"'
        elif ioc_type == "url":
            match = f'url="{ioc}"'
        elif ioc_type == "hash":
            match = f'{_hash_field(ioc)}="{ioc}"'
        else:
            # Fall back to a bare term match for unknown types.
            match = f'"{ioc}"'

        table_fields = " ".join(_TABLE_FIELDS)
        return f"search {index_clause} {match} | table {table_fields}"

    # ------------------------------------------------------------------ #
    # Aggregation
    # ------------------------------------------------------------------ #
    @staticmethod
    def _collect(rows, key):
        """Return the sorted unique non-empty values of ``key`` across rows."""
        values = set()
        for row in rows:
            val = row.get(key)
            if val:
                # A field can be multi-valued (list) in Splunk JSON output.
                if isinstance(val, list):
                    values.update(str(v) for v in val if v)
                else:
                    values.add(str(val))
        return sorted(values)

    def _aggregate(self, ioc: str, ioc_type: str, spl: str, rows: list) -> SIEMResult:
        """Fold raw Splunk result rows into a :class:`SIEMResult`."""
        times = sorted(str(r.get("_time")) for r in rows if r.get("_time"))

        return SIEMResult(
            ioc=ioc,
            ioc_type=ioc_type,
            found=len(rows) > 0,
            event_count=len(rows),
            first_seen=times[0] if times else None,
            last_seen=times[-1] if times else None,
            hosts=self._collect(rows, "host"),
            src_ips=self._collect(rows, "src_ip"),
            dest_ips=self._collect(rows, "dest_ip"),
            users=self._collect(rows, "user"),
            severities=self._collect(rows, "severity"),
            sources=self._collect(rows, "source"),
            sourcetypes=self._collect(rows, "sourcetype"),
            sample_events=rows[: self.MAX_SAMPLE_EVENTS],
            spl_query=spl,
        )

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    def analyze(self, ioc: str) -> SIEMResult:
        """
        Run the full SIEM lookup for an IOC and return a :class:`SIEMResult`.

        Never raises: connection, authentication, timeout and unexpected errors
        are captured on ``result.error`` so the chatbot can continue with the
        external threat-intelligence findings even when Splunk is down.
        """
        ioc = (ioc or "").strip()
        ioc_type = detect_ioc_type(ioc)

        if not Config.splunk_configured():
            return SIEMResult(
                ioc=ioc,
                ioc_type=ioc_type,
                error="Splunk is not configured (set SPLUNK_HOST, SPLUNK_USERNAME, SPLUNK_PASSWORD).",
            )

        spl = self.build_spl(ioc, ioc_type)

        try:
            rows = self.client.run_search(spl, count=self.MAX_RESULT_ROWS)
        except SplunkAuthenticationError as e:
            return SIEMResult(ioc=ioc, ioc_type=ioc_type, spl_query=spl, error=str(e))
        except SplunkSearchTimeoutError as e:
            return SIEMResult(ioc=ioc, ioc_type=ioc_type, spl_query=spl, error=str(e))
        except SplunkUnavailableError as e:
            return SIEMResult(ioc=ioc, ioc_type=ioc_type, spl_query=spl, error=str(e))
        except SplunkError as e:
            return SIEMResult(ioc=ioc, ioc_type=ioc_type, spl_query=spl, error=str(e))
        except Exception as e:  # defensive: never break the chatbot
            return SIEMResult(
                ioc=ioc,
                ioc_type=ioc_type,
                spl_query=spl,
                error=f"Unexpected error querying Splunk: {e}",
            )

        return self._aggregate(ioc, ioc_type, spl, rows)


def _format_list(values: list, empty: str = "None") -> str:
    """Render a list of strings for the markdown summary."""
    return ", ".join(values) if values else empty


def format_siem_findings(result: SIEMResult) -> str:
    """
    Render the "SIEM Analysis" markdown section from a :class:`SIEMResult`.

    Always returns a non-empty section so the chatbot can report the SIEM step
    transparently — including when Splunk was unavailable or returned no hits.
    When events are found, an [ALERT] line is emitted so the frontend renders
    the internal-detection warning banner (matching the VirusTotal convention).
    """
    lines = ["### SIEM Analysis"]

    # Error path: report honestly, do not fabricate detections.
    if result.error:
        lines.append("- Status: Unavailable")
        lines.append(f"- Note: {result.error}")
        lines.append(
            "- The chatbot continued the analysis using external threat "
            "intelligence sources only."
        )
        return "\n\n" + "\n".join(lines) + "\n"

    if result.found:
        lines.append("- Status: Detected")
        lines.append(
            f"{ALERT_MARKER} ⚠️ Internal Detection: This IOC was observed in the "
            f"organization's SIEM ({result.event_count} matching event(s))."
        )
    else:
        lines.append("- Status: Not detected")

    lines.append(f"- Events Found: {result.event_count}")
    lines.append(f"- First Seen: {result.first_seen or 'N/A'}")
    lines.append(f"- Last Seen: {result.last_seen or 'N/A'}")
    lines.append(f"- Affected Hosts: {_format_list(result.hosts)}")
    lines.append(f"- Related Source IPs: {_format_list(result.src_ips)}")
    lines.append(f"- Related Destinations: {_format_list(result.dest_ips)}")
    lines.append(f"- Associated Users: {_format_list(result.users)}")
    lines.append(f"- Severity: {_format_list(result.severities, empty='N/A')}")
    lines.append(f"- Sources: {_format_list(result.sources)}")
    lines.append(f"- Sourcetypes: {_format_list(result.sourcetypes)}")

    # Include a small amount of raw event context when useful.
    if result.sample_events:
        lines.append("- Sample Events:")
        for i, event in enumerate(result.sample_events, 1):
            # Keep each sample compact and single-line.
            compact = {k: v for k, v in event.items() if v not in (None, "", [])}
            lines.append(f"  {i}. {compact}")

    return "\n\n" + "\n".join(lines) + "\n"
