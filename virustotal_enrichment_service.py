import base64
import requests
from urllib.parse import quote

from config import Config
from ioc_links import virustotal_gui_url


# Marker prefix for the malicious/suspicious alert. The frontend detects lines
# starting with this token and renders them as a prominent warning banner. The
# agent is instructed to preserve these lines verbatim.
ALERT_MARKER = "[ALERT]"


def format_virustotal_findings(summary: dict, ioc_type: str = '', ioc_value: str = '') -> str:
    """
    Render a "VirusTotal Findings" markdown section from a get_summary() result.

    Returns an empty string when VirusTotal returned no data, so callers can
    append the result unconditionally without producing an empty section. When
    the Community Score is below 0 a malicious alert marker line is included.
    When ioc_type/ioc_value are supplied and map to a VirusTotal page, a
    "View in VirusTotal" link is appended.
    """
    if not summary or not summary.get('found'):
        return ""

    reputation = summary.get('reputation')
    score_display = reputation if reputation is not None else 'N/A'

    lines = ["### VirusTotal Findings", f"- Community Score: {score_display}"]

    if summary.get('malicious'):
        lines.append(
            f"{ALERT_MARKER} ⚠️ Malicious/Suspicious: VirusTotal "
            f"Community Score is {reputation} (below 0)."
        )

    vt_url = virustotal_gui_url(ioc_type, ioc_value)
    if vt_url:
        lines.append(f"- [View in VirusTotal]({vt_url})")

    # Leading blank line separates this section from the preceding content.
    return "\n\n" + "\n".join(lines) + "\n"


class VirusTotalEnrichmentService:
    """
    Deterministic service that enriches IOCs with VirusTotal's ``last_analysis_stats``.

    This is intentionally NOT an agentic/AI workflow: it performs plain HTTP GET
    requests to the appropriate VirusTotal v3 endpoint for each IOC type and
    extracts the four detection counters. Any failure (network error, HTTP error,
    IOC not found, or missing fields) results in empty values so that the export
    process never fails because a single IOC could not be enriched.
    """

    BASE_URL = "https://www.virustotal.com/api/v3"

    # The four ``last_analysis_stats`` fields appended to the Excel export.
    STAT_FIELDS = ("malicious", "suspicious", "undetected", "harmless")

    def __init__(self, timeout: int = 30):
        self.api_key = Config.VIRUSTOTAL_API_KEY
        self.timeout = timeout
        # Cache the raw VirusTotal ``attributes`` per (endpoint, identifier) so
        # repeated IOCs across pulses are only queried once. A cached value of
        # None means VirusTotal returned no data for that IOC.
        self._attributes_cache = {}

    @staticmethod
    def _empty_stats() -> dict:
        """Return a stats dict with all four fields empty."""
        return {field: '' for field in VirusTotalEnrichmentService.STAT_FIELDS}

    def _fetch_attributes(self, ioc_type: str, ioc_value: str):
        """
        Fetch and cache the raw VirusTotal ``data.attributes`` for an IOC.

        Returns the attributes dict on success, or None when the IOC type is
        unsupported, VirusTotal has no data, or any error occurs. Errors never
        propagate so callers (Excel export, chatbot) never break on enrichment.
        """
        endpoint = self._resolve_endpoint(ioc_type, ioc_value)
        if endpoint is None:
            return None

        path, identifier = endpoint
        cache_key = (path, identifier)
        if cache_key in self._attributes_cache:
            return self._attributes_cache[cache_key]

        attributes = None
        try:
            url = f"{self.BASE_URL}/{path}/{quote(identifier, safe='')}"
            headers = {
                "accept": "application/json",
                "x-apikey": self.api_key,
            }
            response = requests.get(url, headers=headers, timeout=self.timeout)

            if response.status_code == 200:
                data = response.json().get('data', {})
                attrs = data.get('attributes')
                if isinstance(attrs, dict):
                    attributes = attrs
            # Any non-200 (404 not found, errors, rate limits) leaves it None.
        except requests.exceptions.RequestException:
            # Network/timeout errors must not break callers.
            pass
        except ValueError:
            # Response body was not valid JSON.
            pass

        self._attributes_cache[cache_key] = attributes
        return attributes

    def _resolve_endpoint(self, ioc_type: str, ioc_value: str):
        """
        Map an AlienVault OTX indicator type to the matching VirusTotal endpoint.

        Returns a (path, identifier) tuple, or None if the type is unsupported by
        VirusTotal (e.g. CVE, email) so it can be skipped without an API call.
        """
        if not ioc_value:
            return None

        ioc_type = (ioc_type or '').lower()

        # IP addresses
        if ioc_type in ('ipv4', 'ipv6'):
            return 'ip_addresses', ioc_value

        # Domains and hostnames
        if ioc_type in ('domain', 'hostname'):
            return 'domains', ioc_value

        # File hashes (MD5, SHA1, SHA256)
        if ioc_type.startswith('filehash'):
            return 'files', ioc_value

        # URLs / URIs: VirusTotal identifies a URL by the unpadded base64 of the URL.
        if ioc_type in ('url', 'uri'):
            url_id = base64.urlsafe_b64encode(ioc_value.encode()).decode().strip('=')
            return 'urls', url_id

        # Unsupported IOC type for VirusTotal (e.g. CVE, email, YARA, etc.)
        return None

    def get_stats(self, ioc_type: str, ioc_value: str) -> dict:
        """
        Fetch ``last_analysis_stats`` for a single IOC.

        Always returns a dict with the four STAT_FIELDS. Missing/unavailable
        values are represented as empty strings so the Excel cells stay blank.
        """
        stats = self._empty_stats()
        attributes = self._fetch_attributes(ioc_type, ioc_value)
        if not attributes:
            return stats

        last_analysis_stats = attributes.get('last_analysis_stats')
        if isinstance(last_analysis_stats, dict):
            for field in self.STAT_FIELDS:
                value = last_analysis_stats.get(field)
                # Leave the cell empty when a field is absent.
                if value is not None:
                    stats[field] = value
        return stats

    def get_summary(self, ioc_type: str, ioc_value: str) -> dict:
        """
        Fetch a VirusTotal summary for a single IOC, used by the chatbot.

        Returns a dict with:
            - found: True when VirusTotal returned data for the IOC.
            - reputation: the Community Score (data.attributes.reputation), or
              None when unavailable.
            - stats: the four last_analysis_stats counters (empty when absent).
            - malicious: True when found and reputation is a number < 0.

        When VirusTotal has no data (unsupported type, not found, or error),
        ``found`` is False and no malicious flag is raised.
        """
        attributes = self._fetch_attributes(ioc_type, ioc_value)
        if not attributes:
            return {
                'found': False,
                'reputation': None,
                'stats': self._empty_stats(),
                'malicious': False,
            }

        reputation = attributes.get('reputation')

        stats = self._empty_stats()
        last_analysis_stats = attributes.get('last_analysis_stats')
        if isinstance(last_analysis_stats, dict):
            for field in self.STAT_FIELDS:
                value = last_analysis_stats.get(field)
                if value is not None:
                    stats[field] = value

        malicious = isinstance(reputation, (int, float)) and reputation < 0

        return {
            'found': True,
            'reputation': reputation,
            'stats': stats,
            'malicious': malicious,
        }
